import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { createIncidentDockServer } from '../src/server.js';
import {
  resolveScheduleOnCall,
  generateScheduleTimeline,
  exportScheduleIcs
} from '../src/schedule-engine.js';
import { computeAlertFingerprint } from '../src/dedup-router.js';
import {
  assertSafeWebhookUrl,
  verifyWebhookSignature,
  verifyAuditChain
} from '../src/security.js';
import {
  IncidentDockClient,
  withIncidentGuard,
  incidentDockErrorMiddleware,
  webhookVerifierMiddleware
} from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '../bin/incidentdock.js');

async function startTestServer(opts = {}) {
  const instance = createIncidentDockServer({
    adminKey: 'id_adm_test_master_key',
    tickIntervalMs: 0,
    ...opts
  });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const { port } = instance.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const req = async (method, urlPath, body = undefined, key = 'id_adm_test_master_key') => {
    const headers = {};
    if (key) headers.Authorization = `Bearer ${key}`;
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${baseUrl}${urlPath}`, init);
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-json */ }
    return { status: res.status, headers: res.headers, text, buf, json };
  };
  return { ...instance, baseUrl, req };
}

test('1. Health endpoint, static Operations Studio & Portal assets serve cleanly', async () => {
  const srv = await startTestServer();
  try {
    const health = await srv.req('GET', '/health', undefined, null);
    assert.equal(health.status, 200);
    assert.equal(health.json.status, 'ok');
    assert.equal(health.json.product, 'IncidentDock');

    const html = await srv.req('GET', '/', undefined, null);
    assert.equal(html.status, 200);
    assert.match(html.text, /IncidentDock/);

    const portal = await srv.req('GET', '/portal', undefined, null);
    assert.equal(portal.status, 200);
    assert.match(portal.text, /Scoped Responder Portal/);

    const appJs = await srv.req('GET', '/app.js', undefined, null);
    assert.equal(appJs.status, 200);
    assert.match(appJs.text, /\/api\/bootstrap/);
  } finally {
    await srv.close();
  }
});

test('2. On-Call Schedule Engine: multi-layer IANA timezone rotation, business-hour restrictions, overrides & RFC 5545 .ics export', () => {
  const responders = new Map([
    ['r1', { id: 'r1', name: 'Alice', email: 'alice@acme.dev' }],
    ['r2', { id: 'r2', name: 'Bob', email: 'bob@acme.dev' }],
    ['r3', { id: 'r3', name: 'Carol', email: 'carol@acme.dev' }]
  ]);
  const schedule = {
    id: 'sch_tz_test',
    name: 'Global Follow-The-Sun',
    timeZone: 'Asia/Ho_Chi_Minh',
    layers: [
      {
        id: 'l_base',
        name: 'Base Daily',
        rotationType: 'daily',
        startTime: '2026-06-01T00:00:00Z',
        responderIds: ['r1', 'r2'],
        restrictions: []
      },
      {
        id: 'l_biz',
        name: 'VN Business Hours Overlay',
        rotationType: 'daily',
        startTime: '2026-06-01T00:00:00Z',
        responderIds: ['r3'],
        restrictions: [{ daysOfWeek: [1, 2, 3, 4, 5], startHour: 9, endHour: 17 }]
      }
    ]
  };

  // Monday 2026-06-01 03:00Z = 10:00 Asia/Ho_Chi_Minh -> hits business hours overlay (r3)
  const monBiz = Date.parse('2026-06-01T03:00:00Z');
  const resBiz = resolveScheduleOnCall(schedule, [], monBiz, responders);
  assert.equal(resBiz.responderId, 'r3');
  assert.equal(resBiz.sourceType, 'layer');

  // Monday 2026-06-01 13:00Z = 20:00 Asia/Ho_Chi_Minh -> falls back to base layer day 0 (r1)
  const monNight = Date.parse('2026-06-01T13:00:00Z');
  const resNight = resolveScheduleOnCall(schedule, [], monNight, responders);
  assert.equal(resNight.responderId, 'r1');

  // Tuesday 2026-06-02 13:00Z -> base layer day 1 rotates to r2
  const tueNight = Date.parse('2026-06-02T13:00:00Z');
  assert.equal(resolveScheduleOnCall(schedule, [], tueNight, responders).responderId, 'r2');

  // Override takes highest precedence over overlay & base layer
  const overrides = [
    {
      id: 'ovr_1',
      scheduleId: 'sch_tz_test',
      responderId: 'r2',
      startAt: '2026-06-01T02:00:00Z',
      endAt: '2026-06-01T06:00:00Z',
      reason: 'Emergency swap',
      createdAt: '2026-05-31T00:00:00Z',
      cancelled: false
    }
  ];
  const resOverride = resolveScheduleOnCall(schedule, overrides, monBiz, responders);
  assert.equal(resOverride.responderId, 'r2');
  assert.equal(resOverride.sourceType, 'override');

  // Timeline segments and ICS calendar export
  const timeline = generateScheduleTimeline(schedule, overrides, Date.parse('2026-06-01T00:00:00Z'), Date.parse('2026-06-03T00:00:00Z'), responders, 60);
  assert.ok(timeline.length >= 4);
  const ics = exportScheduleIcs(schedule, overrides, responders, Date.parse('2026-06-01T00:00:00Z'), 3);
  assert.match(ics, /BEGIN:VCALENDAR/);
  assert.match(ics, /BEGIN:VEVENT/);
  assert.match(ics, /END:VCALENDAR/);
});

test('3. Deterministic alert fingerprinting ignores volatile timestamps and groups identical bursts', () => {
  const fp1 = computeAlertFingerprint({
    serviceId: 'svc_checkout',
    source: 'api',
    title: 'DB timeout at 2026-12-04T10:00:01Z on shard-1',
    labels: { b: '2', a: '1', pod_uid: 'ephemeral-abc' }
  });
  const fp2 = computeAlertFingerprint({
    serviceId: 'svc_checkout',
    source: 'api',
    title: 'DB timeout at 2026-12-04T10:05:59Z on shard-1',
    labels: { a: '1', b: '2', pod_uid: 'ephemeral-xyz' }
  });
  assert.equal(fp1, fp2);
  assert.ok(fp1.startsWith('fp_'));
});

test('4. Prometheus Alertmanager v4 batch ingest: deduplication, severity auto-upgrade & auto-resolve MTTR', async () => {
  const srv = await startTestServer();
  try {
    const t0 = Date.parse('2026-12-04T10:00:00Z');
    const firingBatch = {
      receiver: 'incidentdock',
      nowMs: t0,
      alerts: [
        { status: 'firing', fingerprint: 'am_burst_99', labels: { alertname: 'HighCPU', severity: 'warning', service: 'checkout-api' }, annotations: { summary: 'Checkout CPU > 92%' } },
        { status: 'firing', fingerprint: 'am_burst_99', labels: { alertname: 'HighCPU', severity: 'warning', service: 'checkout-api' }, annotations: { summary: 'Checkout CPU > 92%' } },
        { status: 'firing', fingerprint: 'am_burst_99', labels: { alertname: 'HighCPU', severity: 'critical', service: 'checkout-api' }, annotations: { summary: 'Checkout CPU > 99%' } }
      ]
    };
    const r1 = await srv.req('POST', '/api/ingest/alertmanager', firingBatch);
    assert.equal(r1.status, 200);
    assert.equal(r1.json.created, 1);
    assert.equal(r1.json.deduplicated, 2);

    const inc = r1.json.results[0].incident;
    assert.equal(inc.alertCount, 3);
    assert.equal(inc.severity, 'P1'); // Upgraded from P3 warning -> P1 critical

    // Auto-resolve 10 minutes later via Alertmanager resolved webhook
    const t1 = t0 + 600_000;
    const resolveBatch = {
      receiver: 'incidentdock',
      nowMs: t1,
      alerts: [
        { status: 'resolved', fingerprint: 'am_burst_99', labels: { alertname: 'HighCPU', service: 'checkout-api' }, annotations: { summary: 'Checkout CPU normalized' } }
      ]
    };
    const r2 = await srv.req('POST', '/api/ingest/alertmanager', resolveBatch);
    assert.equal(r2.status, 200);
    assert.equal(r2.json.resolved, 1);
    assert.equal(r2.json.results[0].incident.status, 'resolved');
    assert.equal(r2.json.results[0].incident.autoResolved, true);
    assert.equal(r2.json.results[0].incident.mttrSeconds, 600);
  } finally {
    await srv.close();
  }
});

test('5. Zero-Eval Routing Rules AST: non-prod suppression, PostgreSQL P1 auto-upgrade & rule simulator', async () => {
  const srv = await startTestServer();
  try {
    // Seed rule suppresses env=dev + P3/P4
    const suppressed = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P4',
      title: 'Dev sandbox heartbeat jitter',
      labels: { env: 'dev' }
    });
    assert.equal(suppressed.status, 200);
    assert.equal(suppressed.json.outcome, 'suppressed_rule');
    assert.equal(suppressed.json.incident, null);

    // Seed rule upgrades svc_pg_primary + title contains "replication" -> P1 + tags
    const upgraded = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_pg_primary',
      severity: 'P3',
      title: 'PostgreSQL replication lag > 30s',
      dedupKey: 'pg_repl_lag_test'
    });
    assert.equal(upgraded.status, 201);
    assert.equal(upgraded.json.incident.severity, 'P1');
    assert.ok(upgraded.json.incident.tags.includes('replication-critical'));

    // Dry-run simulator endpoint
    const sim = await srv.req('POST', '/api/routing-rules/test', {
      serviceId: 'svc_pg_primary',
      severity: 'P3',
      title: 'Replication slot lag warning'
    });
    assert.equal(sim.status, 200);
    assert.equal(sim.json.evaluation.severity, 'P1');
  } finally {
    await srv.close();
  }
});

test('6. Maintenance Window suppresses paging while logging alert cleanly', async () => {
  const srv = await startTestServer();
  try {
    const now = Date.parse('2026-12-04T12:00:00Z');
    const mwRes = await srv.req('POST', '/api/maintenance-windows', {
      title: 'Checkout Blue/Green Cutover',
      serviceIds: ['svc_checkout'],
      startAt: new Date(now - 60_000).toISOString(),
      endAt: new Date(now + 3600_000).toISOString()
    });
    assert.equal(mwRes.status, 201);

    const trig = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P1',
      title: 'Transient 503 during cutover',
      nowMs: now
    });
    assert.equal(trig.status, 200);
    assert.equal(trig.json.outcome, 'suppressed_maintenance');
    assert.equal(trig.json.incident, null);
  } finally {
    await srv.close();
  }
});

test('7. Multi-Tier Escalation Policy state machine: automatic tier 1 -> 2 -> 3 -> repeat loop via simulated clock', async () => {
  const srv = await startTestServer();
  try {
    const t0 = Date.parse('2026-12-04T14:00:00Z');
    // svc_auth uses pol_sre_3tier (step 0: 5m, step 1: 10m, step 2: 15m, repeatCount: 1)
    const created = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_auth',
      severity: 'P1',
      title: 'Auth signing cluster unreachable',
      dedupKey: 'auth_esc_test',
      nowMs: t0
    });
    assert.equal(created.status, 201);
    const incId = created.json.incident.id;
    assert.equal(created.json.incident.currentStepIndex, 0);
    assert.equal(created.json.incident.repeatCycle, 0);

    // Tick at +6m -> escalates to Step 1 (index 1, rsp_marcus)
    const tick1 = await srv.req('POST', '/api/engine/tick', { nowMs: t0 + 6 * 60_000 });
    assert.equal(tick1.status, 200);
    assert.ok(tick1.json.actions.some((a) => a.incidentId === incId && a.stepIndex === 1));

    // Tick at +17m -> escalates to Step 2 (index 2, rsp_elena)
    const tick2 = await srv.req('POST', '/api/engine/tick', { nowMs: t0 + 17 * 60_000 });
    assert.ok(tick2.json.actions.some((a) => a.incidentId === incId && a.stepIndex === 2));

    // Tick at +33m -> loops back to Step 0, repeatCycle 1
    const tick3 = await srv.req('POST', '/api/engine/tick', { nowMs: t0 + 33 * 60_000 });
    assert.ok(tick3.json.actions.some((a) => a.incidentId === incId && a.stepIndex === 0 && a.repeatCycle === 1));

    const detail = await srv.req('GET', `/api/incidents/${incId}`);
    assert.equal(detail.json.incident.repeatCycle, 1);
    assert.ok(detail.json.incident.assignedResponderIds.includes('rsp_marcus'));
    assert.ok(detail.json.incident.assignedResponderIds.includes('rsp_elena'));
  } finally {
    await srv.close();
  }
});

test('8. Snooze timer pauses escalation and auto-reopens incident to triggered upon expiration', async () => {
  const srv = await startTestServer();
  try {
    const t0 = Date.parse('2026-12-04T15:00:00Z');
    const created = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P2',
      title: 'Intermittent payment gateway timeout',
      dedupKey: 'pay_snooze_test',
      nowMs: t0
    });
    const incId = created.json.incident.id;

    // Snooze for 30 minutes
    const snz = await srv.req('POST', `/api/incidents/${incId}/snooze`, { minutes: 30, nowMs: t0 + 60_000 });
    assert.equal(snz.status, 200);
    assert.equal(snz.json.incident.status, 'acknowledged');
    assert.ok(snz.json.incident.snoozeUntil);

    // At +20m still snoozed
    const tMid = await srv.req('POST', '/api/engine/tick', { nowMs: t0 + 20 * 60_000 });
    assert.equal(tMid.json.actions.filter((a) => a.incidentId === incId).length, 0);

    // At +35m snooze expires -> reopened to triggered
    const tAfter = await srv.req('POST', '/api/engine/tick', { nowMs: t0 + 35 * 60_000 });
    assert.ok(tAfter.json.actions.some((a) => a.incidentId === incId && a.type === 'snooze_reopened'));

    const after = await srv.req('GET', `/api/incidents/${incId}`);
    assert.equal(after.json.incident.status, 'triggered');
    assert.equal(after.json.incident.snoozeUntil, null);
  } finally {
    await srv.close();
  }
});

test('9. Blameless Postmortem lifecycle: 1-click generate, action items, publish, Markdown & XSS-safe A4 HTML export', async () => {
  const srv = await startTestServer();
  try {
    const created = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P1',
      title: 'XSS probe <script>alert(1)</script> outage',
      dedupKey: 'pm_xss_test'
    });
    const incId = created.json.incident.id;
    await srv.req('POST', `/api/incidents/${incId}/resolve`, { note: 'Rolled back release v4.2' });

    const pmRes = await srv.req('POST', `/api/incidents/${incId}/postmortem`, {});
    assert.equal(pmRes.status, 201);
    const pmId = pmRes.json.postmortem.id;
    assert.equal(pmRes.json.postmortem.status, 'draft');

    // Add & complete action item
    const aiRes = await srv.req('POST', `/api/postmortems/${pmId}/action-items`, {
      title: 'Add canary abort threshold on 5xx > 1%',
      ownerId: 'rsp_david',
      priority: 'P1'
    });
    assert.equal(aiRes.status, 201);
    const aiId = aiRes.json.actionItem.id;

    const aiPatch = await srv.req('PATCH', `/api/postmortems/${pmId}/action-items/${aiId}`, { status: 'done' });
    assert.equal(aiPatch.status, 200);
    assert.equal(aiPatch.json.actionItem.status, 'done');

    // Publish postmortem
    const pub = await srv.req('POST', `/api/postmortems/${pmId}/publish`, {});
    assert.equal(pub.status, 200);
    assert.equal(pub.json.postmortem.status, 'published');

    // Markdown export
    const md = await srv.req('GET', `/api/postmortems/${pmId}/export.md`);
    assert.equal(md.status, 200);
    assert.match(md.text, /## Blameless Root Cause Analysis/);
    assert.match(md.text, /Add canary abort threshold/);

    // XSS-safe A4 HTML export
    const html = await srv.req('GET', `/api/postmortems/${pmId}/export.html`);
    assert.equal(html.status, 200);
    assert.doesNotMatch(html.text, /<script>alert\(1\)<\/script>/);
    assert.match(html.text, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  } finally {
    await srv.close();
  }
});

test('10. Zero-Leakage Signed Responder Portal: scoped view, 1-click ack/note/resolve & tampered token rejection', async () => {
  const srv = await startTestServer();
  try {
    const created = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_auth',
      severity: 'P2',
      title: 'Portal action test incident',
      dedupKey: 'portal_zero_leak'
    });
    const incId = created.json.incident.id;

    const linkRes = await srv.req('POST', `/api/incidents/${incId}/portal-link`, {
      responderName: 'Linh Tran',
      permissions: ['view', 'acknowledge', 'note', 'resolve']
    });
    assert.equal(linkRes.status, 201);
    const token = linkRes.json.token;

    // Fetch public portal view WITHOUT admin key
    const view = await srv.req('GET', `/api/portal/view?token=${encodeURIComponent(token)}`, undefined, null);
    assert.equal(view.status, 200);
    assert.equal(view.json.incident.id, incId);
    // Zero leakage: no webhooks, apiTokens, portalSigningSecret, or other incidents
    assert.equal(view.json.webhooks, undefined);
    assert.equal(view.json.apiTokens, undefined);
    assert.equal(view.json.portalSigningSecret, undefined);

    // 1-click Acknowledge via portal token
    const ack = await srv.req('POST', '/api/portal/action', { token, action: 'acknowledge' }, null);
    assert.equal(ack.status, 200);
    assert.equal(ack.json.incident.status, 'acknowledged');

    // Permission enforcement: snooze was NOT granted
    const denied = await srv.req('POST', '/api/portal/action', { token, action: 'snooze', minutes: 15 }, null);
    assert.equal(denied.status, 403);
    assert.equal(denied.json.error.code, 'PORTAL_PERMISSION_DENIED');

    // Tampered token is rejected with 401
    const tampered = await srv.req('GET', `/api/portal/view?token=${encodeURIComponent(`${token}x`)}`, undefined, null);
    assert.equal(tampered.status, 401);
  } finally {
    await srv.close();
  }
});

test('11. SSRF Cloud Metadata & Private IP Guard blocks dangerous webhook URLs by default', async () => {
  const blocked = [
    'http://169.254.169.254/latest/meta-data/',
    'http://127.0.0.1:8080/internal',
    'http://localhost/admin',
    'http://10.0.0.12/hook',
    'http://192.168.1.50/hook',
    'http://[::1]:3000/hook',
    'http://2130706433/decimal-loopback',
    'http://metadata.google.internal/computeMetadata/v1/',
    'file:///etc/passwd'
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeWebhookUrl(url, { allowPrivate: false }), (err) => err.code === 'SSRF_BLOCKED');
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.slack.com/services/T00/B00/XXX'), 'https://hooks.slack.com/services/T00/B00/XXX');

  // Verify HTTP API rejects SSRF URL
  const srv = await startTestServer({ allowPrivateWebhooks: false });
  try {
    const res = await srv.req('POST', '/api/webhooks', {
      name: 'Evil Metadata Probe',
      url: 'http://169.254.169.254/latest/meta-data/'
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error.code, 'SSRF_BLOCKED');
  } finally {
    await srv.close();
  }
});

test('12. Live Outbound HMAC-SHA256 Webhook delivery & zero-downtime Dual-Secret Rotation', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkPort = sink.address().port;

  const srv = await startTestServer({ allowPrivateWebhooks: true });
  try {
    const whRes = await srv.req('POST', '/api/webhooks', {
      name: 'Local Sink',
      url: `http://127.0.0.1:${sinkPort}/hook`,
      format: 'slack'
    });
    assert.equal(whRes.status, 201);
    const whId = whRes.json.webhook.id;
    const oldSecret = whRes.json.signingSecret;

    // Rotate secret -> signs with BOTH new secret and previousSecret
    const rot = await srv.req('POST', `/api/webhooks/${whId}/rotate-secret`, {});
    assert.equal(rot.status, 200);
    const newSecret = rot.json.signingSecret;
    assert.notEqual(oldSecret, newSecret);

    const testPing = await srv.req('POST', `/api/webhooks/${whId}/test`, {});
    assert.equal(testPing.status, 200);
    assert.equal(testPing.json.delivery.status, 'delivered');
    assert.equal(received.length, 1);

    const hit = received[0];
    const sig = hit.headers['x-incidentdock-signature'];
    const ts = hit.headers['x-incidentdock-timestamp'];
    // Both oldSecret and newSecret verify cleanly during rotation window!
    assert.equal(verifyWebhookSignature(hit.body, sig, ts, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(hit.body, sig, ts, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(hit.body, sig, ts, 'wrong_secret').valid, false);
    // Slack Block Kit format verified
    const parsedBody = JSON.parse(hit.body);
    assert.ok(Array.isArray(parsedBody.blocks));
  } finally {
    await srv.close();
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('13. Scoped RBAC API Tokens: service allowlist isolation, ingest-only write guard & instant revocation', async () => {
  const srv = await startTestServer();
  try {
    // Mint ingest-only token pinned to svc_checkout
    const minted = await srv.req('POST', '/api/tokens', {
      name: 'Checkout Ingest Bot',
      role: 'ingest',
      serviceIds: ['svc_checkout']
    });
    assert.equal(minted.status, 201);
    const tokId = minted.json.token.id;
    const rawTok = minted.json.plaintextToken;
    assert.ok(rawTok.startsWith('id_ing_'));

    // Allowed: ingest into svc_checkout
    const okIng = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P3',
      title: 'Scoped ingest allowed'
    }, rawTok);
    assert.equal(okIng.status, 201);

    // Denied: ingest into svc_auth (outside serviceIds)
    const deniedSvc = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_auth',
      severity: 'P3',
      title: 'Cross-service probe'
    }, rawTok);
    assert.equal(deniedSvc.status, 403);
    assert.equal(deniedSvc.json.error.code, 'SERVICE_SCOPE_DENIED');

    // Denied: ingest token cannot read admin bootstrap or mint tokens
    const deniedRead = await srv.req('GET', '/api/bootstrap', undefined, rawTok);
    assert.equal(deniedRead.status, 403);

    // Revoke token -> immediate 401
    await srv.req('POST', `/api/tokens/${tokId}/revoke`, {});
    const afterRevoke = await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P3',
      title: 'After revoke'
    }, rawTok);
    assert.equal(afterRevoke.status, 401);
  } finally {
    await srv.close();
  }
});

test('14. Tamper-Evident SHA-256 Audit Hash Chain verifies cleanly and detects mid-chain mutation', async () => {
  const srv = await startTestServer();
  try {
    await srv.req('POST', '/api/ingest/events', { serviceId: 'svc_auth', severity: 'P2', title: 'Audit check event' });
    const ok = await srv.req('GET', '/api/audit/verify');
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.checked >= 2);

    // Tamper with an entry in memory
    srv.store.state.auditLog[0].actor = 'malicious_editor';
    const broken = verifyAuditChain(srv.store.state.auditLog);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'CONTENT_HASH_TAMPERED');
    assert.equal(broken.brokenAtSeq, 1);
  } finally {
    await srv.close();
  }
});

test('15. Formula-Safe UTF-8 BOM (0xEF 0xBB 0xBF) CSV Export neutralizes spreadsheet injection payloads', async () => {
  const srv = await startTestServer();
  try {
    await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P2',
      title: '=HYPERLINK("http://evil.example","Click")'
    });
    await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_checkout',
      severity: 'P3',
      title: '+2+5+cmd|\' /C calc\'!A0'
    });

    const csv = await srv.req('GET', '/api/exports/incidents.csv');
    assert.equal(csv.status, 200);
    // Inspect raw UTF-8 BOM bytes directly
    assert.equal(csv.buf[0], 0xef);
    assert.equal(csv.buf[1], 0xbb);
    assert.equal(csv.buf[2], 0xbf);
    // Verify leading single-quote formula neutralization inside RFC 4180 quotes
    assert.ok(csv.text.includes('"\'=HYPERLINK('));
    assert.ok(csv.text.includes('"\'+2+5+cmd'));
  } finally {
    await srv.close();
  }
});

test('16. Printable A4 Executive SLA HTML Report, Prometheus /metrics & Forensic Bundle', async () => {
  const srv = await startTestServer();
  try {
    const slaHtml = await srv.req('GET', '/api/exports/sla-report.html');
    assert.equal(slaHtml.status, 200);
    assert.match(slaHtml.text, /SRE Reliability/);
    assert.match(slaHtml.text, /On-Call Fairness/);

    const metrics = await srv.req('GET', '/metrics', undefined, null);
    assert.equal(metrics.status, 200);
    assert.match(metrics.text, /incidentdock_incidents_open \d+/);
    assert.match(metrics.text, /incidentdock_noise_reduction_percent/);
    assert.match(metrics.text, /incidentdock_audit_chain_valid 1/);

    const bundle = await srv.req('GET', '/api/exports/forensic-bundle.json');
    assert.equal(bundle.status, 200);
    assert.equal(bundle.json.product, 'IncidentDock');
    assert.equal(bundle.json.auditVerification.valid, true);
  } finally {
    await srv.close();
  }
});

test('17. Live SSE Stream (/api/stream) pushes real-time incident.triggered events', async () => {
  const srv = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${srv.baseUrl}/api/stream?apiKey=id_adm_test_master_key`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Read initial connected event
    const first = await reader.read();
    assert.match(decoder.decode(first.value), /event: connected/);

    // Trigger incident while SSE is open
    await srv.req('POST', '/api/ingest/events', {
      serviceId: 'svc_auth',
      severity: 'P1',
      title: 'Live SSE Push Verification'
    });

    let buffer = '';
    for (let i = 0; i < 6; i += 1) {
      const chunk = await reader.read();
      buffer += decoder.decode(chunk.value, { stream: true });
      if (buffer.includes('event: incident.triggered') && buffer.includes('Live SSE Push Verification')) {
        break;
      }
    }
    controller.abort();
    assert.match(buffer, /event: incident\.triggered/);
    assert.match(buffer, /Live SSE Push Verification/);
  } finally {
    await srv.close();
  }
});

test('18. Atomic Disk Persistence survives full server restart with intact audit chain & incidents', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'incidentdock-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const srv1 = await startTestServer({ dataFile });
  let createdKey;
  try {
    const trig = await srv1.req('POST', '/api/ingest/events', {
      serviceId: 'svc_billing',
      severity: 'P1',
      title: 'Durable persistence check',
      dedupKey: 'persist_key_1'
    });
    createdKey = trig.json.incident.incidentKey;
  } finally {
    await srv1.close();
  }

  const srv2 = await startTestServer({ dataFile, seedIfEmpty: false });
  try {
    const list = await srv2.req('GET', '/api/incidents');
    assert.ok(list.json.incidents.some((i) => i.incidentKey === createdKey));
    const verify = await srv2.req('GET', '/api/audit/verify');
    assert.equal(verify.json.valid, true);
  } finally {
    await srv2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('19. Schedule REST API: create schedule, add override, query /oncall/now, timeline & .ics download', async () => {
  const srv = await startTestServer();
  try {
    const created = await srv.req('POST', '/api/schedules', {
      name: 'API Rotation Test',
      timeZone: 'America/New_York',
      rotationType: 'daily',
      startTime: '2026-01-01T00:00:00Z',
      responderIds: ['rsp_linh', 'rsp_marcus']
    });
    assert.equal(created.status, 201);
    const schId = created.json.schedule.id;

    const now = await srv.req('GET', `/api/schedules/${schId}/oncall`);
    assert.equal(now.status, 200);
    assert.ok(['rsp_linh', 'rsp_marcus'].includes(now.json.onCall.responderId));

    const ics = await srv.req('GET', `/api/schedules/${schId}/calendar.ics?days=7`);
    assert.equal(ics.status, 200);
    assert.match(ics.headers.get('content-type') || '', /text\/calendar/);
    assert.match(ics.text, /BEGIN:VCALENDAR/);
  } finally {
    await srv.close();
  }
});

test('20. Official Node.js SDK: IncidentDockClient, withIncidentGuard, incidentDockErrorMiddleware & webhookVerifierMiddleware', async () => {
  const srv = await startTestServer();
  try {
    const client = new IncidentDockClient({
      baseUrl: srv.baseUrl,
      apiKey: 'id_adm_test_master_key'
    });

    const onCall = await client.whoIsOnCall();
    assert.ok(Array.isArray(onCall.onCall) && onCall.onCall.length >= 2);

    // withIncidentGuard catches exception, triggers incident, and rethrows original error
    const guard = withIncidentGuard(client, {
      serviceId: 'svc_billing',
      severity: 'P1',
      title: 'Nightly Settlement Failed',
      dedupKey: 'sdk_guard_settlement'
    });
    await assert.rejects(
      () => guard(async () => { throw new Error('Stripe timeout 504'); }),
      /Stripe timeout 504/
    );

    const list = await client.listIncidents({ status: 'triggered' });
    const guardedInc = list.incidents.find((i) => i.dedupKey === 'sdk_guard_settlement');
    assert.ok(guardedInc);
    assert.equal(guardedInc.severity, 'P1');

    // Resolve via SDK
    const resolved = await client.resolve(guardedInc.id, 'Retried settlement cleanly');
    assert.equal(resolved.incident.status, 'resolved');

    // Express error middleware fires deduplicated incident and forwards next(err)
    let forwarded = null;
    const mw = incidentDockErrorMiddleware(client, { serviceId: 'svc_checkout', severity: 'P2' });
    mw(new Error('Database pool exhausted'), { method: 'POST', url: '/api/orders' }, {}, (e) => { forwarded = e; });
    assert.equal(forwarded.message, 'Database pool exhausted');

    // Webhook verifier middleware rejects unsigned requests with 401
    let statusAssigned = null;
    const verifyMw = webhookVerifierMiddleware('whsec_unit');
    verifyMw(
      { headers: {}, body: {} },
      { status(code) { statusAssigned = code; return { json() {} }; } },
      () => { throw new Error('Should not call next'); }
    );
    assert.equal(statusAssigned, 401);
  } finally {
    await srv.close();
  }
});

test('21. Official CLI (bin/incidentdock.js): health, who-is-oncall, trigger, ack & resolve end-to-end', async () => {
  const srv = await startTestServer();
  try {
    const env = {
      ...process.env,
      INCIDENTDOCK_URL: srv.baseUrl,
      INCIDENTDOCK_API_KEY: 'id_adm_test_master_key'
    };

    const h = await execFileAsync(process.execPath, [CLI_PATH, 'health'], { env });
    assert.equal(JSON.parse(h.stdout).status, 'ok');

    const trig = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'trigger', '--service', 'svc_checkout', '--severity', 'P2', '--title', 'CLI Triggered Alert', '--dedup', 'cli_dedup_1'],
      { env }
    );
    const incId = JSON.parse(trig.stdout).incident.id;
    assert.ok(incId);

    const ack = await execFileAsync(process.execPath, [CLI_PATH, 'ack', incId], { env });
    assert.equal(JSON.parse(ack.stdout).incident.status, 'acknowledged');

    const res = await execFileAsync(process.execPath, [CLI_PATH, 'resolve', incId, '--note', 'Fixed via CLI'], { env });
    assert.equal(JSON.parse(res.stdout).incident.status, 'resolved');
  } finally {
    await srv.close();
  }
});
