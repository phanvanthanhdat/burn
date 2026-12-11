import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { SLAPulseClient, verifyAlertSignature } from '../sdk/index.js';
import { signAlertPayload } from '../src/alert-dispatcher.js';
import { verifyAuditChain } from '../src/audit-chain.js';
import { executeHttpProbe } from '../src/probe-engine.js';
import { validateTargetUrl } from '../src/security.js';
import { createSLAPulseServer } from '../src/server.js';
import { calculateClientSlaReport } from '../src/sla-engine.js';
import { SLAPulseStore } from '../src/store.js';

function startTestHttpServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      resolve({
        server: srv,
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => srv.close(r))
      });
    });
  });
}

test('1. SSRF URL guard blocks cloud metadata, private IPs, credentials & unsafe schemes', () => {
  const blockedUrls = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://[fd00:ec2::254]/latest/meta-data/',
    'http://127.0.0.1:8080/admin',
    'http://10.0.0.5/internal',
    'http://192.168.1.10/status',
    'http://localhost:3000/health',
    'file:///etc/passwd',
    'https://user:pass@api.example.com/health'
  ];

  for (const url of blockedUrls) {
    assert.throws(() => validateTargetUrl(url, { allowPrivateTargets: false }), /Blocked|Unsupported|forbidden/i, `Should block ${url}`);
  }

  // Public HTTPS passes
  assert.equal(validateTargetUrl('https://api.example.com/health'), 'https://api.example.com/health');

  // With allowPrivateTargets=true, loopback passes, but cloud metadata MUST STILL BE BLOCKED
  assert.equal(validateTargetUrl('http://127.0.0.1:8080/health', { allowPrivateTargets: true }), 'http://127.0.0.1:8080/health');
  assert.throws(() => validateTargetUrl('http://169.254.169.254/latest/meta-data/', { allowPrivateTargets: true }), /SSRF|Blocked/i);
  assert.throws(() => validateTargetUrl('http://metadata.google.internal/', { allowPrivateTargets: true }), /SSRF|Blocked/i);
});

test('2. SLA Engine: overlapping incident merge, maintenance exclusion, error budget & credit tiers', () => {
  const nowMs = Date.parse('2026-12-04T12:00:00.000Z');
  const minMs = 60 * 1000;
  const client = {
    id: 'cli_math',
    name: 'MathCo',
    slug: 'mathco',
    retainerMonthlyUsd: 5000,
    slaTargetPct: 99.9, // 30d = 43,200 min -> 43.20 min allowed downtime
    creditTiers: [
      { belowPct: 99.9, creditPct: 10, label: 'Minor Breach' },
      { belowPct: 99.0, creditPct: 25, label: 'Major Breach' }
    ]
  };

  // Incident 1: 60 min downtime, but 30 min overlaps a scheduled maintenance window!
  // Incident 2: 20 min overlapping inside Incident 1 (must NOT double-count!)
  // Effective downtime should be exactly 30.0 min -> inside 43.2 min budget -> SLA MET ($0 credit)
  const reportMet = calculateClientSlaReport({
    client,
    incidents: [
      {
        id: 'i1', clientId: 'cli_math', impact: 'MAJOR', status: 'RESOLVED', excludedFromSla: false,
        startedAt: new Date(nowMs - 120 * minMs).toISOString(),
        resolvedAt: new Date(nowMs - 60 * minMs).toISOString()
      },
      {
        id: 'i2', clientId: 'cli_math', impact: 'MAJOR', status: 'RESOLVED', excludedFromSla: false,
        startedAt: new Date(nowMs - 110 * minMs).toISOString(),
        resolvedAt: new Date(nowMs - 90 * minMs).toISOString()
      }
    ],
    maintenanceWindows: [
      {
        id: 'm1', clientId: 'cli_math', status: 'SCHEDULED',
        startsAt: new Date(nowMs - 120 * minMs).toISOString(),
        endsAt: new Date(nowMs - 90 * minMs).toISOString()
      }
    ],
    periodDays: 30,
    nowMs
  });

  assert.equal(reportMet.allowedDowntimeMinutes, 43.2);
  assert.equal(reportMet.effectiveDowntimeMinutes, 30);
  assert.equal(reportMet.excludedMaintenanceMinutes, 30);
  assert.equal(reportMet.slaBreached, false);
  assert.equal(reportMet.creditAmountUsd, 0);
  assert.match(reportMet.certificateHash, /^[a-f0-9]{64}$/);

  // Now simulate a 500-minute unscheduled outage (~98.84% uptime -> < 99.0% -> 25% credit = $1,250)
  const reportBreach = calculateClientSlaReport({
    client,
    incidents: [
      {
        id: 'i3', clientId: 'cli_math', impact: 'CRITICAL', status: 'RESOLVED', excludedFromSla: false,
        startedAt: new Date(nowMs - 600 * minMs).toISOString(),
        resolvedAt: new Date(nowMs - 100 * minMs).toISOString()
      }
    ],
    periodDays: 30,
    nowMs
  });

  assert.equal(reportBreach.effectiveDowntimeMinutes, 500);
  assert.equal(reportBreach.slaBreached, true);
  assert.equal(reportBreach.creditPct, 25);
  assert.equal(reportBreach.creditAmountUsd, 1250);
  assert.notEqual(reportBreach.certificateHash, reportMet.certificateHash);
});

test('3. Alert webhook HMAC-SHA256 signing, timing-safe verify & anti-replay tolerance', () => {
  const secret = 'slap_whsec_test_secret_123';
  const payload = { event: 'incident.opened', incidentId: 'inc_1' };
  const nowSec = 1796380000;

  const signed = signAlertPayload({ payload, secret, timestamp: nowSec });
  const ok = verifyAlertSignature({
    payload: signed.raw,
    headers: { 'x-slapulse-timestamp': signed.timestamp, 'x-slapulse-signature': signed.signature },
    secret,
    nowSeconds: nowSec + 10
  });
  assert.equal(ok.valid, true);

  // Tampered payload must fail
  const tampered = verifyAlertSignature({
    payload: '{"event":"incident.opened","incidentId":"inc_999"}',
    headers: { 'x-slapulse-timestamp': signed.timestamp, 'x-slapulse-signature': signed.signature },
    secret,
    nowSeconds: nowSec + 10
  });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.reason, 'SIGNATURE_MISMATCH');

  // Replay beyond 300s must fail
  const stale = verifyAlertSignature({
    payload: signed.raw,
    headers: { 'x-slapulse-timestamp': signed.timestamp, 'x-slapulse-signature': signed.signature },
    secret,
    nowSeconds: nowSec + 400
  });
  assert.equal(stale.valid, false);
  assert.equal(stale.reason, 'TIMESTAMP_OUT_OF_RANGE');
});

test('4. Live HTTP probe verifies status codes, keywords, JSON dot-path assertions & degraded latency', async () => {
  let mode = 'healthy';
  const target = await startTestHttpServer(async (_req, res) => {
    if (mode === 'slow') await new Promise((r) => setTimeout(r, 180));
    if (mode === 'error') {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ status: 'down' }));
    }
    if (mode === 'badjson') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ status: 'ok', region: { health: 'red' } }));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', region: { health: 'green' } }));
  });

  try {
    const mon = {
      id: 'mon_http',
      type: 'HTTP',
      url: target.url,
      expectedStatusCodes: [200],
      expectedKeyword: 'ok',
      jsonAssertion: { path: 'region.health', equals: 'green' },
      degradedThresholdMs: 120
    };

    const up = await executeHttpProbe(mon, { allowPrivateTargets: true });
    assert.equal(up.status, 'UP');
    assert.equal(up.statusCode, 200);

    mode = 'slow';
    const degraded = await executeHttpProbe(mon, { allowPrivateTargets: true });
    assert.equal(degraded.status, 'DEGRADED');
    assert.match(degraded.error, /High latency/);

    mode = 'badjson';
    const badJson = await executeHttpProbe(mon, { allowPrivateTargets: true });
    assert.equal(badJson.status, 'DOWN');
    assert.match(badJson.error, /JSON assertion failed/);

    mode = 'error';
    const down = await executeHttpProbe(mon, { allowPrivateTargets: true });
    assert.equal(down.status, 'DOWN');
    assert.equal(down.statusCode, 503);
  } finally {
    await target.close();
  }
});

test('5. SSL certificate expiry watch triggers DEGRADED warning & ssl.expiring alert webhook', async () => {
  const receivedAlerts = [];
  const alertSink = await startTestHttpServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    receivedAlerts.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
    res.writeHead(200);
    res.end('ok');
  });

  const srv = createSLAPulseServer({
    port: 0,
    dataFile: null,
    seedDemo: false,
    allowPrivateTargets: true,
    workerPollIntervalMs: 0,
    fetchImpl: async (url, opts) => {
      if (String(url).startsWith(alertSink.url)) return globalThis.fetch(url, opts);
      return new Response('ok', { status: 200 });
    },
    tlsInspector: async () => ({
      ok: true,
      authorized: true,
      subject: 'secure.client.test',
      issuer: "Let's Encrypt",
      validFrom: new Date(Date.now() - 80 * 86400000).toISOString(),
      validTo: new Date(Date.now() + 9 * 86400000).toISOString(),
      daysRemaining: 9,
      latencyMs: 12,
      error: null
    })
  });

  try {
    await srv.start();
    const client = srv.store.createClient({ name: 'CertClient', slug: 'certclient' }, 'test');
    const ch = srv.store.createAlertChannel({ name: 'Ops', url: alertSink.url, clientId: client.id }, 'test');
    const mon = srv.store.createMonitor({
      clientId: client.id,
      name: 'Main TLS',
      type: 'SSL',
      url: 'https://secure.client.test',
      sslWarnDays: 14
    }, 'test');

    const res = await srv.worker.runProbeForMonitor(mon.id);
    assert.equal(res.check.status, 'DEGRADED');
    assert.equal(res.monitor.sslDaysRemaining, 9);
    assert.equal(receivedAlerts.length, 1);
    assert.equal(receivedAlerts[0].headers['x-slapulse-event'], 'ssl.expiring');

    const sigCheck = verifyAlertSignature({
      payload: receivedAlerts[0].body,
      headers: receivedAlerts[0].headers,
      secret: ch.rawSecret
    });
    assert.equal(sigCheck.valid, true);
  } finally {
    await srv.stop();
    await alertSink.close();
  }
});

test('6. Anti-flap consecutive failures -> auto-open incident -> HMAC alert -> auto-resolve on recovery', async () => {
  let targetUp = false;
  const target = await startTestHttpServer((_req, res) => {
    res.writeHead(targetUp ? 200 : 503);
    res.end(targetUp ? 'ok' : 'unavailable');
  });

  const alerts = [];
  const alertSink = await startTestHttpServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    alerts.push({ event: req.headers['x-slapulse-event'], headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
    res.writeHead(200);
    res.end('ok');
  });

  const srv = createSLAPulseServer({
    port: 0,
    dataFile: null,
    seedDemo: false,
    allowPrivateTargets: true,
    workerPollIntervalMs: 0
  });

  try {
    await srv.start();
    const client = srv.store.createClient({ name: 'FlapCo', slug: 'flapco' }, 'test');
    const ch = srv.store.createAlertChannel({ name: 'NOC Webhook', url: alertSink.url, clientId: client.id }, 'test');
    const mon = srv.store.createMonitor({
      clientId: client.id,
      name: 'Core API',
      type: 'HTTP',
      url: target.url,
      failureThreshold: 2
    }, 'test');

    // 1st failure: anti-flap holds status UP and opens NO incident
    await srv.worker.runProbeForMonitor(mon.id);
    assert.equal(srv.store.listIncidents({ clientId: client.id }).length, 0);
    assert.equal(alerts.length, 0);

    // 2nd consecutive failure: trips threshold -> opens incident + fires signed alert
    await srv.worker.runProbeForMonitor(mon.id);
    const openInc = srv.store.listIncidents({ clientId: client.id });
    assert.equal(openInc.length, 1);
    assert.equal(openInc[0].status, 'INVESTIGATING');
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].event, 'incident.opened');
    assert.equal(verifyAlertSignature({ payload: alerts[0].body, headers: alerts[0].headers, secret: ch.rawSecret }).valid, true);

    // Target recovers -> probe auto-resolves incident + fires incident.resolved alert
    targetUp = true;
    await srv.worker.runProbeForMonitor(mon.id);
    const updatedInc = srv.store.getIncident(openInc[0].id);
    assert.equal(updatedInc.status, 'RESOLVED');
    assert.ok(updatedInc.resolvedAt);
    assert.equal(alerts.length, 2);
    assert.equal(alerts[1].event, 'incident.resolved');
  } finally {
    await srv.stop();
    await target.close();
    await alertSink.close();
  }
});

test('7. Active maintenance window suppresses false incident creation & alert noise', async () => {
  const target = await startTestHttpServer((_req, res) => {
    res.writeHead(502);
    res.end('deploying');
  });

  const srv = createSLAPulseServer({
    port: 0,
    dataFile: null,
    seedDemo: false,
    allowPrivateTargets: true,
    workerPollIntervalMs: 0
  });

  try {
    await srv.start();
    const client = srv.store.createClient({ name: 'MaintCo', slug: 'maintco' }, 'test');
    const mon = srv.store.createMonitor({
      clientId: client.id,
      name: 'Deploy Target',
      type: 'HTTP',
      url: target.url,
      failureThreshold: 1
    }, 'test');

    const now = Date.now();
    srv.store.createMaintenanceWindow({
      clientId: client.id,
      monitorIds: [mon.id],
      title: 'Zero-Alert Upgrade',
      startsAt: new Date(now - 10 * 60000).toISOString(),
      endsAt: new Date(now + 20 * 60000).toISOString()
    }, 'test');

    const res = await srv.worker.runProbeForMonitor(mon.id, { nowMs: now });
    assert.equal(res.inMaintenance, true);
    assert.equal(srv.store.listIncidents({ clientId: client.id }).length, 0);
  } finally {
    await srv.stop();
    await target.close();
  }
});

test('8. Heartbeat dead-man-switch opens missed incident & SDK withHeartbeat() auto-recovers it', async () => {
  const srv = createSLAPulseServer({
    port: 0,
    dataFile: null,
    seedDemo: false,
    allowPrivateTargets: true,
    workerPollIntervalMs: 0
  });

  try {
    const { url } = await srv.start();
    const sdk = new SLAPulseClient({ baseUrl: url, apiKey: srv.apiKey });

    const { client } = await sdk.createClient({ name: 'CronCo', slug: 'cronco' });
    const { monitor } = await sdk.createMonitor({
      clientId: client.id,
      name: 'Nightly Backup Cron',
      type: 'HEARTBEAT',
      expectedIntervalSec: 60,
      graceSec: 10,
      failureThreshold: 1
    });

    // Simulate 120 seconds elapsing with no ping -> worker detects missed heartbeat
    const futureMs = Date.now() + 120 * 1000;
    await srv.worker.runProbeForMonitor(monitor.id, { nowMs: futureMs });
    const openInc = srv.store.listIncidents({ clientId: client.id });
    assert.equal(openInc.length, 1);
    assert.equal(openInc[0].status, 'INVESTIGATING');

    // Run job wrapped in SDK withHeartbeat -> automatically pings & resolves incident
    const jobResult = await sdk.withHeartbeat(monitor.heartbeatToken, async () => 'backup_ok');
    assert.equal(jobResult, 'backup_ok');

    const resolvedInc = srv.store.getIncident(openInc[0].id);
    assert.equal(resolvedInc.status, 'RESOLVED');
  } finally {
    await srv.stop();
  }
});

test('9. Live HTTP API auth & ZERO-LEAKAGE white-label public status page (/status/:slug)', async () => {
  const srv = createSLAPulseServer({ port: 0, dataFile: null, seedDemo: true, workerPollIntervalMs: 0 });
  try {
    const { url } = await srv.start();

    // Unauthenticated admin route -> 401
    const unauth = await fetch(`${url}/api/overview`);
    assert.equal(unauth.status, 401);
    assert.equal(unauth.headers.get('x-content-type-options'), 'nosniff');

    // Public status HTML page loads without API key
    const htmlRes = await fetch(`${url}/status/apexpay`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /status\.js/);

    // Public status JSON feed loads without API key AND leaks ZERO internal agency secrets/dollars
    const pubRes = await fetch(`${url}/api/public/status/apexpay`);
    assert.equal(pubRes.status, 200);
    const pubText = await pubRes.text();
    const pub = JSON.parse(pubText);

    assert.equal(pub.brand.slug, 'apexpay');
    assert.equal(pub.components.length, 3);
    assert.equal(pub.components[0].dailyBars.length, 30);

    // Strict zero-leakage assertions
    assert.equal(pub.brand.retainerMonthlyUsd, undefined);
    assert.equal(pub.brand.internalNotes, undefined);
    assert.equal(pub.creditAmountUsd, undefined);
    assert.doesNotMatch(pubText, /VIP FinTech retainer/);
    assert.doesNotMatch(pubText, /hb_apexpay_settlement_demo/);
    assert.doesNotMatch(pubText, /slap_demo_admin_key_2026/);
  } finally {
    await srv.stop();
  }
});

test('10. Embeddable SVG status badge & printable white-label A4 SLA compliance report HTML', async () => {
  const srv = createSLAPulseServer({ port: 0, dataFile: null, seedDemo: true, workerPollIntervalMs: 0 });
  try {
    const { url } = await srv.start();
    const sdk = new SLAPulseClient({ baseUrl: url, apiKey: srv.apiKey });

    const svg = await sdk.getPublicBadgeSvg('apexpay');
    assert.match(svg, /^<\?xml/);
    assert.match(svg, /<svg/);
    assert.match(svg, /ApexPay Status/);
    assert.match(svg, /operational/i);

    const html = await sdk.getClientSlaReportHtml('cli_nordic', { days: 30 });
    assert.match(html, /NordicCart System Status/);
    assert.match(html, /SLA BREACHED/);
    assert.match(html, /SHA-256 TAMPER-EVIDENT CERTIFICATE HASH/);
  } finally {
    await srv.stop();
  }
});

test('11. Prometheus /metrics, Formula-Safe UTF-8 BOM CSV & Tamper-Evident Audit Chain detection', async () => {
  const srv = createSLAPulseServer({ port: 0, dataFile: null, seedDemo: true, workerPollIntervalMs: 0 });
  try {
    const { url } = await srv.start();

    // Inject a formula-injection payload into an incident title to prove CSV sanitization
    srv.store.createIncident({
      clientId: 'cli_apex',
      title: '=HYPERLINK("http://evil.example","Click")',
      impact: 'MINOR',
      message: 'Formula test'
    }, 'test');

    const metricsRes = await fetch(`${url}/metrics`);
    assert.equal(metricsRes.status, 200);
    const metrics = await metricsRes.text();
    assert.match(metrics, /slapulse_monitor_up\{/);
    assert.match(metrics, /slapulse_client_sla_uptime_pct\{/);
    assert.match(metrics, /slapulse_client_sla_credit_usd\{/);
    assert.match(metrics, /slapulse_incidents_open /);

    // Verify raw EF BB BF UTF-8 BOM and neutralized formula cell
    const csvRes = await fetch(`${url}/api/exports/incidents.csv`, { headers: { 'X-API-Key': srv.apiKey } });
    assert.equal(csvRes.status, 200);
    const buf = Buffer.from(await csvRes.arrayBuffer());
    assert.deepEqual([...buf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    const csvText = buf.toString('utf8');
    assert.match(csvText, /'=HYPERLINK/);

    // Audit chain valid before tampering, immediately detects tampering
    assert.equal(srv.store.verifyAuditChain().valid, true);
    srv.store.state.auditLog[0].action = 'TAMPERED_ACTION';
    const afterTamper = verifyAuditChain(srv.store.state.auditLog);
    assert.equal(afterTamper.valid, false);
    assert.equal(afterTamper.brokenAtSeq, 1);
  } finally {
    await srv.stop();
  }
});

test('12. Official SLAPulseClient SDK E2E & Atomic JSON persistence reload integrity', async () => {
  const tmpFile = path.join(os.tmpdir(), `slapulse-test-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  const srv = createSLAPulseServer({ port: 0, dataFile: tmpFile, seedDemo: false, workerPollIntervalMs: 0 });

  try {
    const { url } = await srv.start();
    const sdk = new SLAPulseClient({ baseUrl: url, apiKey: srv.apiKey });

    const health = await sdk.health();
    assert.equal(health.status, 'ok');

    const { client } = await sdk.createClient({
      name: 'Persist Agency Client',
      slug: 'persist-client',
      retainerMonthlyUsd: 6000,
      slaTargetPct: 99.9
    });

    const { simulation } = await sdk.simulateSlaCredit({
      periodDays: 30,
      slaTargetPct: 99.9,
      downtimeMinutes: 90,
      retainerMonthlyUsd: 6000
    });
    assert.equal(simulation.breached, true);
    assert.equal(simulation.creditPct, 10);
    assert.equal(simulation.creditAmountUsd, 600);

    const { report } = await sdk.getClientSlaReport(client.id, { days: 30 });
    assert.equal(report.achievedUptimePct, 100);
    assert.equal(report.creditAmountUsd, 0);

    const audit = await sdk.verifyAuditChain();
    assert.equal(audit.valid, true);
    assert.ok(audit.count >= 1);
  } finally {
    await srv.stop();
  }

  // Reload from atomic JSON persistence file and verify state + audit chain intact
  const reloaded = new SLAPulseStore({ dataFile: tmpFile });
  assert.equal(reloaded.state.clients.length, 1);
  assert.equal(reloaded.state.clients[0].slug, 'persist-client');
  assert.equal(reloaded.verifyAuditChain().valid, true);
  fs.rmSync(tmpFile, { force: true });
});
