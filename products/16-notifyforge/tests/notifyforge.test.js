import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { createNotifyForgeServer } from '../src/server.js';
import { DEMO_ADMIN_KEY, DEMO_OBSERVER_KEY, DEMO_SUBSCRIBER_KEY, DEMO_TRIGGER_KEY } from '../src/seed.js';
import {
  decryptSecret,
  encryptSecret,
  signWebhookPayload,
  validateOutboundUrl,
  verifyAuditChain,
  verifyWebhookSignature
} from '../src/security.js';
import {
  createTemplateVersion,
  publishTemplateVersion,
  renderChannelContent,
  renderTemplateString
} from '../src/template-engine.js';
import { evaluateQuietHours, evaluateSubscriberPreference } from '../src/preference-engine.js';
import { NotifyForgeClient, notifyForgeMiddleware, webhookVerifierMiddleware } from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

function makeTempStateFile(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notifyforge-test-'));
  return { dir, file: path.join(dir, `${name}.json`) };
}

async function reqJson(baseUrl, method, endpoint, { token = DEMO_ADMIN_KEY, body = null, headers = {} } = {}) {
  const hdrs = { ...headers };
  if (token) hdrs.Authorization = `Bearer ${token}`;
  const init = { method, headers: hdrs };
  if (body !== null) {
    if (typeof body === 'string') {
      init.body = body;
    } else {
      hdrs['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
  }
  const res = await fetch(`${baseUrl}${endpoint}`, init);
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-json */ }
  return { status: res.status, headers: res.headers, buf, text, json };
}

test('1. Zero-eval template engine: filters, loops, conditionals, prototype block & XSS sanitization', () => {
  const tpl = `Hello {{user.name | default:Guest | upper}}! {{#if paid}}Paid {{amount | currency:USD}}{{else}}Unpaid{{/if}}. Items: {{#each items}}[{{@index}}:{{this.title | truncate:10}}]{{/each}}. Proto={{__proto__.polluted}}`;
  const res = renderTemplateString(tpl, {
    user: { name: 'alex' },
    paid: true,
    amount: 149.5,
    items: [{ title: 'Alpha' }, { title: 'SuperLongItemName' }]
  });
  assert.match(res.text, /Hello ALEX!/);
  assert.match(res.text, /Paid \$149\.50/);
  assert.match(res.text, /\[0:Alpha\]\[1:SuperLongI\.\.\.\]/);
  assert.ok(res.diagnostics.missingVariables.includes('__proto__.polluted'));

  const xss = renderTemplateString(
    '<p onclick="alert(1)">Hi {{name}}</p><script>evil()</script><a href="javascript:alert(2)">x</a>',
    { name: '<img src=x onerror=alert(9)>' },
    { htmlEscape: true, sanitizeHtml: true }
  );
  assert.ok(!xss.text.includes('<script>'));
  assert.ok(!xss.text.includes('onclick='));
  assert.ok(!xss.text.includes('javascript:'));
  assert.ok(xss.text.includes('&lt;img src=x onerror=alert(9)&gt;'));
});

test('2. Template versioning & multi-locale fallback', () => {
  const tpl = {
    key: 'welcome',
    defaultLocale: 'en',
    activeVersion: 1,
    draftVersion: null,
    versions: [{
      version: 1,
      locales: {
        en: { email: { subject: 'Welcome v1 {{name}}', text: 'Hi', html: '<p>Hi</p>' } },
        vi: { email: { subject: 'Chao mung v1 {{name}}', text: 'Xin chao', html: '<p>Xin chao</p>' } }
      }
    }]
  };

  const viRes = renderChannelContent(tpl, 'email', { name: 'Linh' }, 'vi', false);
  assert.equal(viRes.locale, 'vi');
  assert.equal(viRes.rendered.subject, 'Chao mung v1 Linh');

  // Unknown locale falls back to defaultLocale ('en')
  const frRes = renderChannelContent(tpl, 'email', { name: 'Jean' }, 'fr', false);
  assert.equal(frRes.locale, 'en');
  assert.equal(frRes.rendered.subject, 'Welcome v1 Jean');

  // Draft version isolated until published
  createTemplateVersion(tpl, {
    locales: { en: { email: { subject: 'Welcome v2 {{name}}', text: 'Hi2', html: '<p>Hi2</p>' } } },
    notes: 'Draft copy',
    publish: false
  });
  assert.equal(renderChannelContent(tpl, 'email', { name: 'A' }, 'en', false).rendered.subject, 'Welcome v1 A');
  assert.equal(renderChannelContent(tpl, 'email', { name: 'A' }, 'en', true).rendered.subject, 'Welcome v2 A');

  publishTemplateVersion(tpl, 2);
  assert.equal(renderChannelContent(tpl, 'email', { name: 'A' }, 'en', false).rendered.subject, 'Welcome v2 A');
});

test('3. Preference engine, overnight IANA quiet hours & critical override', () => {
  // 2026-06-15T03:30:00Z = 2026-06-14 23:30 EDT (America/New_York, inside 22:00-07:00 quiet hours)
  const nightMs = Date.parse('2026-06-15T03:30:00.000Z');
  const qh = evaluateQuietHours({ enabled: true, start: '22:00', end: '07:00', days: [0, 1, 2, 3, 4, 5, 6] }, 'America/New_York', nightMs);
  assert.equal(qh.inQuietHours, true);
  assert.ok(qh.deferUntilMs > nightMs);

  const sub = {
    subscriberId: 'usr_1',
    timezone: 'America/New_York',
    preferences: {
      globalMute: false,
      channels: { in_app: true, email: true, slack: false },
      topics: { billing: { muted: true } },
      quietHours: { enabled: true, start: '22:00', end: '07:00', mode: 'defer', days: [0, 1, 2, 3, 4, 5, 6] }
    }
  };

  assert.equal(evaluateSubscriberPreference({ subscriber: sub, topicKey: 'activity', channel: 'email', nowMs: nightMs }).action, 'defer');
  assert.equal(evaluateSubscriberPreference({ subscriber: sub, topicKey: 'activity', channel: 'in_app', nowMs: nightMs }).action, 'deliver');
  assert.equal(evaluateSubscriberPreference({ subscriber: sub, topicKey: 'activity', channel: 'slack', nowMs: nightMs }).action, 'suppressed');
  assert.equal(evaluateSubscriberPreference({ subscriber: sub, topicKey: 'billing', channel: 'email', nowMs: nightMs }).action, 'suppressed');
  // Critical bypasses topic mute, channel mute, and quiet hours
  sub.preferences.globalMute = true;
  assert.equal(evaluateSubscriberPreference({ subscriber: sub, topicKey: 'security', channel: 'email', critical: true, nowMs: nightMs }).action, 'deliver');
});

test('4. AES-256-GCM secret envelope & AAD integrity protection', () => {
  const env = encryptSecret('sk_live_' + 'super_secret_999', 'master-k', 'provider:prv_1');
  assert.ok(env.startsWith('enc:v1:'));
  assert.equal(decryptSecret(env, 'master-k', 'provider:prv_1'), 'sk_live_' + 'super_secret_999');
  assert.throws(() => decryptSecret(env, 'master-k', 'provider:prv_other'));
  assert.throws(() => decryptSecret(env, 'wrong-master', 'provider:prv_1'));
});

test('5. SSRF guard blocks cloud metadata, private RFC1918, loopback & invalid schemes', async () => {
  const blocked = [
    'http://169.254.169.254/latest/meta-data/',
    'http://127.0.0.1:8080/admin',
    'http://localhost:3000/hook',
    'http://10.0.0.1/internal',
    'http://192.168.1.50/hook',
    'http://[::1]:8080/hook',
    'http://metadata.google.internal/computeMetadata/v1/',
    'file:///etc/passwd',
    'https://user:pass@example.com/hook'
  ];
  for (const u of blocked) {
    const check = await validateOutboundUrl(u, { allowPrivate: false });
    assert.equal(check.ok, false, `Expected ${u} to be blocked`);
  }
  const ok = await validateOutboundUrl('https://hooks.example.com/notifyforge', { allowPrivate: false });
  assert.equal(ok.ok, true);
});

test('6. Dual-secret HMAC-SHA256 webhook signing, rotation & replay tolerance', () => {
  const body = JSON.stringify({ event: 'notification.dispatched', id: 'dlv_1' });
  const nowSec = 1770000000;
  const { timestamp, signature } = signWebhookPayload(body, 'sec_new', nowSec, 'sec_old');
  assert.equal(verifyWebhookSignature(body, signature, timestamp, ['sec_new'], 300, nowSec + 10).valid, true);
  assert.equal(verifyWebhookSignature(body, signature, timestamp, ['sec_old'], 300, nowSec + 10).valid, true);
  assert.equal(verifyWebhookSignature(body + 'x', signature, timestamp, ['sec_new'], 300, nowSec + 10).valid, false);
  assert.equal(verifyWebhookSignature(body, signature, timestamp, ['sec_new'], 300, nowSec + 600).reason, 'TIMESTAMP_OUT_OF_TOLERANCE');
});

test('7. Live HTTP API multi-channel fan-out, RFC 8058 headers & idempotency deduplication', async () => {
  const tmp = makeTempStateFile('t7');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    // 2026-06-15T15:00:00Z = 11:00 EDT (outside usr_alex quiet hours)
    const dayMs = Date.parse('2026-06-15T15:00:00.000Z');
    const r1 = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: {
        workflowKey: 'invoice-paid',
        subscriberId: 'usr_alex',
        idempotencyKey: 'idem_inv_001',
        simulatedNowMs: dayMs,
        payload: { invoiceNumber: 'INV-500', amount: 249, receiptUrl: 'https://acme.dev/r/500' }
      }
    });
    assert.equal(r1.status, 202);
    assert.equal(r1.json.deduplicated, false);
    assert.equal(r1.json.deliveries.length, 3);
    assert.ok(r1.json.deliveries.every((d) => d.status === 'delivered'));

    // Check RFC 8058 headers in sandbox sink for email
    const sbx = await reqJson(baseUrl, 'GET', '/api/sandbox');
    const emailSink = sbx.json.items.find((x) => x.channel === 'email' && x.subscriberId === 'usr_alex');
    assert.ok(emailSink);
    assert.match(emailSink.payload.headers['List-Unsubscribe'], /\/unsubscribe\?token=/);
    assert.equal(emailSink.payload.headers['List-Unsubscribe-Post'], 'List-Unsubscribe=One-Click');

    // Duplicate idempotencyKey returns 200 deduplicated without adding deliveries
    const r2 = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: {
        workflowKey: 'invoice-paid',
        subscriberId: 'usr_alex',
        idempotencyKey: 'idem_inv_001',
        simulatedNowMs: dayMs,
        payload: { invoiceNumber: 'INV-500', amount: 249 }
      }
    });
    assert.equal(r2.status, 200);
    assert.equal(r2.json.deduplicated, true);
    assert.equal(r2.json.trigger.id, r1.json.trigger.id);
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('8. Digest batching: grouping by key, manual flush & maxBatchSize auto-flush', async () => {
  const tmp = makeTempStateFile('t8');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    const dayMs = Date.parse('2026-06-15T15:00:00.000Z');
    // Enqueue 3 events into project "Core" for usr_linh (maxBatchSize is 5)
    for (let i = 1; i <= 3; i++) {
      const r = await reqJson(baseUrl, 'POST', '/api/trigger', {
        body: {
          workflowKey: 'comment-digest',
          subscriberId: 'usr_linh',
          simulatedNowMs: dayMs + i * 1000,
          payload: { projectName: 'Core', actor: `Dev${i}`, message: `Comment #${i}` }
        }
      });
      assert.equal(r.status, 202);
      assert.equal(r.json.deliveries.length, 0);
    }

    const digRes = await reqJson(baseUrl, 'GET', '/api/digests');
    assert.equal(digRes.json.digests.length, 1);
    assert.equal(digRes.json.digests[0].events.length, 3);
    assert.equal(digRes.json.digests[0].status, 'pending');

    // Manual flush folds 3 events into 1 batch across in_app, email, slack
    const flushRes = await reqJson(baseUrl, 'POST', `/api/digests/${digRes.json.digests[0].id}/flush`, { body: {} });
    assert.equal(flushRes.status, 200);
    assert.equal(flushRes.json.flushed, true);
    assert.equal(flushRes.json.deliveries.length, 3);

    const emailDlv = flushRes.json.deliveries.find((d) => d.channel === 'email');
    assert.match(emailDlv.rendered.subject, /3 new updates in Core/);
    assert.match(emailDlv.rendered.text, /Dev1: Comment #1/);
    assert.match(emailDlv.rendered.text, /Dev3: Comment #3/);

    // Verify analytics digest compression > 0
    const an = await reqJson(baseUrl, 'GET', '/api/analytics');
    assert.equal(an.json.summary.digestEventsCompressed, 3);
    assert.ok(an.json.summary.digestCompressionPct > 60);
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('9. Delayed workflow scheduling & cancellation by cancellationKey', async () => {
  const tmp = makeTempStateFile('t9');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    const t0 = Date.parse('2026-06-15T15:00:00.000Z');
    // Trigger delayed onboarding nudge with cancellationKey
    const r1 = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: {
        workflowKey: 'onboarding-nudge',
        subscriberId: 'usr_linh',
        cancellationKey: 'onb_linh_done',
        simulatedNowMs: t0,
        payload: { workspaceName: 'VietCloud' }
      }
    });
    assert.equal(r1.json.scheduled.length, 1);
    assert.equal(r1.json.deliveries.length, 0);

    // Cancel before delay expires
    const cancelRes = await reqJson(baseUrl, 'POST', '/api/cancel', { body: { cancellationKey: 'onb_linh_done' } });
    assert.equal(cancelRes.json.cancelledScheduled, 1);

    // Trigger another delayed nudge without cancelling
    await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: {
        workflowKey: 'onboarding-nudge',
        subscriberId: 'usr_linh',
        cancellationKey: 'onb_linh_active',
        simulatedNowMs: t0,
        payload: { workspaceName: 'VietCloud' }
      }
    });

    // Advance clock past 1800s and tick scheduler
    const tick = await reqJson(baseUrl, 'POST', '/api/scheduler/tick', { body: { simulatedNowMs: t0 + 2000 * 1000 } });
    assert.equal(tick.json.executedScheduled, 1);

    const dlvs = await reqJson(baseUrl, 'GET', '/api/deliveries');
    assert.equal(dlvs.json.deliveries.filter((d) => d.workflowKey === 'onboarding-nudge' && d.status === 'delivered').length, 2);
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('10. Quiet-hours deferral & automatic release on scheduler tick', async () => {
  const tmp = makeTempStateFile('t10');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    // 23:30 EDT for usr_alex (inside 22:00-07:00 quiet hours)
    const nightMs = Date.parse('2026-06-15T03:30:00.000Z');
    const r = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: {
        workflowKey: 'invoice-paid',
        subscriberId: 'usr_alex',
        simulatedNowMs: nightMs,
        payload: { invoiceNumber: 'INV-QH-1', amount: 99 }
      }
    });
    const inAppDlv = r.json.deliveries.find((d) => d.channel === 'in_app');
    const emailDlv = r.json.deliveries.find((d) => d.channel === 'email');
    assert.equal(inAppDlv.status, 'delivered');
    assert.equal(emailDlv.status, 'deferred');
    assert.ok(emailDlv.deferUntilMs > nightMs);

    // Advance clock past quiet hours end and tick scheduler
    const tick = await reqJson(baseUrl, 'POST', '/api/scheduler/tick', {
      body: { simulatedNowMs: emailDlv.deferUntilMs + 60000 }
    });
    assert.equal(tick.json.releasedDeferred, 2); // email + webhook deferred

    const dlvs = await reqJson(baseUrl, 'GET', '/api/deliveries');
    const updatedEmail = dlvs.json.deliveries.find((d) => d.id === emailDlv.id);
    assert.equal(updatedEmail.status, 'delivered');
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('11. Workflow throttling guard enforces limit per window', async () => {
  const tmp = makeTempStateFile('t11');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    await reqJson(baseUrl, 'POST', '/api/workflows', {
      body: {
        key: 'rate-limited-alert',
        name: 'Rate Limited Alert',
        topicKey: 'billing',
        templateKey: 'invoice-paid',
        channels: ['in_app'],
        throttle: { limit: 2, windowSec: 300 }
      }
    });
    const t0 = Date.parse('2026-06-15T15:00:00.000Z');
    const r1 = await reqJson(baseUrl, 'POST', '/api/trigger', { body: { workflowKey: 'rate-limited-alert', subscriberId: 'usr_linh', simulatedNowMs: t0, payload: { invoiceNumber: '1', amount: 1 } } });
    const r2 = await reqJson(baseUrl, 'POST', '/api/trigger', { body: { workflowKey: 'rate-limited-alert', subscriberId: 'usr_linh', simulatedNowMs: t0 + 1000, payload: { invoiceNumber: '2', amount: 2 } } });
    const r3 = await reqJson(baseUrl, 'POST', '/api/trigger', { body: { workflowKey: 'rate-limited-alert', subscriberId: 'usr_linh', simulatedNowMs: t0 + 2000, payload: { invoiceNumber: '3', amount: 3 } } });

    assert.equal(r1.json.deliveries[0].status, 'delivered');
    assert.equal(r2.json.deliveries[0].status, 'delivered');
    assert.equal(r3.json.deliveries[0].status, 'throttled');
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('12. Live HTTP provider failover, dual-secret HMAC signature verification & circuit breaker', async () => {
  let primaryCalls = 0;
  let backupReceived = [];

  const primarySink = http.createServer((_req, res) => {
    primaryCalls += 1;
    res.writeHead(503);
    res.end('Primary outage');
  });
  const backupSink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      backupReceived.push({ headers: req.headers, raw });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });

  await new Promise((r) => primarySink.listen(0, '127.0.0.1', r));
  await new Promise((r) => backupSink.listen(0, '127.0.0.1', r));
  const pUrl = `http://127.0.0.1:${primarySink.address().port}/hook`;
  const bUrl = `http://127.0.0.1:${backupSink.address().port}/hook`;

  const tmp = makeTempStateFile('t12');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, allowPrivateUrls: true, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    // Disable default sandbox webhook provider and add 2 live HTTP providers
    await reqJson(baseUrl, 'PATCH', '/api/providers/prv_webhook_default', { body: { enabled: false } });
    const p1 = await reqJson(baseUrl, 'POST', '/api/providers', {
      body: { name: 'HTTP Primary', channel: 'webhook', mode: 'http', priority: 1, endpointUrl: pUrl, circuitThreshold: 2 }
    });
    const p2 = await reqJson(baseUrl, 'POST', '/api/providers', {
      body: { name: 'HTTP Backup', channel: 'webhook', mode: 'http', priority: 2, endpointUrl: bUrl, signingSecret: 'whsec_v1' }
    });
    // Rotate backup secret so dual-secret headers are emitted
    const rot = await reqJson(baseUrl, 'POST', `/api/providers/${p2.json.provider.id}/rotate-secret`, {
      body: { newSecret: 'whsec_v2' }
    });
    assert.equal(rot.json.newSecret, 'whsec_v2');

    // Trigger twice -> trips primary circuit breaker (threshold=2) while failing over to backup
    for (let i = 0; i < 2; i++) {
      const r = await reqJson(baseUrl, 'POST', '/api/trigger', {
        body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh', channelsOverride: ['webhook'], payload: { invoiceNumber: `FO-${i}`, amount: 50 } }
      });
      assert.equal(r.json.deliveries[0].status, 'delivered');
      assert.equal(r.json.deliveries[0].failoverUsed, true);
    }
    assert.equal(primaryCalls, 2);

    // 3rd trigger should skip primary because its circuit breaker is OPEN
    await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh', channelsOverride: ['webhook'], payload: { invoiceNumber: 'FO-3', amount: 50 } }
    });
    assert.equal(primaryCalls, 2, 'Open circuit should prevent calling failing primary');
    assert.equal(backupReceived.length, 3);

    // Verify dual-secret HMAC signature on received webhook with both old and new secrets
    const sample = backupReceived[0];
    assert.equal(verifyWebhookSignature(sample.raw, sample.headers['x-notifyforge-signature'], sample.headers['x-notifyforge-timestamp'], ['whsec_v2']).valid, true);
    assert.equal(verifyWebhookSignature(sample.raw, sample.headers['x-notifyforge-signature'], sample.headers['x-notifyforge-timestamp'], ['whsec_v1']).valid, true);

    // Reset circuit breaker via API
    const reset = await reqJson(baseUrl, 'POST', `/api/providers/${p1.json.provider.id}/reset-circuit`, { body: {} });
    assert.equal(reset.json.provider.circuitBreaker.state, 'closed');
  } finally {
    await srv.stop();
    primarySink.close();
    backupSink.close();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('13. Exponential retries, Dead-Letter Queue (DLQ), dry-run & bulk replay', async () => {
  const tmp = makeTempStateFile('t13');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0, retryBaseDelayMs: 1000 });
  const { baseUrl } = await srv.start();
  try {
    // Force Slack sandbox provider to fail and workflow maxRetries=1
    await reqJson(baseUrl, 'PATCH', '/api/providers/prv_slack_default', { body: { simulateFailure: true } });
    await reqJson(baseUrl, 'PATCH', '/api/workflows/security-alert', { body: { maxRetries: 1 } });

    const t0 = Date.parse('2026-06-15T15:00:00.000Z');
    const r = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'security-alert', subscriberId: 'usr_linh', channelsOverride: ['slack'], simulatedNowMs: t0, payload: { eventTitle: 'Login', ipAddress: '1.1.1.1' } }
    });
    assert.equal(r.json.deliveries[0].status, 'retrying');

    // Advance past retry backoff -> retry fails -> enters DLQ
    const tick = await reqJson(baseUrl, 'POST', '/api/scheduler/tick', { body: { simulatedNowMs: t0 + 5000 } });
    assert.equal(tick.json.retriedDeliveries, 1);

    const dry = await reqJson(baseUrl, 'POST', '/api/dlq/replay', { body: { dryRun: true, channel: 'slack' } });
    assert.equal(dry.json.matchedCount, 1);

    // Restore provider & bulk replay DLQ
    await reqJson(baseUrl, 'PATCH', '/api/providers/prv_slack_default', { body: { simulateFailure: false } });
    const bulk = await reqJson(baseUrl, 'POST', '/api/dlq/replay', { body: { dryRun: false, channel: 'slack' } });
    assert.equal(bulk.json.succeeded, 1);
    assert.equal(bulk.json.failed, 0);
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('14. RFC 8058 One-Click Unsubscribe: safe GET confirmation + mutating POST', async () => {
  const tmp = makeTempStateFile('t14');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh', channelsOverride: ['email'], payload: { invoiceNumber: 'INV-8058', amount: 100 } }
    });
    const sbx = await reqJson(baseUrl, 'GET', '/api/sandbox');
    const listUnsub = sbx.json.items[0].payload.headers['List-Unsubscribe'];
    const unsubUrl = listUnsub.replace(/^<|>$/g, '');
    const parsed = new URL(unsubUrl);

    // GET must NOT unsubscribe (safe for email security scanners)
    const getRes = await fetch(`${baseUrl}${parsed.pathname}${parsed.search}`);
    assert.equal(getRes.status, 200);
    const getHtml = await getRes.text();
    assert.match(getHtml, /Confirm One-Click Unsubscribe/);

    // Email still allowed before POST
    const stillOk = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh', channelsOverride: ['email'], payload: { invoiceNumber: 'INV-8058-B', amount: 100 } }
    });
    assert.equal(stillOk.json.deliveries[0].status, 'delivered');

    // RFC 8058 POST unsubscribes billing email immediately
    const postRes = await fetch(`${baseUrl}${parsed.pathname}${parsed.search}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'List-Unsubscribe=One-Click'
    });
    assert.equal(postRes.status, 200);
    const postJson = await postRes.json();
    assert.equal(postJson.rfc8058, true);

    // Next billing email is suppressed, while critical security email still delivers
    const sup = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh', channelsOverride: ['email'], payload: { invoiceNumber: 'INV-8058-C', amount: 100 } }
    });
    assert.equal(sup.json.deliveries[0].status, 'suppressed');

    const crit = await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'security-alert', subscriberId: 'usr_linh', channelsOverride: ['email'], payload: { eventTitle: 'MFA Reset', ipAddress: '8.8.8.8' } }
    });
    assert.equal(crit.json.deliveries[0].status, 'delivered');
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('15. Zero-leakage signed Preference & Inbox Portal + instant token revocation', async () => {
  const tmp = makeTempStateFile('t15');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    const linkRes = await reqJson(baseUrl, 'POST', '/api/subscribers/usr_alex/portal-link', { body: {} });
    assert.equal(linkRes.status, 200);
    const token = linkRes.json.token;

    // Fetch profile -> zero leakage check
    const me = await reqJson(baseUrl, 'GET', `/api/portal/me?token=${encodeURIComponent(token)}`, { token: null });
    assert.equal(me.status, 200);
    assert.equal(me.json.subscriberId, 'usr_alex');
    assert.equal(me.json.secretEncrypted, undefined);
    assert.ok(Array.isArray(me.json.availableTopics));

    // Update preferences through portal
    const upd = await reqJson(baseUrl, 'PATCH', `/api/portal/preferences?token=${encodeURIComponent(token)}`, {
      token: null,
      body: { channels: { sms: false }, timezone: 'UTC' }
    });
    assert.equal(upd.status, 200);
    assert.equal(upd.json.timezone, 'UTC');

    // Read & mark all inbox items read
    const inbox = await reqJson(baseUrl, 'GET', `/api/portal/inbox?token=${encodeURIComponent(token)}`, { token: null });
    assert.ok(inbox.json.unreadCount >= 1);
    const readAll = await reqJson(baseUrl, 'POST', `/api/portal/inbox/read-all?token=${encodeURIComponent(token)}`, { token: null, body: {} });
    assert.equal(readAll.status, 200);

    // Revoke subscriber tokens -> old portal token must fail with 401 TOKEN_REVOKED
    await reqJson(baseUrl, 'POST', '/api/subscribers/usr_alex/revoke-tokens', { body: {} });
    const revoked = await reqJson(baseUrl, 'GET', `/api/portal/me?token=${encodeURIComponent(token)}`, { token: null });
    assert.equal(revoked.status, 401);
    assert.equal(revoked.json.reason, 'TOKEN_REVOKED');
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('16. Scoped RBAC token enforcement & cross-subscriber isolation', async () => {
  const tmp = makeTempStateFile('t16');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    // Trigger token cannot create providers (403)
    const trgDeny = await reqJson(baseUrl, 'POST', '/api/providers', {
      token: DEMO_TRIGGER_KEY,
      body: { name: 'Rogue', channel: 'email' }
    });
    assert.equal(trgDeny.status, 403);

    // Observer token cannot trigger (403)
    const obsDeny = await reqJson(baseUrl, 'POST', '/api/trigger', {
      token: DEMO_OBSERVER_KEY,
      body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh' }
    });
    assert.equal(obsDeny.status, 403);

    // Subscriber token pinned to usr_alex works for usr_alex, forbidden for usr_linh
    const subOk = await reqJson(baseUrl, 'GET', '/api/subscribers/usr_alex/inbox', { token: DEMO_SUBSCRIBER_KEY });
    assert.equal(subOk.status, 200);
    const subCross = await reqJson(baseUrl, 'GET', '/api/subscribers/usr_linh/inbox', { token: DEMO_SUBSCRIBER_KEY });
    assert.equal(subCross.status, 403);

    // Create & revoke custom token
    const created = await reqJson(baseUrl, 'POST', '/api/tokens', { body: { name: 'Temp', role: 'observer' } });
    assert.equal((await reqJson(baseUrl, 'GET', '/api/analytics', { token: created.json.token })).status, 200);
    await reqJson(baseUrl, 'DELETE', `/api/tokens/${created.json.record.id}`);
    assert.equal((await reqJson(baseUrl, 'GET', '/api/analytics', { token: created.json.token })).status, 401);
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('17. Real-time live SSE in-app inbox streaming push', async () => {
  const tmp = makeTempStateFile('t17');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    const link = await reqJson(baseUrl, 'POST', '/api/subscribers/usr_linh/portal-link', { body: {} });
    const receivedFrames = [];

    const streamReady = new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/inbox/stream?token=${encodeURIComponent(link.json.token)}`, (res) => {
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          receivedFrames.push(chunk);
          if (chunk.includes('event: connected')) resolve(req);
        });
      });
      req.on('error', reject);
    });

    const sseReq = await streamReady;
    await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh', channelsOverride: ['in_app'], payload: { invoiceNumber: 'INV-SSE', amount: 49 } }
    });

    await new Promise((r) => setTimeout(r, 80));
    sseReq.destroy();
    const combined = receivedFrames.join('');
    assert.match(combined, /event: notification/);
    assert.match(combined, /INV-SSE/);
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('18. Tamper-evident SHA-256 audit chain verification & tamper detection', async () => {
  const tmp = makeTempStateFile('t18');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'invoice-paid', subscriberId: 'usr_linh', channelsOverride: ['in_app'], payload: { invoiceNumber: 'AUD-1', amount: 10 } }
    });
    const okRes = await reqJson(baseUrl, 'GET', '/api/audit/verify');
    assert.equal(okRes.json.valid, true);
    assert.ok(okRes.json.count >= 2);

    // Tamper with an historical entry and verify chain catches it immediately
    const cloned = JSON.parse(JSON.stringify(srv.state.auditLogs));
    cloned[0].action = 'tampered.action';
    const badCheck = verifyAuditChain(cloned);
    assert.equal(badCheck.valid, false);
    assert.equal(badCheck.brokenAt.reason, 'ENTRY_HASH_TAMPERED');
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('19. Commercial exports: raw UTF-8 BOM formula-safe CSV, XSS-safe A4 HTML, Prometheus & Forensic JSON', async () => {
  const tmp = makeTempStateFile('t19');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    // Inject formula & XSS payloads into subscriberId
    const evilSub = '=HYPERLINK("http://evil")<script>alert(1)</script>';
    await reqJson(baseUrl, 'POST', '/api/subscribers', {
      body: { subscriberId: evilSub, name: '+2+5+cmd', email: 'evil@test.dev' }
    });
    await reqJson(baseUrl, 'POST', '/api/trigger', {
      body: { workflowKey: 'invoice-paid', subscriberId: evilSub, channelsOverride: ['in_app'], payload: { invoiceNumber: 'INV-EXP', amount: 1 } }
    });

    // Raw UTF-8 BOM check (0xEF 0xBB 0xBF) + formula neutralization
    const csvRes = await reqJson(baseUrl, 'GET', '/api/exports/deliveries.csv');
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.ok(csvRes.text.includes(`"'=HYPERLINK`));

    // XSS-safe Printable A4 HTML
    const htmlRes = await reqJson(baseUrl, 'GET', '/api/exports/report.html');
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert(1)</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    // Prometheus metrics
    const promRes = await reqJson(baseUrl, 'GET', '/metrics');
    assert.equal(promRes.status, 200);
    assert.match(promRes.text, /notifyforge_deliveries_total\{status="delivered"\}/);
    assert.match(promRes.text, /notifyforge_audit_chain_valid 1/);

    // Forensic JSON leaks zero encrypted secrets
    const forRes = await reqJson(baseUrl, 'GET', '/api/exports/forensic.json');
    assert.equal(forRes.status, 200);
    assert.equal(forRes.json.auditVerification.valid, true);
    assert.ok(forRes.json.bundleSha256.length === 64);
    assert.ok(!forRes.text.includes('secretEncrypted'));
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('20. Atomic disk persistence survives full server restart', async () => {
  const tmp = makeTempStateFile('t20');
  const srv1 = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl: url1 } = await srv1.start();
  await reqJson(url1, 'POST', '/api/subscribers', { body: { subscriberId: 'usr_persist', name: 'Persist User', email: 'p@acme.dev' } });
  await reqJson(url1, 'POST', '/api/trigger', {
    body: { workflowKey: 'invoice-paid', subscriberId: 'usr_persist', channelsOverride: ['in_app'], payload: { invoiceNumber: 'INV-PERSIST', amount: 77 } }
  });
  await srv1.stop();

  const srv2 = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl: url2 } = await srv2.start();
  try {
    const inbox = await reqJson(url2, 'GET', '/api/subscribers/usr_persist/inbox');
    assert.equal(inbox.status, 200);
    assert.equal(inbox.json.items.length, 1);
    assert.match(inbox.json.items[0].title, /INV-PERSIST/);
    const audit = await reqJson(url2, 'GET', '/api/audit/verify');
    assert.equal(audit.json.valid, true);
  } finally {
    await srv2.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('21. Official SDK (NotifyForgeClient, notifyForgeMiddleware, webhookVerifierMiddleware)', async () => {
  const tmp = makeTempStateFile('t21');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  try {
    const client = new NotifyForgeClient({ baseUrl, apiKey: DEMO_ADMIN_KEY });
    await client.upsertSubscriber({ subscriberId: 'usr_sdk', name: 'SDK User', email: 'sdk@acme.dev' });
    const trg = await client.trigger({
      workflowKey: 'invoice-paid',
      subscriberId: 'usr_sdk',
      channelsOverride: ['in_app'],
      payload: { invoiceNumber: 'INV-SDK', amount: 199 }
    });
    assert.equal(trg.deliveries[0].status, 'delivered');

    const inbox = await client.getInbox('usr_sdk');
    assert.equal(inbox.unreadCount, 1);
    await client.markInboxRead('usr_sdk', inbox.items[0].id);
    assert.equal((await client.getInbox('usr_sdk')).unreadCount, 0);

    // Express middleware helper
    const mw = notifyForgeMiddleware(client);
    const fakeReq = {};
    let calledNext = false;
    mw(fakeReq, {}, () => { calledNext = true; });
    assert.equal(calledNext, true);
    const mwRes = await fakeReq.notify('invoice-paid', 'usr_sdk', { invoiceNumber: 'INV-MW', amount: 12 }, { channelsOverride: ['in_app'] });
    assert.equal(mwRes.deliveries[0].status, 'delivered');

    // Webhook verifier middleware
    const verMw = webhookVerifierMiddleware({ secrets: ['s1'] });
    const rawBody = '{"ok":true}';
    const signed = signWebhookPayload(rawBody, 's1');
    let passed = false;
    verMw({ rawBody, headers: { 'x-notifyforge-signature': signed.signature, 'x-notifyforge-timestamp': signed.timestamp } }, {}, () => { passed = true; });
    assert.equal(passed, true);
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('22. Official CLI execution & 100% UI-to-API route parity audit', async () => {
  const tmp = makeTempStateFile('t22');
  const srv = createNotifyForgeServer({ port: 0, dataFile: tmp.file, schedulerIntervalMs: 0 });
  const { baseUrl } = await srv.start();
  const cliPath = path.join(ROOT_DIR, 'bin', 'notifyforge.js');
  try {
    const h = await execFileAsync(process.execPath, [cliPath, 'health', '--url', baseUrl]);
    assert.equal(JSON.parse(h.stdout).service, 'notifyforge');

    const trg = await execFileAsync(process.execPath, [
      cliPath, 'trigger',
      '--url', baseUrl,
      '--key', DEMO_ADMIN_KEY,
      '--workflow', 'invoice-paid',
      '--subscriber', 'usr_linh',
      '--payload', '{"invoiceNumber":"INV-CLI","amount":55}'
    ]);
    assert.equal(JSON.parse(trg.stdout).trigger.workflowKey, 'invoice-paid');

    const aud = await execFileAsync(process.execPath, [cliPath, 'audit-verify', '--url', baseUrl, '--key', DEMO_ADMIN_KEY]);
    assert.equal(JSON.parse(aud.stdout).valid, true);

    // Static UI-to-API route parity verification across public/app.js & public/portal.js
    const serverSrc = fs.readFileSync(path.join(ROOT_DIR, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js'];
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(ROOT_DIR, 'public', f), 'utf8');
      const staticRoutes = src.match(/['"`]\/api\/[a-z0-9/_-]+/gi) || [];
      assert.ok(staticRoutes.length > 0, `Expected API routes in ${f}`);
      for (const r of staticRoutes) {
        const clean = r.slice(1).split('?')[0];
        const prefix = clean.split('/').slice(0, 3).join('/');
        assert.ok(serverSrc.includes(prefix), `UI route prefix ${prefix} from ${f} missing in src/server.js`);
      }
    }
  } finally {
    await srv.stop();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});
