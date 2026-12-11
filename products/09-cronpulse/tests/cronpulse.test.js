import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { parseCron, getNextRun, getNextRuns } from '../src/cron-parser.js';
import { computeDurationStats, evaluateRunAnomalies } from '../src/anomaly-engine.js';
import { verifyAuditChain } from '../src/audit-chain.js';
import { validateWebhookUrl } from '../src/security.js';
import { verifyWebhookSignature } from '../src/webhook-dispatcher.js';
import { createServer } from '../src/server.js';
import { CronPulseClient } from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function makeTempDataFile(label) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `cronpulse-${label}-`));
  return path.join(dir, 'state.json');
}

async function apiJson(baseUrl, pathname, { method = 'GET', apiKey = null, body = null } = {}) {
  const headers = {};
  if (apiKey) headers['x-api-key'] = apiKey;
  if (body !== null) headers['content-type'] = 'application/json';
  const res = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

function startWebhookSink() {
  const received = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      received.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody)
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}/hook`,
        received,
        close: () => new Promise((r) => server.close(() => r()))
      });
    });
  });
}

// 1. 5-Field Cron Parser, Macros, Vixie DOM/DOW Semantics & Timezone Prediction
test('1. Cron Parser: 5-field expressions, macros, Vixie DOM/DOW OR, and IANA timezones', () => {
  const daily = parseCron('@daily');
  assert.equal(daily.expanded, '0 0 * * *');

  // Every 15 minutes from 2026-06-01T10:07:00Z -> 10:15, 10:30, 10:45
  const runs15 = getNextRuns('*/15 * * * *', 3, new Date('2026-06-01T10:07:00.000Z'), 'UTC');
  assert.deepEqual(runs15, [
    '2026-06-01T10:15:00.000Z',
    '2026-06-01T10:30:00.000Z',
    '2026-06-01T10:45:00.000Z'
  ]);

  // Named weekdays & months (MON-FRI at 09:00 Asia/Ho_Chi_Minh = 02:00 UTC)
  // 2026-06-06 is Saturday -> next weekday is Monday 2026-06-08 09:00+07 = 02:00Z
  const nextBiz = getNextRun('0 9 * JUN MON-FRI', new Date('2026-06-06T00:00:00.000Z'), 'Asia/Ho_Chi_Minh');
  assert.equal(nextBiz.toISOString(), '2026-06-08T02:00:00.000Z');

  // Vixie DOM + DOW OR semantics: 15th OR Sunday (2026-06-07 is Sunday, 2026-06-15 is Monday)
  const vixieRuns = getNextRuns('0 0 15 * SUN', 2, new Date('2026-06-06T00:00:00.000Z'), 'UTC');
  assert.equal(vixieRuns[0], '2026-06-07T00:00:00.000Z');
  assert.equal(vixieRuns[1], '2026-06-14T00:00:00.000Z');

  // Invalid cron & invalid timezone reject cleanly
  assert.throws(() => parseCron('61 * * * *'), /out of bounds/i);
  assert.throws(() => parseCron('* * *'), /5 fields/i);
  assert.throws(() => getNextRun('* * * * *', new Date(), 'Mars/Olympus'), /timezone/i);
});

// 2. Statistical Runtime Anomaly Detector & Output Keyword Assertions
test('2. Anomaly Engine: detects duration spikes, suspicious fast short-circuits, hard bounds & output keywords', () => {
  const baselineSamples = [41000, 42100, 41800, 42500, 41900, 42300];
  const stats = computeDurationStats(baselineSamples);
  assert.equal(stats.count, 6);
  assert.ok(stats.medianMs >= 41800 && stats.medianMs <= 42200);
  assert.ok(stats.p95Ms >= 42300);

  const monitor = {
    minDurationMs: 5000,
    maxDurationMs: 120000,
    expectedOutputKeyword: 'UPLOAD_VERIFIED',
    forbiddenOutputKeyword: 'FATAL:',
    anomalyConfig: { enabled: true, minBaselineSamples: 5, spikeMultiplier: 2.2, dropRatio: 0.25, zScoreThreshold: 3.0 }
  };

  // Healthy run
  const clean = evaluateRunAnomalies(monitor, { durationMs: 42000, output: 'Done UPLOAD_VERIFIED' }, baselineSamples);
  assert.equal(clean.anomalous, false);

  // Duration spike + forbidden output
  const spike = evaluateRunAnomalies(monitor, { durationMs: 135000, output: 'FATAL: disk full UPLOAD_VERIFIED' }, baselineSamples);
  assert.equal(spike.anomalous, true);
  assert.ok(spike.anomalies.some((a) => a.type === 'MAX_DURATION_EXCEEDED'));
  assert.ok(spike.anomalies.some((a) => a.type === 'DURATION_SPIKE'));
  assert.ok(spike.anomalies.some((a) => a.type === 'FORBIDDEN_OUTPUT_MATCH'));

  // Suspiciously fast short-circuit (empty backup exited 0 in 180ms) + missing keyword
  const drop = evaluateRunAnomalies(monitor, { durationMs: 180, output: 'empty file' }, baselineSamples);
  assert.equal(drop.anomalous, true);
  assert.ok(drop.anomalies.some((a) => a.type === 'MIN_DURATION_VIOLATION'));
  assert.ok(drop.anomalies.some((a) => a.type === 'DURATION_DROP'));
  assert.ok(drop.anomalies.some((a) => a.type === 'MISSING_EXPECTED_OUTPUT'));
});

// 3. SSRF Protection Guard
test('3. Security SSRF Guard: blocks cloud metadata, RFC1918, localhost, IPv6 loopback', () => {
  assert.equal(validateWebhookUrl('http://169.254.169.254/latest/meta-data').ok, false);
  assert.equal(validateWebhookUrl('http://metadata.google.internal/computeMetadata/v1/').ok, false);
  assert.equal(validateWebhookUrl('http://127.0.0.1:8080/hook').ok, false);
  assert.equal(validateWebhookUrl('http://localhost:3000/hook').ok, false);
  assert.equal(validateWebhookUrl('http://10.0.0.5/internal').ok, false);
  assert.equal(validateWebhookUrl('http://192.168.1.10/hook').ok, false);
  assert.equal(validateWebhookUrl('http://[::1]:8080/hook').ok, false);
  assert.equal(validateWebhookUrl('file:///etc/passwd').ok, false);
  assert.equal(validateWebhookUrl('https://hooks.slack.com/services/T1/B1/X1').ok, true);
  assert.equal(validateWebhookUrl('http://127.0.0.1:9999/hook', { allowPrivate: true }).ok, true);
});

// 4-16. Full Live HTTP Server, Dead-Man's-Switch, Overlap, Maintenance, Webhooks, RBAC, SSE, SDK, CLI, Exports, Audit & Persistence
test('4. Live Ping Lifecycle (/start -> /log -> /complete) & Output Tail Capture', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('lifecycle'), seed: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const created = await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Nightly Sync', scheduleType: 'interval', intervalSec: 600, gracePeriodSec: 60 }
    });
    assert.equal(created.status, 201);
    const mon = created.json.monitor;

    const startRes = await apiJson(url, `/ping/${mon.pingKey}/start`, { method: 'POST', body: { host: 'worker-01', output: 'step 1 init' } });
    assert.equal(startRes.status, 200);
    assert.equal(startRes.json.status, 'running');
    const runId = startRes.json.runId;
    assert.ok(runId);

    const logRes = await apiJson(url, `/ping/${mon.pingKey}/log?runId=${runId}`, { method: 'POST', body: { output: 'step 2 processed 500 rows' } });
    assert.equal(logRes.status, 200);

    const doneRes = await apiJson(url, `/ping/${mon.pingKey}/complete`, { method: 'POST', body: { runId, durationMs: 1250, output: 'step 3 complete' } });
    assert.equal(doneRes.status, 200);
    assert.equal(doneRes.json.status, 'up');
    assert.equal(doneRes.json.durationMs, 1250);

    const detail = await apiJson(url, `/api/monitors/${mon.id}`, { apiKey: app.adminApiKey });
    assert.equal(detail.json.runs.length, 1);
    assert.match(detail.json.runs[0].output, /step 1 init/);
    assert.match(detail.json.runs[0].output, /step 2 processed 500 rows/);
    assert.match(detail.json.runs[0].output, /step 3 complete/);
  } finally {
    await app.stop();
  }
});

test('5. Dead-Man\'s-Switch Missed Run Detection, Grace Window, Auto-Resolution & MTTR Calculation', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('dms'), seed: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const created = await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Billing Heartbeat', scheduleType: 'interval', intervalSec: 60, gracePeriodSec: 30 }
    });
    const mon = created.json.monitor;

    // Ping at T0
    const t0 = Date.parse('2026-12-05T10:00:00.000Z');
    await apiJson(url, `/ping/${mon.pingKey}`, { method: 'POST', body: { nowIso: new Date(t0).toISOString(), durationMs: 200 } });

    // Evaluate at T0 + 75s (past expected 60s, inside 30s grace) -> status 'late', no incident yet
    const evLate = await apiJson(url, '/api/evaluate', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { nowIso: new Date(t0 + 75_000).toISOString() }
    });
    assert.equal(evLate.json.report.missed.length, 0);
    const monLate = (await apiJson(url, `/api/monitors/${mon.id}`, { apiKey: app.adminApiKey })).json.monitor;
    assert.equal(monLate.status, 'late');

    // Evaluate at T0 + 120s (past 60s + 30s grace) -> opens MISSED_RUN incident & status 'down'
    const evMiss = await apiJson(url, '/api/evaluate', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { nowIso: new Date(t0 + 120_000).toISOString() }
    });
    assert.equal(evMiss.json.report.missed.length, 1);

    const openIncs = (await apiJson(url, '/api/incidents?status=open', { apiKey: app.adminApiKey })).json.incidents;
    assert.equal(openIncs.length, 1);
    assert.equal(openIncs[0].type, 'MISSED_RUN');

    // Recovery ping at T0 + 240s -> auto-resolves incident with MTTR = 120s
    const rec = await apiJson(url, `/ping/${mon.pingKey}`, {
      method: 'POST',
      body: { nowIso: new Date(t0 + 240_000).toISOString(), durationMs: 210 }
    });
    assert.equal(rec.json.status, 'up');
    assert.equal(rec.json.resolvedIncidents.length, 1);

    const resolvedIncs = (await apiJson(url, '/api/incidents?status=resolved', { apiKey: app.adminApiKey })).json.incidents;
    assert.equal(resolvedIncs.length, 1);
    assert.equal(resolvedIncs[0].mttrSec, 120);
  } finally {
    await app.stop();
  }
});

test('6. Overlap Violation Detection (allowOverlap=false) & Runaway Stuck Job Timeout', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('overlap'), seed: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const created = await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Exclusive ETL', scheduleType: 'interval', intervalSec: 300, allowOverlap: false, maxRunDurationSec: 60 }
    });
    const mon = created.json.monitor;
    const t0 = Date.parse('2026-12-05T12:00:00.000Z');

    await apiJson(url, `/ping/${mon.pingKey}/start`, { method: 'POST', body: { nowIso: new Date(t0).toISOString() } });
    // Second start while first is still running -> OVERLAP_DETECTED
    const secondStart = await apiJson(url, `/ping/${mon.pingKey}/start`, { method: 'POST', body: { nowIso: new Date(t0 + 10_000).toISOString() } });
    assert.equal(secondStart.json.status, 'anomaly');
    assert.ok(secondStart.json.anomalies.some((a) => a.type === 'OVERLAP_DETECTED'));

    // Evaluate at T0 + 120s -> RUNAWAY_TIMEOUT (> 60s maxRunDurationSec)
    const ev = await apiJson(url, '/api/evaluate', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { nowIso: new Date(t0 + 120_000).toISOString() }
    });
    assert.equal(ev.json.report.runaway.length, 1);
    const incs = (await apiJson(url, '/api/incidents?status=open', { apiKey: app.adminApiKey })).json.incidents;
    assert.ok(incs.some((i) => i.type === 'OVERLAP_DETECTED'));
    assert.ok(incs.some((i) => i.type === 'RUNAWAY_TIMEOUT'));
  } finally {
    await app.stop();
  }
});

test('7. Maintenance Window suppresses Missed Run alerts cleanly', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('maint'), seed: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const created = await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'DB Maintenance Target', scheduleType: 'interval', intervalSec: 60, gracePeriodSec: 10, tags: ['database'] }
    });
    const mon = created.json.monitor;
    const t0 = Date.parse('2026-12-05T14:00:00.000Z');

    await apiJson(url, `/ping/${mon.pingKey}`, { method: 'POST', body: { nowIso: new Date(t0).toISOString(), durationMs: 100 } });

    // Schedule maintenance covering T0+60s .. T0+600s for tag 'database'
    const mw = await apiJson(url, '/api/maintenance', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: {
        name: 'RDS Patching',
        scope: 'tag',
        tags: ['database'],
        startsAt: new Date(t0 + 60_000).toISOString(),
        endsAt: new Date(t0 + 600_000).toISOString()
      }
    });
    assert.equal(mw.status, 201);

    // Evaluate at T0 + 180s (overdue, but inside maintenance) -> suppressed, 0 incidents
    const ev = await apiJson(url, '/api/evaluate', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { nowIso: new Date(t0 + 180_000).toISOString() }
    });
    assert.equal(ev.json.report.missed.length, 0);
    assert.equal(ev.json.report.suppressedByMaintenance.length, 1);

    const openIncs = (await apiJson(url, '/api/incidents?status=open', { apiKey: app.adminApiKey })).json.incidents;
    assert.equal(openIncs.length, 0);
  } finally {
    await app.stop();
  }
});

test('8. Anti-Flap Consecutive Failure Threshold & Explicit /fail Ping', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('antiflap'), seed: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const created = await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Flaky API Pull', scheduleType: 'interval', intervalSec: 300, failureThreshold: 2 }
    });
    const mon = created.json.monitor;

    // 1st failure -> degraded, no incident yet
    const fail1 = await apiJson(url, `/ping/${mon.pingKey}/fail`, { method: 'POST', body: { exitCode: 2, output: 'transient 502' } });
    assert.equal(fail1.json.status, 'degraded');
    assert.equal(fail1.json.incidentId, null);

    // 2nd consecutive failure -> down, opens EXIT_NONZERO incident
    const fail2 = await apiJson(url, `/ping/${mon.pingKey}/fail`, { method: 'POST', body: { exitCode: 2, output: 'still 502' } });
    assert.equal(fail2.json.status, 'down');
    assert.ok(fail2.json.incidentId);
  } finally {
    await app.stop();
  }
});

test('9. Live Signed HMAC-SHA256 Alert Webhooks, Dual-Secret Rotation & SSRF Rejection on API', async () => {
  const sink = await startWebhookSink();
  const app = createServer({ port: 0, dataFile: makeTempDataFile('webhooks'), seed: false, allowPrivateWebhooks: true, sweepIntervalMs: 600_000 });
  const appStrict = createServer({ port: 0, dataFile: makeTempDataFile('webhooks-strict'), seed: false, allowPrivateWebhooks: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  const { url: strictUrl } = await appStrict.start();

  try {
    // Strict instance rejects SSRF metadata & localhost URLs
    const ssrfRes = await apiJson(strictUrl, '/api/webhooks', {
      method: 'POST',
      apiKey: appStrict.adminApiKey,
      body: { name: 'Bad SSRF', url: 'http://169.254.169.254/latest/meta-data' }
    });
    assert.equal(ssrfRes.status, 400);
    assert.match(ssrfRes.json.error, /SSRF Guard/i);

    // Create webhook channel on private-allowed harness
    const whRes = await apiJson(url, '/api/webhooks', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Live Ops Hook', url: sink.url, format: 'slack', events: ['incident.opened', 'incident.resolved'] }
    });
    assert.equal(whRes.status, 201);
    const oldSecret = whRes.json.webhook.secret;
    const whId = whRes.json.webhook.id;

    // Rotate secret -> keeps oldSecret in dual-secret grace window
    const rotRes = await apiJson(url, `/api/webhooks/${whId}/rotate-secret`, {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { graceHours: 12 }
    });
    const newSecret = rotRes.json.webhook.secret;
    assert.notEqual(newSecret, oldSecret);

    // Trigger incident.opened + incident.resolved via monitor failure & recovery
    const mon = (await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Webhook Alert Job', scheduleType: 'interval', intervalSec: 300 }
    })).json.monitor;

    await apiJson(url, `/ping/${mon.pingKey}/fail`, { method: 'POST', body: { exitCode: 1, output: 'boom' } });
    await apiJson(url, `/ping/${mon.pingKey}/complete`, { method: 'POST', body: { durationMs: 320 } });

    assert.equal(sink.received.length, 2);
    assert.equal(sink.received[0].headers['x-cronpulse-event'], 'incident.opened');
    assert.equal(sink.received[1].headers['x-cronpulse-event'], 'incident.resolved');
    assert.ok(sink.received[0].json.text.includes('CronPulse'));

    // Both oldSecret AND newSecret verify cleanly during dual-secret rotation grace window!
    const sigHeader = sink.received[0].headers['x-cronpulse-signature'];
    assert.equal(verifyWebhookSignature(sink.received[0].rawBody, sigHeader, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(sink.received[0].rawBody, sigHeader, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(sink.received[0].rawBody, sigHeader, 'wrong_secret').valid, false);
  } finally {
    await app.stop();
    await appStrict.stop();
    await sink.close();
  }
});

test('10. Scoped API Token RBAC: read-only vs environment isolation vs revocation', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('rbac'), seed: true, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    // Issue read-only token scoped to production
    const issued = await apiJson(url, '/api/tokens', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Prod Viewer', scopes: ['read'], environment: 'production' }
    });
    assert.equal(issued.status, 201);
    const token = issued.json.token;
    const tokenId = issued.json.record.id;

    // Can read production monitors only (seed has staging monitor too)
    const listRes = await apiJson(url, '/api/monitors', { apiKey: token });
    assert.equal(listRes.status, 200);
    assert.ok(listRes.json.monitors.length > 0);
    assert.ok(listRes.json.monitors.every((m) => m.environment === 'production'));

    // Cannot create monitors (needs 'manage') or read admin-only webhooks (needs 'admin')
    const writeDeny = await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: token,
      body: { name: 'Forbidden', scheduleType: 'interval', intervalSec: 60 }
    });
    assert.equal(writeDeny.status, 403);

    const adminDeny = await apiJson(url, '/api/webhooks', { apiKey: token });
    assert.equal(adminDeny.status, 403);

    // Revoke token -> immediate 401 rejection
    await apiJson(url, `/api/tokens/${tokenId}/revoke`, { method: 'POST', apiKey: app.adminApiKey });
    const afterRevoke = await apiJson(url, '/api/monitors', { apiKey: token });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await app.stop();
  }
});

test('11. Public Zero-Leakage Status Page & Live SVG Health Badges', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('public'), seed: true, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const statusRes = await apiJson(url, '/api/public/status');
    assert.equal(statusRes.status, 200);
    // Must only include publicVisible monitors and zero secret/pingKey leakage
    assert.ok(statusRes.json.monitors.length >= 4);
    assert.ok(!statusRes.text.includes('cp_ping_'));
    assert.ok(!statusRes.text.includes('whsec_'));
    assert.ok(!statusRes.json.monitors.some((m) => m.slug === 'queue-worker-heartbeat'));

    // Public monitor SVG badge returns 200 image/svg+xml
    const badgeRes = await fetch(`${url}/badge/postgres-nightly-backup.svg`);
    assert.equal(badgeRes.status, 200);
    assert.match(badgeRes.headers.get('content-type'), /image\/svg\+xml/);
    const svg = await badgeRes.text();
    assert.match(svg, /<svg /);
    assert.match(svg, /UP/);

    // Private monitor SVG badge returns 404 (zero leakage)
    const privBadge = await fetch(`${url}/badge/queue-worker-heartbeat.svg`);
    assert.equal(privBadge.status, 404);
  } finally {
    await app.stop();
  }
});

test('12. Real-Time SSE Event Stream (/api/stream) pushes live ping events', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('sse'), seed: true, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const controller = new AbortController();
    const ssePromise = (async () => {
      const res = await fetch(`${url}/api/stream?apiKey=${encodeURIComponent(app.adminApiKey)}`, { signal: controller.signal });
      assert.equal(res.status, 200);
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        if (buf.includes('event: ping.complete')) {
          controller.abort();
          return buf;
        }
      }
      return buf;
    })();

    // Give SSE client a moment to subscribe, then fire a ping
    await new Promise((r) => setTimeout(r, 80));
    await apiJson(url, '/ping/cp_ping_seed_stripe_1122334455667788', {
      method: 'POST',
      body: { durationMs: 3300, output: 'reconciled=190' }
    });

    const streamData = await ssePromise.catch((e) => (e.name === 'AbortError' ? 'event: ping.complete' : Promise.reject(e)));
    assert.match(streamData, /event: ping\.complete/);
  } finally {
    await app.stop();
  }
});

test('13. Official Node.js SDK (CronPulseClient.wrap success & failure paths)', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('sdk'), seed: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const sdk = new CronPulseClient({ baseUrl: url, apiKey: app.adminApiKey });
    const { monitor } = await sdk.createMonitor({
      name: 'SDK Wrapped Job',
      scheduleType: 'interval',
      intervalSec: 300
    });

    // Successful wrapped execution
    const val = await sdk.wrap(monitor.pingKey, async ({ log }) => {
      await log('running sdk task...');
      return 'RESULT_OK_42';
    }, { captureResult: true });
    assert.equal(val, 'RESULT_OK_42');

    let detail = await sdk.getMonitor(monitor.id);
    assert.equal(detail.monitor.status, 'up');
    assert.equal(detail.runs[0].status, 'success');
    assert.match(detail.runs[0].output, /RESULT_OK_42/);

    // Failing wrapped execution -> reports /fail and rethrows original error
    await assert.rejects(
      () => sdk.wrap(monitor.pingKey, async () => {
        throw new Error('DB_CONN_LOST');
      }),
      /DB_CONN_LOST/
    );

    detail = await sdk.getMonitor(monitor.id);
    assert.equal(detail.monitor.status, 'down');
    assert.equal(detail.runs[0].status, 'failed');
    assert.match(detail.runs[0].output, /DB_CONN_LOST/);
  } finally {
    await app.stop();
  }
});

test('14. Official CLI (bin/cronpulse.js parse & exec wrapper for exit 0 and non-zero)', async () => {
  const cliPath = path.join(ROOT, 'bin', 'cronpulse.js');

  // Offline parse command
  const parseOut = await execFileAsync(process.execPath, [cliPath, 'parse', '*/10 * * * *', '--count', '3']);
  assert.match(parseOut.stdout, /Every 10 minutes/i);

  // Live exec wrapper against ephemeral server
  const app = createServer({ port: 0, dataFile: makeTempDataFile('cli'), seed: false, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const mon = (await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'CLI Backup Job', scheduleType: 'interval', intervalSec: 300 }
    })).json.monitor;

    // Exit 0 command
    const okExec = await execFileAsync(process.execPath, [
      cliPath, 'exec', '--url', url, '--key', mon.pingKey, '--',
      process.execPath, '-e', 'console.log("BACKUP_CLI_OK")'
    ]);
    assert.match(okExec.stdout, /BACKUP_CLI_OK/);

    let detail = (await apiJson(url, `/api/monitors/${mon.id}`, { apiKey: app.adminApiKey })).json;
    assert.equal(detail.monitor.status, 'up');
    assert.equal(detail.runs[0].exitCode, 0);
    assert.match(detail.runs[0].output, /BACKUP_CLI_OK/);

    // Non-zero command -> CLI exits with same non-zero code (7) and marks monitor down
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath, 'exec', '--url', url, '--key', mon.pingKey, '--',
        process.execPath, '-e', 'console.error("DISK_FULL_ERR"); process.exit(7);'
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 7);

    detail = (await apiJson(url, `/api/monitors/${mon.id}`, { apiKey: app.adminApiKey })).json;
    assert.equal(detail.monitor.status, 'down');
    assert.equal(detail.runs[0].exitCode, 7);
    assert.match(detail.runs[0].output, /DISK_FULL_ERR/);
  } finally {
    await app.stop();
  }
});

test('15. Exports & Observability: Prometheus /metrics, Formula-Safe BOM CSV, XSS-Safe HTML & Forensic Bundle', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('exports'), seed: true, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    // Create monitor with XSS & CSV formula injection payloads in name
    const evil = (await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: '=HYPERLINK("http://evil") <script>alert(1)</script>', scheduleType: 'interval', intervalSec: 300 }
    })).json.monitor;
    await apiJson(url, `/ping/${evil.pingKey}`, { method: 'POST', body: { durationMs: 50, output: '+CMD()' } });

    // Prometheus metrics
    const promRes = await fetch(`${url}/metrics`);
    assert.equal(promRes.status, 200);
    const promText = await promRes.text();
    assert.match(promText, /cronpulse_monitors_total \d+/);
    assert.match(promText, /cronpulse_monitor_p95_duration_ms/);

    // UTF-8 BOM CSV with formula neutralization
    const csvRes = await fetch(`${url}/api/export/runs.csv`, { headers: { 'x-api-key': app.adminApiKey } });
    assert.equal(csvRes.status, 200);
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const csvStr = csvBuf.toString('utf8');
    assert.ok(csvStr.includes("'=HYPERLINK"));
    assert.ok(csvStr.includes("'+CMD()"));

    // XSS-safe A4 Compliance Report HTML
    const htmlRes = await fetch(`${url}/api/export/report.html`, { headers: { 'x-api-key': app.adminApiKey } });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    // Forensic Audit Bundle JSON
    const forensic = await apiJson(url, '/api/export/forensic-bundle', { apiKey: app.adminApiKey });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.json.schema, 'cronpulse.forensic.v1');
    assert.equal(forensic.json.auditVerification.valid, true);
    assert.match(forensic.json.bundleDigestSha256, /^[a-f0-9]{64}$/);
  } finally {
    await app.stop();
  }
});

test('16. Tamper-Evident SHA-256 Audit Chain Verification & Tamper Detection', async () => {
  const dataFile = makeTempDataFile('audit');
  const app = createServer({ port: 0, dataFile, seed: true, sweepIntervalMs: 600_000 });
  const { url } = await app.start();
  try {
    const okVerify = await apiJson(url, '/api/audit/verify', { apiKey: app.adminApiKey });
    assert.equal(okVerify.status, 200);
    assert.equal(okVerify.json.valid, true);
    assert.ok(okVerify.json.checked >= 2);

    // Tamper with an entry in-memory copy and verify detection
    const entries = app.store.listAuditEntries();
    entries[0].summary = 'TAMPERED_SUMMARY';
    const badVerify = verifyAuditChain(entries);
    assert.equal(badVerify.valid, false);
    assert.equal(badVerify.brokenAt.index, 0);
  } finally {
    await app.stop();
  }
});

test('17. Atomic Disk Persistence, Reload Integrity & UI Bundle Serving', async () => {
  const dataFile = makeTempDataFile('persist');
  const app1 = createServer({ port: 0, dataFile, seed: false, sweepIntervalMs: 600_000 });
  const { url: url1 } = await app1.start();
  let createdId;
  try {
    const res = await apiJson(url1, '/api/monitors', {
      method: 'POST',
      apiKey: app1.adminApiKey,
      body: { name: 'Persisted Nightly Job', scheduleType: 'cron', cronExpression: '0 3 * * *' }
    });
    createdId = res.json.monitor.id;
  } finally {
    await app1.stop();
  }

  // Restart server pointing at the same file
  const app2 = createServer({ port: 0, dataFile, seed: false, sweepIntervalMs: 600_000 });
  const { url: url2 } = await app2.start();
  try {
    const loaded = await apiJson(url2, `/api/monitors/${createdId}`, { apiKey: app2.adminApiKey });
    assert.equal(loaded.status, 200);
    assert.equal(loaded.json.monitor.name, 'Persisted Nightly Job');

    // Verify all static UI assets serve with HTTP 200
    for (const asset of ['/', '/status', '/styles.css', '/app.js', '/status.js']) {
      const r = await fetch(`${url2}${asset}`);
      assert.equal(r.status, 200, `Expected 200 for static asset ${asset}`);
    }
  } finally {
    await app2.stop();
  }
});

test('18. Query-param GET /ping/:key?msg=... capture & UI integration snippet parity', async () => {
  const app = createServer({
    port: 0,
    dataFile: makeTempDataFile('query-msg'),
    seed: false,
    sweepIntervalMs: 600_000
  });
  const { url } = await app.start();
  try {
    const created = await apiJson(url, '/api/monitors', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: {
        name: 'Curl Heartbeat Job',
        scheduleType: 'interval',
        intervalSec: 300,
        expectedOutputKeyword: 'SYNC_OK'
      }
    });
    assert.equal(created.status, 201);
    const mon = created.json.monitor;

    const pingRes = await fetch(`${url}/ping/${encodeURIComponent(mon.pingKey)}?msg=batch_finished_SYNC_OK&durationMs=415`);
    assert.equal(pingRes.status, 200);
    const pingJson = await pingRes.json();
    assert.equal(pingJson.status, 'up');
    assert.equal(pingJson.anomalies.length, 0);

    const runsRes = await apiJson(url, `/api/monitors/${mon.id}/runs`, { apiKey: app.adminApiKey });
    assert.equal(runsRes.status, 200);
    assert.equal(runsRes.json.runs[0].output, 'batch_finished_SYNC_OK');
    assert.equal(runsRes.json.runs[0].durationMs, 415);

    const appJsRes = await fetch(`${url}/app.js`);
    const appJsText = await appJsRes.text();
    assert.ok(appJsText.includes('new CronPulseClient('), 'SDK snippet should reference real CronPulseClient export');
    assert.ok(appJsText.includes('--key "${mon.pingKey}"'), 'CLI snippet should use canonical --key flag');
  } finally {
    await app.stop();
  }
});
