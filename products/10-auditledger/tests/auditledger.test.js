import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  buildMerkleTree,
  generateInclusionProof,
  verifyInclusionProof,
  verifyTenantChain
} from '../src/merkle-chain.js';
import { redactPii } from '../src/pii-redactor.js';
import { computeStateDiff } from '../src/diff-engine.js';
import { validateWebhookUrl } from '../src/security.js';
import { verifySiemWebhookSignature } from '../src/siem-streamer.js';
import { createServer } from '../src/server.js';
import { AuditLedgerClient, expressAuditMiddleware } from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function makeTempDataFile(label) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `auditledger-${label}-`));
  return path.join(dir, 'state.json');
}

async function apiJson(baseUrl, pathname, { method = 'GET', apiKey = null, headers = {}, body = null } = {}) {
  const reqHeaders = { ...headers };
  if (apiKey) reqHeaders['x-api-key'] = apiKey;
  if (body !== null) reqHeaders['content-type'] = 'application/json';
  const res = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers: reqHeaders,
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, headers: res.headers, text, json };
}

function startSinkServer() {
  const received = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      received.push({ headers: req.headers, rawBody });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/ingest`,
        received,
        close: () => new Promise((r) => server.close(r))
      });
    });
  });
}

test('1. Merkle Tree & RFC 6962 Inclusion Proofs verify valid leaves and reject tampered roots/leaves', () => {
  const leaves = ['aaa111', 'bbb222', 'ccc333', 'ddd444', 'eee555'];
  const tree = buildMerkleTree(leaves);
  assert.equal(tree.leafCount, 5);
  assert.equal(tree.root.length, 64);

  for (let i = 0; i < leaves.length; i++) {
    const proof = generateInclusionProof(leaves, i);
    const check = verifyInclusionProof(proof);
    assert.equal(check.valid, true, `Leaf ${i} inclusion proof must verify`);
  }

  const tampered = generateInclusionProof(leaves, 2);
  tampered.entryHash = 'tampered_leaf_hash';
  const badCheck = verifyInclusionProof(tampered);
  assert.equal(badCheck.valid, false);
});

test('2. PII Redactor scrubs secrets, JWTs, AWS/Stripe keys, SSNs, Luhn cards & custom mask/hash/drop rules', () => {
  const raw = {
    email: 'user@example.com',
    password: 'SuperSecretPassword123!',
    phoneNumber: '+1-415-555-0142',
    dateOfBirth: '1991-03-22',
    note: 'AWS AKIAIOSFODNN7EXAMPLE Stripe sk_live_' + '1234567890abcdef1234 SSN 123-45-6789 Card 4242-4242-4242-4242',
    nested: {
      jwtToken: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
    }
  };
  const customRules = [
    { name: 'Hash phone', field: 'phoneNumber', mode: 'hash', enabled: true },
    { name: 'Drop DOB', field: 'dateOfBirth', mode: 'drop', enabled: true }
  ];

  const { sanitized, redactedFields } = redactPii(raw, customRules);
  assert.ok(!JSON.stringify(sanitized).includes('SuperSecretPassword123!'));
  assert.ok(!JSON.stringify(sanitized).includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!JSON.stringify(sanitized).includes('sk_live_' + '1234567890abcdef1234'));
  assert.ok(!JSON.stringify(sanitized).includes('123-45-6789'));
  assert.ok(!JSON.stringify(sanitized).includes('4242-4242-4242-4242'));
  assert.ok(!JSON.stringify(sanitized).includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'));
  assert.ok(String(sanitized.phoneNumber).startsWith('[HASHED:sha256:'));
  assert.equal('dateOfBirth' in sanitized, false, 'drop rule must remove field');
  assert.ok(redactedFields.length >= 6);
});

test('3. Diff Engine computes deterministic nested added, removed, and changed mutations', () => {
  const before = { role: 'viewer', permissions: { export: false, billing: true }, legacy: 'old' };
  const after = { role: 'admin', permissions: { export: true, billing: true }, mfa: true };
  const changes = computeStateDiff(before, after);
  assert.equal(changes.length, 4);
  assert.deepEqual(changes.find((c) => c.path === 'role'), { path: 'role', op: 'changed', before: 'viewer', after: 'admin' });
  assert.deepEqual(changes.find((c) => c.path === 'permissions.export'), { path: 'permissions.export', op: 'changed', before: false, after: true });
  assert.deepEqual(changes.find((c) => c.path === 'legacy'), { path: 'legacy', op: 'removed', before: 'old', after: null });
  assert.deepEqual(changes.find((c) => c.path === 'mfa'), { path: 'mfa', op: 'added', before: null, after: true });
});

test('4. Security SSRF Guard blocks AWS/GCP metadata, RFC1918, localhost & IPv6 loopback', () => {
  for (const bad of [
    'http://169.254.169.254/latest/meta-data',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://127.0.0.1:4100/api/events',
    'http://10.0.0.5/hook',
    'http://192.168.1.10/hook',
    'http://[::1]:8080/hook',
    'file:///etc/passwd'
  ]) {
    assert.equal(validateWebhookUrl(bad, { allowPrivate: false }).ok, false, `Must block ${bad}`);
  }
  assert.equal(validateWebhookUrl('https://siem.example.com/ingest', { allowPrivate: false }).ok, true);
});

test('5. Live Event Ingestion: Auto PII Scrubbing, Before/After Diff, Idempotency Deduplication & Batch Ingest', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('ingest'), seed: false });
  const { url } = await app.start();
  try {
    await apiJson(url, '/api/tenants', { method: 'POST', apiKey: app.adminApiKey, body: { id: 'acme', name: 'Acme Corp' } });

    const payload = {
      tenantId: 'acme',
      idempotencyKey: 'idem-001',
      action: 'member.role_updated',
      severity: 'high',
      actor: { id: 'u1', email: 'sec@acme.io' },
      target: { type: 'user', id: 'u2' },
      before: { role: 'member', mfa: false },
      after: { role: 'owner', mfa: true },
      metadata: { apiKey: 'sk_live_' + 'secret_must_be_redacted_123456' }
    };

    const r1 = await apiJson(url, '/api/events', { method: 'POST', apiKey: app.adminApiKey, body: payload });
    assert.equal(r1.status, 201);
    assert.equal(r1.json.deduplicated, false);
    assert.equal(r1.json.event.changes.length, 2);
    assert.ok(r1.json.event.redactedFields.length >= 1);
    assert.ok(!JSON.stringify(r1.json.event).includes('sk_live_' + 'secret_must_be_redacted_123456'));

    // Duplicate idempotencyKey returns 200 and same event ID
    const r2 = await apiJson(url, '/api/events', { method: 'POST', apiKey: app.adminApiKey, body: payload });
    assert.equal(r2.status, 200);
    assert.equal(r2.json.deduplicated, true);
    assert.equal(r2.json.event.id, r1.json.event.id);

    // Batch ingest
    const batch = await apiJson(url, '/api/events/batch', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: {
        events: [
          { tenantId: 'acme', action: 'sso.enabled', severity: 'medium' },
          { tenantId: 'acme', action: 'billing.updated', severity: 'info' }
        ]
      }
    });
    assert.equal(batch.status, 201);
    assert.equal(batch.json.ingested, 2);
  } finally {
    await app.stop();
  }
});

test('6. Cryptographic Merkle Checkpoints, Event Inclusion Proofs & Tamper Detection', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('merkle'), seed: true });
  const { url } = await app.start();
  try {
    const evs = await apiJson(url, '/api/events?tenantId=acme-fintech', { apiKey: app.adminApiKey });
    assert.ok(evs.json.events.length >= 4);

    const cp = await apiJson(url, '/api/checkpoints', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { tenantId: 'acme-fintech' }
    });
    assert.equal(cp.status, 201);
    assert.equal(cp.json.checkpoint.merkleRoot.length, 64);

    const targetEventId = evs.json.events[0].id;
    const proofRes = await apiJson(url, `/api/events/${targetEventId}/proof`, { apiKey: app.adminApiKey });
    assert.equal(proofRes.status, 200);
    assert.equal(proofRes.json.proof.anchored, true);
    assert.equal(proofRes.json.verification.valid, true);

    // Server-side independent proof verification endpoint
    const verPost = await apiJson(url, '/api/proofs/verify', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { proof: proofRes.json.proof }
    });
    assert.equal(verPost.status, 200);
    assert.equal(verPost.json.valid, true);

    // Tamper with an event in memory and confirm /api/verify catches it immediately
    const rawList = app.store.listTenantEventsRaw('acme-fintech');
    rawList[1].action = 'tampered.action';
    const verifyRes = await apiJson(url, '/api/verify?tenantId=acme-fintech', { apiKey: app.adminApiKey });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.json.valid, false);
    assert.equal(verifyRes.json.brokenAt.seq, rawList[1].seq);
  } finally {
    await app.stop();
  }
});

test('7. Zero-Leakage Embeddable Customer Portal: Strict Tenant Isolation, Merkle Proof & Self-Service Export', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('portal'), seed: true });
  const { url } = await app.start();
  try {
    // Issue portal session strictly for acme-fintech
    const sess = await apiJson(url, '/api/tenants/acme-fintech/portal-session', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { ttlSec: 1800, allowExport: true }
    });
    assert.equal(sess.status, 201);
    assert.ok(sess.json.token.startsWith('al_pt_'));

    // Fetch events via portal (even if caller tries ?tenantId=nova-health, server ignores it!)
    const pEvents = await apiJson(url, '/api/portal/events?tenantId=nova-health', {
      headers: { 'x-portal-token': sess.json.token }
    });
    assert.equal(pEvents.status, 200);
    assert.equal(pEvents.json.tenant.id, 'acme-fintech');
    assert.ok(pEvents.json.events.every((e) => e.tenantId === 'acme-fintech'));

    // Cross-tenant Merkle proof attempt MUST return 404 (zero leakage!)
    const novaEvents = await apiJson(url, '/api/events?tenantId=nova-health', { apiKey: app.adminApiKey });
    const novaEventId = novaEvents.json.events[0].id;
    const crossProof = await apiJson(url, `/api/portal/events/${novaEventId}/proof`, {
      headers: { 'x-portal-token': sess.json.token }
    });
    assert.equal(crossProof.status, 404);

    // Same-tenant Merkle proof succeeds
    const acmeEventId = pEvents.json.events[0].id;
    const ownProof = await apiJson(url, `/api/portal/events/${acmeEventId}/proof`, {
      headers: { 'x-portal-token': sess.json.token }
    });
    assert.equal(ownProof.status, 200);
    assert.equal(ownProof.json.verification.valid, true);

    // Portal CSV & CEF export work and contain ONLY acme-fintech
    const csvRes = await fetch(`${url}/api/portal/export.csv?token=${encodeURIComponent(sess.json.token)}`);
    assert.equal(csvRes.status, 200);
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    assert.ok(!csvBuf.toString('utf8').includes('nova-health'));

    // Tampered token rejected with 401
    const badTok = await apiJson(url, '/api/portal/events', {
      headers: { 'x-portal-token': `${sess.json.token}tampered` }
    });
    assert.equal(badTok.status, 401);
  } finally {
    await app.stop();
  }
});

test('8. Retention Policy Sweep & Immutable Legal Hold Protection + Verifiable Suffix Chain', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('retention'), seed: false });
  const { url } = await app.start();
  try {
    await apiJson(url, '/api/tenants', { method: 'POST', apiKey: app.adminApiKey, body: { id: 'held-co', name: 'Held Co', retentionDays: 30 } });
    await apiJson(url, '/api/tenants', { method: 'POST', apiKey: app.adminApiKey, body: { id: 'purge-co', name: 'Purge Co', retentionDays: 30 } });

    const oldDate = new Date(Date.now() - 90 * 86_400_000).toISOString();
    const freshDate = new Date().toISOString();

    await apiJson(url, '/api/events', { method: 'POST', apiKey: app.adminApiKey, body: { tenantId: 'held-co', action: 'old.event', occurredAt: oldDate } });
    await apiJson(url, '/api/events', { method: 'POST', apiKey: app.adminApiKey, body: { tenantId: 'purge-co', action: 'old.event', occurredAt: oldDate } });
    await apiJson(url, '/api/events', { method: 'POST', apiKey: app.adminApiKey, body: { tenantId: 'purge-co', action: 'fresh.event', occurredAt: freshDate } });

    // Place legal hold on held-co
    const hold = await apiJson(url, '/api/legal-holds', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { tenantId: 'held-co', name: 'SEC Subpoena Hold', scope: 'tenant' }
    });
    assert.equal(hold.status, 201);

    // Dry-run sweep
    const dry = await apiJson(url, '/api/retention/sweep', { method: 'POST', apiKey: app.adminApiKey, body: { dryRun: true } });
    assert.equal(dry.status, 200);
    assert.equal(dry.json.report.totalEligible, 1);
    assert.equal(dry.json.report.totalProtectedByLegalHold, 1);
    assert.equal(dry.json.report.totalPurged, 0);

    // Live sweep purges purge-co old event, protects held-co, appends tombstone, and chain remains VALID!
    const live = await apiJson(url, '/api/retention/sweep', { method: 'POST', apiKey: app.adminApiKey, body: { dryRun: false } });
    assert.equal(live.status, 200);
    assert.equal(live.json.report.totalPurged, 1);
    assert.equal(live.json.report.totalProtectedByLegalHold, 1);

    const heldVerify = await apiJson(url, '/api/verify?tenantId=held-co', { apiKey: app.adminApiKey });
    assert.equal(heldVerify.json.valid, true);
    assert.equal(heldVerify.json.checked, 1);

    const purgeVerify = await apiJson(url, '/api/verify?tenantId=purge-co', { apiKey: app.adminApiKey });
    assert.equal(purgeVerify.json.valid, true, 'Suffix chain after retention purge must remain cryptographically valid');
    assert.equal(purgeVerify.json.checked, 2, '1 fresh event + 1 retention.purged tombstone');
  } finally {
    await app.stop();
  }
});

test('9. Live SIEM Streaming (CEF + JSON), HMAC-SHA256 Signatures, Dual-Secret Rotation & SSRF Rejection', async () => {
  const sink = await startSinkServer();
  const app = createServer({ port: 0, dataFile: makeTempDataFile('siem'), seed: false, allowPrivateWebhooks: true });
  const { url } = await app.start();
  try {
    await apiJson(url, '/api/tenants', { method: 'POST', apiKey: app.adminApiKey, body: { id: 'siem-co', name: 'SIEM Co' } });

    // Create CEF SIEM stream
    const created = await apiJson(url, '/api/siem/streams', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Splunk CEF', url: sink.url, format: 'cef', minSeverity: 'high', tenantId: 'siem-co' }
    });
    assert.equal(created.status, 201);
    const oldSecret = created.json.stream.secret;
    const streamId = created.json.stream.id;

    // Low severity event should NOT trigger minSeverity: high stream
    await apiJson(url, '/api/events', { method: 'POST', apiKey: app.adminApiKey, body: { tenantId: 'siem-co', action: 'ui.viewed', severity: 'info' } });
    assert.equal(sink.received.length, 0);

    // High severity event MUST deliver CEF line with valid HMAC signature
    await apiJson(url, '/api/events', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { tenantId: 'siem-co', action: 'sso.disabled', severity: 'critical', actor: { id: 'u1', email: 'ops@siem-co.io' } }
    });
    assert.equal(sink.received.length, 1);
    assert.ok(sink.received[0].rawBody.startsWith('CEF:0|AuditLedger|EnterpriseAudit|1.0|sso.disabled|'));
    const sigCheck1 = verifySiemWebhookSignature(sink.received[0].rawBody, sink.received[0].headers['x-auditledger-signature'], oldSecret);
    assert.equal(sigCheck1.valid, true);

    // Rotate secret -> dual-secret header validates with BOTH old and new secret!
    const rotated = await apiJson(url, `/api/siem/streams/${streamId}/rotate-secret`, {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { graceHours: 24 }
    });
    const newSecret = rotated.json.stream.secret;
    assert.notEqual(newSecret, oldSecret);

    const testRes = await apiJson(url, `/api/siem/streams/${streamId}/test`, { method: 'POST', apiKey: app.adminApiKey });
    assert.equal(testRes.status, 200);
    assert.equal(testRes.json.delivery.status, 'delivered');
    const lastDelivery = sink.received[sink.received.length - 1];
    assert.equal(verifySiemWebhookSignature(lastDelivery.rawBody, lastDelivery.headers['x-auditledger-signature'], oldSecret).valid, true);
    assert.equal(verifySiemWebhookSignature(lastDelivery.rawBody, lastDelivery.headers['x-auditledger-signature'], newSecret).valid, true);
  } finally {
    await app.stop();
    await sink.close();
  }

  // Separate server with SSRF guard strict mode (default) rejects loopback SIEM URL
  const strictApp = createServer({ port: 0, dataFile: makeTempDataFile('siem-ssrf'), seed: false, allowPrivateWebhooks: false });
  const { url: strictUrl } = await strictApp.start();
  try {
    const blocked = await apiJson(strictUrl, '/api/siem/streams', {
      method: 'POST',
      apiKey: strictApp.adminApiKey,
      body: { name: 'SSRF Evil', url: 'http://169.254.169.254/latest/meta-data', format: 'json' }
    });
    assert.equal(blocked.status, 400);
    assert.ok(blocked.json.error.includes('SSRF Guard'));
  } finally {
    await strictApp.stop();
  }
});

test('10. Scoped API Token RBAC: Ingest-Only, Single-Tenant Pinning & Immediate Revocation', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('rbac'), seed: true });
  const { url } = await app.start();
  try {
    const issued = await apiJson(url, '/api/tokens', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: { name: 'Acme Ingestor', scopes: ['ingest', 'read'], tenantId: 'acme-fintech' }
    });
    assert.equal(issued.status, 201);
    const tok = issued.json.token;

    // Can ingest for acme-fintech
    const okIngest = await apiJson(url, '/api/events', {
      method: 'POST',
      apiKey: tok,
      body: { tenantId: 'acme-fintech', action: 'doc.downloaded' }
    });
    assert.equal(okIngest.status, 201);

    // Cannot ingest for nova-health (403 tenant isolation)
    const deniedCross = await apiJson(url, '/api/events', {
      method: 'POST',
      apiKey: tok,
      body: { tenantId: 'nova-health', action: 'doc.downloaded' }
    });
    assert.equal(deniedCross.status, 403);

    // Cannot manage tokens (403 admin scope required)
    const deniedAdmin = await apiJson(url, '/api/tokens', { apiKey: tok });
    assert.equal(deniedAdmin.status, 403);

    // Revoke token -> immediate 401
    await apiJson(url, `/api/tokens/${issued.json.record.id}/revoke`, { method: 'POST', apiKey: app.adminApiKey });
    const afterRevoke = await apiJson(url, '/api/events?tenantId=acme-fintech', { apiKey: tok });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await app.stop();
  }
});

test('11. Real-Time SSE Event Stream (/api/stream) pushes live audit events', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('sse'), seed: true });
  const { url } = await app.start();
  try {
    const controller = new AbortController();
    const ssePromise = fetch(`${url}/api/stream?apiKey=${encodeURIComponent(app.adminApiKey)}`, { signal: controller.signal });
    const res = await ssePromise;
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Trigger live event
    setTimeout(() => {
      apiJson(url, '/api/events', {
        method: 'POST',
        apiKey: app.adminApiKey,
        body: { tenantId: 'acme-fintech', action: 'sse.live_test', severity: 'medium' }
      });
    }, 40);

    let buffer = '';
    const deadline = Date.now() + 2500;
    while (Date.now() < deadline && !buffer.includes('sse.live_test')) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
    }
    controller.abort();
    assert.ok(buffer.includes('event: audit.event'));
    assert.ok(buffer.includes('sse.live_test'));
  } finally {
    await app.stop();
  }
});

test('12. Official Node.js SDK (AuditLedgerClient) & Express Auto-Audit Middleware', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('sdk'), seed: true });
  const { url } = await app.start();
  try {
    const client = new AuditLedgerClient({ baseUrl: url, apiKey: app.adminApiKey, defaultTenantId: 'acme-fintech' });
    const logged = await client.log({
      action: 'sdk.invoice_approved',
      severity: 'medium',
      actor: { id: 'u_sdk', email: 'sdk@acme.io' },
      before: { status: 'draft' },
      after: { status: 'approved' }
    });
    assert.equal(logged.event.changes[0].after, 'approved');

    const proof = await client.getEventProof(logged.event.id);
    assert.equal(proof.verification.valid, true);

    // Test expressAuditMiddleware with mock req/res
    const mw = expressAuditMiddleware(client);
    const mockReq = {
      method: 'POST',
      path: '/v1/payouts',
      headers: { 'x-tenant-id': 'acme-fintech', 'x-actor-email': 'api@acme.io', 'user-agent': 'TestSuite/1.0' },
      ip: '198.51.100.7'
    };
    const mockRes = new EventEmitter();
    mockRes.statusCode = 201;

    let nextCalled = false;
    mw(mockReq, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    mockRes.emit('finish');

    // Wait briefly for async log call to land
    await new Promise((r) => setTimeout(r, 80));
    const queried = await client.queryEvents({ tenantId: 'acme-fintech', action: 'http.post.v1_payouts' });
    assert.equal(queried.events.length, 1);
    assert.equal(queried.events[0].outcome, 'success');
  } finally {
    await app.stop();
  }
});

test('13. Official CLI (bin/auditledger.js) log, verify, proof & portal-link commands', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('cli'), seed: true });
  const { url } = await app.start();
  const cliPath = path.join(ROOT, 'bin', 'auditledger.js');
  try {
    const logOut = await execFileAsync(process.execPath, [
      cliPath, 'log',
      '--url', url,
      '--api-key', app.adminApiKey,
      '--tenant', 'acme-fintech',
      '--action', 'cli.backup_restored',
      '--severity', 'high',
      '--before', '{"version":1}',
      '--after', '{"version":2}'
    ]);
    const logged = JSON.parse(logOut.stdout);
    assert.equal(logged.event.action, 'cli.backup_restored');

    const verOut = await execFileAsync(process.execPath, [
      cliPath, 'verify', '--url', url, '--api-key', app.adminApiKey, '--tenant', 'acme-fintech', '--json'
    ]);
    assert.equal(JSON.parse(verOut.stdout).valid, true);

    const proofOut = await execFileAsync(process.execPath, [
      cliPath, 'proof', logged.event.id, '--url', url, '--api-key', app.adminApiKey, '--json'
    ]);
    assert.equal(JSON.parse(proofOut.stdout).localVerification.valid, true);

    const portalOut = await execFileAsync(process.execPath, [
      cliPath, 'portal-link', '--url', url, '--api-key', app.adminApiKey, '--tenant', 'acme-fintech'
    ]);
    assert.ok(JSON.parse(portalOut.stdout).token.startsWith('al_pt_'));
  } finally {
    await app.stop();
  }
});

test('14. Exports & Observability: Prometheus /metrics, Formula-Safe BOM CSV, CEF, XSS-Safe SOC2 A4 HTML & Forensic Bundle', async () => {
  const app = createServer({ port: 0, dataFile: makeTempDataFile('exports'), seed: true });
  const { url } = await app.start();
  try {
    // Inject potential CSV formula injection & HTML XSS strings
    await apiJson(url, '/api/events', {
      method: 'POST',
      apiKey: app.adminApiKey,
      body: {
        tenantId: 'acme-fintech',
        action: '=cmd|"/C calc"!A0',
        actor: { id: 'x1', email: '<script>alert(1)</script>@evil.io' }
      }
    });

    const metricsRes = await fetch(`${url}/metrics`);
    assert.equal(metricsRes.status, 200);
    const metricsText = await metricsRes.text();
    assert.ok(metricsText.includes('auditledger_tenants_total'));
    assert.ok(metricsText.includes('auditledger_chain_valid{tenant="acme-fintech"} 1'));

    const csvRes = await fetch(`${url}/api/export/events.csv?apiKey=${encodeURIComponent(app.adminApiKey)}`);
    assert.equal(csvRes.status, 200);
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    assert.ok(csvBuf.toString('utf8').includes("'=cmd|"));

    const htmlRes = await fetch(`${url}/api/export/soc2-report.html?apiKey=${encodeURIComponent(app.adminApiKey)}`);
    assert.equal(htmlRes.status, 200);
    const htmlText = await htmlRes.text();
    assert.ok(!htmlText.includes('<script>alert(1)</script>'), 'XSS payload must be escaped in SOC2 HTML report');
    assert.ok(htmlText.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    const cefRes = await fetch(`${url}/api/export/events.ndjson?format=cef&apiKey=${encodeURIComponent(app.adminApiKey)}`);
    assert.equal(cefRes.status, 200);
    assert.ok((await cefRes.text()).includes('CEF:0|AuditLedger|'));

    const bundleRes = await apiJson(url, '/api/export/forensic-bundle', { apiKey: app.adminApiKey });
    assert.equal(bundleRes.status, 200);
    assert.equal(bundleRes.json.product, 'AuditLedger');
    assert.ok(bundleRes.json.tenants.length >= 3);
  } finally {
    await app.stop();
  }
});

test('15. Atomic Disk Persistence, Reload Integrity & Static UI Bundle Serving', async () => {
  const dataFile = makeTempDataFile('persist');
  let eventId;
  const app1 = createServer({ port: 0, dataFile, seed: false });
  const { url: url1 } = await app1.start();
  try {
    await apiJson(url1, '/api/tenants', { method: 'POST', apiKey: app1.adminApiKey, body: { id: 'persist-org', name: 'Persist Org' } });
    const ev = await apiJson(url1, '/api/events', {
      method: 'POST',
      apiKey: app1.adminApiKey,
      body: { tenantId: 'persist-org', action: 'vault.sealed', severity: 'high' }
    });
    eventId = ev.json.event.id;
    await apiJson(url1, '/api/checkpoints', { method: 'POST', apiKey: app1.adminApiKey, body: { tenantId: 'persist-org' } });
  } finally {
    await app1.stop();
  }

  const app2 = createServer({ port: 0, dataFile, seed: false });
  const { url: url2 } = await app2.start();
  try {
    const verify = await apiJson(url2, '/api/verify?tenantId=persist-org', { apiKey: app2.adminApiKey });
    assert.equal(verify.status, 200);
    assert.equal(verify.json.valid, true);
    assert.equal(verify.json.checked, 1);

    const proof = await apiJson(url2, `/api/events/${eventId}/proof`, { apiKey: app2.adminApiKey });
    assert.equal(proof.status, 200);
    assert.equal(proof.json.verification.valid, true);

    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js']) {
      const r = await fetch(`${url2}${asset}`);
      assert.equal(r.status, 200, `Expected HTTP 200 for ${asset}`);
    }
  } finally {
    await app2.stop();
  }
});
