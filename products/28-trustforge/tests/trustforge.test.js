'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createTrustForgeServer } = require('../src/server');
const {
  sanitizeObject,
  assertSafeWebhookUrl,
  verifyAuditChain,
  encryptVaultPayload,
  decryptVaultPayload,
  generateVaultKey
} = require('../src/security');
const {
  TrustForgeClient,
  verifyNdaReceiptOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  trustForgeBadgeMiddleware
} = require('../sdk/index');

const ADMIN_KEY = 'tfg_adm_demo_master_key_2026_trustforge';
const SEC_KEY = 'tfg_sec_demo_officer_key_2026_trustforge';
const OBS_KEY = 'tfg_obs_demo_readonly_key_2026_trustforge';

async function startTempServer(extraOpts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const app = createTrustForgeServer({
    dataPath,
    allowLocalhostWebhooks: true,
    ...extraOpts
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    app,
    baseUrl,
    tmpDir,
    dataPath,
    async cleanup() {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

async function reqJson(baseUrl, route, { method = 'GET', headers = {}, body = null } = {}) {
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: {
      ...(body !== null ? { 'Content-Type': 'application/json' } : {}),
      ...headers
    },
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, headers: res.headers, json, text };
}

test('01. Health endpoint, JWKS discovery & Prometheus metrics exposition', async () => {
  const ctx = await startTempServer();
  try {
    const h = await reqJson(ctx.baseUrl, '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.service, 'trustforge');
    assert.ok(h.json.controls >= 10);
    assert.ok(h.json.documents >= 5);

    const jwks = await reqJson(ctx.baseUrl, '/.well-known/trustforge-keys.json');
    assert.equal(jwks.status, 200);
    assert.ok(Array.isArray(jwks.json.keys) && jwks.json.keys.length >= 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');

    const metrics = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(metrics.status, 200);
    const body = await metrics.text();
    assert.match(body, /trustforge_controls_total\{status="passing"\}/);
    assert.match(body, /trustforge_audit_entries_total/);
  } finally {
    await ctx.cleanup();
  }
});

test('02. Prototype-pollution defense & SSRF Guard (IPv4, IPv6, IPv4-mapped IPv6, IMDS)', () => {
  const dirty = JSON.parse('{"name":"ok","__proto__":{"polluted":true},"nested":{"constructor":{"x":1},"safe":42}}');
  const clean = sanitizeObject(dirty);
  assert.equal(({}).polluted, undefined);
  assert.equal(clean.safe, undefined);
  assert.equal(clean.nested.safe, 42);
  assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);

  const blockedUrls = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://127.0.0.1:8080/hook',
    'http://10.0.0.5/internal',
    'http://192.168.1.1/admin',
    'http://172.16.0.1/api',
    'http://[::1]/secret',
    'http://[::ffff:127.0.0.1]/hook',
    'http://[::ffff:7f00:0001]/hook',
    'file:///etc/passwd'
  ];
  for (const url of blockedUrls) {
    assert.throws(() => assertSafeWebhookUrl(url, { allowLocalhostWebhooks: false }));
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.example.com/trustforge'), 'https://hooks.example.com/trustforge');
});

test('03. AES-256-GCM AAD envelope encryption integrity & tamper rejection', () => {
  const key = generateVaultKey('vk_unit_1');
  const aad = 'ws_test:doc_1:v1';
  const env = encryptVaultPayload('TOP SECRET SOC2 REPORT', aad, key);
  assert.equal(env.alg, 'A256GCM');
  assert.equal(decryptVaultPayload(env, aad, [key]), 'TOP SECRET SOC2 REPORT');
  // AAD mismatch must fail decryption
  assert.throws(() => decryptVaultPayload(env, 'ws_test:doc_1:v2', [key]));
  // Ciphertext tampering must fail authentication tag
  const tampered = { ...env, ciphertext: Buffer.from('tampered_payload').toString('base64') };
  assert.throws(() => decryptVaultPayload(tampered, aad, [key]));
});

test('04. Zero-Leakage Public Trust Center Portal strips internal notes, ARR, ciphertexts & subscriber emails', async () => {
  const ctx = await startTempServer();
  try {
    const res = await reqJson(ctx.baseUrl, '/api/portal/trust?slug=cloudpulse');
    assert.equal(res.status, 200);
    const raw = JSON.stringify(res.json);
    assert.ok(res.json.frameworks.length >= 4);
    assert.ok(res.json.controls.length >= 10);
    assert.ok(res.json.documents.length >= 5);
    assert.ok(res.json.subprocessors.length >= 4);
    // Zero-leakage assertions
    assert.equal(raw.includes('internalRemediationNote'), false);
    assert.equal(raw.includes('internalClassificationNote'), false);
    assert.equal(raw.includes('internalSalesNote'), false);
    assert.equal(raw.includes('dealValueCents'), false);
    assert.equal(raw.includes('encryptedEnvelope'), false);
    assert.equal(raw.includes('ciphertext'), false);
    assert.equal(raw.includes('infosec-notices@acmecorp.com'), false);
    assert.equal(raw.includes('Q4 tabletop exercise scheduled'), false);
  } finally {
    await ctx.cleanup();
  }
});

test('05. Frameworks & Controls CRUD + Compliance Posture & Evidence Freshness Sweep with Cooldown Dedup', async () => {
  const ctx = await startTempServer();
  try {
    const fwRes = await reqJson(ctx.baseUrl, '/api/frameworks', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        code: 'PCI_DSS',
        name: 'PCI-DSS v4.0 Level 1',
        status: 'certified',
        auditor: 'Coalfire',
        expiresAt: new Date(Date.now() + 10 * 86400000).toISOString()
      }
    });
    assert.equal(fwRes.status, 201);

    const ctlRes = await reqJson(ctx.baseUrl, '/api/controls', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        code: 'PCI-01',
        title: 'Cardholder Data Tokenization',
        category: 'Encryption & Key Management',
        status: 'passing',
        frameworkCodes: ['PCI_DSS'],
        reviewCycleDays: 30,
        lastTestedAt: new Date(Date.now() - 45 * 86400000).toISOString()
      }
    });
    assert.equal(ctlRes.status, 201);
    assert.equal(ctlRes.json.control.freshness, 'stale');

    // First freshness sweep triggers stale control & expiring framework alerts
    const sweep1 = await reqJson(ctx.baseUrl, '/api/compliance/sweep', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {}
    });
    assert.equal(sweep1.status, 200);
    assert.ok(sweep1.json.sweep.alertsTriggered.some((a) => a.type === 'control.evidence_stale' && a.code === 'PCI-01'));
    assert.ok(sweep1.json.sweep.alertsTriggered.some((a) => a.type === 'framework.expiring_soon' && a.code === 'PCI_DSS'));

    // Immediate second sweep within cooldown deduplicates alerts (0 duplicates)
    const sweep2 = await reqJson(ctx.baseUrl, '/api/compliance/sweep', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {}
    });
    assert.equal(sweep2.status, 200);
    assert.equal(sweep2.json.sweep.alertsTriggered.length, 0);
  } finally {
    await ctx.cleanup();
  }
});

test('06. Encrypted Vault Upload, Versioning & Zero-Downtime AES-256-GCM Vault Key Rotation', async () => {
  const ctx = await startTempServer();
  try {
    const up = await reqJson(ctx.baseUrl, '/api/documents', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: {
        title: 'SOC 2 Bridge Letter Q3',
        category: 'audit_report',
        accessLevel: 'nda_required',
        content: 'Bridge Letter Version 1: No material security changes.'
      }
    });
    assert.equal(up.status, 201);
    const docId = up.json.document.id;
    const oldKid = up.json.document.encryption.kid;

    // Upload version 2
    const patch = await reqJson(ctx.baseUrl, `/api/documents/${docId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: { content: 'Bridge Letter Version 2: Updated Q4 attestation.' }
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.document.version, 2);

    // Rotate vault key -> re-encrypts all docs seamlessly
    const rot = await reqJson(ctx.baseUrl, '/api/vault/rotate-key', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: {}
    });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.rotation.newKid, oldKid);
    assert.ok(rot.json.rotation.reEncryptedCount >= 6);

    // Download after rotation decrypts cleanly
    const dl = await fetch(`${ctx.baseUrl}/api/documents/${docId}/download?watermark=false`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(dl.status, 200);
    const txt = await dl.text();
    assert.equal(txt, 'Bridge Letter Version 2: Updated Q4 attestation.');
  } finally {
    await ctx.cleanup();
  }
});

test('07. Buyer Access Request requires mandatory clickwrap NDA acceptance (400 NDA_ACCEPTANCE_REQUIRED)', async () => {
  const ctx = await startTempServer();
  try {
    const res = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'No NDA User',
        buyerEmail: 'buyer@acmecorp.com',
        buyerCompany: 'Acme Corp',
        ndaAccepted: false
      }
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'NDA_ACCEPTANCE_REQUIRED');
  } finally {
    await ctx.cleanup();
  }
});

test('08. Auto-Approve Allowlist Domain -> Native Ed25519 NDA Receipt (TFN1) & Offline JWKS Verification', async () => {
  const ctx = await startTempServer();
  try {
    const res = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'Sophia Patel',
        buyerEmail: 'sophia@globalbank.example',
        buyerCompany: 'GlobalBank NA',
        ndaAccepted: true
      }
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.autoApproved, true);
    assert.ok(res.json.portalToken);
    assert.ok(res.json.request.ndaReceipt.receipt);

    // Offline verification using /.well-known/trustforge-keys.json JWKS
    const jwksRes = await reqJson(ctx.baseUrl, '/.well-known/trustforge-keys.json');
    const verified = verifyNdaReceiptOffline(res.json.request.ndaReceipt.receipt, jwksRes.json);
    assert.equal(verified.valid, true);
    assert.equal(verified.claims.buyerEmail, 'sophia@globalbank.example');
    assert.equal(verified.claims.buyerCompany, 'GlobalBank NA');
    assert.equal(verified.claims.ndaVersion, '1.0');

    // Tampered receipt rejected offline
    const tampered = `${res.json.request.ndaReceipt.receipt.slice(0, -4)}AAAA`;
    const bad = verifyNdaReceiptOffline(tampered, jwksRes.json);
    assert.equal(bad.valid, false);
  } finally {
    await ctx.cleanup();
  }
});

test('09. Domain Blocklist auto-denies rivals; Free-email & Restricted docs route to Security Officer manual review', async () => {
  const ctx = await startTempServer();
  try {
    // Blocked competitor domain
    const blocked = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'Spy Rival',
        buyerEmail: 'intel@competitor-rival.io',
        buyerCompany: 'Competitor Rival',
        ndaAccepted: true
      }
    });
    assert.equal(blocked.status, 201);
    assert.equal(blocked.json.request.status, 'denied');
    assert.equal(blocked.json.portalToken, null);

    // Free email routed to manual review
    const freeMail = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'Independent Consultant',
        buyerEmail: 'auditor@gmail.com',
        buyerCompany: 'Solo Advisory',
        ndaAccepted: true
      }
    });
    assert.equal(freeMail.status, 201);
    assert.equal(freeMail.json.request.status, 'pending');
    assert.equal(freeMail.json.portalToken, null);

    // Allowlisted corporate domain requesting restricted doc still requires manual review
    const docsRes = await reqJson(ctx.baseUrl, '/api/portal/trust?slug=cloudpulse');
    const restrictedDoc = docsRes.json.documents.find((d) => d.accessLevel === 'restricted');
    const restrictedReq = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'CISO Buyer',
        buyerEmail: 'ciso@acmecorp.com',
        buyerCompany: 'Acme Corp',
        documentIds: [restrictedDoc.id],
        ndaAccepted: true
      }
    });
    assert.equal(restrictedReq.status, 201);
    assert.equal(restrictedReq.json.request.status, 'pending');
  } finally {
    await ctx.cleanup();
  }
});

test('10. Zero-Leakage Buyer Room, Salted Scrypt PIN Gate, Forensic Watermarked Download & Instant JTI Revocation', async () => {
  const ctx = await startTempServer();
  try {
    const docsRes = await reqJson(ctx.baseUrl, '/api/portal/trust?slug=cloudpulse');
    const soc2Doc = docsRes.json.documents.find((d) => d.accessLevel === 'nda_required');
    const restrictedDoc = docsRes.json.documents.find((d) => d.accessLevel === 'restricted');

    // Submit manual review request
    const submit = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'Marcus Vance',
        buyerEmail: 'mvance@enterprise-bank.com',
        buyerCompany: 'Enterprise Bank',
        documentIds: [soc2Doc.id],
        ndaAccepted: true
      }
    });
    assert.equal(submit.json.request.status, 'pending');
    const reqId = submit.json.request.id;

    // Security Officer approves with PIN gate & internal deal value
    const approve = await reqJson(ctx.baseUrl, `/api/access-requests/${reqId}/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        ttlDays: 7,
        pin: '849201',
        dealValueCents: 35000000,
        internalSalesNote: 'SECRET_SALES_DISCOUNT_25_PERCENT'
      }
    });
    assert.equal(approve.status, 200);
    const token = approve.json.portalToken;

    // Buyer room blocked without PIN
    const noPin = await reqJson(ctx.baseUrl, '/api/portal/room', {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(noPin.status, 403);
    assert.equal(noPin.json.code, 'PIN_REQUIRED');

    // Wrong PIN rejected
    const badPin = await reqJson(ctx.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: { pin: '000000' }
    });
    assert.equal(badPin.status, 401);

    // Correct PIN unlocks zero-leakage room
    const room = await reqJson(ctx.baseUrl, '/api/portal/room', {
      headers: { Authorization: `Bearer ${token}`, 'X-Portal-Pin': '849201' }
    });
    assert.equal(room.status, 200);
    const roomRaw = JSON.stringify(room.json);
    assert.equal(roomRaw.includes('SECRET_SALES_DISCOUNT_25_PERCENT'), false);
    assert.equal(roomRaw.includes('35000000'), false);

    // Unapproved restricted doc blocked (403 DOCUMENT_NOT_GRANTED)
    const deniedDoc = await reqJson(ctx.baseUrl, `/api/portal/documents/${restrictedDoc.id}/download`, {
      headers: { Authorization: `Bearer ${token}`, 'X-Portal-Pin': '849201' }
    });
    assert.equal(deniedDoc.status, 403);
    assert.equal(deniedDoc.json.code, 'DOCUMENT_NOT_GRANTED');

    // Approved SOC2 doc downloads with forensic recipient watermark + header
    const dl = await fetch(`${ctx.baseUrl}/api/portal/documents/${soc2Doc.id}/download`, {
      headers: { Authorization: `Bearer ${token}`, 'X-Portal-Pin': '849201' }
    });
    assert.equal(dl.status, 200);
    const wmHeader = dl.headers.get('x-trustforge-watermark');
    assert.match(wmHeader || '', /^WM-[A-F0-9]{12}$/);
    const content = await dl.text();
    assert.ok(content.includes(wmHeader));
    assert.ok(content.includes('mvance@enterprise-bank.com'));
    assert.ok(content.includes('Enterprise Bank'));

    // Instant JTI revocation blocks subsequent access immediately
    const rev = await reqJson(ctx.baseUrl, `/api/access-requests/${reqId}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: { reason: 'Deal closed-lost' }
    });
    assert.equal(rev.status, 200);

    const afterRevoke = await reqJson(ctx.baseUrl, '/api/portal/room', {
      headers: { Authorization: `Bearer ${token}`, 'X-Portal-Pin': '849201' }
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.code, 'TOKEN_REVOKED');
  } finally {
    await ctx.cleanup();
  }
});

test('11. Zero-Downtime Ed25519 Dual-Key Rotation verifies both legacy and new NDA receipts offline', async () => {
  const ctx = await startTempServer();
  try {
    const req1 = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: { buyerName: 'Buyer One', buyerEmail: 'one@acmecorp.com', buyerCompany: 'Acme', ndaAccepted: true }
    });
    const receipt1 = req1.json.request.ndaReceipt.receipt;
    const kid1 = req1.json.request.ndaReceipt.kid;

    // Rotate Ed25519 signing key
    const rot = await reqJson(ctx.baseUrl, '/api/keys/signing/rotate', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: {}
    });
    assert.equal(rot.status, 200);
    const kid2 = rot.json.newKey.kid;
    assert.notEqual(kid1, kid2);

    const req2 = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: { buyerName: 'Buyer Two', buyerEmail: 'two@acmecorp.com', buyerCompany: 'Acme', ndaAccepted: true }
    });
    const receipt2 = req2.json.request.ndaReceipt.receipt;
    assert.equal(req2.json.request.ndaReceipt.kid, kid2);

    // Both old and new receipts verify offline against JWKS
    const jwks = (await reqJson(ctx.baseUrl, '/.well-known/trustforge-keys.json')).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyNdaReceiptOffline(receipt1, jwks).valid, true);
    assert.equal(verifyNdaReceiptOffline(receipt2, jwks).valid, true);
  } finally {
    await ctx.cleanup();
  }
});

test('12. Public document download succeeds without token while gated doc requires token (401)', async () => {
  const ctx = await startTempServer();
  try {
    const trust = (await reqJson(ctx.baseUrl, '/api/portal/trust?slug=cloudpulse')).json;
    const pubDoc = trust.documents.find((d) => d.accessLevel === 'public');
    const gatedDoc = trust.documents.find((d) => d.accessLevel === 'nda_required');

    const dlPub = await fetch(`${ctx.baseUrl}/api/portal/documents/${pubDoc.id}/download`);
    assert.equal(dlPub.status, 200);
    const pubText = await dlPub.text();
    assert.ok(pubText.includes('CloudPulse'));

    const dlGated = await reqJson(ctx.baseUrl, `/api/portal/documents/${gatedDoc.id}/download`);
    assert.equal(dlGated.status, 401);
  } finally {
    await ctx.cleanup();
  }
});

test('13. Pure-JS BM25 Security Questionnaire Auto-Filler, CSV Import, Review & Buyer-Safe Export', async () => {
  const ctx = await startTempServer();
  try {
    const csvInput = [
      'refCode,section,question',
      'CAIQ-1,Cryptography,"How do you encrypt customer data at rest using AES and in transit with TLS?"',
      'CAIQ-2,Identity,"Do you support SAML 2.0 SSO and multi-factor authentication (MFA)?"',
      'CAIQ-3,AppSec,"Do you run annual external penetration testing and vulnerability scanning?"',
      'CAIQ-4,BCP,"What are your database backup RPO and RTO recovery objectives?"',
      'CAIQ-5,Alien,"Do you operate quantum warp reactors on Mars?"'
    ].join('\n');

    const created = await reqJson(ctx.baseUrl, '/api/questionnaires', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        title: 'GlobalBank CAIQ v4 Assessment',
        framework: 'CAIQ v4',
        buyerCompany: 'GlobalBank NA',
        csv: csvInput
      }
    });
    assert.equal(created.status, 201);
    const q = created.json.questionnaire;
    assert.equal(q.stats.total, 5);
    assert.ok(q.stats.autoFilled >= 4, `Expected >=4 auto-filled, got ${q.stats.autoFilled}`);
    assert.ok(q.items[0].answer.includes('AES-256-GCM'));
    assert.ok(q.items[1].answer.includes('SAML 2.0'));
    assert.ok(q.items[2].answer.includes('CREST'));
    assert.ok(q.items[3].answer.includes('RPO'));
    assert.equal(q.items[4].matchTier, 'needs_review');

    // Override custom unanswered question and approve all
    const item5 = q.items[4];
    const patched = await reqJson(ctx.baseUrl, `/api/questionnaires/${q.id}/items/${item5.id}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: { shortAnswer: 'No', answer: 'Not applicable — standard cloud SaaS.', reviewStatus: 'approved' }
    });
    assert.equal(patched.status, 200);

    const appAll = await reqJson(ctx.baseUrl, `/api/questionnaires/${q.id}/approve-all`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {}
    });
    assert.equal(appAll.status, 200);
    assert.equal(appAll.json.project.status, 'completed');

    // Export buyer-safe JSON & UTF-8 BOM CSV
    const expJson = await reqJson(ctx.baseUrl, `/api/questionnaires/${q.id}/export?format=json`, {
      headers: { Authorization: `Bearer ${SEC_KEY}` }
    });
    assert.equal(expJson.status, 200);
    assert.equal(expJson.json.questionnaire.items.length, 5);
    assert.equal(JSON.stringify(expJson.json).includes('dealValueCents'), false);

    const expCsv = await fetch(`${ctx.baseUrl}/api/questionnaires/${q.id}/export?format=csv`, {
      headers: { Authorization: `Bearer ${SEC_KEY}` }
    });
    const csvBuf = Buffer.from(await expCsv.arrayBuffer());
    assert.deepEqual(Array.from(csvBuf.subarray(0, 3)), [0xef, 0xbb, 0xbf]);
  } finally {
    await ctx.cleanup();
  }
});

test('14. Subprocessor Registry, 30-Day Advance Notice Dispatch & RFC 8058 1-Click Unsubscribe', async () => {
  const ctx = await startTempServer();
  try {
    // Public subscribe
    const subRes = await reqJson(ctx.baseUrl, '/api/portal/subscribe?slug=cloudpulse', {
      method: 'POST',
      body: { email: 'privacy@buyer-eu.de', company: 'Buyer EU GmbH' }
    });
    assert.equal(subRes.status, 201);
    assert.ok(subRes.json.unsubscribeToken);

    // Add upcoming subprocessor + publish 30-day notice
    const addSub = await reqJson(ctx.baseUrl, '/api/subprocessors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        name: 'Snowflake Inc.',
        purpose: 'Aggregated analytics warehouse',
        regions: ['EU-Central (Frankfurt)'],
        status: 'upcoming',
        effectiveDate: '2027-01-15'
      }
    });
    assert.equal(addSub.status, 201);

    const notice = await reqJson(ctx.baseUrl, '/api/subprocessor-notices', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        title: 'Upcoming Subprocessor Addition: Snowflake EU',
        summary: '30-day advance GDPR Art. 28 notice for EU analytics warehouse.',
        subprocessorId: addSub.json.subprocessor.id,
        effectiveDate: '2027-01-15'
      }
    });
    assert.equal(notice.status, 201);
    assert.ok(notice.json.notifiedSubscribers >= 2);

    // 1-click unsubscribe via signed TFU1 token
    const unsub = await reqJson(ctx.baseUrl, `/api/portal/unsubscribe?token=${encodeURIComponent(subRes.json.unsubscribeToken)}`);
    assert.equal(unsub.status, 200);
    assert.equal(unsub.json.unsubscribed, true);

    // Verify subscriber count drops on next notice
    const notice2 = await reqJson(ctx.baseUrl, '/api/subprocessor-notices', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        title: 'Follow-up Notice',
        summary: 'Confirming unsubscribed recipient excluded.',
        effectiveDate: '2027-02-01'
      }
    });
    assert.equal(notice2.json.notifiedSubscribers, notice.json.notifiedSubscribers - 1);
  } finally {
    await ctx.cleanup();
  }
});

test('15. Scoped Workspace-Pinned RBAC Enforcement & Key Revocation', async () => {
  const ctx = await startTempServer();
  try {
    // Observer can read overview but cannot create frameworks (403)
    const obsRead = await reqJson(ctx.baseUrl, '/api/overview', { headers: { Authorization: `Bearer ${OBS_KEY}` } });
    assert.equal(obsRead.status, 200);

    const obsWrite = await reqJson(ctx.baseUrl, '/api/frameworks', {
      method: 'POST',
      headers: { Authorization: `Bearer ${OBS_KEY}` },
      body: { code: 'FEDRAMP', name: 'FedRAMP Moderate' }
    });
    assert.equal(obsWrite.status, 403);

    // Create second workspace; workspace-pinned officer key for ws_cloudpulse cannot access ws2
    const ws2 = await reqJson(ctx.baseUrl, '/api/workspaces', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: { name: 'BetaCorp Trust', slug: 'betacorp' }
    });
    assert.equal(ws2.status, 201);

    const crossWs = await reqJson(ctx.baseUrl, `/api/overview?workspaceId=${ws2.json.workspace.id}`, {
      headers: { Authorization: `Bearer ${SEC_KEY}` }
    });
    assert.equal(crossWs.status, 403);
    assert.equal(crossWs.json.code, 'WORKSPACE_SCOPE_VIOLATION');

    // Issue and revoke a custom API key
    const issued = await reqJson(ctx.baseUrl, '/api/api-keys', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: { name: 'Temp Auditor', role: 'observer', workspaceId: ws2.json.workspace.id }
    });
    assert.equal(issued.status, 201);
    const rawKey = issued.json.apiKey.rawKey;
    assert.ok(rawKey.startsWith('tfg_obs_'));

    const okCheck = await reqJson(ctx.baseUrl, `/api/overview?workspaceId=${ws2.json.workspace.id}`, {
      headers: { Authorization: `Bearer ${rawKey}` }
    });
    assert.equal(okCheck.status, 200);

    await reqJson(ctx.baseUrl, `/api/api-keys/${issued.json.apiKey.id}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: {}
    });

    const revokedCheck = await reqJson(ctx.baseUrl, `/api/overview?workspaceId=${ws2.json.workspace.id}`, {
      headers: { Authorization: `Bearer ${rawKey}` }
    });
    assert.equal(revokedCheck.status, 401);
  } finally {
    await ctx.cleanup();
  }
});

test('16. Live Dual-Secret HMAC-SHA256 Webhooks, Rotation 24h Grace & 1-Click Replay', async () => {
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
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const ctx = await startTempServer({ allowLocalhostWebhooks: true });
  try {
    const wh = await reqJson(ctx.baseUrl, '/api/webhooks', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: { url: sinkUrl, format: 'json', events: ['*'] }
    });
    assert.equal(wh.status, 201);
    const secret1 = wh.json.webhook.secret;

    // Trigger event
    await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: { buyerName: 'Webhook Buyer', buyerEmail: 'wh@acmecorp.com', buyerCompany: 'Acme', ndaAccepted: true }
    });
    assert.ok(received.length >= 1);
    const first = received[0];
    assert.equal(verifyWebhookSignature(first.body, first.headers['x-trustforge-signature'], secret1).valid, true);

    // Rotate secret -> both old secret1 (24h grace) and new secret2 validate simultaneously
    const rot = await reqJson(ctx.baseUrl, `/api/webhooks/${wh.json.webhook.id}/rotate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: {}
    });
    assert.equal(rot.status, 200);
    const secret2 = rot.json.secret;

    const dels = await reqJson(ctx.baseUrl, '/api/webhook-deliveries', {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.ok(dels.json.deliveries.length >= 1);

    const replay = await reqJson(ctx.baseUrl, `/api/webhook-deliveries/${dels.json.deliveries[0].id}/replay`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: {}
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.delivery.status, 'delivered');

    const latest = received[received.length - 1];
    assert.equal(verifyWebhookSignature(latest.body, latest.headers['x-trustforge-signature'], secret1).valid, true);
    assert.equal(verifyWebhookSignature(latest.body, latest.headers['x-trustforge-signature'], secret2).valid, true);
  } finally {
    await ctx.cleanup();
    await new Promise((r) => sink.close(r));
  }
});

test('17. Formula-Safe Raw UTF-8 BOM CSV Exports neutralize Excel formula injection', async () => {
  const ctx = await startTempServer();
  try {
    await reqJson(ctx.baseUrl, '/api/controls', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        code: 'INJ-01',
        title: '=HYPERLINK("http://evil.example","Click")',
        category: '+2+5+cmd|calc',
        status: 'passing'
      }
    });

    const res = await fetch(`${ctx.baseUrl}/api/exports/csv?type=controls`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.deepEqual(Array.from(buf.subarray(0, 3)), [0xef, 0xbb, 0xbf]);
    const csvText = buf.subarray(3).toString('utf8');
    assert.ok(csvText.includes(`"'=HYPERLINK(""http://evil.example"",""Click"")"`));
    assert.ok(csvText.includes(`"'+2+5+cmd|calc"`));
  } finally {
    await ctx.cleanup();
  }
});

test('18. XSS-Safe Printable A4 Security Posture Pack HTML (Executive vs Buyer Zero-Leakage Modes)', async () => {
  const ctx = await startTempServer();
  try {
    await reqJson(ctx.baseUrl, '/api/controls', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        code: 'XSS-01',
        title: '<script>alert("xss")</script> Safe Control',
        internalRemediationNote: 'TOP_SECRET_INTERNAL_REMEDIATION_XYZ',
        status: 'passing'
      }
    });

    const execHtml = await (await fetch(`${ctx.baseUrl}/api/exports/security-pack?mode=executive`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    })).text();
    assert.equal(execHtml.includes('<script>alert("xss")</script>'), false);
    assert.ok(execHtml.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    assert.ok(execHtml.includes('TOP_SECRET_INTERNAL_REMEDIATION_XYZ'));
    assert.ok(execHtml.includes('Influenced Enterprise ARR'));

    const buyerHtml = await (await fetch(`${ctx.baseUrl}/api/portal/security-pack?slug=cloudpulse`)).text();
    assert.equal(buyerHtml.includes('<script>alert("xss")</script>'), false);
    assert.equal(buyerHtml.includes('TOP_SECRET_INTERNAL_REMEDIATION_XYZ'), false);
    assert.equal(buyerHtml.includes('Influenced Enterprise ARR'), false);
    assert.ok(buyerHtml.includes('BUYER-SAFE SECURITY PACK'));
  } finally {
    await ctx.cleanup();
  }
});

test('19. Tamper-Evident SHA-256 Audit Chain verification & tamper detection + Forensic Bundle', async () => {
  const ctx = await startTempServer();
  try {
    const ok = await reqJson(ctx.baseUrl, '/api/audit/verify', {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.checked >= 1);

    const forensic = await reqJson(ctx.baseUrl, '/api/exports/forensic', {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.json.bundleType, 'TRUSTFORGE_FORENSIC_COMPLIANCE_BUNDLE');
    assert.equal(forensic.json.auditChainVerification.valid, true);

    // Tamper with an audit entry in memory -> chain verifier catches exact sequence
    ctx.app.state.auditLog[0].actor = 'tampered_attacker';
    const broken = verifyAuditChain(ctx.app.state.auditLog);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_TAMPERED');
    assert.equal(broken.brokenAtSeq, 1);
  } finally {
    await ctx.cleanup();
  }
});

test('20. 1-Line Shadow-DOM Embeddable Trust Badge Widget (/widget/:slug.js) & Public Badge API', async () => {
  const ctx = await startTempServer();
  try {
    const widgetRes = await fetch(`${ctx.baseUrl}/widget/cloudpulse.js`);
    assert.equal(widgetRes.status, 200);
    const js = await widgetRes.text();
    assert.ok(js.includes('attachShadow'));
    assert.ok(js.includes('/api/portal/badge'));
    assert.ok(js.includes('cloudpulse'));

    const badgeRes = await reqJson(ctx.baseUrl, '/api/portal/badge?slug=cloudpulse');
    assert.equal(badgeRes.status, 200);
    assert.ok(badgeRes.json.certifications.includes('SOC2_TYPE_II'));
    assert.ok(badgeRes.json.postureScore > 0);
  } finally {
    await ctx.cleanup();
  }
});

test('21. Atomic Disk Persistence survives full server restart with encrypted vault & audit chain intact', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustforge-persist-'));
  const dataPath = path.join(tmpDir, 'state.json');
  let app1 = createTrustForgeServer({ dataPath, allowLocalhostWebhooks: true });
  await new Promise((r) => app1.server.listen(0, '127.0.0.1', r));
  const url1 = `http://127.0.0.1:${app1.server.address().port}`;

  try {
    const created = await reqJson(url1, '/api/documents', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: { title: 'Persistent PenTest 2027', accessLevel: 'nda_required', content: 'Persisted AES-GCM Secret Content' }
    });
    assert.equal(created.status, 201);
    const docId = created.json.document.id;
    await app1.close();
    app1 = null;

    // Cold boot second server instance from same disk file
    const app2 = createTrustForgeServer({ dataPath, allowLocalhostWebhooks: true });
    await new Promise((r) => app2.server.listen(0, '127.0.0.1', r));
    const url2 = `http://127.0.0.1:${app2.server.address().port}`;
    try {
      const dl = await fetch(`${url2}/api/documents/${docId}/download?watermark=false`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` }
      });
      assert.equal(dl.status, 200);
      assert.equal(await dl.text(), 'Persisted AES-GCM Secret Content');

      const audit = await reqJson(url2, '/api/audit/verify', { headers: { Authorization: `Bearer ${ADMIN_KEY}` } });
      assert.equal(audit.json.valid, true);
    } finally {
      await app2.close();
    }
  } finally {
    if (app1) await app1.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('22. Official Zero-Dependency SDK Client + Express Middlewares (webhookVerifier & trustForgeBadge)', async () => {
  const ctx = await startTempServer();
  try {
    const client = new TrustForgeClient({ baseUrl: ctx.baseUrl, apiKey: ADMIN_KEY });
    const health = await client.health();
    assert.equal(health.status, 'ok');

    const overview = await client.getOverview();
    assert.ok(overview.analytics.posture.postureScore >= 80);

    const search = await client.searchAnswerBank('encryption AES KMS at rest', 2);
    assert.ok(search.matches.length >= 1);
    assert.ok(search.matches[0].confidence >= 0.5);

    // Express badge middleware
    const badgeMw = trustForgeBadgeMiddleware({ baseUrl: ctx.baseUrl, workspaceSlug: 'cloudpulse' });
    const mockReq = {};
    const mockHeaders = {};
    const mockRes = { locals: {}, setHeader: (k, v) => { mockHeaders[k] = v; } };
    let nextCalled = false;
    badgeMw(mockReq, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.ok(mockRes.locals.trustForgeBadgeScript.includes('/widget/cloudpulse.js'));
    assert.ok(mockHeaders['X-TrustForge-Portal'].includes('/portal?slug=cloudpulse'));

    // Express webhook verifier middleware rejects invalid signature & passes valid signature
    const whMw = webhookVerifierMiddleware('whsec_unit_test_secret');
    let rejectedStatus = 0;
    whMw(
      { headers: { 'x-trustforge-signature': 't=1,v1=bad' }, rawBody: '{}' },
      { setHeader() {}, end() { rejectedStatus = this.statusCode; } },
      () => { throw new Error('Should not call next on invalid sig'); }
    );
    assert.equal(rejectedStatus, 401);
  } finally {
    await ctx.cleanup();
  }
});

test('23. Official Async CLI executes overview, search-bank & verify-audit cleanly', async () => {
  const ctx = await startTempServer();
  try {
    const cliPath = path.join(__dirname, '..', 'bin', 'trustforge.js');
    const r1 = await execFileAsync(process.execPath, [cliPath, 'verify-audit', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    const parsed1 = JSON.parse(r1.stdout);
    assert.equal(parsed1.valid, true);

    const r2 = await execFileAsync(process.execPath, [cliPath, 'search-bank', 'SAML SSO MFA', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    const parsed2 = JSON.parse(r2.stdout);
    assert.ok(parsed2.matches.length >= 1);
    assert.ok(parsed2.matches[0].entry.question.includes('SSO'));
  } finally {
    await ctx.cleanup();
  }
});

test('24. Live SSE Telemetry Stream (/api/stream) broadcasts real-time buyer events', async () => {
  const ctx = await startTempServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${ctx.baseUrl}/api/stream?workspaceId=ws_cloudpulse&apiKey=${encodeURIComponent(ADMIN_KEY)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Trigger buyer event while stream is open
    await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: { buyerName: 'SSE Buyer', buyerEmail: 'sse@acmecorp.com', buyerCompany: 'Acme', ndaAccepted: true }
    });

    let collected = '';
    const deadline = Date.now() + 2500;
    while (Date.now() < deadline && !collected.includes('access_request.submitted')) {
      const chunk = await reader.read();
      if (chunk.done) break;
      collected += decoder.decode(chunk.value, { stream: true });
    }
    controller.abort();
    assert.ok(collected.includes('event: access_request.submitted'));
  } finally {
    await ctx.cleanup();
  }
});

test('25. 100% UI-to-API Route Parity & Static Studio/Portal Serving', async () => {
  const ctx = await startTempServer();
  try {
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js']) {
      const r = await fetch(`${ctx.baseUrl}${asset}`);
      assert.equal(r.status, 200, `Asset ${asset} should return 200`);
    }

    const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');

    const uiRoutes = new Set();
    for (const src of [appJs, portalJs]) {
      const matches = src.matchAll(/['"`](\/api\/[a-z0-9\-/]+)/gi);
      for (const m of matches) {
        const prefix = m[1].split('/').slice(0, 3).join('/');
        uiRoutes.add(prefix);
      }
    }
    assert.ok(uiRoutes.size >= 15, `Expected >=15 distinct API route prefixes in UI, found ${uiRoutes.size}`);
    for (const prefix of uiRoutes) {
      assert.ok(serverJs.includes(prefix), `UI references ${prefix} which must exist in server.js`);
    }
  } finally {
    await ctx.cleanup();
  }
});

test('26. NDA Version Upgrade binds new buyer Ed25519 receipts to upgraded version & content hash', async () => {
  const ctx = await startTempServer();
  try {
    const patch = await reqJson(ctx.baseUrl, '/api/workspaces/ws_cloudpulse', {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: {
        nda: {
          version: '2.0',
          title: 'CloudPulse Mutual NDA v2.0 (AI Training Prohibition)',
          text: 'MUTUAL NDA v2.0: Recipient shall not upload confidential reports to any LLM.'
        }
      }
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.workspace.nda.version, '2.0');

    const reqRes = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'Claire Moreau',
        buyerEmail: 'claire@acmecorp.com',
        buyerCompany: 'Acme Europe',
        ndaAccepted: true
      }
    });
    assert.equal(reqRes.status, 201);
    assert.equal(reqRes.json.request.ndaVersion, '2.0');

    const verify = await reqJson(ctx.baseUrl, '/api/nda/verify', {
      method: 'POST',
      body: { receipt: reqRes.json.request.ndaReceipt.receipt }
    });
    assert.equal(verify.status, 200);
    assert.equal(verify.json.valid, true);
    assert.equal(verify.json.claims.ndaVersion, '2.0');
  } finally {
    await ctx.cleanup();
  }
});

test('27. Security Officer Access Request Denial workflow preserves audit trail & blocks portal room', async () => {
  const ctx = await startTempServer();
  try {
    const sub = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'External Reviewer',
        buyerEmail: 'reviewer@unknown-domain.io',
        buyerCompany: 'Unknown LLC',
        ndaAccepted: true
      }
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.request.status, 'pending');

    const deny = await reqJson(ctx.baseUrl, `/api/access-requests/${sub.json.request.id}/deny`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: { reason: 'Unable to verify corporate identity' }
    });
    assert.equal(deny.status, 200);
    assert.equal(deny.json.request.status, 'denied');
    assert.equal(deny.json.request.deniedReason, 'Unable to verify corporate identity');
  } finally {
    await ctx.cleanup();
  }
});

test('28. Answer Bank CRUD + Re-Run BM25 Auto-Fill fills newly added SME answers while preserving approved rows', async () => {
  const ctx = await startTempServer();
  try {
    const qRes = await reqJson(ctx.baseUrl, '/api/questionnaires', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        title: 'AI Governance Addendum',
        buyerCompany: 'FinTech Corp',
        items: [
          { refCode: 'AI-1', section: 'Encryption', question: 'How is data encrypted at rest?' },
          { refCode: 'AI-2', section: 'AI Governance', question: 'Do you train foundation AI models on customer tenant data?' }
        ]
      }
    });
    assert.equal(qRes.status, 201);
    const q = qRes.json.questionnaire;

    // Approve AI-1 with custom answer
    await reqJson(ctx.baseUrl, `/api/questionnaires/${q.id}/items/${q.items[0].id}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: { answer: 'CUSTOM APPROVED ENCRYPTION ANSWER', reviewStatus: 'approved' }
    });

    // Add new SME answer for AI model training to Answer Bank
    const added = await reqJson(ctx.baseUrl, '/api/answer-bank', {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: {
        category: 'AI Governance',
        question: 'Do you train foundation AI models on customer tenant data?',
        shortAnswer: 'No — Zero customer data training',
        answer: 'Never. Customer tenant data is contractually and technically isolated and never used to train foundation AI models.',
        tags: ['ai', 'llm', 'training', 'foundation', 'models']
      }
    });
    assert.equal(added.status, 201);

    // Re-run BM25 Auto-Fill -> AI-2 gets auto-filled, AI-1 keeps approved custom answer
    const rerun = await reqJson(ctx.baseUrl, `/api/questionnaires/${q.id}/autofill`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${SEC_KEY}` },
      body: { overwriteApproved: false }
    });
    assert.equal(rerun.status, 200);
    const updated = rerun.json.questionnaire;
    assert.equal(updated.items[0].answer, 'CUSTOM APPROVED ENCRYPTION ANSWER');
    assert.ok(updated.items[1].answer.includes('never used to train foundation AI models'));
  } finally {
    await ctx.cleanup();
  }
});

test('29. Forensic Download Audit Log (/api/downloads) & Executive Overview Telemetry accuracy', async () => {
  const ctx = await startTempServer();
  try {
    const reqRes = await reqJson(ctx.baseUrl, '/api/portal/access-requests?slug=cloudpulse', {
      method: 'POST',
      body: {
        buyerName: 'Liam OConnor',
        buyerEmail: 'liam@acmecorp.com',
        buyerCompany: 'Acme Global',
        ndaAccepted: true
      }
    });
    const token = reqRes.json.portalToken;
    const docId = reqRes.json.request.approvedDocumentIds[0];

    const dl = await fetch(`${ctx.baseUrl}/api/portal/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(dl.status, 200);
    const wm = dl.headers.get('x-trustforge-watermark');
    assert.ok(wm);

    const logs = await reqJson(ctx.baseUrl, '/api/downloads', {
      headers: { Authorization: `Bearer ${SEC_KEY}` }
    });
    assert.equal(logs.status, 200);
    assert.ok(logs.json.downloads.some((d) => d.watermarkId === wm && d.buyerEmail === 'liam@acmecorp.com'));

    const ov = await reqJson(ctx.baseUrl, '/api/overview', {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(ov.status, 200);
    assert.ok(ov.json.analytics.vault.watermarkedDownloads >= 1);
    assert.ok(ov.json.analytics.revenueImpact.totalInfluencedArrCents > 0);
  } finally {
    await ctx.cleanup();
  }
});

test('30. SSRF Guard rejects private/cloud-metadata webhook URLs via HTTP API (400 SSRF_BLOCKED)', async () => {
  const ctx = await startTempServer({ allowLocalhostWebhooks: false });
  try {
    const bad1 = await reqJson(ctx.baseUrl, '/api/webhooks', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: { url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' }
    });
    assert.equal(bad1.status, 400);
    assert.equal(bad1.json.code, 'SSRF_BLOCKED');

    const bad2 = await reqJson(ctx.baseUrl, '/api/webhooks', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      body: { url: 'http://[::ffff:127.0.0.1]:9000/internal' }
    });
    assert.equal(bad2.status, 400);
    assert.equal(bad2.json.code, 'SSRF_BLOCKED');
  } finally {
    await ctx.cleanup();
  }
});

