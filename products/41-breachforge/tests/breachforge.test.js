'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createBreachForgeServer } = require('../src/server');
const {
  addBusinessDaysUtc,
  computeStatutoryClock,
  scoreBreachRisk
} = require('../src/jurisdiction-engine');
const {
  encryptVaultBlob,
  decryptVaultBlob,
  generateVaultKey,
  verifyEd25519Certificate,
  assertSafeWebhookUrl,
  verifyAuditChain
} = require('../src/security');
const {
  BreachForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireBreachReadinessGate,
  breachForgeWebhookMiddleware
} = require('../sdk');

const PRODUCT_ROOT = path.join(__dirname, '..');

function listenServer(srv) {
  return new Promise((resolve) => {
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(srv) {
  return new Promise((resolve) => srv.close(() => resolve()));
}

async function rawHttp(baseUrl, method, pathname, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (opts.apiKey) headers['X-API-Key'] = opts.apiKey;
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const ct = res.headers.get('content-type') || '';
  const text = buf.toString('utf8');
  const json = ct.includes('application/json') && text ? JSON.parse(text) : null;
  return { status: res.status, headers: res.headers, buf, text, json };
}

describe('BreachForge v1.0.0 — Full Commercial Verification Suite (30 Tests)', () => {
  let tmpDir;
  let dataFile;
  let instance;
  let baseUrl;
  let demo;
  let adminClient;
  let dpoClient;
  let counselClient;
  let irClient;
  let auditorClient;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'breachforge-test-'));
    dataFile = path.join(tmpDir, 'state.json');
    instance = createBreachForgeServer({
      dataFile,
      demoMode: true,
      allowLoopbackWebhooks: true
    });
    baseUrl = await listenServer(instance.server);
    const credRes = await rawHttp(baseUrl, 'GET', '/api/demo/credentials');
    assert.equal(credRes.status, 200);
    demo = credRes.json;

    adminClient = new BreachForgeClient({ baseUrl, apiKey: demo.keys.admin });
    dpoClient = new BreachForgeClient({ baseUrl, apiKey: demo.keys.dpo });
    counselClient = new BreachForgeClient({ baseUrl, apiKey: demo.keys.counsel });
    irClient = new BreachForgeClient({ baseUrl, apiKey: demo.keys.ir_lead });
    auditorClient = new BreachForgeClient({ baseUrl, apiKey: demo.keys.auditor });
  });

  after(async () => {
    if (instance && instance.server) {
      await closeServer(instance.server);
    }
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('01. Health, Public Posture, JWKS & Strict Security Headers', async () => {
    const health = await rawHttp(baseUrl, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'BreachForge');
    assert.equal(health.json.auditChainValid, true);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.match(health.headers.get('content-security-policy') || '', /script-src 'self'/);

    const pub = await rawHttp(baseUrl, 'GET', '/api/public/posture');
    assert.equal(pub.status, 200);
    assert.equal(typeof pub.json.readinessScore, 'number');
    assert.equal(pub.json.apiKeys, undefined);

    const jwks = await adminClient.getJwks();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');
  });

  it('02. SEC Form 8-K 4-Business-Day Clock skips weekends & US Federal Holidays', () => {
    // Thursday 2026-11-25 (day before US Thanksgiving 2026-11-26)
    // Fri Nov 27 is business day 1, Mon Nov 30 is 2, Tue Dec 1 is 3, Wed Dec 2 is 4
    const start = '2026-11-25T15:00:00.000Z';
    const due = addBusinessDaysUtc(start, 4);
    assert.equal(due, '2026-12-02T15:00:00.000Z');

    const secClock = computeStatutoryClock('SEC_8K', { materialityDeterminedAt: start });
    assert.equal(secClock.primaryDueAt, '2026-12-02T15:00:00.000Z');

    // With 30-day DOJ National Security Delay
    const delayed = computeStatutoryClock('SEC_8K', { materialityDeterminedAt: start }, { dojDelayDays: 30 });
    assert.equal(delayed.dojDelayDays, 30);
    assert.equal(Date.parse(delayed.primaryDueAt) - Date.parse(secClock.primaryDueAt), 30 * 86400 * 1000);
  });

  it('03. Multi-Stage NIS2 (24h/72h/30d), GDPR (72h), VN PDPD (72h) & HIPAA (60d) Clock Math', () => {
    const t0 = '2026-06-01T10:00:00.000Z';
    const nis2 = computeStatutoryClock('NIS2_EU', { awareAt: t0 });
    assert.equal(nis2.earlyWarningDueAt, '2026-06-02T10:00:00.000Z');
    assert.equal(nis2.primaryDueAt, '2026-06-04T10:00:00.000Z');
    assert.equal(nis2.finalReportDueAt, '2026-07-04T10:00:00.000Z');

    const gdpr = computeStatutoryClock('GDPR_EU', { awareAt: t0 });
    assert.equal(gdpr.primaryDueAt, '2026-06-04T10:00:00.000Z');

    const vn = computeStatutoryClock('VN_PDPD', { awareAt: t0 });
    assert.equal(vn.primaryDueAt, '2026-06-04T10:00:00.000Z');
    assert.equal(vn.formTemplate, 'VN_PDPD_FORM_03_VPCP');

    const hipaa = computeStatutoryClock('HIPAA_US', { awareAt: t0 });
    assert.equal(Date.parse(hipaa.primaryDueAt) - Date.parse(t0), 60 * 86400 * 1000);
  });

  it('04. Deterministic ENISA Harm Risk Scorer & AES-256 Encryption Safe Harbor', () => {
    const highRisk = scoreBreachRisk({
      dataCategories: ['health_phi', 'credentials'],
      affectedSubjects: 25000,
      jurisdictions: ['GDPR_EU', 'HIPAA_US', 'VN_PDPD'],
      attackVector: 'ransomware',
      exfiltrationConfirmed: true,
      contained: false
    });
    assert.equal(highRisk.riskTier, 'CRITICAL');
    assert.equal(highRisk.requiresRegulatorNotice, true);
    assert.equal(highRisk.requiresSubjectNotice, true);
    assert.equal(highRisk.encryptionSafeHarborApplied, false);

    const safeHarbor = scoreBreachRisk({
      dataCategories: ['standard_pii'],
      affectedSubjects: 100,
      jurisdictions: ['GDPR_EU', 'UK_GDPR'],
      attackVector: 'misconfiguration',
      dataEncryptedAtRest: true,
      encryptionKeysUncompromised: true,
      contained: true
    });
    assert.equal(safeHarbor.encryptionSafeHarborApplied, true);
    assert.equal(safeHarbor.safeHarborReduction, 45);
    assert.equal(safeHarbor.riskTier, 'LOW');
    assert.equal(safeHarbor.reportabilityRecommendation, 'NON_REPORTABLE_LOG_ONLY');
  });

  it('05. Seeded Workspace Overview & 8-Regime Statutory Catalog', async () => {
    const ov = await adminClient.getOverview();
    assert.equal(ov.workspace.name, 'Acme Cloud Systems Inc.');
    assert.ok(ov.incidents.length >= 3);
    assert.equal(ov.posture.auditChainValid, true);

    const jur = await adminClient.listJurisdictions();
    assert.equal(jur.jurisdictions.length, 8);
    assert.ok(jur.jurisdictions.some((j) => j.code === 'VN_PDPD'));
    assert.ok(jur.jurisdictions.some((j) => j.code === 'SEC_8K'));
  });

  it('06. RBAC Enforcement across 6 Roles (Auditor/Observer Read-Only, IR Lead Cannot File)', async () => {
    const unauth = await rawHttp(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);

    const audCreate = await rawHttp(baseUrl, 'POST', '/api/incidents', {
      apiKey: demo.keys.auditor,
      body: { title: 'Unauthorized Create' }
    });
    assert.equal(audCreate.status, 403);

    const irFile = await rawHttp(baseUrl, 'POST', '/api/incidents/inc_prod_oauth/filings', {
      apiKey: demo.keys.ir_lead,
      body: { jurisdiction: 'GDPR_EU', stage: 'INITIAL_72H' }
    });
    assert.equal(irFile.status, 403);

    const dpoRotate = await rawHttp(baseUrl, 'POST', '/api/keys/signing/rotate', {
      apiKey: demo.keys.dpo,
      body: {}
    });
    assert.equal(dpoRotate.status, 403);
  });

  it('07. Create Multi-Jurisdiction Incident, Reassess & Append Timeline', async () => {
    const created = await irClient.createIncident({
      title: 'API Gateway Session Cache Leakage',
      summary: 'Edge cache key collision exposed session headers for 420 EU & SG users.',
      jurisdictions: ['GDPR_EU', 'PDPA_SG'],
      dataCategories: ['standard_pii', 'oauth_tokens'],
      affectedSubjects: 420,
      attackVector: 'misconfiguration',
      exfiltrationConfirmed: false,
      contained: false
    });
    assert.equal(created.incident.jurisdictions.length, 2);
    assert.equal(created.incident.liveClocks.length, 2);

    const tl = await irClient.appendTimeline(created.incident.id, {
      category: 'CONTAINMENT',
      message: 'Purged edge CDN cache and deployed tenant-scoped cache key patch.'
    });
    assert.equal(tl.entry.category, 'CONTAINMENT');

    const reassessed = await dpoClient.reassessIncident(created.incident.id, {
      contained: true,
      dataEncryptedAtRest: true,
      encryptionKeysUncompromised: true
    });
    assert.equal(reassessed.incident.riskProfile.contained, true);
    assert.equal(reassessed.incident.assessment.encryptionSafeHarborApplied, true);
  });

  it('08. Dual-Control Segregation of Duties for Art. 33(5) Non-Reportable Closure (BFAC1)', async () => {
    const incRes = await irClient.createIncident({
      title: 'Encrypted Dev Snapshot Exposure (Safe Harbor Test)',
      jurisdictions: ['GDPR_EU'],
      dataCategories: ['standard_pii'],
      affectedSubjects: 80,
      dataEncryptedAtRest: true,
      encryptionKeysUncompromised: true,
      contained: true
    });
    const incId = incRes.incident.id;

    // Cannot close directly without BFAC1
    const directClose = await rawHttp(baseUrl, 'PATCH', `/api/incidents/${incId}/reassess`, {
      apiKey: demo.keys.dpo,
      body: { status: 'CLOSED_NON_REPORTABLE' }
    });
    assert.equal(directClose.status, 409);
    assert.equal(directClose.json.error, 'ASSESSMENT_CERTIFICATE_REQUIRED');

    // Step 1: DPO proposes
    const prop = await dpoClient.proposeNonReportable(incId, {
      justification: 'AES-256-GCM encrypted backup with isolated KMS keys uncompromised; zero risk to individuals.'
    });
    assert.equal(prop.proposal.status, 'PENDING_SECOND_APPROVAL');

    // Self-approval by DPO MUST be rejected (409 SELF_APPROVAL_FORBIDDEN)
    const selfApprove = await rawHttp(baseUrl, 'POST', `/api/incidents/${incId}/non-reportable/approve`, {
      apiKey: demo.keys.dpo,
      body: { note: 'Self approving' }
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Step 2: Independent General Counsel approves & seals BFAC1
    const approved = await counselClient.approveNonReportable(incId, {
      note: 'General Counsel independent review concurs.'
    });
    assert.equal(approved.typ, 'BFAC1');
    assert.equal(approved.incident.status, 'CLOSED_NON_REPORTABLE');

    const jwks = await adminClient.getJwks();
    const check = verifyCertificateOffline(approved.certificate, jwks, 'BFAC1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.incidentId, incId);
  });

  it('09. Regulator Filing Receipt (BFNR1) On-Time & Late Delay-Explanation Enforcement', async () => {
    // On-time VN PDPD Form 03-VPCP filing for inc_prod_oauth
    const onTimeRes = await dpoClient.fileRegulatorNotification('inc_prod_oauth', {
      jurisdiction: 'VN_PDPD',
      stage: 'INITIAL_72H',
      regulatorReferenceNo: 'MPS-A05-2026-0771'
    });
    assert.equal(onTimeRes.filing.onTime, true);
    assert.equal(onTimeRes.filing.jurisdiction, 'VN_PDPD');

    const jwks = await adminClient.getJwks();
    const check = verifyCertificateOffline(onTimeRes.filing.certificate, jwks, 'BFNR1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.regulatorReferenceNo, 'MPS-A05-2026-0771');

    // Late filing (>72h) without delayExplanation MUST fail with 400 DELAY_EXPLANATION_REQUIRED
    const overdueInc = await irClient.createIncident({
      title: 'Delayed Legacy Audit Discovery',
      detectedAt: new Date(Date.now() - 90 * 3600 * 1000).toISOString(),
      awareAt: new Date(Date.now() - 80 * 3600 * 1000).toISOString(),
      jurisdictions: ['GDPR_EU'],
      dataCategories: ['standard_pii'],
      affectedSubjects: 900,
      contained: true
    });

    const lateMissing = await rawHttp(baseUrl, 'POST', `/api/incidents/${overdueInc.incident.id}/filings`, {
      apiKey: demo.keys.dpo,
      body: { jurisdiction: 'GDPR_EU', stage: 'INITIAL_72H' }
    });
    assert.equal(lateMissing.status, 400);
    assert.equal(lateMissing.json.error, 'DELAY_EXPLANATION_REQUIRED');

    // With mandatory explanation -> succeeds and marks onTime: false
    const lateOk = await dpoClient.fileRegulatorNotification(overdueInc.incident.id, {
      jurisdiction: 'GDPR_EU',
      stage: 'FINAL_REPORT',
      delayExplanation: 'Third-party subprocessor delayed log transfer by 48 hours pending forensic imaging.'
    });
    assert.equal(lateOk.filing.onTime, false);
    assert.ok(lateOk.filing.delayExplanation.includes('subprocessor'));
  });

  it('10. Affected Data Subject Notification Batch (GDPR Art. 34) & Ed25519 BFSN1 Certificate', async () => {
    const batchRes = await dpoClient.recordSubjectNoticeBatch('inc_prod_oauth', {
      channel: 'EMAIL',
      language: 'en',
      recipientCount: 14200,
      recipientHashes: ['user-001@example.com', 'user-002@example.com'],
      messageSummary: 'Plain-language notification detailing OAuth refresh token revocation and recommended password rotation.'
    });
    assert.equal(batchRes.batch.recipientCount, 14200);
    assert.equal(batchRes.batch.recipientCohortHash.length, 64);

    const jwks = await adminClient.getJwks();
    const check = verifyCertificateOffline(batchRes.batch.certificate, jwks, 'BFSN1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.recipientCount, 14200);
  });

  it('11. Forensics Vault AES-256-GCM AAD Encryption, Tamper Defense & BFFC1 Seal', async () => {
    const secretPayload = 'EXFIL_QUERY_LOG: SELECT email, oauth_hash FROM users WHERE tenant_id = 9912;';
    const added = await irClient.addForensicEvidence('inc_prod_oauth', {
      title: 'Database Audit Exfiltration SQL Trace',
      evidenceType: 'EXFILTRATION_QUERY',
      sourceSystem: 'pg-audit-eu-01',
      content: secretPayload,
      legalHold: true
    });
    assert.equal(added.evidence.legalHold, true);
    assert.equal(added.evidence.plaintext, undefined); // Never leaks plaintext on upload summary

    const jwks = await adminClient.getJwks();
    const sealCheck = verifyCertificateOffline(added.evidence.sealCertificate, jwks, 'BFFC1');
    assert.equal(sealCheck.valid, true);
    assert.equal(sealCheck.payload.contentSha256, added.evidence.contentSha256);

    // Direct crypto AAD mismatch check
    const key = generateVaultKey('test_v1');
    const enc = encryptVaultBlob('sensitive', key, 'bf-evidence:inc1:evd1');
    assert.throws(() => decryptVaultBlob(enc, [key], 'bf-evidence:inc2:evd1'));

    // Authorized decryption via API
    const dec = await counselClient.decryptEvidence(added.evidence.id, 'Legal review for GDPR Art. 33 filing');
    assert.equal(dec.evidence.plaintext, secretPayload);
    assert.equal(dec.evidence.integrityVerified, true);
  });

  it('12. Immutable Chain-of-Custody Transfer & Legal Hold Deletion Lock (409)', async () => {
    const added = await irClient.addForensicEvidence('inc_prod_oauth', {
      title: 'EDR Memory Dump IOC Hash Table',
      evidenceType: 'IOC_MANIFEST',
      content: 'ioc_md5=deadbeef0123456789abcdef',
      legalHold: true
    });
    const evdId = added.evidence.id;

    const transferred = await irClient.transferCustody(evdId, {
      toCustodian: 'counsel:external_ediscovery_partner',
      purpose: 'Chain-of-custody handoff for outside forensic counsel'
    });
    assert.equal(transferred.evidence.currentCustodian, 'counsel:external_ediscovery_partner');
    assert.equal(transferred.evidence.custodyChainLength, 2);

    // Deletion blocked while Legal Hold is active
    const blockedDel = await rawHttp(baseUrl, 'DELETE', `/api/evidence/${evdId}`, { apiKey: demo.keys.admin });
    assert.equal(blockedDel.status, 409);
    assert.equal(blockedDel.json.error, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold -> deletion succeeds
    const released = await rawHttp(baseUrl, 'POST', `/api/evidence/${evdId}/legal-hold`, {
      apiKey: demo.keys.counsel,
      body: { legalHold: false, reason: 'Duplicate IOC artifact superseded' }
    });
    assert.equal(released.status, 200);
    assert.equal(released.json.evidence.legalHold, false);

    const deleted = await rawHttp(baseUrl, 'DELETE', `/api/evidence/${evdId}`, { apiKey: demo.keys.admin });
    assert.equal(deleted.status, 200);
    assert.equal(deleted.json.deleted, true);
  });

  it('13. Zero-Downtime AES-256 Vault KEK Re-Wrap Rotation', async () => {
    const evd = await irClient.addForensicEvidence('inc_prod_oauth', {
      title: 'Pre-Rotation Privileged Memo',
      evidenceType: 'PRIVILEGED_COUNSEL_MEMO',
      content: 'ATTORNEY-CLIENT PRIVILEGED: Assessment of cross-border transfer risk.'
    });
    const oldKid = evd.evidence.vaultKeyId;

    const rot = await rawHttp(baseUrl, 'POST', '/api/keys/vault/rotate', {
      apiKey: demo.keys.admin,
      body: {}
    });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.activeVaultKeyId, oldKid);
    assert.ok(rot.json.rewrappedEvidenceCount >= 1);

    const dec = await counselClient.decryptEvidence(evd.evidence.id, 'Verify post-rotation decryption');
    assert.equal(dec.evidence.vaultKeyId, rot.json.activeVaultKeyId);
    assert.equal(dec.evidence.integrityVerified, true);
    assert.match(dec.evidence.plaintext, /ATTORNEY-CLIENT PRIVILEGED/);
  });

  it('14. Zero-Downtime Ed25519 Dual-Key JWKS Rotation & Tamper Rejection', async () => {
    const certBefore = await dpoClient.certifyPosture();
    const rot = await rawHttp(baseUrl, 'POST', '/api/keys/signing/rotate', {
      apiKey: demo.keys.admin,
      body: {}
    });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.jwksCount >= 2);

    const certAfter = await dpoClient.certifyPosture();
    assert.notEqual(certBefore.kid, certAfter.kid);

    const jwks = await adminClient.getJwks();
    // Both old and new certificates verify offline against dual-key JWKS
    assert.equal(verifyCertificateOffline(certBefore.certificate, jwks, 'BFPR1').valid, true);
    assert.equal(verifyCertificateOffline(certAfter.certificate, jwks, 'BFPR1').valid, true);

    // Tampered certificate payload MUST fail verification
    const parts = certAfter.certificate.split('.');
    const fakePayload = Buffer.from(JSON.stringify({ readinessScore: 100, tampered: true })).toString('base64url');
    const tampered = `${parts[0]}.${fakePayload}.${parts[2]}`;
    assert.equal(verifyEd25519Certificate(tampered, jwks, 'BFPR1').valid, false);
  });

  it('15. Zero-Leakage PIN-Gated External Counsel Portal (BFCP1), Advisory Note & Instant JTI Revocation', async () => {
    const issued = await counselClient.issueCounselPortal('inc_prod_oauth', {
      recipientName: 'Dr. Helena Richter',
      recipientOrg: 'Richter Privacy Partners',
      scope: 'EXTERNAL_COUNSEL',
      pin: '908172',
      ttlHours: 48
    });
    assert.ok(issued.token);

    // Wrong PIN rejected
    const badPin = await rawHttp(baseUrl, 'POST', '/api/portal/session', {
      body: { token: issued.token, pin: '000000' }
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error, 'INVALID_PIN');

    // Valid token + PIN -> strictly zero-leakage view
    const okView = await rawHttp(baseUrl, 'POST', '/api/portal/session', {
      body: { token: issued.token, pin: '908172' }
    });
    assert.equal(okView.status, 200);
    assert.equal(okView.json.incident.id, 'inc_prod_oauth');
    const serialized = JSON.stringify(okView.json);
    assert.equal(serialized.includes('bf_adm_'), false);
    assert.equal(serialized.includes('ciphertextB64'), false);
    assert.equal(serialized.includes('inc_s3_encrypted'), false); // Zero cross-incident leakage
    assert.equal(serialized.includes('privatePem'), false);

    // Submit counsel advisory note via portal
    const noteRes = await rawHttp(baseUrl, 'POST', '/api/portal/review-note', {
      body: {
        token: issued.token,
        pin: '908172',
        note: 'Recommend filing GDPR Art. 33 initial notice with CNIL within 48 hours.'
      }
    });
    assert.equal(noteRes.status, 201);

    // Printable A4 Dossier via portal
    const portalHtml = await rawHttp(baseUrl, 'POST', '/api/portal/dossier.html', {
      body: { token: issued.token, pin: '908172' }
    });
    assert.equal(portalHtml.status, 200);
    assert.match(portalHtml.text, /Statutory Security Breach Dossier/);

    // Instant JTI revocation
    await counselClient.revokeCounselPortal(issued.portal.id);
    const afterRevoke = await rawHttp(baseUrl, 'POST', '/api/portal/session', {
      body: { token: issued.token, pin: '908172' }
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.error, 'TOKEN_REVOKED');
  });

  it('16. SSRF Guard blocks Cloud Metadata, Private IPv4 & IPv4-Mapped IPv6 URLs', () => {
    const blocked = [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://10.0.0.5/webhook',
      'http://192.168.1.10/hook',
      'http://172.16.0.9/hook',
      'http://[::ffff:169.254.169.254]/meta',
      'http://[::ffff:7f00:1]/loopback',
      'http://user:pass@example.com/hook',
      'file:///etc/passwd'
    ];
    for (const u of blocked) {
      assert.throws(() => assertSafeWebhookUrl(u, { allowLoopback: false }), /SSRF_BLOCKED/);
    }
    assert.equal(assertSafeWebhookUrl('https://hooks.acme.example/breach'), 'https://hooks.acme.example/breach');
  });

  it('17. Live Signed HMAC Webhook Delivery, Dual-Secret Rotation & Middleware Verification', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8')
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    const receiverUrl = await listenServer(receiver);

    try {
      const reg = await rawHttp(baseUrl, 'POST', '/api/webhooks', {
        apiKey: demo.keys.admin,
        body: { url: `${receiverUrl}/hook`, events: ['*'] }
      });
      assert.equal(reg.status, 201);
      const oldSecret = reg.json.secret;
      const whId = reg.json.webhook.id;

      // Rotate secret so dual-secret headers are sent
      const rot = await rawHttp(baseUrl, 'POST', `/api/webhooks/${whId}/rotate-secret`, {
        apiKey: demo.keys.admin,
        body: {}
      });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.secret;

      const ping = await rawHttp(baseUrl, 'POST', `/api/webhooks/${whId}/test`, {
        apiKey: demo.keys.admin,
        body: {}
      });
      assert.equal(ping.status, 200);
      assert.equal(ping.json.delivery.ok, true);
      assert.equal(received.length, 1);

      const hit = received[0];
      assert.equal(verifyWebhookSignature(hit.rawBody, hit.headers, newSecret).matched, 'primary');
      assert.equal(verifyWebhookSignature(hit.rawBody, hit.headers, oldSecret).matched, 'secondary');
      assert.equal(verifyWebhookSignature(hit.rawBody, hit.headers, 'wrong_secret').valid, false);

      // Verify Express middleware
      let nextCalled = false;
      const mw = breachForgeWebhookMiddleware(newSecret);
      mw({ rawBody: hit.rawBody, headers: hit.headers }, {}, () => { nextCalled = true; });
      assert.equal(nextCalled, true);
    } finally {
      await closeServer(receiver);
    }
  });

  it('18. Formula-Safe UTF-8 BOM CSV Exports (Raw Wire Bytes 0xEF 0xBB 0xBF + SDK BOM Preservation)', async () => {
    // Inject formula cell attempt
    await irClient.createIncident({
      title: '=HYPERLINK("http://evil.test","Click") CSV Formula Test',
      jurisdictions: ['GDPR_EU'],
      affectedSubjects: 10
    });

    const rawCsv = await rawHttp(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: demo.keys.admin });
    assert.equal(rawCsv.status, 200);
    assert.equal(rawCsv.buf[0], 0xef);
    assert.equal(rawCsv.buf[1], 0xbb);
    assert.equal(rawCsv.buf[2], 0xbf);
    // Formula prefix MUST be escaped with leading apostrophe
    assert.match(rawCsv.text, /"'=HYPERLINK/);

    // SDK must preserve leading \uFEFF BOM
    const sdkCsv = await adminClient.exportIncidentsCsv();
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);

    const deadlinesCsv = await adminClient.exportDeadlinesCsv();
    assert.equal(deadlinesCsv.charCodeAt(0), 0xfeff);
    assert.match(deadlinesCsv, /Jurisdiction/);

    const custodyCsv = await adminClient.exportCustodyCsv();
    assert.equal(custodyCsv.charCodeAt(0), 0xfeff);
    assert.match(custodyCsv, /ContentSHA256/);
  });

  it('19. Printable A4 Regulator Dossier HTML, Art. 33(5) Register HTML & XSS Escaping', async () => {
    const xssInc = await irClient.createIncident({
      title: 'XSS Probe <script>alert(1)</script> Incident',
      summary: '<img src=x onerror=alert(2)>',
      jurisdictions: ['GDPR_EU'],
      affectedSubjects: 5
    });

    const dossierHtml = await adminClient.exportIncidentDossierHtml(xssInc.incident.id);
    assert.match(dossierHtml, /Statutory Security Breach Dossier/);
    assert.equal(dossierHtml.includes('<script>alert(1)</script>'), false);
    assert.match(dossierHtml, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);

    const regHtml = await adminClient.exportRegisterHtml();
    assert.match(regHtml, /GDPR Art\. 33\(5\)/);
    assert.equal(regHtml.includes('<script>alert(1)</script>'), false);

    const bundle = await adminClient.exportIncidentFilingBundle(xssInc.incident.id);
    assert.equal(bundle.schema, 'breachforge.regulator-dossier.v1');
    assert.equal(bundle.auditChainIntegrity.valid, true);
  });

  it('20. Prometheus /metrics Exposition Format', async () => {
    const res = await rawHttp(baseUrl, 'GET', '/metrics');
    assert.equal(res.status, 200);
    assert.match(res.text, /breachforge_readiness_score \d+/);
    assert.match(res.text, /breachforge_incidents_total \d+/);
    assert.match(res.text, /breachforge_audit_chain_valid 1/);
  });

  it('21. Idempotent 24-Hour Cooldown Governance SLA Sweep', async () => {
    // Create an urgent incident due in 4 hours (detected 68h ago)
    await irClient.createIncident({
      title: 'Urgent 4-Hour Remaining GDPR Clock Test',
      detectedAt: new Date(Date.now() - 68 * 3600 * 1000).toISOString(),
      awareAt: new Date(Date.now() - 68 * 3600 * 1000).toISOString(),
      jurisdictions: ['GDPR_EU'],
      affectedSubjects: 250,
      contained: false
    });

    const sweep1 = await dpoClient.runGovernanceSweep(false);
    assert.ok(sweep1.emittedAlertsCount >= 1);

    // Immediate second sweep without force MUST suppress duplicate alerts via 24h cooldown
    const sweep2 = await dpoClient.runGovernanceSweep(false);
    assert.equal(sweep2.emittedAlertsCount, 0);
    assert.ok(sweep2.suppressedByCooldown >= 1);

    // Forced sweep bypasses cooldown
    const sweep3 = await dpoClient.runGovernanceSweep(true);
    assert.ok(sweep3.emittedAlertsCount >= 1);
  });

  it('22. Readiness Gate & Express Middleware HTTP 451 Blocking on Overdue Statutory Clock', async () => {
    // Create an incident with an overdue unfiled clock (aware 85h ago)
    const overdue = await irClient.createIncident({
      title: 'Unfiled Overdue 72h Breach Gate Blocker',
      detectedAt: new Date(Date.now() - 85 * 3600 * 1000).toISOString(),
      awareAt: new Date(Date.now() - 85 * 3600 * 1000).toISOString(),
      jurisdictions: ['GDPR_EU'],
      affectedSubjects: 1000,
      contained: true
    });

    const gate = await adminClient.evaluateReadinessGate(overdue.incident.id);
    assert.equal(gate.allowed, false);
    assert.ok(gate.blockers.some((b) => b.code === 'STATUTORY_CLOCK_OVERDUE'));

    // Express middleware returns HTTP 451 when gate blocked
    const mw = requireBreachReadinessGate(adminClient, overdue.incident.id);
    const mockRes = {
      statusCode: 200,
      headers: {},
      body: '',
      setHeader(k, v) { this.headers[k] = v; },
      end(chunk) { this.body = chunk; }
    };
    let passed = false;
    await mw({}, mockRes, () => { passed = true; });
    assert.equal(passed, false);
    assert.equal(mockRes.statusCode, 451);
    assert.equal(JSON.parse(mockRes.body).error, 'BREACH_READINESS_GATE_BLOCKED');

    // Filing the overdue notice with delay explanation clears the gate for this incident!
    await dpoClient.fileRegulatorNotification(overdue.incident.id, {
      jurisdiction: 'GDPR_EU',
      stage: 'INITIAL_72H',
      delayExplanation: 'Late discovery confirmed after secondary forensics correlation.'
    });
    const gateAfter = await adminClient.evaluateReadinessGate(overdue.incident.id);
    assert.equal(gateAfter.allowed, true);
  });

  it('23. Live SSE Event Stream Subscription & Real-Time Event Broadcast', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=${encodeURIComponent(demo.keys.admin)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/event-stream/);

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Wait for initial connected event
    const firstChunk = await reader.read();
    buffer += decoder.decode(firstChunk.value, { stream: true });
    assert.match(buffer, /event: connected/);

    // Trigger an event
    const broadcastPromise = irClient.appendTimeline('inc_prod_oauth', {
      category: 'REMEDIATION',
      message: 'SSE test timeline broadcast'
    });
    const secondChunk = await reader.read();
    await broadcastPromise;
    buffer += decoder.decode(secondChunk.value, { stream: true });
    assert.match(buffer, /event: incident\.timeline_updated/);

    controller.abort();
    await reader.cancel().catch(() => {});
  });

  it('24. Prototype Pollution Defense on JSON Request Bodies', async () => {
    const res = await rawHttp(baseUrl, 'POST', '/api/risk/simulate', {
      apiKey: demo.keys.admin,
      body: JSON.parse('{"dataCategories":["standard_pii"],"__proto__":{"polluted":true},"constructor":{"prototype":{"evil":1}}}')
    });
    assert.equal(res.status, 200);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).evil, undefined);
  });

  it('25. Tamper-Evident SHA-256 Audit Chain Verification & Tamper Detection', async () => {
    const liveVerify = await auditorClient.verifyAuditChain();
    assert.equal(liveVerify.valid, true);
    assert.ok(liveVerify.checked >= 15);

    // Clone and tamper with an audit entry to prove detection
    const tamperedCopy = JSON.parse(JSON.stringify(instance.state.auditLog));
    tamperedCopy[2].action = 'FORGED_ACTION';
    const tamperCheck = verifyAuditChain(tamperedCopy);
    assert.equal(tamperCheck.valid, false);
    assert.equal(tamperCheck.brokenAtSeq, 3);
  });

  it('26. Official Async CLI Commands (status, posture, readiness-gate exit 0 & exit 2, verify-cert)', async () => {
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'breachforge.js');

    const statusRun = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl]);
    const statusJson = JSON.parse(statusRun.stdout);
    assert.equal(statusJson.product, 'BreachForge');

    // readiness-gate for inc_prod_oauth (currently not overdue) -> exit 0
    const passRun = await execFileAsync(process.execPath, [
      cliPath, 'readiness-gate', '--incident', 'inc_prod_oauth', '--url', baseUrl, '--key', demo.keys.admin
    ]);
    assert.equal(JSON.parse(passRun.stdout).allowed, true);

    // Create an overdue incident and verify CLI exits with code 2
    const blk = await irClient.createIncident({
      title: 'CLI Exit-2 Blocker Incident',
      detectedAt: new Date(Date.now() - 80 * 3600 * 1000).toISOString(),
      awareAt: new Date(Date.now() - 80 * 3600 * 1000).toISOString(),
      jurisdictions: ['GDPR_EU'],
      affectedSubjects: 100
    });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath, 'readiness-gate', '--incident', blk.incident.id, '--url', baseUrl, '--key', demo.keys.admin
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);

    // Clear blocker so subsequent tests remain clean
    await dpoClient.fileRegulatorNotification(blk.incident.id, {
      jurisdiction: 'GDPR_EU',
      stage: 'INITIAL_72H',
      delayExplanation: 'CLI test incident closed cleanly after exit-2 assertion.'
    });

    // CLI verify-cert offline check
    const cert = await dpoClient.certifyPosture();
    const verRun = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', cert.certificate, '--typ', 'BFPR1', '--url', baseUrl
    ]);
    assert.equal(JSON.parse(verRun.stdout).valid, true);
  });

  it('27. Atomic JSON Persistence Reload across Server Restart', async () => {
    const markerTitle = 'Persistence Survival Breach Incident';
    const created = await irClient.createIncident({
      title: markerTitle,
      jurisdictions: ['VN_PDPD'],
      affectedSubjects: 77
    });

    // Close and spin up a fresh server pointing to the same dataFile
    await closeServer(instance.server);
    instance = createBreachForgeServer({
      dataFile,
      demoMode: true,
      allowLoopbackWebhooks: true
    });
    baseUrl = await listenServer(instance.server);
    adminClient = new BreachForgeClient({ baseUrl, apiKey: demo.keys.admin });

    const reloaded = await adminClient.getIncident(created.incident.id);
    assert.equal(reloaded.incident.title, markerTitle);
    const auditAfterReload = await adminClient.verifyAuditChain();
    assert.equal(auditAfterReload.valid, true);
  });

  it('28. Static Assets Delivery (Studio HTML, Portal HTML, CSS, App JS, Portal JS, Shadow-DOM Widget)', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await rawHttp(baseUrl, 'GET', p);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      assert.ok(r.text.length > 200, `Expected non-empty content for ${p}`);
    }
    const widget = await rawHttp(baseUrl, 'GET', '/widget.js');
    assert.equal(widget.headers.get('access-control-allow-origin'), '*');
    assert.match(widget.text, /attachShadow/);
  });

  it('29. Strict CSP Hygiene (Zero Inline Scripts, Zero Inline Event Handlers, Zero Inline Styles in UI HTML)', () => {
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', htmlFile), 'utf8');
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `Found inline event handler in ${htmlFile}`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `Found inline style attribute in ${htmlFile}`);
      assert.equal(/<style[\s>]/i.test(content), false, `Found inline <style> tag in ${htmlFile}`);
      const scriptTags = content.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) || [];
      for (const tag of scriptTags) {
        assert.match(tag, /src="\/(app|portal)\.js"/, `Unexpected inline script in ${htmlFile}`);
      }
    }
  });

  it('30. 100% UI-to-API Route Parity Verification across Studio & Portal JS', () => {
    const appJs = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'portal.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');

    const expectedRoutes = [
      '/api/demo/credentials',
      '/api/overview',
      '/api/compliance/readiness-gate',
      '/api/compliance/sweep',
      '/api/compliance/certify',
      '/api/risk/simulate',
      '/api/incidents',
      '/api/filings',
      '/api/evidence',
      '/api/portals',
      '/api/webhooks',
      '/api/audit',
      '/api/audit/verify',
      '/api/keys/vault/rotate',
      '/api/keys/signing/rotate',
      '/api/certificates/verify',
      '/api/exports/register.html',
      '/api/exports/incidents.csv',
      '/api/exports/deadlines.csv',
      '/api/exports/custody.csv',
      '/.well-known/breachforge-keys.json',
      '/metrics',
      '/api/events'
    ];
    for (const route of expectedRoutes) {
      assert.ok(appJs.includes(route), `app.js missing route ${route}`);
      assert.ok(serverJs.includes(route), `server.js missing route ${route}`);
    }

    for (const pRoute of ['/api/portal/session', '/api/portal/review-note', '/api/portal/dossier.html']) {
      assert.ok(portalJs.includes(pRoute), `portal.js missing route ${pRoute}`);
      assert.ok(serverJs.includes(pRoute), `server.js missing route ${pRoute}`);
    }
  });
});
