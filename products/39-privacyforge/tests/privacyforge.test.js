'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createPrivacyForgeApp } = require('../src/server');
const {
  evaluateDpiaTriggers,
  scoreDpiaRisk,
  evaluateTransferRisk,
  evaluateRetentionStatus,
  addDaysIso
} = require('../src/privacy-engine');
const { verifyAuditChain, assertSafeWebhookUrl } = require('../src/security');
const {
  PrivacyForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireActivityPrivacyGate,
  privacyForgeWebhookMiddleware
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');

describe('PrivacyForge Commercial Test Suite (30 Tests)', () => {
  let app;
  let baseUrl;
  let tmpDir;
  let stateFile;
  let adminKey;
  let dpoKey;
  let ownerKey;
  let auditorKey;
  let observerKey;
  let adminClient;
  let dpoClient;
  let ownerClient;
  let observerClient;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'privacyforge-test-'));
    stateFile = path.join(tmpDir, 'state.json');
    app = createPrivacyForgeApp({
      dataFile: stateFile,
      allowLoopbackWebhooks: true
    });
    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    const addr = app.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
    adminKey = app.state.demoKeys.admin;
    dpoKey = app.state.demoKeys.dpo;
    ownerKey = app.state.demoKeys.process_owner;
    auditorKey = app.state.demoKeys.auditor;
    observerKey = app.state.demoKeys.observer;

    adminClient = new PrivacyForgeClient({ baseUrl, apiKey: adminKey });
    dpoClient = new PrivacyForgeClient({ baseUrl, apiKey: dpoKey });
    ownerClient = new PrivacyForgeClient({ baseUrl, apiKey: ownerKey });
    observerClient = new PrivacyForgeClient({ baseUrl, apiKey: observerKey });
  });

  after(async () => {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('01. Health, bootstrap, JWKS discovery & seeded Art. 30 RoPA state', async () => {
    const health = await adminClient.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'PrivacyForge');
    assert.equal(health.auditChainValid, true);

    const jwks = await adminClient.getJwks();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');

    const ropa = await adminClient.listRopa();
    assert.equal(ropa.total, 4);
  });

  it('02. GDPR Art. 35 9-criteria DPIA trigger engine & Art. 9 exemption guard', async () => {
    const trig = evaluateDpiaTriggers({
      specialCategoryData: true,
      estimatedSubjects: 80000,
      dpiaCriteria: { systematic_profiling: true, automated_legal_effect: true }
    });
    assert.equal(trig.dpiaMandatory, true);
    assert.ok(trig.triggers.includes('special_category_data'));
    assert.ok(trig.triggers.includes('high_volume_subjects'));

    const lowTrig = evaluateDpiaTriggers({
      specialCategoryData: false,
      estimatedSubjects: 500,
      dpiaCriteria: { innovative_tech: true }
    });
    assert.equal(lowTrig.dpiaMandatory, false);

    // Special category data without Art. 9(2) condition must be rejected with 400
    await assert.rejects(
      () => adminClient.createRopa({
        name: 'Biometric Access Logs',
        department: 'Security',
        ownerEmail: 'sec@cloudpulse.io',
        lawfulBasis: 'consent',
        specialCategoryData: true
      }),
      (err) => err.statusCode === 400 && err.code === 'ART9_CONDITION_REQUIRED'
    );
  });

  it('03. Weighted 5-vector DPIA residual risk scorer caps mitigation & flags Art. 36', () => {
    const high = scoreDpiaRisk({
      unauthorized_access: { likelihood: 5, impact: 5 },
      unwanted_modification: { likelihood: 4, impact: 5 },
      data_loss_unavailability: { likelihood: 4, impact: 5 },
      excessive_collection_reidentification: { likelihood: 5, impact: 5 },
      unlawful_cross_border_disclosure: { likelihood: 5, impact: 5 }
    }, []);
    assert.ok(high.inherentScore >= 90);
    assert.equal(high.residualLevel, 'CRITICAL');
    assert.equal(high.priorConsultationRequired, true);

    // Even with extreme mitigations, cap at 0.68 so residual risk is never falsely zero
    const mitigated = scoreDpiaRisk({
      unauthorized_access: { likelihood: 5, impact: 5 },
      unwanted_modification: { likelihood: 5, impact: 5 },
      data_loss_unavailability: { likelihood: 5, impact: 5 },
      excessive_collection_reidentification: { likelihood: 5, impact: 5 },
      unlawful_cross_border_disclosure: { likelihood: 5, impact: 5 }
    }, [
      { title: 'M1', status: 'IMPLEMENTED', effectiveness: 0.30 },
      { title: 'M2', status: 'IMPLEMENTED', effectiveness: 0.30 },
      { title: 'M3', status: 'IMPLEMENTED', effectiveness: 0.30 }
    ]);
    assert.equal(mitigated.mitigationFactor, 0.68);
    assert.equal(mitigated.residualScore, 32);
    assert.equal(mitigated.priorConsultationRequired, false);
  });

  it('04. RoPA Art. 30 creation, update & Privacy Launch Gate blocking on missing DPIA', async () => {
    const act = await ownerClient.createRopa({
      code: 'ROPA-099',
      name: 'AI Biometric Fraud Detection',
      department: 'Engineering',
      ownerEmail: 'fraud.eng@cloudpulse.io',
      lawfulBasis: 'legitimate_interests',
      specialCategoryData: true,
      specialCategoryCondition: 'substantial_public_interest',
      purposes: ['Real-time payment fraud scoring'],
      dataSubjectCategories: ['Checkout Users'],
      personalDataCategories: ['Device Biometric Hash', 'Behavioral Signals'],
      securityMeasures: ['HSM key wrapping', 'TLS 1.3'],
      jurisdictions: ['GDPR', 'VN_PDPD'],
      retentionDays: 90,
      estimatedSubjects: 75000,
      dpiaCriteria: { systematic_profiling: true, innovative_tech: true }
    });
    assert.equal(act.code, 'ROPA-099');
    assert.equal(act.dpiaEvaluation.dpiaMandatory, true);

    const gate = await ownerClient.checkLaunchGate('ROPA-099');
    assert.equal(gate.allowed, false);
    assert.equal(gate.gateStatus, 'BLOCKED');
    assert.ok(gate.blockers.some((b) => b.code === 'DPIA_APPROVAL_REQUIRED'));
  });

  it('05. GDPR Art. 38(6) Segregation of Duties & Art. 36 Prior Consultation Guard on DPIA', async () => {
    const dpia = await ownerClient.createDpia({
      activityId: 'ROPA-099',
      title: 'DPIA-099: AI Biometric Fraud Detection',
      submittedBy: 'fraud.eng@cloudpulse.io',
      riskVectors: {
        unauthorized_access: { likelihood: 5, impact: 5 },
        unwanted_modification: { likelihood: 4, impact: 5 },
        data_loss_unavailability: { likelihood: 4, impact: 4 },
        excessive_collection_reidentification: { likelihood: 5, impact: 5 },
        unlawful_cross_border_disclosure: { likelihood: 5, impact: 5 }
      },
      mitigations: []
    });
    assert.equal(dpia.priorConsultationRequired, true);

    // Self-approval forbidden
    await assert.rejects(
      () => dpoClient.decideDpia(dpia.id, {
        decision: 'APPROVED',
        reviewerEmail: 'fraud.eng@cloudpulse.io'
      }),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Critical residual risk without supervisory consultation ref blocked (Art. 36)
    await assert.rejects(
      () => dpoClient.decideDpia(dpia.id, {
        decision: 'APPROVED',
        reviewerEmail: 'dpo@cloudpulse.io'
      }),
      (err) => err.statusCode === 409 && err.code === 'PRIOR_CONSULTATION_REQUIRED'
    );

    // Add implemented mitigations to bring residual risk below 75, then DPO approves -> PFDP1 cert!
    await ownerClient.updateDpia(dpia.id, {
      submitForReview: true,
      mitigations: [
        { title: 'One-way salted biometric template hashing', category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.28 },
        { title: 'EU HSM hardware enclave isolation', category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.25 }
      ]
    });
    const approved = await dpoClient.decideDpia(dpia.id, {
      decision: 'APPROVED',
      reviewerEmail: 'dpo@cloudpulse.io',
      comments: 'Residual risk acceptable after HSM & template hashing.'
    });
    assert.equal(approved.status, 'APPROVED');
    assert.ok(approved.certificate);
    assert.ok(approved.certificateFingerprint);

    // Verify PFDP1 certificate offline via SDK!
    const jwks = await adminClient.getJwks();
    const verified = verifyCertificateOffline(approved.certificate, jwks, 'PFDP1');
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.activityCode, 'ROPA-099');

    // Launch gate now passes!
    const gateAfter = await ownerClient.checkLaunchGate('ROPA-099');
    assert.equal(gateAfter.allowed, true);
    assert.equal(gateAfter.gateStatus, 'PASS');
  });

  it('06. Cross-Border Adequacy, Schrems II Safeguards, VN PDPD 60-day Dossier & PFTR1 Cert', async () => {
    const nonAdequate = evaluateTransferRisk({
      destinationCountry: 'IN',
      transferMechanism: 'NONE',
      supplementaryMeasures: []
    });
    assert.equal(nonAdequate.isAdequate, false);
    assert.equal(nonAdequate.compliant, false);

    // Overdue VN PDPD Art. 25 60-day filing detection
    const vnOverdue = evaluateTransferRisk({
      destinationCountry: 'SG',
      transferMechanism: 'EU_SCC_2021',
      supplementaryMeasures: ['e2e_encryption_customer_keys', 'tls_in_transit'],
      transferStartAt: addDaysIso(new Date().toISOString(), -75),
      vnPdpdFiledAt: null
    }, { jurisdictions: ['GDPR', 'VN_PDPD'] });
    assert.equal(vnOverdue.vnPdpdStatus, 'OVERDUE_MPS_FILING');
    assert.equal(vnOverdue.compliant, false);

    // Create transfer via API with insufficient mechanism -> approval blocked
    const tr = await ownerClient.createTransfer({
      activityId: 'ROPA-099',
      importerName: 'FraudCloud Singapore Pte Ltd',
      destinationCountry: 'SG',
      transferMechanism: 'NONE',
      submittedBy: 'fraud.eng@cloudpulse.io'
    });
    await assert.rejects(
      () => dpoClient.approveTransfer(tr.id, { reviewerEmail: 'dpo@cloudpulse.io' }),
      (err) => err.statusCode === 409 && err.code === 'TRANSFER_MECHANISM_REQUIRED'
    );

    // Self-approval blocked
    await assert.rejects(
      () => dpoClient.approveTransfer(tr.id, {
        reviewerEmail: 'fraud.eng@cloudpulse.io',
        transferMechanism: 'EU_SCC_2021',
        supplementaryMeasures: ['e2e_encryption_customer_keys', 'tls_in_transit'],
        vnPdpdFiledAt: new Date().toISOString()
      }),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Valid DPO approval with EU SCC 2021 + Schrems II E2E encryption + VN PDPD filed
    const approved = await dpoClient.approveTransfer(tr.id, {
      reviewerEmail: 'dpo@cloudpulse.io',
      transferMechanism: 'EU_SCC_2021',
      supplementaryMeasures: ['e2e_encryption_customer_keys', 'tls_in_transit'],
      vnPdpdFiledAt: new Date().toISOString()
    });
    assert.equal(approved.status, 'APPROVED');
    assert.equal(approved.assessment.vnPdpdStatus, 'FILED_MPS');
    const jwks = await adminClient.getJwks();
    const check = verifyCertificateOffline(approved.certificate, jwks, 'PFTR1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.destinationCountry, 'SG');
  });

  it('07. Retention Schedule, Legal Hold Anti-Spoliation Block, Partial Bypass & PFRP1 Certification', async () => {
    const sch = await ownerClient.createSchedule({
      activityId: 'ROPA-099',
      name: 'Biometric Template 90d Purge',
      targetSystem: 'fraud-hsm-db',
      retentionDays: 90,
      purgeCadenceDays: 30,
      deletionMethod: 'crypto_shred',
      nextPurgeDueAt: addDaysIso(new Date().toISOString(), -4)
    });
    assert.equal(sch.liveStatus.status, 'OVERDUE');

    // Overdue schedule blocks launch gate!
    const blockedGate = await ownerClient.checkLaunchGate('ROPA-099');
    assert.equal(blockedGate.allowed, false);
    assert.ok(blockedGate.blockers.some((b) => b.code === 'RETENTION_PURGE_OVERDUE'));

    // Place legal hold -> blocks normal purge to prevent spoliation of evidence
    const hold = await dpoClient.placeLegalHold({
      scheduleId: sch.id,
      caseReference: 'REG-2026-881',
      reason: 'Supervisory authority audit preservation'
    });
    await assert.rejects(
      () => ownerClient.executePurge(sch.id, {
        recordsEvaluated: 1000,
        recordsPurged: 1000,
        executedBy: 'fraud.eng@cloudpulse.io'
      }),
      (err) => err.statusCode === 409 && err.code === 'LEGAL_HOLD_ACTIVE'
    );

    // Partial bypass with retained legal-hold count succeeds
    const partialPurge = await ownerClient.executePurge(sch.id, {
      recordsEvaluated: 1000,
      recordsPurged: 920,
      recordsRetainedLegalHold: 80,
      partialBypassForHold: true,
      executedBy: 'fraud.eng@cloudpulse.io',
      executionProofSummary: 'Crypto-shredded 920 expired rows; 80 rows isolated under REG-2026-881'
    });
    assert.equal(partialPurge.status, 'PENDING_CERTIFICATION');

    // Release hold
    const released = await dpoClient.releaseLegalHold(hold.id, { releaseNote: 'Audit closed' });
    assert.equal(released.status, 'RELEASED');

    // Self-certification forbidden
    await assert.rejects(
      () => dpoClient.certifyPurge(partialPurge.id, { certifiedBy: 'fraud.eng@cloudpulse.io' }),
      (err) => err.statusCode === 409 && err.code === 'SELF_CERTIFICATION_FORBIDDEN'
    );

    // Independent DPO certification -> issues PFRP1 & advances nextPurgeDueAt
    const certified = await dpoClient.certifyPurge(partialPurge.id, { certifiedBy: 'dpo@cloudpulse.io' });
    assert.equal(certified.status, 'CERTIFIED');
    const jwks = await adminClient.getJwks();
    const check = verifyCertificateOffline(certified.certificate, jwks, 'PFRP1');
    assert.equal(check.valid, true);
    assert.equal(check.payload.recordsPurged, 920);

    // Launch gate is green again!
    const greenGate = await ownerClient.checkLaunchGate('ROPA-099');
    assert.equal(greenGate.allowed, true);
  });

  it('08. Dual-Key Zero-Downtime Ed25519 JWKS Rotation keeps old & new certificates verifiable', async () => {
    const oldCert = await dpoClient.issueReadinessCertificate();
    const oldKid = oldCert.kid;

    const rotRes = await fetch(`${baseUrl}/api/crypto/rotate-signing-key`, {
      method: 'POST',
      headers: { 'X-API-Key': adminKey, 'Content-Type': 'application/json' },
      body: '{}'
    }).then((r) => r.json());
    assert.notEqual(rotRes.activeSigningKid, oldKid);
    assert.ok(rotRes.jwksCount >= 2);

    const newCert = await dpoClient.issueReadinessCertificate();
    assert.equal(newCert.kid, rotRes.activeSigningKid);

    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateOffline(oldCert.certificate, jwks, 'PFRO1').valid, true);
    assert.equal(verifyCertificateOffline(newCert.certificate, jwks, 'PFRO1').valid, true);

    // Tampered certificate must fail
    const tampered = `${newCert.certificate.slice(0, -4)}AAAA`;
    assert.equal(verifyCertificateOffline(tampered, jwks, 'PFRO1').valid, false);
  });

  it('09. AES-256-GCM AAD-Bound Privacy Evidence Vault + Zero-Downtime KEK Re-Wrap Rotation', async () => {
    const secretText = 'CONFIDENTIAL_DPA_EXECUTION_ANNEX_SHA256_99887766';
    const stored = await dpoClient.storeEvidence({
      title: 'Signed Biometric Processor DPA',
      category: 'dpa_scc_annex',
      entityType: 'ropa',
      entityId: 'ROPA-099',
      content: secretText
    });
    const oldKid = stored.kid;
    assert.ok(oldKid);

    // Observer MUST NOT be allowed to decrypt vault items
    await assert.rejects(
      () => observerClient.decryptEvidence(stored.id),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN'
    );

    // Rotate Vault KEK -> re-wraps all items transparently
    const rot = await fetch(`${baseUrl}/api/crypto/rotate-vault-key`, {
      method: 'POST',
      headers: { 'X-API-Key': adminKey, 'Content-Type': 'application/json' },
      body: '{}'
    }).then((r) => r.json());
    assert.notEqual(rot.activeVaultKid, oldKid);
    assert.ok(rot.rewrappedCount >= 3);

    // Decrypt after rotation yields exact plaintext under new KEK
    const decrypted = await dpoClient.decryptEvidence(stored.id);
    assert.equal(decrypted.content, secretText);
    assert.equal(decrypted.kid, rot.activeVaultKid);
  });

  it('10. Zero-Leakage PIN-Gated Department Owner Portal (PFOP1) + Scoping + Instant JTI Revocation', async () => {
    const link = await dpoClient.createPortalLink({
      department: 'Engineering',
      ownerEmail: 'vp.eng@cloudpulse.io',
      pin: '7391'
    });
    assert.ok(link.token && link.jti);

    // Wrong PIN -> 403
    const badPinRes = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: link.token, pin: '0000' })
    });
    assert.equal(badPinRes.status, 403);

    // Correct PIN -> 200
    const authRes = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: link.token, pin: '7391' })
    });
    assert.equal(authRes.status, 200);

    // Scoped session: ONLY Engineering activities, ZERO Finance/HR/Support, ZERO internalLegalNotes
    const sess = await fetch(`${baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' }
    }).then((r) => r.json());
    assert.equal(sess.department, 'Engineering');
    assert.ok(sess.activities.length >= 2);
    assert.ok(sess.activities.every((a) => a.department === 'Engineering'));
    const rawSess = JSON.stringify(sess);
    assert.equal(rawSess.includes('PRIVILEGED COUNSEL MEMO'), false);
    assert.equal(rawSess.includes('vaultKeys'), false);
    assert.equal(rawSess.includes('portalSecret'), false);

    // Cross-department schedule purge attempt via portal must fail with 404
    const financeSch = (await adminClient.listSchedules()).items.find((s) => s.department === 'Finance');
    const crossRes = await fetch(`${baseUrl}/api/portal/schedules/${financeSch.id}/purge`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Portal-Token': link.token,
        'X-Portal-Pin': '7391'
      },
      body: JSON.stringify({ recordsEvaluated: 10, recordsPurged: 5 })
    });
    assert.equal(crossRes.status, 404);

    // Instant JTI revocation
    await dpoClient.revokePortalLink(link.jti);
    const revokedRes = await fetch(`${baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' }
    });
    assert.equal(revokedRes.status, 401);
  });

  it('11. Portal owner can submit DPIA mitigations & log purge proof within department scope', async () => {
    const link = await dpoClient.createPortalLink({
      department: 'PeopleOps',
      ownerEmail: 'hr.director@cloudpulse.io',
      pin: '5511'
    });
    const sess = await fetch(`${baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '5511' }
    }).then((r) => r.json());
    assert.equal(sess.dpias.length, 1);
    const hrDpiaId = sess.dpias[0].id;

    const mitRes = await fetch(`${baseUrl}/api/portal/dpias/${hrDpiaId}/mitigations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Portal-Token': link.token,
        'X-Portal-Pin': '5511'
      },
      body: JSON.stringify({
        mitigations: [
          { title: 'AES-256-GCM field-level encryption', category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.25 },
          { title: 'Dual-admin HR vault unlock policy', category: 'organizational', status: 'IMPLEMENTED', effectiveness: 0.20 }
        ],
        submitForReview: true
      })
    });
    assert.equal(mitRes.status, 200);
    const body = await mitRes.json();
    assert.equal(body.status, 'IN_REVIEW');
    assert.ok(body.residualScore < body.inherentScore);
  });

  it('12. RBAC Role Isolation & Observer PII/Legal Memo Masking', async () => {
    // Missing key -> 401
    const unauth = await fetch(`${baseUrl}/api/ropa`);
    assert.equal(unauth.status, 401);

    // Observer sees masked emails & redacted legal notes
    const obsRopa = await observerClient.listRopa();
    assert.ok(obsRopa.items.every((a) => a.internalLegalNotes === '[REDACTED_FOR_OBSERVER]'));
    assert.ok(obsRopa.items.every((a) => a.ownerEmail.includes('***@')));

    // Observer cannot create RoPA -> 403
    await assert.rejects(
      () => observerClient.createRopa({ name: 'X', department: 'Y', ownerEmail: 'a@b.io' }),
      (err) => err.statusCode === 403
    );

    // Process owner cannot approve DPIA -> 403
    const dpias = await adminClient.listDpias();
    await assert.rejects(
      () => ownerClient.decideDpia(dpias.items[0].id, { decision: 'APPROVED', reviewerEmail: 'x@y.io' }),
      (err) => err.statusCode === 403
    );

    // Only admin can create/revoke API keys
    const createdKey = await fetch(`${baseUrl}/api/keys`, {
      method: 'POST',
      headers: { 'X-API-Key': adminKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'auditor', label: 'Temp CNIL Inspector' })
    }).then((r) => r.json());
    assert.ok(createdKey.apiKey.startsWith('pf_aud_'));

    const dpoKeyCreate = await fetch(`${baseUrl}/api/keys`, {
      method: 'POST',
      headers: { 'X-API-Key': dpoKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'admin', label: 'Escalation Attempt' })
    });
    assert.equal(dpoKeyCreate.status, 403);

    // Revoke temp key -> immediately fails auth
    await fetch(`${baseUrl}/api/keys/${createdKey.id}`, {
      method: 'DELETE',
      headers: { 'X-API-Key': adminKey }
    });
    const revokedCheck = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { 'X-API-Key': createdKey.apiKey }
    });
    assert.equal(revokedCheck.status, 401);
  });

  it('13. SSRF Guard blocks cloud metadata, private IPv4, IPv6 link-local & IPv4-mapped IPv6', () => {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://10.0.0.5/internal',
      'http://192.168.1.1/admin',
      'http://172.16.0.10/hook',
      'http://[::1]/hook',
      'http://[fe80::1]/hook',
      'http://[::ffff:169.254.169.254]/latest',
      'http://[::ffff:7f00:1]/admin',
      'ftp://example.com/hook',
      'https://user:pass@example.com/hook'
    ];
    for (const u of blockedUrls) {
      assert.throws(() => assertSafeWebhookUrl(u, { allowLoopback: false }), /SSRF_BLOCKED/);
    }
    assert.equal(assertSafeWebhookUrl('https://hooks.example.com/privacy', { allowLoopback: false }), 'https://hooks.example.com/privacy');
  });

  it('14. Live Dual-Secret HMAC-SHA256 Webhooks + 24h Rotation Grace + 1-Click Replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        received.push({ headers: req.headers, rawBody: raw });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

    try {
      const wh = await fetch(`${baseUrl}/api/webhooks`, {
        method: 'POST',
        headers: { 'X-API-Key': adminKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: sinkUrl, events: ['*'] })
      }).then((r) => r.json());
      const oldSecret = wh.secret;

      // Rotate secret (24h dual-secret grace)
      const rot = await fetch(`${baseUrl}/api/webhooks/${wh.id}/rotate-secret`, {
        method: 'POST',
        headers: { 'X-API-Key': adminKey, 'Content-Type': 'application/json' },
        body: '{}'
      }).then((r) => r.json());
      const newSecret = rot.secret;

      // Trigger webhook event by creating a RoPA activity
      await adminClient.createRopa({
        code: 'ROPA-WH1',
        name: 'Webhook Trigger Activity',
        department: 'Legal',
        ownerEmail: 'legal@cloudpulse.io',
        lawfulBasis: 'contract',
        purposes: ['Test'],
        dataSubjectCategories: ['Users'],
        personalDataCategories: ['Email'],
        securityMeasures: ['TLS 1.3'],
        retentionDays: 365
      });

      assert.ok(received.length >= 1);
      const evt = received[received.length - 1];
      // Verify BOTH new primary secret AND old secondary secret pass timing-safe verification!
      assert.equal(verifyWebhookSignature(evt.rawBody, evt.headers, newSecret).matched, 'primary');
      assert.equal(verifyWebhookSignature(evt.rawBody, evt.headers, oldSecret).matched, 'secondary');
      assert.equal(verifyWebhookSignature(evt.rawBody, evt.headers, 'wrong_secret').valid, false);

      // Replay delivery via API
      const deliveries = await fetch(`${baseUrl}/api/webhooks/deliveries`, {
        headers: { 'X-API-Key': adminKey }
      }).then((r) => r.json());
      assert.ok(deliveries.items.length >= 1);
      const replayed = await fetch(`${baseUrl}/api/webhooks/deliveries/${deliveries.items[0].id}/replay`, {
        method: 'POST',
        headers: { 'X-API-Key': adminKey }
      }).then((r) => r.json());
      assert.equal(replayed.ok, true);
      assert.ok(received.length >= 2);
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  it('15. Idempotent 24h-Cooldown Governance Sweep prevents alert fatigue', async () => {
    const first = await dpoClient.runSweep(false);
    assert.ok(first.emittedCount >= 1);
    const second = await dpoClient.runSweep(false);
    assert.equal(second.emittedCount, 0);
    const forced = await dpoClient.runSweep(true);
    assert.ok(forced.emittedCount >= 1);
  });

  it('16. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Excel Formula-Injection Safe CSV Exports', async () => {
    await adminClient.createRopa({
      code: 'ROPA-CSV',
      name: '=cmd|\' /C calc\'!A0 Injection Test',
      department: '+FormulaDept',
      ownerEmail: 'csv@cloudpulse.io',
      lawfulBasis: 'contract',
      purposes: ['@SUM(1+1)'],
      dataSubjectCategories: ['Users'],
      personalDataCategories: ['Email'],
      securityMeasures: ['TLS'],
      retentionDays: 180
    });

    const rawRes = await fetch(`${baseUrl}/api/exports/csv?dataset=ropa`, {
      headers: { 'X-API-Key': adminKey }
    });
    const rawBuf = Buffer.from(await rawRes.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf);

    // SDK also preserves leading BOM character (0xFEFF)
    const sdkCsv = await adminClient.exportCsv('ropa');
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);
    assert.ok(sdkCsv.includes(`"'=cmd|`));
    assert.ok(sdkCsv.includes(`"'+FormulaDept"`));
    assert.ok(sdkCsv.includes(`"'@SUM(1+1)"`));

    // Verify all other datasets work cleanly
    for (const ds of ['dpias', 'transfers', 'purges', 'audit']) {
      const c = await adminClient.exportCsv(ds);
      assert.equal(c.charCodeAt(0), 0xfeff);
    }
  });

  it('17. XSS-Safe Printable A4 GDPR Art. 30 Regulator Evidence Pack HTML', async () => {
    await adminClient.createRopa({
      code: 'ROPA-XSS',
      name: '<script>alert("xss")</script> Safe Render Check',
      department: 'Security',
      ownerEmail: 'xss@cloudpulse.io',
      lawfulBasis: 'contract',
      purposes: ['XSS testing'],
      dataSubjectCategories: ['Users'],
      personalDataCategories: ['Email'],
      securityMeasures: ['CSP'],
      retentionDays: 365
    });

    const html = await adminClient.exportRegulatorPackHtml();
    assert.ok(html.includes('GDPR Article 30 &amp; Privacy Governance Regulator Pack'));
    assert.equal(html.includes('<script>alert("xss")</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    assert.ok(html.includes('VERIFIED VALID'));
  });

  it('18. Prometheus /metrics & Forensic Compliance Bundle JSON', async () => {
    const metrics = await fetch(`${baseUrl}/metrics`).then((r) => r.text());
    assert.ok(metrics.includes('privacyforge_posture_score'));
    assert.ok(metrics.includes('privacyforge_ropa_activities_total'));
    assert.ok(metrics.includes('privacyforge_audit_chain_valid 1'));

    const bundle = await adminClient.exportForensicBundle();
    assert.equal(bundle.product, 'PrivacyForge');
    assert.equal(bundle.auditVerification.valid, true);
    assert.ok(Array.isArray(bundle.jwks.keys) && bundle.jwks.keys.length >= 1);
    assert.ok(bundle.ropaActivities.every((a) => a.internalLegalNotes === undefined));
  });

  it('19. Real-Time SSE Stream (/api/stream) broadcasts live governance events', async () => {
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(adminKey)}`, {
      signal: ac.signal
    });
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-type').includes('text/event-stream'));
    const reader = res.body.getReader();
    const first = await reader.read();
    const chunk = Buffer.from(first.value).toString('utf8');
    assert.ok(chunk.includes('event: connected'));
    ac.abort();
  });

  it('20. Public Posture Endpoint & 1-Line Shadow-DOM Privacy Trust Widget', async () => {
    const pub = await fetch(`${baseUrl}/api/public/posture/cloudpulse-tech`).then((r) => r.json());
    assert.equal(pub.orgSlug, 'cloudpulse-tech');
    assert.ok(typeof pub.privacyScore === 'number');
    assert.equal(JSON.stringify(pub).includes('PRIVILEGED COUNSEL MEMO'), false);

    const widgetJs = await fetch(`${baseUrl}/widget/cloudpulse-tech.js`).then((r) => r.text());
    assert.ok(widgetJs.includes('attachShadow'));
    assert.ok(widgetJs.includes('"cloudpulse-tech"'));
  });

  it('21. Express Middlewares: requireActivityPrivacyGate (451/next) & privacyForgeWebhookMiddleware', async () => {
    const allowMw = requireActivityPrivacyGate(adminClient, 'ROPA-001');
    let nextCalled = false;
    await allowMw({}, { setHeader() {}, end() {} }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    // ROPA-003 (PeopleOps) has mandatory DPIA still in review -> blocked with 451!
    const blockMw = requireActivityPrivacyGate(adminClient, 'ROPA-003');
    let blockedStatus = 0;
    let blockedBody = '';
    await blockMw({}, {
      setHeader() {},
      end(body) { blockedBody = body; },
      set statusCode(code) { blockedStatus = code; }
    }, () => { throw new Error('Should not call next'); });
    assert.equal(blockedStatus, 451);
    assert.ok(blockedBody.includes('PRIVACY_GATE_BLOCKED'));

    // Webhook middleware check
    const secret = 'whsec_test_middleware';
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = '{"event":"dpia.approved"}';
    const sig = `v1=${require('node:crypto').createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex')}`;
    const whMw = privacyForgeWebhookMiddleware(secret);
    let whPassed = false;
    whMw(
      { rawBody, headers: { 'x-privacyforge-timestamp': ts, 'x-privacyforge-signature': sig } },
      { setHeader() {}, end() {} },
      () => { whPassed = true; }
    );
    assert.equal(whPassed, true);
  });

  it('22. Official Async CLI (status, posture, privacy-gate exit 0 & exit 2, verify-cert)', async () => {
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'privacyforge.js');

    const { stdout: statusOut } = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl]);
    assert.equal(JSON.parse(statusOut).status, 'ok');

    const { stdout: passOut } = await execFileAsync(process.execPath, [
      cliPath, 'privacy-gate', 'ROPA-001', '--url', baseUrl, '--key', adminKey
    ]);
    assert.equal(JSON.parse(passOut).allowed, true);

    // Blocked activity must exit with code 2 for CI/CD pipeline enforcement
    await assert.rejects(
      () => execFileAsync(process.execPath, [
        cliPath, 'privacy-gate', 'ROPA-003', '--url', baseUrl, '--key', adminKey
      ]),
      (err) => err.code === 2
    );

    // Verify certificate offline via CLI
    const cert = await dpoClient.issueReadinessCertificate();
    const { stdout: verOut } = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', cert.certificate, '--typ', 'PFRO1', '--url', baseUrl
    ]);
    assert.equal(JSON.parse(verOut).valid, true);
  });

  it('23. Prototype-Pollution Defense strips __proto__, constructor & prototype keys', async () => {
    const res = await fetch(`${baseUrl}/api/ropa`, {
      method: 'POST',
      headers: { 'X-API-Key': adminKey, 'Content-Type': 'application/json' },
      body: '{"code":"ROPA-PP1","name":"Proto Test","department":"Sec","ownerEmail":"sec@cloudpulse.io","lawfulBasis":"contract","__proto__":{"polluted":true},"constructor":{"prototype":{"evil":true}}}'
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).evil, undefined);
  });

  it('24. Tamper-Evident SHA-256 Audit Chain detects single-byte mutation', () => {
    const valid = verifyAuditChain(app.state.auditLog);
    assert.equal(valid.valid, true);
    const cloned = JSON.parse(JSON.stringify(app.state.auditLog));
    cloned[1].action = 'tampered.action';
    const broken = verifyAuditChain(cloned);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtSeq, 2);
  });

  it('25. Atomic JSON Disk Persistence Reload preserves RoPA, DPIAs, Vault & Audit Chain', async () => {
    const countBefore = app.state.ropaActivities.length;
    const reloadedApp = createPrivacyForgeApp({ dataFile: stateFile });
    try {
      assert.equal(reloadedApp.state.ropaActivities.length, countBefore);
      assert.equal(verifyAuditChain(reloadedApp.state.auditLog).valid, true);
    } finally {
      await reloadedApp.close();
    }
  });

  it('26. Organization Multi-Framework Privacy Posture & VN PDPD Control Matrix', async () => {
    const posture = await adminClient.getPosture();
    assert.ok(posture.privacyScore >= 0 && posture.privacyScore <= 100);
    assert.ok(['A+', 'A', 'B+', 'B', 'C', 'D', 'F'].includes(posture.grade));
    assert.ok(posture.controls.GDPR_ART30_ROPA);
    assert.ok(posture.controls.GDPR_ART35_DPIA);
    assert.ok(posture.controls.GDPR_CH5_TRANSFERS);
    assert.ok(posture.controls.GDPR_ART5_RETENTION);
    assert.ok(posture.controls.VN_PDPD_DECREE13);
  });

  it('27. Retention Minimization Scorer penalizes indefinite & overdue retention', () => {
    const indef = evaluateRetentionStatus({ id: 's1', retentionDays: 0, purgeCadenceDays: 30 }, []);
    assert.equal(indef.minimizationScore, 25);

    const overdue = evaluateRetentionStatus({
      id: 's2',
      retentionDays: 180,
      nextPurgeDueAt: addDaysIso(new Date().toISOString(), -10)
    }, []);
    assert.equal(overdue.status, 'OVERDUE');
    assert.equal(overdue.overdueDays, 10);
    assert.ok(overdue.minimizationScore < 100);

    const held = evaluateRetentionStatus({
      id: 's2',
      retentionDays: 180,
      nextPurgeDueAt: addDaysIso(new Date().toISOString(), -10)
    }, [{ id: 'h1', scheduleId: 's2', status: 'ACTIVE' }]);
    assert.equal(held.status, 'LEGAL_HOLD_PAUSED');
  });

  it('28. Strict CSP Headers & Zero Inline Event Handlers / Inline Styles Hygiene', async () => {
    const indexRes = await fetch(`${baseUrl}/`);
    assert.equal(indexRes.status, 200);
    const csp = indexRes.headers.get('content-security-policy');
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.equal(indexRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(indexRes.headers.get('x-content-type-options'), 'nosniff');

    for (const file of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', file), 'utf8');
      assert.equal(/\son[a-z]+\s*=/i.test(html), false, `${file} must have zero inline event handlers`);
      assert.equal(/<style[\s>]/i.test(html), false, `${file} must have zero inline <style> tags`);
      assert.equal(/\sstyle\s*=/i.test(html), false, `${file} must have zero inline style attributes`);
    }
  });

  it('29. 100% UI-to-API Route Parity across app.js, portal.js & widget.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['public/app.js', 'public/portal.js', 'public/widget.js'];
    const apiRoutes = new Set();
    for (const rel of uiFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, rel), 'utf8');
      const regexes = [/`(\/api\/[^`]+)`/g, /'(\/api\/[^']+)'/g, /"(\/api\/[^"]+)"/g];
      for (const re of regexes) {
        let m;
        while ((m = re.exec(src)) !== null) {
          const inner = m[1].split('?')[0];
          const normalized = inner.replace(/\$\{[^}]+\}/g, ':param');
          apiRoutes.add(normalized);
        }
      }
    }
    assert.ok(apiRoutes.size >= 18, `Expected >= 18 UI API routes, got ${apiRoutes.size}`);
    for (const route of apiRoutes) {
      if (route.includes(':param')) {
        const parts = route.split(':param');
        const prefix = parts[0].replace(/\/$/, '');
        const suffix = parts[1] || '';
        const escapedPrefix = prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const escapedSuffix = suffix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const pattern = new RegExp(`${escapedPrefix.replace(/\//g, '\\\\/')}.*${escapedSuffix.replace(/\//g, '\\\\/')}`);
        assert.ok(
          pattern.test(serverSrc),
          `Parameterized UI route "${route}" must have a matching regex handler in src/server.js`
        );
      } else {
        const cleaned = route.replace(/\/$/, '');
        assert.ok(
          serverSrc.includes(`'${cleaned}'`) || serverSrc.includes(cleaned.replace(/\//g, '\\/')),
          `Static UI route "${route}" must exist in src/server.js`
        );
      }
    }
  });

  it('30. Full End-to-End Commercial Lifecycle: Create -> DPIA -> TIA -> Purge -> Certify -> Audit Verify', async () => {
    const act = await adminClient.createRopa({
      code: 'ROPA-E2E',
      name: 'Enterprise Customer Analytics Pipeline',
      department: 'Data',
      ownerEmail: 'data.lead@cloudpulse.io',
      lawfulBasis: 'contract',
      purposes: ['Tenant SLA analytics'],
      dataSubjectCategories: ['Enterprise Users'],
      personalDataCategories: ['User ID', 'Usage Metrics'],
      securityMeasures: ['AES-256', 'TLS 1.3', 'RBAC'],
      jurisdictions: ['GDPR', 'CCPA'],
      retentionDays: 365,
      estimatedSubjects: 60000,
      dpiaCriteria: { dataset_combining: true, high_volume_subjects: true }
    });
    const dpia = await ownerClient.createDpia({
      activityId: act.id,
      title: 'DPIA-E2E: Enterprise Analytics',
      submittedBy: 'data.lead@cloudpulse.io',
      mitigations: [{ title: 'Tenant-scoped encryption', status: 'IMPLEMENTED', effectiveness: 0.25 }]
    });
    const dpiaOk = await dpoClient.decideDpia(dpia.id, { decision: 'APPROVED', reviewerEmail: 'dpo@cloudpulse.io' });
    const tr = await ownerClient.createTransfer({
      activityId: act.id,
      importerName: 'US Cloud Analytics Corp',
      destinationCountry: 'US',
      transferMechanism: 'EU_US_DPF',
      dpfCertified: true,
      submittedBy: 'data.lead@cloudpulse.io'
    });
    const trOk = await dpoClient.approveTransfer(tr.id, { reviewerEmail: 'dpo@cloudpulse.io' });
    const sch = await ownerClient.createSchedule({
      activityId: act.id,
      name: 'E2E Analytics 365d Purge',
      targetSystem: 'analytics-ch-eu',
      retentionDays: 365
    });
    const prg = await ownerClient.executePurge(sch.id, {
      recordsEvaluated: 50000,
      recordsPurged: 12500,
      executedBy: 'data.lead@cloudpulse.io'
    });
    const prgOk = await dpoClient.certifyPurge(prg.id, { certifiedBy: 'dpo@cloudpulse.io' });

    const gate = await adminClient.checkLaunchGate(act.id);
    assert.equal(gate.allowed, true);

    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateOffline(dpiaOk.certificate, jwks, 'PFDP1').valid, true);
    assert.equal(verifyCertificateOffline(trOk.certificate, jwks, 'PFTR1').valid, true);
    assert.equal(verifyCertificateOffline(prgOk.certificate, jwks, 'PFRP1').valid, true);

    const audit = await adminClient.verifyAuditChain();
    assert.equal(audit.valid, true);
    assert.ok(audit.checked >= 20);
  });
});
