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

const { createApp } = require('../src/server');
const { computeIso17442Lei } = require('../src/seed');
const {
  createEd25519KeyRecord,
  getActiveSigningKey,
  sha256Hex,
  verifyAuditChain,
} = require('../src/security');
const {
  createSdJwtPresentation,
  createMdocPresentation,
  validateLei,
  validateEudiRpId,
  classifyMandatoryAcceptance,
  lintPurposeAttributes,
} = require('../src/eidas-engine');
const {
  EidasForgeClient,
  verifyRpCertificate,
  verifyPresentationCertificate,
  verifyQtspCertificate,
  verifyQesCertificate,
  verifyIncidentCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireEidasCompliant,
  eidasForgeWebhookMiddleware,
} = require('../sdk/index');

const ADMIN_KEY = 'eidas_adm_demo_001';
const DIRECTOR_KEY = 'eidas_dir_demo_001';
const DPO_KEY = 'eidas_dpo_demo_001';
const OPS_KEY = 'eidas_ops_demo_001';
const DE_KEY = 'eidas_de_demo_001';
const AUDITOR_KEY = 'eidas_aud_demo_001';

const PRODUCT_ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_ROOT, 'bin', 'eidasforge.js');

async function reqJson(baseUrl, method, route, { apiKey = ADMIN_KEY, portalToken = null, body = null } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  if (body !== null) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, body: json, rawText: text };
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], { timeout: 10000 });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('eIDASForge EU eIDAS 2.0 (EU 2024/1183) 60-Subtest Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eidasforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createApp({ dataFile, allowLoopbackWebhooks: true });

  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const addr = app.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  let testRpId = '';
  let testQtspId = '';
  let edrp1Cert = '';
  let edqt1Cert = '';
  let edvp1Cert = '';
  let edqs1Cert = '';
  let edin1Cert = '';
  let edwa1Cert = '';
  let edpr1Cert = '';
  let vaultDocId = '';
  let portalInviteId = '';
  let portalSessionToken = '';
  let portalSessionJti = '';
  let testIncidentId = '';
  let testWaiverId = '';
  let webhookEndpoint = null;
  let webhookServer = null;
  let receivedWebhooks = [];

  t.after(async () => {
    app.sseHub.closeAll();
    if (webhookServer) {
      await new Promise((r) => webhookServer.close(r));
    }
    await new Promise((r) => app.server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & EU eIDAS 2.0 catalog exposure', async () => {
    const h = await reqJson(baseUrl, 'GET', '/api/health', { apiKey: null });
    assert.equal(h.status, 200);
    assert.equal(h.body.ok, true);
    assert.equal(h.body.product, 'eIDASForge');
    assert.equal(h.body.rps, 3);
    assert.equal(h.body.qtsps, 3);

    const cat = await reqJson(baseUrl, 'GET', '/api/catalog', { apiKey: null });
    assert.equal(cat.status, 200);
    assert.ok(cat.body.sectors.BANKING_FINANCE.mandatory);
    assert.ok(cat.body.nonWaivableProhibitions.includes('UNLINKABILITY_TRACKING_VIOLATION'));
  });

  await t.test('02. ISO 17442 LEI Mod-97-10 validator (valid, bad format, bad checksum)', async () => {
    const validLei = computeIso17442Lei('529900TESTENTITY01');
    const ok = await reqJson(baseUrl, 'POST', '/api/validators/lei', { body: { lei: validLei } });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.valid, true);

    const badFmt = validateLei('SHORT123');
    assert.equal(badFmt.valid, false);
    assert.equal(badFmt.code, 'INVALID_LEI_FORMAT');

    const badSum = validateLei(`${validLei.slice(0, 18)}99`);
    assert.equal(badSum.valid, false);
    assert.equal(badSum.code, 'INVALID_LEI_CHECKSUM');
  });

  await t.test('03. EUDI RP ID validator & EU-27 member state enforcement', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/validators/rp-id', { body: { eudiRpId: 'EU.RP.FR.ACMEBANK99' } });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.valid, true);
    assert.equal(ok.body.memberState, 'FR');

    assert.equal(validateEudiRpId('EU.RP.US.ACMEBANK99').code, 'INVALID_EU_MEMBER_STATE');
    assert.equal(validateEudiRpId('BAD-RP-ID').code, 'INVALID_EUDI_RP_ID');
  });

  await t.test('04. Art. 5f Mandatory Acceptance Sector classifier & >=45M EU MAU auto-VLOP', async () => {
    const bank = classifyMandatoryAcceptance({ sector: 'BANKING_FINANCE', memberState: 'DE' });
    assert.equal(bank.mandatoryAcceptance, true);
    assert.equal(bank.mandatoryDeadline, '2027-12-31');

    const pub = classifyMandatoryAcceptance({ sector: 'PUBLIC_SERVICE', memberState: 'FR' });
    assert.equal(pub.mandatoryDeadline, '2026-12-31');

    const autoVlop = classifyMandatoryAcceptance({ sector: 'PRIVATE_VOLUNTARY', euMonthlyActiveUsers: 48_000_000, memberState: 'IE' });
    assert.equal(autoVlop.mandatoryAcceptance, true);
    assert.equal(autoVlop.vlopThresholdTriggered, true);
  });

  await t.test('05. Art. 5b(2) Purpose-Bound Minimization Linter passes ZKP AGE_VERIFICATION', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/validators/purpose-lint', {
      body: {
        sector: 'VLOP_DSA',
        purpose: 'AGE_VERIFICATION',
        requestedAttributes: ['age_over_18', 'pseudonym_id'],
        unlinkabilityMode: 'ZKP_PREDICATE',
        walletFeeEurCents: '0',
        supportsPseudonyms: true,
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.purposeLint.compliant, true);
    assert.equal(res.body.purposeLint.criticalCount, 0);
  });

  await t.test('06. Art. 5b(2) Linter rejects over-collection (birth_date / portrait for AGE_VERIFICATION)', async () => {
    const lint = lintPurposeAttributes({
      purpose: 'AGE_VERIFICATION',
      requestedAttributes: ['age_over_18', 'birth_date', 'portrait'],
      unlinkabilityMode: 'ZKP_PREDICATE',
    });
    assert.equal(lint.compliant, false);
    assert.ok(lint.violations.some((v) => v.code === 'OVER_COLLECTION_BEYOND_ART5B_PURPOSE' && v.attribute === 'birth_date'));
    assert.ok(lint.violations.some((v) => v.code === 'OVER_COLLECTION_BEYOND_ART5B_PURPOSE' && v.attribute === 'portrait'));
  });

  await t.test('07. Art. 5a(16) Unlinkability & Art. 5a(17) Zero Citizen Fee & Privacy Dashboard guards', async () => {
    const lint = lintPurposeAttributes({
      purpose: 'PSD2_SCA_LOGIN',
      requestedAttributes: ['family_name', 'iban'],
      unlinkabilityMode: 'PERSISTENT_UNIQUE_ID',
      walletFeeEurCents: '199',
      privacyDashboardEnabled: false,
    });
    assert.equal(lint.compliant, false);
    assert.ok(lint.violations.some((v) => v.code === 'UNLINKABILITY_TRACKING_VIOLATION'));
    assert.ok(lint.violations.some((v) => v.code === 'WALLET_CITIZEN_FEE_VIOLATION'));
    assert.ok(lint.violations.some((v) => v.code === 'WALLET_PRIVACY_DASHBOARD_BYPASS'));
  });

  await t.test('08. Art. 11a personal_administrative_number requires explicit statutory legalBasisRef', async () => {
    const fail = lintPurposeAttributes({
      purpose: 'CROSS_BORDER_KYC_AML',
      requestedAttributes: ['family_name', 'personal_administrative_number'],
      legalBasisRef: '',
    });
    assert.equal(fail.compliant, false);
    assert.ok(fail.violations.some((v) => v.code === 'MISSING_UNIQUE_ID_LEGAL_BASIS'));

    const pass = lintPurposeAttributes({
      purpose: 'CROSS_BORDER_KYC_AML',
      requestedAttributes: ['family_name', 'personal_administrative_number'],
      legalBasisRef: 'EU AMLR Art. 22 / GwG §11',
    });
    assert.equal(pass.compliant, true);
  });

  await t.test('09. Register new Relying Party + duplicate & member-state mismatch guards', async () => {
    const lei = computeIso17442Lei('529900TELECOMDE009');
    const mismatch = await reqJson(baseUrl, 'POST', '/api/rps', {
      body: {
        name: 'Bad MS RP',
        eudiRpId: 'EU.RP.FR.MISMATCH01',
        lei,
        memberState: 'DE',
        sector: 'TELECOM',
        purpose: 'CROSS_BORDER_KYC_AML',
        requestedAttributes: ['family_name', 'given_name'],
      },
    });
    assert.equal(mismatch.status, 400);
    assert.equal(mismatch.body.code, 'RP_MEMBER_STATE_MISMATCH');

    // Register initially with an over-collection violation so we can test certification blocking & policy fix
    const created = await reqJson(baseUrl, 'POST', '/api/rps', {
      body: {
        name: 'EuroTel Mobilfunk AG',
        eudiRpId: 'EU.RP.DE.EUROTEL09',
        lei,
        memberState: 'DE',
        sector: 'TELECOM',
        purpose: 'AGE_VERIFICATION',
        requestedAttributes: ['age_over_18', 'birth_date'],
        unlinkabilityMode: 'ZKP_PREDICATE',
        linkedQtspIds: ['qtsp_de_bundestrust'],
      },
    });
    assert.equal(created.status, 201);
    testRpId = created.body.id;
    assert.equal(created.body.purposeLint.compliant, false);

    const dup = await reqJson(baseUrl, 'POST', '/api/rps', {
      body: {
        name: 'Duplicate',
        eudiRpId: 'EU.RP.DE.EUROTEL09',
        lei,
        memberState: 'DE',
        sector: 'TELECOM',
        purpose: 'AGE_VERIFICATION',
        requestedAttributes: ['age_over_18'],
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.body.code, 'DUPLICATE_EUDI_RP_ID');
  });

  await t.test('10. Dual-Control SoD & open purpose-violation guards block RP certification', async () => {
    const selfCert = await reqJson(baseUrl, 'POST', `/api/rps/${testRpId}/certify`, {
      apiKey: ADMIN_KEY,
      body: { notes: 'Self attempt' },
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.body.code, 'SELF_APPROVAL_FORBIDDEN');

    const violCert = await reqJson(baseUrl, 'POST', `/api/rps/${testRpId}/certify`, {
      apiKey: DPO_KEY,
      body: { notes: 'Has birth_date violation' },
    });
    assert.equal(violCert.status, 409);
    assert.equal(violCert.body.code, 'RP_PURPOSE_VIOLATIONS_OPEN');
  });

  await t.test('11. Fix RP policy via PATCH & independently certify with EDRP1 + offline Ed25519 verify', async () => {
    const patched = await reqJson(baseUrl, 'PATCH', `/api/rps/${testRpId}/policy`, {
      apiKey: ADMIN_KEY,
      body: { requestedAttributes: ['age_over_18', 'pseudonym_id'] },
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.body.purposeLint.compliant, true);

    const certRes = await reqJson(baseUrl, 'POST', `/api/rps/${testRpId}/certify`, {
      apiKey: DPO_KEY,
      body: { notes: 'DPO approved minimized ZKP age verification' },
    });
    assert.equal(certRes.status, 200);
    edrp1Cert = certRes.body.certificate;
    assert.ok(edrp1Cert.startsWith('EDRP1.'));

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    const verified = verifyRpCertificate(edrp1Cert, jwks.body);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.eudiRpId, 'EU.RP.DE.EUROTEL09');
  });

  await t.test('12. Relying Party eIDAS Gate passes after policy fix & EDRP1 certification', async () => {
    const gate = await reqJson(baseUrl, 'GET', `/api/rps/${testRpId}/eidas-gate`);
    assert.equal(gate.status, 200);
    assert.equal(gate.body.decision, 'PASS');
    assert.equal(gate.body.blockerCount, 0);
  });

  await t.test('13. Real cryptographic SD-JWT VC verification -> valid EDVP1 receipt & zero raw PII', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      vct: 'urn:eu.europa.ec.eudi:pid:1',
      disclosableClaims: {
        age_over_18: true,
        pseudonym_id: 'psn_eu_zkp_001',
        birth_date: '1988-09-14', // intentionally NOT disclosed!
      },
      discloseKeys: ['age_over_18', 'pseudonym_id'],
      statusListIndex: 77,
    });
    assert.equal(pres.hiddenCount, 1);

    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      apiKey: OPS_KEY,
      body: { rpId: testRpId, format: 'SD_JWT_VC', compactSdJwt: pres.compact, loa: 'HIGH' },
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.valid, true);
    assert.deepEqual(res.body.disclosedClaimNames, ['age_over_18', 'pseudonym_id']);
    assert.ok(!JSON.stringify(res.body).includes('1988-09-14'));
    edvp1Cert = res.body.certificate;

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    const off = verifyPresentationCertificate(edvp1Cert, jwks.body);
    assert.equal(off.valid, true);
  });

  await t.test('14. SD-JWT VC Holder Key Binding (kb-jwt) verifies nonce, aud & sd_hash', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const holderKey = createEd25519KeyRecord('holder-wallet-key-1');
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      disclosableClaims: { age_over_18: true, pseudonym_id: 'psn_kb_01' },
      discloseKeys: ['age_over_18', 'pseudonym_id'],
      holderKeyRecord: holderKey,
      kbNonce: 'nonce-abc-12345',
      kbAud: 'EU.RP.DE.EUROTEL09',
    });
    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      apiKey: OPS_KEY,
      body: {
        rpId: testRpId,
        format: 'SD_JWT_VC',
        compactSdJwt: pres.compact,
        expectedNonce: 'nonce-abc-12345',
        expectedAudience: 'EU.RP.DE.EUROTEL09',
        requireHolderBinding: true,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.valid, true);
    assert.equal(res.body.holderBindingVerified, true);
  });

  await t.test('15. SD-JWT VC tampered disclosure detected (SD_DISCLOSURE_DIGEST_MISMATCH)', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      disclosableClaims: { age_over_18: false },
      discloseKeys: ['age_over_18'],
    });
    const forgedDisc = Buffer.from(JSON.stringify(['fake_salt', 'age_over_18', true])).toString('base64url');
    const tampered = `${pres.issuerJwt}~${forgedDisc}~`;
    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      body: { rpId: testRpId, format: 'SD_JWT_VC', compactSdJwt: tampered },
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.valid, false);
    assert.ok(res.body.errors.includes('SD_DISCLOSURE_DIGEST_MISMATCH'));
  });

  await t.test('16. SD-JWT VC revoked status_list index rejected (CREDENTIAL_REVOKED)', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      disclosableClaims: { age_over_18: true },
      discloseKeys: ['age_over_18'],
      statusListIndex: 999, // seeded revoked index
    });
    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      body: { rpId: testRpId, format: 'SD_JWT_VC', compactSdJwt: pres.compact },
    });
    assert.equal(res.body.valid, false);
    assert.ok(res.body.errors.some((e) => e.startsWith('CREDENTIAL_REVOKED')));
  });

  await t.test('17. SD-JWT VC excessive attribute disclosure beyond Art. 5b purpose rejected', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      disclosableClaims: { age_over_18: true, birth_date: '1990-01-01' },
      discloseKeys: ['age_over_18', 'birth_date'],
    });
    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      body: { rpId: testRpId, format: 'SD_JWT_VC', compactSdJwt: pres.compact },
    });
    assert.equal(res.body.valid, false);
    assert.deepEqual(res.body.excessiveAttributes, ['birth_date']);
    assert.ok(res.body.errors.some((e) => e.includes('ART5B_EXCESSIVE_DISCLOSURE')));
  });

  await t.test('18. SD-JWT VC kb-jwt nonce mismatch rejected', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const holderKey = createEd25519KeyRecord('holder-wallet-key-2');
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      disclosableClaims: { age_over_18: true },
      discloseKeys: ['age_over_18'],
      holderKeyRecord: holderKey,
      kbNonce: 'wrong-nonce',
      kbAud: 'EU.RP.DE.EUROTEL09',
    });
    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      body: {
        rpId: testRpId,
        format: 'SD_JWT_VC',
        compactSdJwt: pres.compact,
        expectedNonce: 'expected-nonce-999',
        requireHolderBinding: true,
      },
    });
    assert.equal(res.body.valid, false);
    assert.ok(res.body.errors.includes('KB_JWT_NONCE_MISMATCH'));
  });

  await t.test('19. ISO/IEC 18013-5 mdoc presentation verification passes & issues EDVP1', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const mdoc = createMdocPresentation({
      issuerKeyRecord: activeKey,
      docType: 'eu.europa.ec.eudi.pid.1',
      namespace: 'eu.europa.ec.eudi.pid.1',
      elements: { age_over_18: true, pseudonym_id: 'mdoc_psn_44' },
    });
    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      body: { rpId: testRpId, format: 'ISO_18013_5_MDOC', mdoc },
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.valid, true);
    assert.equal(res.body.format, 'ISO_18013_5_MDOC');
  });

  await t.test('20. ISO/IEC 18013-5 mdoc tampered element value detected (MDOC_ELEMENT_DIGEST_MISMATCH)', async () => {
    const activeKey = getActiveSigningKey(app.store.getState());
    const mdoc = createMdocPresentation({
      issuerKeyRecord: activeKey,
      elements: { age_over_18: false },
    });
    mdoc.issuerSignedItems[0].elementValue = true; // tamper value after MSO signature
    const res = await reqJson(baseUrl, 'POST', '/api/verifications', {
      body: { rpId: testRpId, format: 'ISO_18013_5_MDOC', mdoc },
    });
    assert.equal(res.body.valid, false);
    assert.ok(res.body.errors.some((e) => e.startsWith('MDOC_ELEMENT_DIGEST_MISMATCH')));
  });

  await t.test('21. EU LOTL QTSP registration + invalid service type guard', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/qtsps', {
      body: {
        name: 'Bad Service',
        lei: computeIso17442Lei('529900BADSERVICE01'),
        memberState: 'DE',
        serviceType: 'UNKNOWN_SERVICE',
      },
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.body.code, 'INVALID_QTSP_SERVICE_TYPE');

    const created = await reqJson(baseUrl, 'POST', '/api/qtsps', {
      body: {
        name: 'RheinStamp Qualified TSA GmbH',
        lei: computeIso17442Lei('529900RHEINSTAMP04'),
        memberState: 'DE',
        serviceType: 'QTimestamp',
        qualifiedStatus: 'GRANTED',
        cabAuditExpiresAt: new Date(Date.now() + 300 * 86_400_000).toISOString(),
      },
    });
    assert.equal(created.status, 201);
    testQtspId = created.body.id;
  });

  await t.test('22. Dual-Control SoD QTSP LOTL certification (EDQT1) + offline SDK verification', async () => {
    const selfCert = await reqJson(baseUrl, 'POST', `/api/qtsps/${testQtspId}/certify`, {
      apiKey: ADMIN_KEY,
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.body.code, 'SELF_APPROVAL_FORBIDDEN');

    const cert = await reqJson(baseUrl, 'POST', `/api/qtsps/${testQtspId}/certify`, {
      apiKey: DIRECTOR_KEY,
      body: { notes: 'Confirmed on EU LOTL' },
    });
    assert.equal(cert.status, 200);
    edqt1Cert = cert.body.certificate;
    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(verifyQtspCertificate(edqt1Cert, jwks.body).valid, true);
  });

  await t.test('23. Art. 20(1) Expired 24-month CAB audit blocks linked Relying Party Gate', async () => {
    // Link testQtspId to testRpId and expire its CAB audit
    await reqJson(baseUrl, 'PATCH', `/api/rps/${testRpId}/policy`, {
      body: { linkedQtspIds: ['qtsp_de_bundestrust', testQtspId] },
    });
    await reqJson(baseUrl, 'PATCH', `/api/qtsps/${testQtspId}/status`, {
      body: { cabAuditExpiresAt: new Date(Date.now() - 86_400_000 * 5).toISOString() },
    });
    const gate = await reqJson(baseUrl, 'GET', `/api/rps/${testRpId}/eidas-gate`);
    assert.equal(gate.body.decision, 'BLOCKED');
    assert.ok(gate.body.blockers.some((b) => b.code === 'LINKED_QTSP_NON_COMPLIANT'));
  });

  await t.test('24. Time-boxed CAB_AUDIT_RENEWAL_GRACE_30D waiver clears expired CAB gate blocker with SoD EDWA1', async () => {
    const reqWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: OPS_KEY,
      body: {
        rpId: testRpId,
        waiverType: 'CAB_AUDIT_RENEWAL_GRACE_30D',
        justification: 'TÜV CAB audit fieldwork scheduled next week',
        durationDays: 20,
      },
    });
    assert.equal(reqWav.status, 201);
    testWaiverId = reqWav.body.id;

    // Self-approve blocked
    const selfApp = await reqJson(baseUrl, 'POST', `/api/waivers/${testWaiverId}/approve`, { apiKey: OPS_KEY });
    assert.equal(selfApp.status, 403); // OPS lacks waivers:approve

    // Request by ADMIN, self-approve by ADMIN -> 409
    const admWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: ADMIN_KEY,
      body: { rpId: testRpId, waiverType: 'MDOC_DUAL_FORMAT_MIGRATION_WINDOW' },
    });
    const admSelf = await reqJson(baseUrl, 'POST', `/api/waivers/${admWav.body.id}/approve`, { apiKey: ADMIN_KEY });
    assert.equal(admSelf.status, 409);
    assert.equal(admSelf.body.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent approval of testWaiverId by DPO
    const approved = await reqJson(baseUrl, 'POST', `/api/waivers/${testWaiverId}/approve`, { apiKey: DPO_KEY });
    assert.equal(approved.status, 200);
    edwa1Cert = approved.body.certificate;
    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(verifyWaiverCertificate(edwa1Cert, jwks.body).valid, true);

    const gate = await reqJson(baseUrl, 'GET', `/api/rps/${testRpId}/eidas-gate`);
    assert.equal(gate.body.decision, 'PASS');
    assert.ok(gate.body.warnings.some((w) => w.code === 'QTSP_CAB_WAIVER_ACTIVE'));

    // Restore valid CAB expiry on testQtspId
    await reqJson(baseUrl, 'PATCH', `/api/qtsps/${testQtspId}/status`, {
      body: { cabAuditExpiresAt: new Date(Date.now() + 300 * 86_400_000).toISOString() },
    });
  });

  await t.test('25. Art. 25(2) QES validation passes & issues EDQS1 handwritten equivalence certificate', async () => {
    const now = Date.now();
    const res = await reqJson(baseUrl, 'POST', '/api/qes-validations', {
      body: {
        rpId: testRpId,
        qtspId: 'qtsp_de_bundestrust',
        documentName: 'Telecom-eSIM-Subscription-QES.pdf',
        documentSha256: sha256Hex('Telecom-eSIM-Subscription-QES'),
        signatureFormat: 'PAdES',
        signatureLevel: 'QES',
        signedAt: new Date(now - 600_000).toISOString(),
        certValidFrom: new Date(now - 86_400_000 * 60).toISOString(),
        certValidUntil: new Date(now + 86_400_000 * 180).toISOString(),
        qscdBacked: true,
        loa: 'HIGH',
        revocationChecked: true,
        revocationStatus: 'GOOD',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.body.valid, true);
    assert.equal(res.body.etsiStatus, 'TOTAL_PASSED');
    assert.equal(res.body.legalEquivalence, 'ART25_2_HANDWRITTEN_SIGNATURE_EQUIVALENT');
    edqs1Cert = res.body.certificate;

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(verifyQesCertificate(edqs1Cert, jwks.body).valid, true);
  });

  await t.test('26. Art. 35(2) QSeal & Art. 41(2) QTimestamp validations pass with accurate statutory presumptions', async () => {
    const now = Date.now();
    const qseal = await reqJson(baseUrl, 'POST', '/api/qes-validations', {
      body: {
        rpId: 'rp_nl_meditrust',
        qtspId: 'qtsp_nl_lowlandsseal',
        documentName: 'Hospital-ePrescription-Seal.xml',
        documentSha256: sha256Hex('Hospital-ePrescription-Seal'),
        signatureFormat: 'XAdES',
        signatureLevel: 'QSEAL',
        certValidFrom: new Date(now - 86_400_000 * 30).toISOString(),
        certValidUntil: new Date(now + 86_400_000 * 180).toISOString(),
        qscdBacked: true,
        loa: 'HIGH',
      },
    });
    assert.equal(qseal.body.valid, true);
    assert.equal(qseal.body.legalEquivalence, 'ART35_2_INTEGRITY_AND_ORIGIN_PRESUMPTION');

    const qts = await reqJson(baseUrl, 'POST', '/api/qes-validations', {
      body: {
        rpId: testRpId,
        qtspId: testQtspId,
        documentName: 'Audit-Merkle-Root.tst',
        documentSha256: sha256Hex('Audit-Merkle-Root'),
        signatureFormat: 'QTimestamp',
        signatureLevel: 'QTIMESTAMP',
        certValidFrom: new Date(now - 86_400_000 * 30).toISOString(),
        certValidUntil: new Date(now + 86_400_000 * 180).toISOString(),
        qscdBacked: false,
        loa: 'HIGH',
      },
    });
    assert.equal(qts.body.valid, true);
    assert.equal(qts.body.legalEquivalence, 'ART41_2_ACCURATE_TIME_AND_INTEGRITY_PRESUMPTION');
  });

  await t.test('27. QES rejects missing QSCD, non-HIGH LoA, revoked cert & WITHDRAWN QTSP', async () => {
    const now = Date.now();
    const bad = await reqJson(baseUrl, 'POST', '/api/qes-validations', {
      body: {
        rpId: testRpId,
        qtspId: 'qtsp_de_bundestrust',
        documentName: 'Unsigned-Draft.pdf',
        documentSha256: sha256Hex('Unsigned-Draft'),
        signatureFormat: 'PAdES',
        signatureLevel: 'QES',
        certValidFrom: new Date(now - 86_400_000 * 10).toISOString(),
        certValidUntil: new Date(now + 86_400_000 * 10).toISOString(),
        qscdBacked: false,
        loa: 'SUBSTANTIAL',
        revocationChecked: true,
        revocationStatus: 'REVOKED',
      },
    });
    assert.equal(bad.body.valid, false);
    assert.equal(bad.body.etsiStatus, 'TOTAL_FAILED');
    assert.ok(bad.body.errors.includes('ART25_QSCD_REQUIRED_FOR_QUALIFIED_EQUIVALENCE'));
    assert.ok(bad.body.errors.includes('ART24_LOA_HIGH_REQUIRED'));
    assert.ok(bad.body.errors.includes('CERT_REVOCATION_STATUS_REVOKED'));

    // Withdraw testQtspId and verify QTimestamp fails
    await reqJson(baseUrl, 'PATCH', `/api/qtsps/${testQtspId}/status`, { body: { qualifiedStatus: 'WITHDRAWN' } });
    const withdrawnQts = await reqJson(baseUrl, 'POST', '/api/qes-validations', {
      body: {
        rpId: testRpId,
        qtspId: testQtspId,
        documentName: 'Withdrawn-TSA.tst',
        documentSha256: sha256Hex('Withdrawn-TSA'),
        signatureFormat: 'QTimestamp',
        signatureLevel: 'QTIMESTAMP',
        certValidFrom: new Date(now - 86_400_000 * 10).toISOString(),
        certValidUntil: new Date(now + 86_400_000 * 10).toISOString(),
      },
    });
    assert.equal(withdrawnQts.body.valid, false);
    assert.ok(withdrawnQts.body.errors.includes('QTSP_NOT_GRANTED: status=WITHDRAWN'));
    // Restore GRANTED
    await reqJson(baseUrl, 'PATCH', `/api/qtsps/${testQtspId}/status`, { body: { qualifiedStatus: 'GRANTED' } });
  });

  await t.test('28. Art. 19a / 5c 24-Hour Security Incident SLA evaluation & overdue breach', async () => {
    const overdue = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: OPS_KEY,
      body: {
        rpId: testRpId,
        memberState: 'DE',
        title: 'Delayed revocation feed notice',
        severity: 'CRITICAL',
        detectedAt: new Date(Date.now() - 30 * 3600_000).toISOString(),
      },
    });
    assert.equal(overdue.status, 201);
    assert.equal(overdue.body.sla.breached, true);
    assert.equal(overdue.body.sla.status, 'OVERDUE_24H_BREACH');
    testIncidentId = overdue.body.id;
  });

  await t.test('29. Open overdue Art. 19a incident blocks RP eIDAS Gate', async () => {
    const gate = await reqJson(baseUrl, 'GET', `/api/rps/${testRpId}/eidas-gate`);
    assert.equal(gate.body.decision, 'BLOCKED');
    assert.ok(gate.body.blockers.some((b) => b.code === 'ART19A_24H_INCIDENT_BREACH'));
  });

  await t.test('30. Dual-Control SoD Incident Closure issues EDIN1 & clears Gate blocker', async () => {
    const createdByAdmin = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: ADMIN_KEY,
      body: { rpId: testRpId, memberState: 'DE', title: 'SoD self-close test' },
    });
    const selfClose = await reqJson(baseUrl, 'POST', `/api/incidents/${createdByAdmin.body.id}/close`, {
      apiKey: ADMIN_KEY,
      body: {},
    });
    assert.equal(selfClose.status, 409);
    assert.equal(selfClose.body.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independently close both incidents via DIRECTOR
    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${testIncidentId}/close`, {
      apiKey: DIRECTOR_KEY,
      body: { remediationSummary: 'Notified BSI & patched CRL sync' },
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.body.status, 'CLOSED');
    edin1Cert = closed.body.closureCertificate;
    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(verifyIncidentCertificate(edin1Cert, jwks.body).valid, true);

    await reqJson(baseUrl, 'POST', `/api/incidents/${createdByAdmin.body.id}/close`, {
      apiKey: DIRECTOR_KEY,
      body: { remediationSummary: 'Closed cleanly' },
    });

    const gate = await reqJson(baseUrl, 'GET', `/api/rps/${testRpId}/eidas-gate`);
    assert.equal(gate.body.decision, 'PASS');
  });

  await t.test('31. Non-Waivable EU eIDAS 2.0 Statutory Prohibitions return 403', async () => {
    for (const prohibition of [
      'UNLINKABILITY_TRACKING_VIOLATION',
      'WALLET_CITIZEN_FEE_VIOLATION',
      'OVER_COLLECTION_BEYOND_ART5B_PURPOSE',
      'UNQUALIFIED_QES_EQUIVALENCE',
      'WALLET_PRIVACY_DASHBOARD_BYPASS',
    ]) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
        body: { rpId: testRpId, waiverType: prohibition },
      });
      assert.equal(res.status, 403);
      assert.equal(res.body.code, 'STATUTORY_PROHIBITION_NON_WAIVABLE');
    }
  });

  await t.test('32. Supervisory Freeze returns 423 on mutations & blocks all RP gates, then lifts cleanly', async () => {
    const fz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DIRECTOR_KEY,
      body: { freeze: true, reason: 'Emergency EUDI Wallet Cryptographic Advisory' },
    });
    assert.equal(fz.status, 200);
    assert.equal(fz.body.supervisoryFreeze, true);

    const blockedMut = await reqJson(baseUrl, 'POST', '/api/incidents', {
      body: { rpId: testRpId, memberState: 'DE', title: 'Should fail under freeze' },
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.body.code, 'SUPERVISORY_FREEZE_ACTIVE');

    const gate = await reqJson(baseUrl, 'GET', `/api/rps/${testRpId}/eidas-gate`);
    assert.equal(gate.body.decision, 'BLOCKED');
    assert.equal(gate.body.supervisoryFreeze, true);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DIRECTOR_KEY,
      body: { freeze: false },
    });
    const gateAfter = await reqJson(baseUrl, 'GET', `/api/rps/${testRpId}/eidas-gate`);
    assert.equal(gateAfter.body.decision, 'PASS');
  });

  await t.test('33. 24-Hour Posture Radar issues EDPR1 & enforces 429 cooldown with Retry-After', async () => {
    const run1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { body: {} });
    assert.equal(run1.status, 201);
    assert.equal(run1.body.passingRps, 4);
    assert.equal(run1.body.totalRps, 4);
    edpr1Cert = run1.body.certificate;

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(verifyPostureCertificate(edpr1Cert, jwks.body).valid, true);

    const run2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { body: {} });
    assert.equal(run2.status, 429);
    assert.equal(run2.body.code, 'RADAR_COOLDOWN_ACTIVE');
    assert.ok(Number(run2.headers.get('retry-after')) > 0);
  });

  await t.test('34. 7-Year AES-256-GCM AAD Evidence Vault store & decrypt roundtrip', async () => {
    const secretPayload = 'CONFIDENTIAL-CAB-AUDIT-2026-REF-9981';
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      body: {
        rpId: testRpId,
        docType: 'CAB_CONFORMITY_REPORT',
        title: 'EuroTel EUDI Conformity Report',
        content: secretPayload,
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.body.ciphertext, undefined);
    assert.equal(stored.body.retentionYears, 7);
    vaultDocId = stored.body.id;

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.body.content, secretPayload);
  });

  await t.test('35. Vault KEK rotation rewraps DEKs & preserves lossless decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.body.kekVersion, 2);
    assert.ok(rot.body.rewrappedDeks >= 2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.body.content, 'CONFIDENTIAL-CAB-AUDIT-2026-REF-9981');
  });

  await t.test('36. Vault AES-256-GCM Tamper Detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const tempDoc = await reqJson(baseUrl, 'POST', '/api/vault', {
      body: { rpId: testRpId, title: 'Tamper Target', content: 'original-bytes' },
    });
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === tempDoc.body.id);
    rawDoc.ciphertext = rawDoc.ciphertext.slice(0, -2) + (rawDoc.ciphertext.endsWith('ff') ? '00' : 'ff');

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${tempDoc.body.id}/decrypt`);
    assert.equal(dec.status, 422);
    assert.equal(dec.body.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('37. Vault 7-Year Retention Lock (409), Legal Hold (409) & Crypto-Shredding (410)', async () => {
    const retLock = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, { body: {} });
    assert.equal(retLock.status, 409);
    assert.equal(retLock.body.code, 'VAULT_RETENTION_LOCKED');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      body: { hold: true, reason: 'BSI Supervisory Inquiry' },
    });
    const holdLock = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      body: { bypassRetention: true },
    });
    assert.equal(holdLock.status, 409);
    assert.equal(holdLock.body.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, { body: { hold: false } });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      body: { bypassRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.body.status, 'SHREDDED');

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`);
    assert.equal(gone.status, 410);
    assert.equal(gone.body.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('38. Zero-Leakage External Portal PIN auth (EDXP1) & zero internal secret exposure', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      body: {
        rpId: testRpId,
        portalRole: 'QTSP_CONFORMITY_CAB',
        recipientName: 'TÜV CAB Lead Assessor',
        recipientEmail: 'cab@tuv-demo.eu',
        pin: 'CAB2026!Secure',
      },
    });
    assert.equal(inv.status, 201);
    portalInviteId = inv.body.id;

    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: portalInviteId, pin: 'WRONGPIN' },
    });
    assert.equal(badPin.status, 401);

    const auth = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: portalInviteId, pin: 'CAB2026!Secure' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.body.token.startsWith('EDXP1.'));
    portalSessionToken = auth.body.token;
    portalSessionJti = auth.body.jti;

    const ws = await reqJson(baseUrl, 'GET', '/api/portal/workspace', {
      apiKey: null,
      portalToken: portalSessionToken,
    });
    assert.equal(ws.status, 200);
    assert.equal(ws.body.relyingParty.id, testRpId);
    const serialized = JSON.stringify(ws.body);
    assert.ok(!serialized.includes('eidas_adm_demo_001'));
    assert.ok(!serialized.includes('rp_fr_lumiere'));
    assert.ok(!serialized.includes('keks'));
  });

  await t.test('39. External Portal Cross-RP Isolation (403) & RFI Note posting', async () => {
    const cross = await reqJson(baseUrl, 'GET', '/api/portal/workspace?rpId=rp_fr_lumiere', {
      apiKey: null,
      portalToken: portalSessionToken,
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.body.code, 'PORTAL_CROSS_RP_FORBIDDEN');

    const note = await reqJson(baseUrl, 'POST', '/api/portal/notes', {
      apiKey: null,
      portalToken: portalSessionToken,
      body: { message: 'Verified ZKP age_over_18 compliance and QTSP LOTL linkage.' },
    });
    assert.equal(note.status, 201);
    assert.equal(note.body.portalRole, 'QTSP_CONFORMITY_CAB');
  });

  await t.test('40. External Portal Instant JTI & Invite Revocation returns 401', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      body: { inviteId: portalInviteId, jti: portalSessionJti },
    });
    assert.equal(rev.status, 200);

    const after = await reqJson(baseUrl, 'GET', '/api/portal/workspace', {
      apiKey: null,
      portalToken: portalSessionToken,
    });
    assert.equal(after.status, 401);
    assert.equal(after.body.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('41. Dual-Key Ed25519 JWKS rotation preserves verification of old & new certificates', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.body.totalKeys, 2);

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(jwks.body.keys.length, 2);
    // Old certificate issued under key 1 still verifies offline!
    assert.equal(verifyRpCertificate(edrp1Cert, jwks.body).valid, true);
    // Issue fresh radar cert under key 2 and verify offline
    const freshRadar = await reqJson(baseUrl, 'POST', '/api/radar/run', { body: { force: true } });
    assert.equal(freshRadar.body.kid, rot.body.activeKid);
    assert.equal(verifyPostureCertificate(freshRadar.body.certificate, jwks.body).valid, true);
  });

  await t.test('42. 6-Role Member-State-Scoped RBAC (401, 403 Auditor, 403 Ops, DE-only isolation)', async () => {
    const noAuth = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: null });
    assert.equal(noAuth.status, 401);

    const audWrite = await reqJson(baseUrl, 'POST', '/api/rps', { apiKey: AUDITOR_KEY, body: {} });
    assert.equal(audWrite.status, 403);

    const opsCert = await reqJson(baseUrl, 'POST', `/api/rps/${testRpId}/certify`, { apiKey: OPS_KEY, body: {} });
    assert.equal(opsCert.status, 403);

    // DE_BSI_LIAISON sees only DE RPs and is blocked from FR gate
    const deRps = await reqJson(baseUrl, 'GET', '/api/rps', { apiKey: DE_KEY });
    assert.equal(deRps.status, 200);
    assert.ok(deRps.body.relyingParties.every((r) => r.memberState === 'DE'));

    const deFrGate = await reqJson(baseUrl, 'GET', '/api/rps/rp_fr_lumiere/eidas-gate', { apiKey: DE_KEY });
    assert.equal(deFrGate.status, 403);
    assert.equal(deFrGate.body.code, 'MEMBER_STATE_SCOPE_FORBIDDEN');
  });

  await t.test('43. Prototype Pollution defense blocks __proto__, constructor & prototype keys', async () => {
    const res = await fetch(`${baseUrl}/api/validators/lei`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY, 'Content-Type': 'application/json' },
      body: '{"lei":"123","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const data = await res.json();
    assert.equal(data.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('44. Hardened Protocol-First + Obfuscated-IP + IPv4-Mapped IPv6 SSRF Defense', async () => {
    // Use isolated app with allowLoopbackWebhooks=false to test loopback/private blocks too
    const strictApp = createApp({ dataFile: path.join(tmpDir, 'ssrf-state.json'), allowLoopbackWebhooks: false });
    await new Promise((r) => strictApp.server.listen(0, '127.0.0.1', r));
    const strictUrl = `http://127.0.0.1:${strictApp.server.address().port}`;
    try {
      const attacks = [
        ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
        ['ftp://example.com/a', 'SSRF_PROTOCOL_BLOCKED'],
        ['https://admin:secret@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
        ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
        ['http://0x7f000001/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
        ['http://169.254.169.254/latest/meta-data', 'SSRF_INTERNAL_HOST_BLOCKED'],
        ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IPV4_BLOCKED'],
        ['http://[::ffff:7f00:1]/hook', 'SSRF_PRIVATE_IPV6_BLOCKED'],
      ];
      for (const [url, expectedCode] of attacks) {
        const r = await reqJson(strictUrl, 'POST', '/api/webhooks', { body: { name: 'Evil', url } });
        assert.equal(r.status, 400, `Expected 400 for ${url}`);
        assert.equal(r.body.code, expectedCode, `Expected ${expectedCode} for ${url}, got ${r.body.code}`);
      }
    } finally {
      await new Promise((r) => strictApp.server.close(r));
    }
  });

  await t.test('45. Live Dual-Secret HMAC Webhook Delivery, Rotation Grace Window & Replay', async () => {
    receivedWebhooks = [];
    webhookServer = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        receivedWebhooks.push({
          event: req.headers['x-eidasforge-event'],
          signature: req.headers['x-eidasforge-signature'],
          rawBody: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"received":true}');
      });
    });
    await new Promise((r) => webhookServer.listen(0, '127.0.0.1', r));
    const whPort = webhookServer.address().port;

    const reg = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      body: { name: 'Live Test Sink', url: `http://127.0.0.1:${whPort}/hook`, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    webhookEndpoint = reg.body;
    const oldSecret = webhookEndpoint.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookEndpoint.id}/rotate-secret`, {
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.body.secret;

    // Trigger event via verification
    const activeKey = getActiveSigningKey(app.store.getState());
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      disclosableClaims: { age_over_18: true },
      discloseKeys: ['age_over_18'],
    });
    await reqJson(baseUrl, 'POST', '/api/verifications', {
      body: { rpId: testRpId, format: 'SD_JWT_VC', compactSdJwt: pres.compact },
    });

    assert.ok(receivedWebhooks.length >= 1);
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    assert.equal(last.event, 'wallet.verified');
    assert.equal(verifyWebhookSignature(last.rawBody, last.signature, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(last.rawBody, last.signature, oldSecret).valid, true);

    // Replay delivery
    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks');
    const delId = whList.body.deliveries[0].id;
    const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { body: {} });
    assert.equal(replayed.status, 200);
    assert.equal(replayed.body.ok, true);
  });

  await t.test('46. Live Member-State-Scoped SSE Event Stream receives connected & rp.policy_updated', async () => {
    const events = [];
    await new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/events`, { headers: { 'X-API-Key': DE_KEY } }, (res) => {
        assert.equal(res.statusCode, 200);
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: connected') && events.length === 0) {
            events.push('connected');
            reqJson(baseUrl, 'PATCH', `/api/rps/${testRpId}/policy`, {
              body: { requestedAttributes: ['age_over_18', 'pseudonym_id'] },
            }).catch(reject);
          }
          if (buf.includes('event: rp.policy_updated')) {
            events.push('rp.policy_updated');
            req.destroy();
            resolve();
          }
        });
      });
      req.on('error', (err) => {
        if (events.includes('rp.policy_updated')) resolve();
        else reject(err);
      });
    });
    assert.deepEqual(events, ['connected', 'rp.policy_updated']);
  });

  await t.test('47. Wire-Verified Raw UTF-8 BOM CSVs + Excel Formula Neutralization + DE-only export scoping', async () => {
    // Register an RP with Excel formula injection payload in name
    await reqJson(baseUrl, 'POST', '/api/rps', {
      body: {
        name: '=HYPERLINK("http://evil.example","Click")',
        eudiRpId: 'EU.RP.DE.FORMULAT01',
        lei: computeIso17442Lei('529900FORMULATEST1'),
        memberState: 'DE',
        sector: 'PRIVATE_VOLUNTARY',
        purpose: 'AGE_VERIFICATION',
        requestedAttributes: ['age_over_18'],
      },
    });

    for (const route of [
      '/api/exports/rps.csv',
      '/api/exports/verifications.csv',
      '/api/exports/qtsps.csv',
      '/api/exports/qes-validations.csv',
      '/api/exports/audit.csv',
    ]) {
      const res = await fetch(`${baseUrl}${route}`, { headers: { 'X-API-Key': ADMIN_KEY } });
      assert.equal(res.status, 200);
      const rawBytes = new Uint8Array(await res.arrayBuffer());
      assert.equal(rawBytes[0], 0xef, `BOM byte 0 missing on ${route}`);
      assert.equal(rawBytes[1], 0xbb, `BOM byte 1 missing on ${route}`);
      assert.equal(rawBytes[2], 0xbf, `BOM byte 2 missing on ${route}`);
      if (route === '/api/exports/rps.csv') {
        const text = Buffer.from(rawBytes.slice(3)).toString('utf8');
        assert.ok(text.includes("'=HYPERLINK("), 'Excel formula injection must be neutralized with leading single quote');
      }
    }

    // DE-only actor CSV export excludes FR & NL RPs
    const deRes = await fetch(`${baseUrl}/api/exports/rps.csv`, { headers: { 'X-API-Key': DE_KEY } });
    const deText = Buffer.from(new Uint8Array(await deRes.arrayBuffer()).slice(3)).toString('utf8');
    assert.ok(!deText.includes('EU.RP.FR.LUMIERE002'));
    assert.ok(!deText.includes('EU.RP.NL.MEDITRST03'));
  });

  await t.test('48. Art. 5b RP Registry JSON & ETSI TS 119 612 LOTL JSON Snapshot exports', async () => {
    const rpReg = await reqJson(baseUrl, 'GET', '/api/exports/rp-registry.json');
    assert.equal(rpReg.status, 200);
    assert.equal(rpReg.body.schema, 'urn:eu:eidas2:art5b:rp-registry:2024-1183:v1');
    assert.ok(rpReg.body.totalRelyingParties >= 4);

    const lotl = await reqJson(baseUrl, 'GET', '/api/exports/lotl-snapshot.json');
    assert.equal(lotl.status, 200);
    assert.equal(lotl.body.schema, 'urn:etsi:ts-119-612:eu-lotl-snapshot:v2');
    assert.ok(lotl.body.totalTrustServices >= 4);
  });

  await t.test('49. XSS-Safe A4 Supervisory Dossier HTML escapes injected <script> tags', async () => {
    await reqJson(baseUrl, 'POST', '/api/rps', {
      body: {
        name: '<script>alert("xss")</script> SafeBank',
        eudiRpId: 'EU.RP.DE.XSSGUARD02',
        lei: computeIso17442Lei('529900XSSGUARDTEST'),
        memberState: 'DE',
        sector: 'PRIVATE_VOLUNTARY',
        purpose: 'AGE_VERIFICATION',
        requestedAttributes: ['age_over_18'],
      },
    });
    const res = await fetch(`${baseUrl}/api/exports/supervisory-dossier.html`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(!html.includes('<script>alert('));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('50. Prometheus /metrics & Forensic Verification Bundle', async () => {
    const m = await fetch(`${baseUrl}/metrics`);
    assert.equal(m.status, 200);
    const txt = await m.text();
    assert.ok(txt.includes('eidasforge_relying_parties_total'));
    assert.ok(txt.includes('eidasforge_wallet_verifications_valid_total'));

    const fb = await reqJson(baseUrl, 'GET', '/api/exports/forensic-bundle.json');
    assert.equal(fb.status, 200);
    assert.equal(fb.body.auditChainVerification.valid, true);
  });

  await t.test('51. Public Posture & 1-Line Shadow-DOM Widget zero-leakage check', async () => {
    const pub = await reqJson(baseUrl, 'GET', '/api/public/posture', { apiKey: null });
    assert.equal(pub.status, 200);
    assert.equal(pub.body.product, 'eIDASForge');
    assert.ok(!JSON.stringify(pub.body).includes('eidas_adm_demo_001'));

    const w = await fetch(`${baseUrl}/widget.js`);
    assert.equal(w.status, 200);
    const js = await w.text();
    assert.ok(js.includes('attachShadow'));
  });

  await t.test('52. Official Zero-Dependency SDK (EidasForgeClient) end-to-end methods', async () => {
    const client = new EidasForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const health = await client.getHealth();
    assert.equal(health.ok, true);
    const ov = await client.getOverview();
    assert.ok(ov.totalRps >= 4);
    const gate = await client.getEidasGate(testRpId);
    assert.equal(gate.decision, 'PASS');
  });

  await t.test('53. Express requireEidasCompliant middleware (PASS -> next, BLOCKED -> 451, Freeze -> 423)', async () => {
    const mw = requireEidasCompliant({ baseUrl, apiKey: ADMIN_KEY });

    // PASS case
    let nextCalled = false;
    let statusOut = 0;
    let jsonOut = null;
    const makeRes = () => ({
      status(s) { statusOut = s; return this; },
      json(j) { jsonOut = j; return this; },
    });
    await mw({ params: { rpId: testRpId }, headers: {} }, makeRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    // BLOCKED -> 451 (uncertified FORMULAT01)
    const rps = await reqJson(baseUrl, 'GET', '/api/rps');
    const uncert = rps.body.relyingParties.find((r) => r.eudiRpId === 'EU.RP.DE.FORMULAT01');
    nextCalled = false;
    statusOut = 0;
    await mw({ params: { rpId: uncert.id }, headers: {} }, makeRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(statusOut, 451);
    assert.equal(jsonOut.code, 'EIDAS2_COMPLIANCE_GATE_BLOCKED');

    // Supervisory Freeze -> 423
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: DIRECTOR_KEY, body: { freeze: true, reason: 'MW test' } });
    statusOut = 0;
    await mw({ params: { rpId: testRpId }, headers: {} }, makeRes(), () => { nextCalled = true; });
    assert.equal(statusOut, 423);
    assert.equal(jsonOut.code, 'SUPERVISORY_FREEZE_ACTIVE');
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', { apiKey: DIRECTOR_KEY, body: { freeze: false } });
  });

  await t.test('54. Express eidasForgeWebhookMiddleware accepts valid signature & rejects forged with 401', async () => {
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    const wh = app.store.getState().webhooks.find((w) => w.id === webhookEndpoint.id);
    const mw = eidasForgeWebhookMiddleware({ secrets: [wh.secret] });

    let nextCalled = false;
    let statusOut = 0;
    const res = { status(s) { statusOut = s; return this; }, json() { return this; } };
    mw({ headers: { 'x-eidasforge-signature': last.signature }, rawBody: last.rawBody }, res, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    nextCalled = false;
    mw({ headers: { 'x-eidasforge-signature': 't=1,v1=deadbeef' }, rawBody: last.rawBody }, res, () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(statusOut, 401);
  });

  await t.test('55. Async CLI validate-lei, validate-rpid & lint-purpose exit codes 0 and 2', async () => {
    const okLei = await runCli(['validate-lei', computeIso17442Lei('529900CLILEITEST01')]);
    assert.equal(okLei.code, 0);
    const badLei = await runCli(['validate-lei', 'INVALID']);
    assert.equal(badLei.code, 2);

    const okRp = await runCli(['validate-rpid', 'EU.RP.DE.CLITEST01']);
    assert.equal(okRp.code, 0);

    const okLint = await runCli(['lint-purpose', '--purpose', 'AGE_VERIFICATION', '--attrs', 'age_over_18,pseudonym_id', '--unlink', 'ZKP_PREDICATE']);
    assert.equal(okLint.code, 0);
    const badLint = await runCli(['lint-purpose', '--purpose', 'AGE_VERIFICATION', '--attrs', 'age_over_18,birth_date']);
    assert.equal(badLint.code, 2);
  });

  await t.test('56. Async CLI eidas-gate, verify-sdjwt & verify-cert exit codes 0 and 2', async () => {
    const jwksFile = path.join(tmpDir, 'jwks.json');
    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    fs.writeFileSync(jwksFile, JSON.stringify(jwks.body), 'utf8');

    const gatePass = await runCli(['eidas-gate', '--rp', testRpId, '--url', baseUrl, '--api-key', ADMIN_KEY]);
    assert.equal(gatePass.code, 0);

    const rps = await reqJson(baseUrl, 'GET', '/api/rps');
    const uncert = rps.body.relyingParties.find((r) => r.eudiRpId === 'EU.RP.DE.FORMULAT01');
    const gateFail = await runCli(['eidas-gate', '--rp', uncert.id, '--url', baseUrl, '--api-key', ADMIN_KEY]);
    assert.equal(gateFail.code, 2);

    const certOk = await runCli(['verify-cert', '--cert', edrp1Cert, '--jwks', jwksFile, '--prefix', 'EDRP1']);
    assert.equal(certOk.code, 0);
    const certBad = await runCli(['verify-cert', '--cert', `${edrp1Cert}tamper`, '--jwks', jwksFile, '--prefix', 'EDRP1']);
    assert.equal(certBad.code, 2);

    const activeKey = getActiveSigningKey(app.store.getState());
    const pres = createSdJwtPresentation({
      issuerKeyRecord: activeKey,
      disclosableClaims: { age_over_18: true },
      discloseKeys: ['age_over_18'],
    });
    const sdOk = await runCli(['verify-sdjwt', '--token', pres.compact, '--jwks', jwksFile, '--attrs', 'age_over_18']);
    assert.equal(sdOk.code, 0);
  });

  await t.test('57. Tamper-Evident SHA-256 Audit Chain integrity & tamper detection', async () => {
    const audit = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(audit.status, 200);
    assert.equal(audit.body.chain.valid, true);
    assert.ok(audit.body.chain.count >= 25);

    const clone = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    clone[2].action = 'TAMPERED_ACTION';
    const broken = verifyAuditChain(clone);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAt, 2);
  });

  await t.test('58. Strict CSP Hygiene across HTML & JS assets (zero inline scripts/styles/handlers/innerHTML)', async () => {
    for (const route of ['/', '/portal']) {
      const res = await fetch(`${baseUrl}${route}`);
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      const html = await res.text();
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), `Inline <script> found on ${route}`);
      assert.ok(!/<style[\s>]/i.test(html), `Inline <style> found on ${route}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(html), `Inline event handler found on ${route}`);
      assert.ok(!/\sstyle\s*=/i.test(html), `Inline style attribute found on ${route}`);
    }
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', file), 'utf8');
      assert.ok(!src.includes('innerHTML'), `innerHTML forbidden in ${file}`);
      assert.ok(!src.includes('outerHTML'), `outerHTML forbidden in ${file}`);
      assert.ok(!src.includes('insertAdjacentHTML'), `insertAdjacentHTML forbidden in ${file}`);
      assert.ok(!/\beval\s*\(/.test(src), `eval() forbidden in ${file}`);
    }
  });

  await t.test('59. 100% UI-to-API Route Parity across app.js, portal.js & widget.js vs server.js', async () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8').replace(/\\\//g, '/');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const foundRoutes = new Set();

    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-zA-Z0-9_${}/.-]+)['"`]/g);
      for (const m of matches) {
        foundRoutes.add(m[1]);
      }
    }
    assert.ok(foundRoutes.size >= 20, `Expected >=20 UI API routes, found ${foundRoutes.size}`);

    for (const route of foundRoutes) {
      const normalized = route.replace(/\$\{[^}]+\}/g, ':id');
      if (normalized.includes(':id')) {
        const parts = normalized.split(':id');
        assert.ok(
          serverSrc.includes(parts[0]) && (!parts[1] || serverSrc.includes(parts[1])),
          `Dynamic UI route ${route} missing in server.js`
        );
      } else {
        assert.ok(serverSrc.includes(normalized), `Static UI route ${route} missing in server.js`);
      }
    }
  });

  await t.test('60. AtomicStore Cold-Restart Persistence preserves RPs, certificates, vault & SHA-256 audit chain', async () => {
    app.sseHub.closeAll();
    await new Promise((r) => app.server.close(r));

    const restarted = createApp({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((r) => restarted.server.listen(0, '127.0.0.1', r));
    const newUrl = `http://127.0.0.1:${restarted.server.address().port}`;
    try {
      const rps = await reqJson(newUrl, 'GET', '/api/rps');
      assert.equal(rps.status, 200);
      assert.ok(rps.body.relyingParties.some((r) => r.id === testRpId && r.registrationStatus === 'CERTIFIED'));

      const audit = await reqJson(newUrl, 'GET', '/api/audit');
      assert.equal(audit.body.chain.valid, true);

      const jwks = await reqJson(newUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
      assert.equal(verifyRpCertificate(edrp1Cert, jwks.body).valid, true);
      assert.equal(verifyPresentationCertificate(edvp1Cert, jwks.body).valid, true);
      assert.equal(verifyQtspCertificate(edqt1Cert, jwks.body).valid, true);
      assert.equal(verifyQesCertificate(edqs1Cert, jwks.body).valid, true);
      assert.equal(verifyIncidentCertificate(edin1Cert, jwks.body).valid, true);
      assert.equal(verifyWaiverCertificate(edwa1Cert, jwks.body).valid, true);
      assert.equal(verifyPostureCertificate(edpr1Cert, jwks.body).valid, true);
    } finally {
      restarted.sseHub.closeAll();
      await new Promise((r) => restarted.server.close(r));
    }
  });
});
