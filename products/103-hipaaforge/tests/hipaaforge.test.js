'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createApp } = require('../src/server');
const {
  HIPAA_CONTROLS_CATALOG,
  MANDATORY_BAA_CLAUSES,
  validateNpi,
  validateEin,
  classifyHipaaEntity,
  scanForPhiIdentifiers,
  scoreSraRisk,
  lintBaaClauses,
  adjudicateBreachLoProCo,
  evaluateRestoreDrill,
} = require('../src/hipaa-engine');
const { validateOutboundUrl, verifyAuditChain, sha256Hex, canonicalStringify } = require('../src/security');
const {
  HIPAAForgeClient,
  verifySraCertificate,
  verifyBaaCertificate,
  verifyBreachCertificate,
  verifyRiskCloseoutCertificate,
  verifyAccessReviewCertificate,
  verifyRestoreDrillCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireHipaaCompliant,
  hipaaForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_ROOT, 'bin', 'hipaaforge.js');

function startHttpServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function stopHttpServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function reqRaw(baseUrl, method, route, { apiKey = 'hipaa_adm_demo_001', body = undefined, headers = {} } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  let payload;
  if (body !== undefined) {
    hdrs['Content-Type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, { method, headers: hdrs, body: payload });
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, buf, text, json };
}

function createMockExpressRes() {
  return {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(data) {
      this.body = data;
      return this;
    },
  };
}

test('HIPAAForge Commercial Verification Suite (60 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hipaaforge-test-'));
  const dataPath = path.join(tmpDir, 'hipaaforge-state.json');

  const app = createApp({ dataPath, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await app.listen(0, '127.0.0.1');

  const receivedWebhooks = [];
  const sinkServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({ headers: req.headers, rawBody, body: JSON.parse(rawBody) });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"received":true}');
    });
  });
  const sinkUrl = await startHttpServer(sinkServer);

  t.after(async () => {
    await app.close();
    await stopHttpServer(sinkServer);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdEntityId = null;
  let createdCriticalRiskId = null;
  let createdBaaId = null;
  let createdMajorBreachId = null;
  let createdSub500BreachId = null;
  let createdAccessReviewId = null;
  let createdDrillId = null;
  let createdWaiverId = null;
  let createdVaultDocId = null;
  let createdInviteId = null;
  let createdInviteToken = null;
  let createdWebhookId = null;
  let createdWebhookSecret = null;
  let createdWebhookPrevSecret = null;
  let createdDeliveryId = null;
  let oldSraCertToken = null;

  await t.test('01. Health endpoint & strict security headers', async () => {
    const res = await reqRaw(baseUrl, 'GET', '/health', { apiKey: null });
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'HIPAAForge');
    assert.equal(res.json.entities, 2);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
    assert.match(res.headers.get('content-security-policy'), /style-src 'self'/);
  });

  await t.test('02. Authentic CMS NPI ISO/IEC 7812 Luhn validator with US 80840 prefix', () => {
    const type1 = validateNpi('1457829103');
    assert.equal(type1.valid, true);
    assert.equal(type1.entityCategory, 'TYPE_1_INDIVIDUAL_OR_PROVIDER');

    const type2 = validateNpi('2000000002');
    assert.equal(type2.valid, true);
    assert.equal(type2.entityCategory, 'TYPE_2_ORGANIZATION');

    assert.equal(validateNpi('1457829104').valid, false);
    assert.equal(validateNpi('3457829103').valid, false);
    assert.equal(validateNpi('12345').valid, false);
  });

  await t.test('03. IRS EIN format & invalid campus prefix validator', () => {
    const ok = validateEin('84-2910482');
    assert.equal(ok.valid, true);
    assert.equal(ok.ein, '84-2910482');
    assert.equal(validateEin('842910482').valid, true);
    assert.equal(validateEin('07-1234567').valid, false);
    assert.equal(validateEin('00-9999999').valid, false);
    assert.equal(validateEin('ABC-123456').valid, false);
  });

  await t.test('04. HIPAA Entity classifier determines OCR scrutiny tier & 2025 NPRM deadlines', () => {
    const ba = classifyHipaaEntity({
      entityType: 'BUSINESS_ASSOCIATE',
      storesEphi: true,
      usesSubcontractors: true,
      annualEphiRecords: 600000,
    });
    assert.equal(ba.ocrAuditTier, 'HIGH_SCRUTINY_OCR_TIER_1');
    assert.equal(ba.requiresBaaFlowDown, true);
    assert.equal(ba.breachAuthority, 'NOTIFY_COVERED_ENTITY');
    assert.equal(ba.statutoryRetentionYears, 6);
    assert.equal(ba.maxRestoreRtoHours, 72);
    assert.equal(ba.maxTerminationRevocationHours, 24);

    const ce = classifyHipaaEntity({ entityType: 'COVERED_ENTITY_PROVIDER', annualEphiRecords: 75000 });
    assert.equal(ce.ocrAuditTier, 'ELEVATED_OCR_TIER_2');
    assert.equal(ce.breachAuthority, 'HHS_OCR_DIRECT');
  });

  await t.test('05. HIPAA Safe Harbor 18-Identifiers PHI Leak Scanner detects raw PHI', () => {
    const clean = scanForPhiIdentifiers('Q4 FHIR enclave penetration test executive attestation');
    assert.equal(clean.ePhiSafe, true);
    assert.equal(clean.findingCount, 0);

    const leaky = scanForPhiIdentifiers('Patient Jane Doe SSN 123-45-6789 MRN-984721 DOB: 04/12/1982 diagnosis@clinic.org');
    assert.equal(leaky.ePhiSafe, false);
    assert.ok(leaky.findingCount >= 4);
  });

  await t.test('06. Seeded initial state & 24-control 45 CFR §164 / 2025 NPRM catalog', async () => {
    const cat = await reqRaw(baseUrl, 'GET', '/api/catalog');
    assert.equal(cat.status, 200);
    assert.equal(cat.json.controls.length, 24);
    assert.equal(cat.json.mandatoryBaaClauses.length, 8);

    const g1 = await reqRaw(baseUrl, 'GET', '/api/entities/ent_telehealth_001/hipaa-gate');
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');
    assert.equal(g1.json.readinessPct, '100.00');
    assert.equal(g1.json.nprmReadinessPct, '100.00');

    const g2 = await reqRaw(baseUrl, 'GET', '/api/entities/ent_midwest_002/hipaa-gate');
    assert.equal(g2.status, 200);
    assert.equal(g2.json.decision, 'BLOCKED');
    assert.equal(g2.json.blockers.length, 7);
  });

  await t.test('07. Public stateless HIPAA calculators & offline verifier endpoints', async () => {
    const r1 = await reqRaw(baseUrl, 'POST', '/api/tools/validate-npi', { apiKey: null, body: { npi: '1457829103' } });
    assert.equal(r1.status, 200);
    assert.equal(r1.json.valid, true);

    const r2 = await reqRaw(baseUrl, 'POST', '/api/tools/validate-ein', { apiKey: null, body: { ein: '84-2910482' } });
    assert.equal(r2.json.valid, true);

    const r3 = await reqRaw(baseUrl, 'POST', '/api/tools/classify-entity', { apiKey: null, body: { entityType: 'HYBRID_ENTITY' } });
    assert.equal(r3.json.entityType, 'HYBRID_ENTITY');

    const r4 = await reqRaw(baseUrl, 'POST', '/api/tools/scan-phi', { apiKey: null, body: { text: 'SSN 123-45-6789' } });
    assert.equal(r4.json.ePhiSafe, false);

    const r5 = await reqRaw(baseUrl, 'POST', '/api/tools/loproco-simulate', {
      apiKey: null,
      body: { individualsAffected: 750, encryptedNistSafeHarbor: false, natureAndExtentOfPhi: 'CLINICAL_DIAGNOSIS_SSN' },
    });
    assert.equal(r5.json.isMajorBreach500Plus, true);

    const r6 = await reqRaw(baseUrl, 'POST', '/api/tools/lint-baa', {
      apiKey: null,
      body: { clauses: MANDATORY_BAA_CLAUSES, breachNoticeHours: 24 },
    });
    assert.equal(r6.json.compliant, true);
  });

  await t.test('08. Auth enforcement (401 missing key) & Read-Only AUDITOR blocked from writes (403)', async () => {
    const noAuth = await reqRaw(baseUrl, 'GET', '/api/overview', { apiKey: null });
    assert.equal(noAuth.status, 401);
    assert.equal(noAuth.json.code, 'UNAUTHORIZED');

    const audWrite = await reqRaw(baseUrl, 'POST', '/api/entities', {
      apiKey: 'hipaa_aud_demo_006',
      body: { name: 'Blocked Clinic', ein: '84-2910482' },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.code, 'FORBIDDEN_ROLE');
  });

  await t.test('09. Entity registration validates Provider NPI requirement, Luhn checksum & duplicate ID', async () => {
    const noNpiProvider = await reqRaw(baseUrl, 'POST', '/api/entities', {
      apiKey: 'hipaa_eng_demo_004',
      body: { name: 'No NPI Clinic', entityType: 'COVERED_ENTITY_PROVIDER', ein: '84-2910482' },
    });
    assert.equal(noNpiProvider.status, 400);
    assert.equal(noNpiProvider.json.code, 'NPI_REQUIRED_FOR_PROVIDER');

    const badNpi = await reqRaw(baseUrl, 'POST', '/api/entities', {
      apiKey: 'hipaa_eng_demo_004',
      body: { name: 'Bad NPI Clinic', entityType: 'COVERED_ENTITY_PROVIDER', ein: '84-2910482', npi: '1457829109' },
    });
    assert.equal(badNpi.status, 400);
    assert.equal(badNpi.json.code, 'INVALID_NPI');

    const dup = await reqRaw(baseUrl, 'POST', '/api/entities', {
      apiKey: 'hipaa_eng_demo_004',
      body: { id: 'ent_telehealth_001', name: 'Dup Entity', entityType: 'BUSINESS_ASSOCIATE', ein: '84-2910482' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'ENTITY_ALREADY_EXISTS');
  });

  await t.test('10. Register new Business Associate entity with valid Type-2 NPI & 0.00% initial controls', async () => {
    const res = await reqRaw(baseUrl, 'POST', '/api/entities', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        name: 'Cascade FHIR Analytics <script>alert(1)</script>',
        entityType: 'BUSINESS_ASSOCIATE',
        entityScope: 'TELEHEALTH_BA',
        ein: '94-3827165',
        npi: '2000000002',
        securityOfficer: 'Dr. Elena Vance',
        usesSubcontractors: true,
        annualEphiRecords: 250000,
      },
    });
    assert.equal(res.status, 201);
    createdEntityId = res.json.id;
    assert.equal(res.json.npi, '2000000002');
    assert.equal(res.json.status, 'PENDING_SRA');

    const ctrls = await reqRaw(baseUrl, 'GET', `/api/entities/${createdEntityId}/controls`);
    assert.equal(ctrls.status, 200);
    assert.equal(ctrls.json.readinessPct, '0.00');
    assert.equal(ctrls.json.totalControls, 24);
  });

  await t.test('11. Strict Dual-Control SoD & incomplete NPRM controls block Annual SRA certification', async () => {
    // Engineer lacks sra:certify (403); Admin self-cert check on an entity Admin created would fail SoD,
    // and SECURITY_OFFICER trying to certify before controls are 100% fails 409
    const incomplete = await reqRaw(baseUrl, 'POST', `/api/entities/${createdEntityId}/certify-sra`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(incomplete.status, 409);
    assert.equal(incomplete.json.code, 'NPRM_MANDATORY_CONTROLS_INCOMPLETE');

    // Create a temp entity as SECURITY_OFFICER to prove creator cannot self-certify (403 SOD_VIOLATION)
    const selfEnt = await reqRaw(baseUrl, 'POST', '/api/entities', {
      apiKey: 'hipaa_sec_demo_002',
      body: { name: 'Self-Cert Guard Check', entityType: 'BUSINESS_ASSOCIATE', entityScope: 'TELEHEALTH_BA', ein: '84-2910482' },
    });
    const sodErr = await reqRaw(baseUrl, 'POST', `/api/entities/${selfEnt.json.id}/certify-sra`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(sodErr.status, 403);
    assert.equal(sodErr.json.code, 'SOD_VIOLATION');
  });

  await t.test('12. Implement all 24 45 CFR §164 / 2025 NPRM controls to achieve 100.00% readiness', async () => {
    for (const ctrl of HIPAA_CONTROLS_CATALOG) {
      const upd = await reqRaw(
        baseUrl,
        'PUT',
        `/api/entities/${createdEntityId}/controls/${encodeURIComponent(ctrl.id)}`,
        {
          apiKey: 'hipaa_eng_demo_004',
          body: { status: 'IMPLEMENTED', evidenceRef: `EVD-${ctrl.id}` },
        }
      );
      assert.equal(upd.status, 200);
    }
    const check = await reqRaw(baseUrl, 'GET', `/api/entities/${createdEntityId}/controls`);
    assert.equal(check.json.readinessPct, '100.00');
    assert.equal(check.json.nprmReadinessPct, '100.00');
    assert.equal(check.json.gaps.length, 0);
  });

  await t.test('13. NIST SP 800-30 SRA Risk Scoring (5x5 matrix, SLA windows & exact BigInt cents)', async () => {
    assert.equal(scoreSraRisk({ likelihood: 5, impact: 5 }).slaDays, 15);
    assert.equal(scoreSraRisk({ likelihood: 4, impact: 3 }).slaDays, 30);
    assert.equal(scoreSraRisk({ likelihood: 3, impact: 2 }).slaDays, 90);
    assert.equal(scoreSraRisk({ likelihood: 1, impact: 2 }).slaDays, 180);

    const res = await reqRaw(baseUrl, 'POST', '/api/risks', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        controlId: '164.312(a)(2)(iv)',
        assetName: 'FHIR Staging Bucket',
        title: '=CMD|\' /C calc\'!A0 Unencrypted FHIR staging volume',
        likelihood: 5,
        impact: 4,
        remediationBudgetCents: '9007199254740993', // > Number.MAX_SAFE_INTEGER to prove BigInt safety
      },
    });
    assert.equal(res.status, 201);
    createdCriticalRiskId = res.json.id;
    assert.equal(res.json.severity, 'CRITICAL');
    assert.equal(res.json.slaDays, 15);
    assert.equal(res.json.remediationBudgetCents, '9007199254740993');
  });

  await t.test('14. Raw PHI Guard blocks SSN/MRN/DOB inside SRA risk title & description (400)', async () => {
    const res = await reqRaw(baseUrl, 'POST', '/api/risks', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        title: 'Exposed chart for MRN-554321 with SSN 123-45-6789',
        likelihood: 4,
        impact: 4,
      },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'RAW_PHI_IN_RISK_BLOCKED');
  });

  await t.test('15. Open CRITICAL SRA risk blocks Annual SRA certification (409)', async () => {
    const res = await reqRaw(baseUrl, 'POST', `/api/entities/${createdEntityId}/certify-sra`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'OPEN_CRITICAL_SRA_RISKS');
  });

  await t.test('16. SRA Risk closeout enforces SoD, evidence requirement, HPRM1 cert & double-close guard', async () => {
    const noEv = await reqRaw(baseUrl, 'POST', `/api/risks/${createdCriticalRiskId}/close`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(noEv.status, 400);
    assert.equal(noEv.json.code, 'REMEDIATION_EVIDENCE_REQUIRED');

    // Create another risk as SECURITY_OFFICER to verify self-close SoD block
    const secRisk = await reqRaw(baseUrl, 'POST', '/api/risks', {
      apiKey: 'hipaa_sec_demo_002',
      body: { entityId: createdEntityId, title: 'Low priority doc typo', likelihood: 1, impact: 1 },
    });
    const sodClose = await reqRaw(baseUrl, 'POST', `/api/risks/${secRisk.json.id}/close`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { remediationEvidenceRef: 'SELF-CLOSE' },
    });
    assert.equal(sodClose.status, 403);
    assert.equal(sodClose.json.code, 'SOD_VIOLATION');

    const closed = await reqRaw(baseUrl, 'POST', `/api/risks/${createdCriticalRiskId}/close`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { remediationEvidenceRef: 'KMS-AES256-ENFORCED-2026' },
    });
    assert.equal(closed.status, 200);
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const ver = verifyRiskCloseoutCertificate(closed.json.certificate.certificate, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.prefix, 'HPRM1');

    const dbl = await reqRaw(baseUrl, 'POST', `/api/risks/${createdCriticalRiskId}/close`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { remediationEvidenceRef: 'AGAIN' },
    });
    assert.equal(dbl.status, 409);
    assert.equal(dbl.json.code, 'RISK_ALREADY_CLOSED');
  });

  await t.test('17. Annual SRA certification succeeds & issues offline-verifiable Ed25519 HPRA1 cert', async () => {
    const res = await reqRaw(baseUrl, 'POST', `/api/entities/${createdEntityId}/certify-sra`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { methodology: 'NIST SP 800-30 Rev. 1' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.entity.status, 'SRA_CERTIFIED');
    oldSraCertToken = res.json.certificate.certificate;

    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const ver = verifySraCertificate(oldSraCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.entityId, createdEntityId);
    assert.equal(ver.payload.nprmReadinessPct, '100.00');
  });

  await t.test('18. BAA Clause Linter (45 CFR §164.504(e) & 2025 NPRM) detects missing clauses, >60d SLA & expiry', () => {
    const ok = lintBaaClauses({
      clauses: MANDATORY_BAA_CLAUSES,
      breachNoticeHours: 24,
      subcontractorFlowDownRequired: true,
      expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
    });
    assert.equal(ok.compliant, true);

    const badSla = lintBaaClauses({ clauses: MANDATORY_BAA_CLAUSES, breachNoticeHours: 2000 });
    assert.equal(badSla.compliant, false);
    assert.equal(badSla.breachNoticeValid, false);

    const expired = lintBaaClauses({
      clauses: MANDATORY_BAA_CLAUSES.slice(0, 5),
      breachNoticeHours: 24,
      subcontractorFlowDownRequired: true,
      expiresAt: '2020-01-01T00:00:00.000Z',
    });
    assert.equal(expired.compliant, false);
    assert.equal(expired.expired, true);
    assert.equal(expired.missingClauses.length, 3);
  });

  await t.test('19. Non-compliant BAA blocked from execution (409 BAA_CLAUSES_NON_COMPLIANT)', async () => {
    const draft = await reqRaw(baseUrl, 'POST', '/api/baas', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        counterpartyName: 'Incomplete Subcontractor LLC',
        counterpartyEin: '94-3827165',
        clauses: ['PERMITTED_USES'],
        breachNoticeHours: 48,
        subcontractorFlowDownRequired: true,
      },
    });
    assert.equal(draft.status, 201);
    assert.equal(draft.json.clausesCompliant, false);

    const execBad = await reqRaw(baseUrl, 'POST', `/api/baas/${draft.json.id}/execute`, {
      apiKey: 'hipaa_prv_demo_003',
      body: {},
    });
    assert.equal(execBad.status, 409);
    assert.equal(execBad.json.code, 'BAA_CLAUSES_NON_COMPLIANT');

    // Clean up non-compliant BAA from test entity state after verifying gate enforcement
    app.store.mutate((st) => {
      st.baas = st.baas.filter((b) => b.id !== draft.json.id);
    });
  });

  await t.test('20. Compliant BAA (default 24h SLA) enforces Dual-Control SoD & issues Ed25519 HPBA1 cert', async () => {
    const draft = await reqRaw(baseUrl, 'POST', '/api/baas', {
      apiKey: 'hipaa_prv_demo_003',
      body: {
        entityId: createdEntityId,
        counterpartyName: 'Snowflake HIPAA Cloud Subcontractor',
        counterpartyEin: '94-3827165',
        relationshipRole: 'SUBCONTRACTOR_BA',
        clauses: MANDATORY_BAA_CLAUSES,
        subcontractorFlowDownRequired: true,
      },
    });
    assert.equal(draft.status, 201);
    assert.equal(draft.json.breachNoticeHours, 24);
    assert.equal(draft.json.clausesCompliant, true);
    createdBaaId = draft.json.id;

    // Creator (PRIVACY_OFFICER) cannot self-execute
    const sod = await reqRaw(baseUrl, 'POST', `/api/baas/${createdBaaId}/execute`, {
      apiKey: 'hipaa_prv_demo_003',
      body: {},
    });
    assert.equal(sod.status, 403);
    assert.equal(sod.json.code, 'SOD_VIOLATION');

    // SECURITY_OFFICER counter-executes
    const exec = await reqRaw(baseUrl, 'POST', `/api/baas/${createdBaaId}/execute`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { counterpartySignatory: 'Chief Legal Officer' },
    });
    assert.equal(exec.status, 200);
    assert.equal(exec.json.baa.status, 'EXECUTED');
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyBaaCertificate(exec.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('21. HITECH Safe Harbor Encryption Rule (NIST SP 800-111) vs compromised key override', () => {
    const exempt = adjudicateBreachLoProCo({
      individualsAffected: 5000,
      encryptedNistSafeHarbor: true,
      encryptionKeyCompromised: false,
      natureAndExtentOfPhi: 'CLINICAL_DIAGNOSIS_SSN',
    });
    assert.equal(exempt.safeHarborExempt, true);
    assert.equal(exempt.determination, 'SAFE_HARBOR_EXEMPT');
    assert.equal(exempt.compromiseProbabilityScore, 0);
    assert.equal(exempt.estimatedMaxPenaltyCents, '0');

    const keyLost = adjudicateBreachLoProCo({
      individualsAffected: 5000,
      encryptedNistSafeHarbor: true,
      encryptionKeyCompromised: true,
      natureAndExtentOfPhi: 'CLINICAL_DIAGNOSIS_SSN',
      unauthorizedPerson: 'EXTERNAL_RANSOMWARE_ACTOR',
      actuallyAcquiredOrViewed: 'YES_EXFILTRATED',
      mitigationExtent: 'NONE',
    });
    assert.equal(keyLost.safeHarborExempt, false);
    assert.equal(keyLost.determination, 'REPORTABLE_BREACH');
    assert.equal(keyLost.isMajorBreach500Plus, true);
  });

  await t.test('22. HITECH 4-Factor LoProCo Low Probability of Compromise (< 35 score) determination', () => {
    const low = adjudicateBreachLoProCo({
      individualsAffected: 12,
      encryptedNistSafeHarbor: false,
      natureAndExtentOfPhi: 'LIMITED_DATASET',
      unauthorizedPerson: 'ANOTHER_HIPAA_COVERED_ENTITY',
      actuallyAcquiredOrViewed: 'NO_FORENSICALLY_PROVEN',
      mitigationExtent: 'IMMEDIATE_RECALL_VERIFIED',
    });
    assert.equal(low.determination, 'LOW_PROBABILITY_OF_COMPROMISE');
    assert.equal(low.presumptionOfBreach, false);
    assert.equal(low.compromiseProbabilityScore, 21);
  });

  await t.test('23. HITECH >=500 Major Breach Wall-of-Shame, 60-day clock & exact BigInt CMP annual cap', () => {
    const major = adjudicateBreachLoProCo({
      individualsAffected: 1200,
      encryptedNistSafeHarbor: false,
      natureAndExtentOfPhi: 'BEHAVIORAL_HEALTH_HIV_SUD',
      unauthorizedPerson: 'EXTERNAL_RANSOMWARE_ACTOR',
      actuallyAcquiredOrViewed: 'YES_EXFILTRATED',
      mitigationExtent: 'NONE',
      cmpTier: 'TIER_4_WILLFUL_UNCORRECTED',
    });
    assert.equal(major.isMajorBreach500Plus, true);
    assert.equal(major.wallOfShameListingRequired, true);
    assert.equal(major.mediaNoticeRequired, true);
    assert.equal(major.hhsOcrImmediateNoticeRequired, true);
    assert.equal(major.estimatedMaxPenaltyCents, '213483100'); // $2,134,831 statutory annual cap
    assert.equal(major.estimatedMinPenaltyCents, '213483100');
  });

  await t.test('24. Raw PHI Guard blocks patient SSN/MRN inside breach summary text (400)', async () => {
    const res = await reqRaw(baseUrl, 'POST', '/api/breaches', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        incidentTitle: 'Billing leak involving SSN 999-88-7766',
        individualsAffected: 10,
      },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'RAW_PHI_IN_BREACH_SUMMARY_BLOCKED');
  });

  await t.test('25. Major >=500 breach enforces SoD & requires HHS OCR + Media + Individual notices -> HPBR1', async () => {
    const rep = await reqRaw(baseUrl, 'POST', '/api/breaches', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        incidentTitle: 'Unencrypted FHIR export bucket (>=500 individuals)',
        individualsAffected: 850,
        encryptedNistSafeHarbor: false,
        natureAndExtentOfPhi: 'CLINICAL_DIAGNOSIS_SSN',
        unauthorizedPerson: 'UNAUTHORIZED_PUBLIC',
        actuallyAcquiredOrViewed: 'YES_EXFILTRATED',
        mitigationExtent: 'PARTIAL',
      },
    });
    assert.equal(rep.status, 201);
    createdMajorBreachId = rep.json.id;
    assert.equal(rep.json.isMajorBreach500Plus, true);

    // Missing media/OCR notices -> 409
    const partial = await reqRaw(baseUrl, 'POST', `/api/breaches/${createdMajorBreachId}/certify`, {
      apiKey: 'hipaa_prv_demo_003',
      body: { individualsNotified: true },
    });
    assert.equal(partial.status, 409);
    assert.equal(partial.json.code, 'MAJOR_BREACH_NOTICES_INCOMPLETE');

    // Full statutory notices -> HPBR1 certificate
    const certRes = await reqRaw(baseUrl, 'POST', `/api/breaches/${createdMajorBreachId}/certify`, {
      apiKey: 'hipaa_prv_demo_003',
      body: {
        hhsOcrTrackingNumber: 'OCR-2026-99421',
        mediaNotified: true,
        individualsNotified: true,
      },
    });
    assert.equal(certRes.status, 200);
    assert.equal(certRes.json.breach.status, 'NOTIFIED_AND_CERTIFIED');
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyBreachCertificate(certRes.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('26. Sub-500 reportable breach enforces Individual Notice (409) & Annual Log deadline', async () => {
    const rep = await reqRaw(baseUrl, 'POST', '/api/breaches', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        incidentTitle: 'Misdirected lab summary (120 individuals)',
        individualsAffected: 120,
        encryptedNistSafeHarbor: false,
        natureAndExtentOfPhi: 'BILLING_DEMOGRAPHICS',
        unauthorizedPerson: 'UNAUTHORIZED_VENDOR',
        actuallyAcquiredOrViewed: 'YES_VIEWED',
        mitigationExtent: 'PARTIAL',
      },
    });
    assert.equal(rep.status, 201);
    createdSub500BreachId = rep.json.id;
    assert.equal(rep.json.isMajorBreach500Plus, false);
    assert.equal(rep.json.hhsOcrAnnualLogOnly, true);

    const missInd = await reqRaw(baseUrl, 'POST', `/api/breaches/${createdSub500BreachId}/certify`, {
      apiKey: 'hipaa_prv_demo_003',
      body: {},
    });
    assert.equal(missInd.status, 409);
    assert.equal(missInd.json.code, 'INDIVIDUAL_NOTICE_REQUIRED');

    const ok = await reqRaw(baseUrl, 'POST', `/api/breaches/${createdSub500BreachId}/certify`, {
      apiKey: 'hipaa_prv_demo_003',
      body: { individualsNotified: true },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.breach.status, 'NOTIFIED_AND_CERTIFIED');
  });

  await t.test('27. Non-compliant Minimum-Necessary Access Review blocked from attestation (409)', async () => {
    const bad = await reqRaw(baseUrl, 'POST', '/api/access-reviews', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        reviewPeriod: '2026-Q3',
        totalEphiUsers: 90,
        excessPrivilegeCount: 2,
        terminatedCount: 3,
        terminatedWithin24hCount: 2,
        mfaEnforcedPct: 98,
      },
    });
    assert.equal(bad.status, 201);
    assert.equal(bad.json.compliant, false);

    const att = await reqRaw(baseUrl, 'POST', `/api/access-reviews/${bad.json.id}/attest`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(att.status, 409);
    assert.equal(att.json.code, 'ACCESS_REVIEW_NON_COMPLIANT');
  });

  await t.test('28. Compliant Minimum-Necessary Access Review enforces SoD & issues Ed25519 HPMN1 cert', async () => {
    const rec = await reqRaw(baseUrl, 'POST', '/api/access-reviews', {
      apiKey: 'hipaa_sec_demo_002',
      body: {
        entityId: createdEntityId,
        reviewPeriod: '2026-Q4',
        totalEphiUsers: 95,
        excessPrivilegeCount: 0,
        terminatedCount: 5,
        terminatedWithin24hCount: 5,
        mfaEnforcedPct: 100,
      },
    });
    assert.equal(rec.status, 201);
    createdAccessReviewId = rec.json.id;

    const sod = await reqRaw(baseUrl, 'POST', `/api/access-reviews/${createdAccessReviewId}/attest`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(sod.status, 403);
    assert.equal(sod.json.code, 'SOD_VIOLATION');

    const att = await reqRaw(baseUrl, 'POST', `/api/access-reviews/${createdAccessReviewId}/attest`, {
      apiKey: 'hipaa_prv_demo_003',
      body: {},
    });
    assert.equal(att.status, 200);
    assert.equal(att.json.review.status, 'ATTESTED');
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyAccessReviewCertificate(att.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('29. 2025 NPRM 72-Hour ePHI Restore Drill rejects >72h RTO or non-immutable backups (409)', async () => {
    const evalFail = evaluateRestoreDrill({ actualRtoHours: 96, immutableBackupVerified: false, checksumIntegrityVerified: false });
    assert.equal(evalFail.compliant, false);
    assert.ok(evalFail.issues.length >= 3);

    const bad = await reqRaw(baseUrl, 'POST', '/api/restore-drills', {
      apiKey: 'hipaa_eng_demo_004',
      body: {
        entityId: createdEntityId,
        systemName: 'FHIR Cluster Slow Drill',
        actualRtoHours: 80,
        immutableBackupVerified: true,
        checksumIntegrityVerified: true,
      },
    });
    assert.equal(bad.status, 201);
    assert.equal(bad.json.compliant, false);

    const certBad = await reqRaw(baseUrl, 'POST', `/api/restore-drills/${bad.json.id}/certify`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(certBad.status, 409);
    assert.equal(certBad.json.code, 'RESTORE_DRILL_NON_COMPLIANT');
  });

  await t.test('30. Compliant <=72h ePHI Restore Drill enforces SoD & issues Ed25519 HPDR1 cert', async () => {
    const rec = await reqRaw(baseUrl, 'POST', '/api/restore-drills', {
      apiKey: 'hipaa_sec_demo_002',
      body: {
        entityId: createdEntityId,
        systemName: 'Cascade FHIR Aurora ePHI Cluster',
        actualRtoHours: 3.5,
        immutableBackupVerified: true,
        checksumIntegrityVerified: true,
      },
    });
    assert.equal(rec.status, 201);
    createdDrillId = rec.json.id;

    const sod = await reqRaw(baseUrl, 'POST', `/api/restore-drills/${createdDrillId}/certify`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(sod.status, 403);
    assert.equal(sod.json.code, 'SOD_VIOLATION');

    const cert = await reqRaw(baseUrl, 'POST', `/api/restore-drills/${createdDrillId}/certify`, {
      apiKey: 'hipaa_prv_demo_003',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.drill.status, 'CERTIFIED');
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyRestoreDrillCertificate(cert.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('31. Full HIPAA Gate evaluates PASS on newly onboarded compliant entity', async () => {
    const gate = await reqRaw(baseUrl, 'GET', `/api/entities/${createdEntityId}/hipaa-gate`);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.blockers.length, 0);
    assert.equal(gate.json.sraCertified, true);
  });

  await t.test('32. Non-Waivable Statutory Rule Guard blocks waivers for all 5 statutory HIPAA rules (403)', async () => {
    const forbidden = [
      'EPHI_ENCRYPTION_AT_REST',
      'MFA_EPHI_ACCESS',
      'BAA_REQUIRED_BEFORE_PHI',
      'HHS_OCR_60D_BREACH_NOTICE',
      'ANNUAL_SRA_MANDATORY',
    ];
    for (const ruleCode of forbidden) {
      const res = await reqRaw(baseUrl, 'POST', '/api/waivers', {
        apiKey: 'hipaa_eng_demo_004',
        body: { entityId: createdEntityId, ruleCode, compensatingControl: 'Attempted bypass' },
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_RULE');
    }
  });

  await t.test('33. Compensating Control Waiver requires compensatingControl, SoD & issues Ed25519 HPWA1 cert', async () => {
    const noComp = await reqRaw(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'hipaa_eng_demo_004',
      body: { entityId: createdEntityId, ruleCode: 'LEGACY_MRI_AUTO_LOGOFF' },
    });
    assert.equal(noComp.status, 400);
    assert.equal(noComp.json.code, 'COMPENSATING_CONTROL_REQUIRED');

    const created = await reqRaw(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'hipaa_sec_demo_002',
      body: {
        entityId: createdEntityId,
        ruleCode: 'LEGACY_MRI_AUTO_LOGOFF',
        compensatingControl: 'Air-gapped clinical VLAN + badge-tap kiosk + 24/7 SIEM',
      },
    });
    assert.equal(created.status, 201);
    createdWaiverId = created.json.id;

    const sod = await reqRaw(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(sod.status, 403);

    const appv = await reqRaw(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      apiKey: 'hipaa_prv_demo_003',
      body: {},
    });
    assert.equal(appv.status, 200);
    assert.equal(appv.json.waiver.status, 'APPROVED');
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCertificate(appv.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('34. Global HHS OCR Investigation Freeze blocks mutations (423), forces Gate BLOCKED & releases', async () => {
    const on = await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'hipaa_sec_demo_002',
      body: { active: true, reason: 'HHS OCR Phase 3 Desk Audit' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.active, true);

    const blockedMut = await reqRaw(baseUrl, 'POST', '/api/risks', {
      apiKey: 'hipaa_eng_demo_004',
      body: { entityId: createdEntityId, title: 'Blocked during freeze' },
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.code, 'GLOBAL_OCR_FREEZE_ACTIVE');

    const gate = await reqRaw(baseUrl, 'GET', `/api/entities/${createdEntityId}/hipaa-gate`);
    assert.equal(gate.json.frozen, true);
    assert.equal(gate.json.decision, 'BLOCKED');

    const off = await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'hipaa_sec_demo_002',
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.active, false);
  });

  await t.test('35. Automated 24-Hour HIPAA Posture Radar issues HPPR1 cert, enforces 429 cooldown & force override', async () => {
    const r1 = await reqRaw(baseUrl, 'POST', '/api/radar/run', { apiKey: 'hipaa_sec_demo_002', body: {} });
    assert.equal(r1.status, 200);
    assert.ok(r1.json.entitiesEvaluated >= 3);
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyPostureCertificate(r1.json.certificate.certificate, jwks).valid, true);

    const r2 = await reqRaw(baseUrl, 'POST', '/api/radar/run', { apiKey: 'hipaa_sec_demo_002', body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const r3 = await reqRaw(baseUrl, 'POST', '/api/radar/run', { apiKey: 'hipaa_sec_demo_002', body: { force: true } });
    assert.equal(r3.status, 200);
  });

  await t.test('36. HHS OCR Phase 2/3 Audit Protocol JSON Compiler verifies canonical SHA-256 digest', async () => {
    const res = await reqRaw(baseUrl, 'GET', `/api/entities/${createdEntityId}/ocr-protocol`);
    assert.equal(res.status, 200);
    assert.equal(res.json.schema, 'HHS-OCR-HIPAA-AUDIT-PROTOCOL-v2026.1');
    assert.equal(res.json.safeguardPosture.totalControls, 24);
    assert.equal(res.json.safeguardPosture.readinessPct, '100.00');
    const copy = { ...res.json };
    const digest = copy.integrity.digestSha256;
    delete copy.integrity;
    assert.equal(sha256Hex(canonicalStringify(copy)), digest);
  });

  await t.test('37. Dual-Key Ed25519 JWKS Rotation keeps old certs valid while rejecting tampered tokens', async () => {
    const rot = await reqRaw(baseUrl, 'POST', '/api/keys/rotate', { apiKey: 'hipaa_sec_demo_002', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);

    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(jwks.keys.filter((k) => k.status === 'ACTIVE').length, 1);
    assert.equal(jwks.keys.filter((k) => k.status === 'VERIFY_ONLY').length, 1);

    // Old SRA cert signed before rotation still verifies cleanly
    assert.equal(verifySraCertificate(oldSraCertToken, jwks).valid, true);

    // Tampered token fails
    const parts = oldSraCertToken.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA`;
    assert.equal(verifySraCertificate(tampered, jwks).valid, false);
  });

  await t.test('38. 6-Year AES-256-GCM AAD Vault blocks raw PHI in title & encrypts/decrypts cleanly', async () => {
    const badTitle = await reqRaw(baseUrl, 'POST', '/api/vault', {
      apiKey: 'hipaa_sec_demo_002',
      body: {
        entityId: createdEntityId,
        title: 'Patient Chart SSN 123-45-6789',
        content: 'Encrypted artifact',
      },
    });
    assert.equal(badTitle.status, 400);
    assert.equal(badTitle.json.code, 'RAW_PHI_IN_METADATA_BLOCKED');

    const stored = await reqRaw(baseUrl, 'POST', '/api/vault', {
      apiKey: 'hipaa_sec_demo_002',
      body: {
        entityId: createdEntityId,
        docType: 'PENTEST_ATTESTATION',
        title: '2026 Annual ePHI Penetration Test Executive Summary',
        content: 'CONFIDENTIAL_SRA_EVIDENCE_ZERO_CRITICAL_FINDINGS',
      },
    });
    assert.equal(stored.status, 201);
    createdVaultDocId = stored.json.id;
    assert.equal(stored.json.retentionYears, 6);

    const dec = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL_SRA_EVIDENCE_ZERO_CRITICAL_FINDINGS');
  });

  await t.test('39. Vault KEK Rotation re-wraps entity DEKs while preserving seamless decryption', async () => {
    const rot = await reqRaw(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: 'hipaa_sec_demo_002', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);
    assert.ok(rot.json.rewrappedDeks >= 2);

    const dec = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL_SRA_EVIDENCE_ZERO_CRITICAL_FINDINGS');
  });

  await t.test('40. Vault AES-256-GCM Tamper Detection returns 422 VAULT_TAMPER_DETECTED on ciphertext flip', async () => {
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === createdVaultDocId);
    const origCipher = rawDoc.ciphertext;
    rawDoc.ciphertext = (origCipher.startsWith('00') ? 'ff' : '00') + origCipher.slice(2);

    const tampered = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');

    // Restore valid ciphertext for subsequent lifecycle tests
    rawDoc.ciphertext = origCipher;
  });

  await t.test('41. Vault 6-Year Retention Lock (409), HHS OCR Legal Hold (409) & Crypto-Shred (410)', async () => {
    const retLock = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(retLock.status, 409);
    assert.equal(retLock.json.code, 'VAULT_RETENTION_LOCKED');

    const holdOn = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/hold`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { legalHold: true, reason: 'HHS OCR Investigation Hold' },
    });
    assert.equal(holdOn.status, 200);
    assert.equal(holdOn.json.legalHold, true);

    const holdBlock = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { bypassRetention: true },
    });
    assert.equal(holdBlock.status, 409);
    assert.equal(holdBlock.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/hold`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { legalHold: false },
    });
    const shredded = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { bypassRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.status, 'SHREDDED');

    const gone = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('42. 6-Role Entity-Scoped RBAC Isolation (MIDWEST_CLINICS Liaison isolated from TELEHEALTH_BA)', async () => {
    const siteKey = 'hipaa_site_demo_005';
    const ents = await reqRaw(baseUrl, 'GET', '/api/entities', { apiKey: siteKey });
    assert.equal(ents.status, 200);
    assert.ok(ents.json.entities.every((e) => e.entityScope === 'MIDWEST_CLINICS'));

    const crossGate = await reqRaw(baseUrl, 'GET', '/api/entities/ent_telehealth_001/hipaa-gate', { apiKey: siteKey });
    assert.equal(crossGate.status, 403);
    assert.equal(crossGate.json.code, 'ENTITY_SCOPE_FORBIDDEN');

    const crossCreate = await reqRaw(baseUrl, 'POST', '/api/entities', {
      apiKey: siteKey,
      body: { name: 'Cross Scope Attempt', entityScope: 'TELEHEALTH_BA', ein: '84-2910482' },
    });
    assert.equal(crossCreate.status, 403);
    assert.equal(crossCreate.json.code, 'ENTITY_SCOPE_FORBIDDEN');

    const crossCsv = await reqRaw(baseUrl, 'GET', '/api/exports/risks.csv', { apiKey: siteKey });
    assert.equal(crossCsv.status, 200);
    assert.equal(crossCsv.text.includes('ent_telehealth_001'), false);
    assert.equal(crossCsv.text.includes('ent_midwest_002'), true);
  });

  await t.test('43. Zero-Leakage HHS OCR / CE Portal (HPXP1): Salted-Scrypt PIN auth & strict entity isolation', async () => {
    const badPin = await reqRaw(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: 'pinv_ocr_001', pin: 'WRONG-PIN' },
    });
    assert.equal(badPin.status, 401);

    const auth = await reqRaw(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: 'pinv_ocr_001', pin: 'OCR-2026' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.json.token.startsWith('HPXP1.'));

    const sum = await reqRaw(baseUrl, 'GET', '/api/portal/summary', {
      apiKey: null,
      headers: { Authorization: `Bearer ${auth.json.token}` },
    });
    assert.equal(sum.status, 200);
    assert.equal(sum.json.entity.id, 'ent_telehealth_001');
    assert.equal(JSON.stringify(sum.json).includes('ent_midwest_002'), false);
  });

  await t.test('44. Portal RFI blocks raw PHI (400) & pins clean RFI to scoped entity', async () => {
    const auth = await reqRaw(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: 'pinv_ocr_001', pin: 'OCR-2026' },
    });
    const tok = auth.json.token;

    const phiRfi = await reqRaw(baseUrl, 'POST', '/api/portal/rfis', {
      apiKey: null,
      headers: { Authorization: `Bearer ${tok}` },
      body: { subject: 'Verify SSN 123-45-6789', question: 'Confirm record' },
    });
    assert.equal(phiRfi.status, 400);
    assert.equal(phiRfi.json.code, 'RAW_PHI_IN_RFI_BLOCKED');

    const okRfi = await reqRaw(baseUrl, 'POST', '/api/portal/rfis', {
      apiKey: null,
      headers: { Authorization: `Bearer ${tok}` },
      body: {
        entityId: 'ent_midwest_002', // Tampered entityId must be ignored
        cfrCitation: '164.308(a)(7)(ii)(B)',
        subject: 'Confirm 72h restore checksum',
        question: 'Please share SHA-256 checksum log from snap-airgap-20261122',
      },
    });
    assert.equal(okRfi.status, 201);
    assert.equal(okRfi.json.entityId, 'ent_telehealth_001');
  });

  await t.test('45. Portal Invite creation & Instant JTI Revocation invalidates active session token (401)', async () => {
    const inv = await reqRaw(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: 'hipaa_sec_demo_002',
      body: {
        entityId: createdEntityId,
        assessorName: 'Covered Entity CISO Reviewer',
        assessorRole: 'COVERED_ENTITY_CISO',
        pin: 'CISO-9920',
      },
    });
    assert.equal(inv.status, 201);
    createdInviteId = inv.json.id;

    const auth = await reqRaw(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: null,
      body: { inviteId: createdInviteId, pin: 'CISO-9920' },
    });
    assert.equal(auth.status, 200);
    createdInviteToken = auth.json.token;

    const rev = await reqRaw(baseUrl, 'POST', `/api/portal/invites/${createdInviteId}/revoke`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');

    const afterRev = await reqRaw(baseUrl, 'GET', '/api/portal/summary', {
      apiKey: null,
      headers: { Authorization: `Bearer ${createdInviteToken}` },
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('46. Prototype Pollution Defense blocks __proto__, constructor & prototype keys (400)', async () => {
    const rawPayloads = [
      '{"__proto__":{"polluted":true}}',
      '{"constructor":{"prototype":{"polluted":true}}}',
      '{"nested":{"prototype":{"x":1}}}',
    ];
    for (const payload of rawPayloads) {
      const res = await reqRaw(baseUrl, 'POST', '/api/tools/classify-entity', {
        apiKey: null,
        body: payload,
      });
      assert.equal(res.status, 400);
      assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    }
  });

  await t.test('47. Hardened SSRF Defense blocks schemes, creds, obfuscated IPv4, metadata & mapped IPv6', () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/_INFO',
      'https://user:pass@example.com/hook',
      'http://2130706433/hook',
      'http://0177.0.0.1/hook',
      'http://0x7f000001/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/internal',
      'http://192.168.1.10/admin',
      'http://[::1]:8080/hook',
      'http://[fd00::1]/hook',
      'http://[::ffff:7f00:1]/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/',
    ];
    for (const u of blockedUrls) {
      assert.equal(validateOutboundUrl(u, { allowLoopback: false }).valid, false, `SSRF URL should be blocked: ${u}`);
    }
    assert.equal(validateOutboundUrl('https://siem.healthcare-partner.example/hipaa').valid, true);
  });

  await t.test('48. Live Dual-Secret HMAC-SHA256 Webhooks: delivery, rotation grace & replay', async () => {
    const wh = await reqRaw(baseUrl, 'POST', '/api/webhooks', {
      apiKey: 'hipaa_sec_demo_002',
      body: { name: 'Local SIEM Sink', url: sinkUrl, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    createdWebhookId = wh.json.id;
    createdWebhookSecret = wh.json.secret;

    // Trigger live event
    await reqRaw(baseUrl, 'POST', '/api/radar/run', { apiKey: 'hipaa_sec_demo_002', body: { force: true } });
    assert.ok(receivedWebhooks.length >= 1);
    const first = receivedWebhooks[receivedWebhooks.length - 1];
    assert.equal(first.headers['x-hipaaforge-event'], 'radar.completed');

    // Verify with Express webhook middleware using initial secret
    let passed = false;
    const mw1 = hipaaForgeWebhookMiddleware({ secret: createdWebhookSecret });
    const mockRes1 = createMockExpressRes();
    mw1({ headers: first.headers, rawBody: first.rawBody, body: first.body }, mockRes1, () => {
      passed = true;
    });
    assert.equal(passed, true);

    // Rotate secret & trigger another event -> verify dual-signature acceptance
    const rot = await reqRaw(baseUrl, 'POST', `/api/webhooks/${createdWebhookId}/rotate`, {
      apiKey: 'hipaa_sec_demo_002',
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    createdWebhookPrevSecret = createdWebhookSecret;
    createdWebhookSecret = rot.json.secret;

    await reqRaw(baseUrl, 'POST', '/api/radar/run', { apiKey: 'hipaa_sec_demo_002', body: { force: true } });
    const second = receivedWebhooks[receivedWebhooks.length - 1];
    assert.match(second.headers['x-hipaaforge-signature'], /v1_prev=/);

    let passedOldSecret = false;
    const mwOld = hipaaForgeWebhookMiddleware({ secret: createdWebhookPrevSecret });
    mwOld({ headers: second.headers, rawBody: second.rawBody, body: second.body }, createMockExpressRes(), () => {
      passedOldSecret = true;
    });
    assert.equal(passedOldSecret, true);

    // Replay delivery
    const whList = await reqRaw(baseUrl, 'GET', '/api/webhooks', { apiKey: 'hipaa_sec_demo_002' });
    createdDeliveryId = whList.json.deliveries[whList.json.deliveries.length - 1].id;
    const beforeCount = receivedWebhooks.length;
    const rep = await reqRaw(baseUrl, 'POST', `/api/webhooks/deliveries/${createdDeliveryId}/replay`, {
      apiKey: 'hipaa_sec_demo_002',
      body: {},
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.ok, true);
    assert.equal(receivedWebhooks.length, beforeCount + 1);
  });

  await t.test('49. Express hipaaForgeWebhookMiddleware rejects forged signature & stale timestamp (401)', () => {
    const mw = hipaaForgeWebhookMiddleware({ secret: 'whsec_test_secret', maxSkewSeconds: 60 });
    const nowTs = Math.floor(Date.now() / 1000);

    const resBadSig = createMockExpressRes();
    mw(
      { headers: { 'x-hipaaforge-signature': `t=${nowTs},v1=${'a'.repeat(64)}` }, rawBody: '{"a":1}' },
      resBadSig,
      () => assert.fail('Should not call next')
    );
    assert.equal(resBadSig.statusCode, 401);
    assert.equal(resBadSig.body.code, 'WEBHOOK_SIGNATURE_INVALID');

    const resStale = createMockExpressRes();
    mw(
      { headers: { 'x-hipaaforge-signature': `t=${nowTs - 600},v1=${'a'.repeat(64)}` }, rawBody: '{"a":1}' },
      resStale,
      () => assert.fail('Should not call next')
    );
    assert.equal(resStale.statusCode, 401);
    assert.equal(resStale.body.code, 'WEBHOOK_TIMESTAMP_INVALID');
  });

  await t.test('50. Live Server-Sent Events (/api/events) delivers connected handshake & live broadcasts', async () => {
    const receivedChunks = [];
    await new Promise((resolve, reject) => {
      const parsed = new URL(`${baseUrl}/api/events?apiKey=hipaa_adm_demo_001`);
      const req = http.get(
        { hostname: parsed.hostname, port: parsed.port, path: parsed.pathname + parsed.search },
        (res) => {
          assert.equal(res.statusCode, 200);
          res.on('data', (chunk) => {
            receivedChunks.push(chunk.toString('utf8'));
            const combined = receivedChunks.join('');
            if (combined.includes('event: connected') && !combined.includes('event: radar.completed')) {
              reqRaw(baseUrl, 'POST', '/api/radar/run', { apiKey: 'hipaa_sec_demo_002', body: { force: true } }).catch(
                reject
              );
            }
            if (combined.includes('event: radar.completed')) {
              req.destroy();
              resolve();
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
    });
    const streamText = receivedChunks.join('');
    assert.match(streamText, /event: connected/);
    assert.match(streamText, /event: radar\.completed/);
  });

  await t.test('51. Wire-verified UTF-8 BOM (0xEF 0xBB 0xBF) CSV exports & Excel formula-injection neutralization', async () => {
    for (const route of ['/api/exports/risks.csv', '/api/exports/baas.csv', '/api/exports/breaches.csv', '/api/exports/audit.csv']) {
      const res = await reqRaw(baseUrl, 'GET', route);
      assert.equal(res.status, 200);
      assert.equal(res.buf[0], 0xef);
      assert.equal(res.buf[1], 0xbb);
      assert.equal(res.buf[2], 0xbf);
    }
    const risksCsv = await reqRaw(baseUrl, 'GET', '/api/exports/risks.csv');
    assert.match(risksCsv.text, /,'=CMD\|/);
    assert.equal(risksCsv.text.includes(',=CMD|'), false);
  });

  await t.test('52. XSS-safe A4 Executive HHS OCR Dossier HTML escapes injected scripts & enforces scope', async () => {
    const htmlRes = await reqRaw(baseUrl, 'GET', '/api/exports/ocr-dossier.html');
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert(1)</script>'), false);
    assert.equal(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), true);

    const scopedHtml = await reqRaw(baseUrl, 'GET', '/api/exports/ocr-dossier.html', { apiKey: 'hipaa_site_demo_005' });
    assert.equal(scopedHtml.status, 200);
    assert.equal(scopedHtml.text.includes('ent_telehealth_001'), false);
    assert.equal(scopedHtml.text.includes('Midwest Regional Clinics EHR'), true);
  });

  await t.test('53. Public Zero-Leakage Posture Badge API & Prometheus /metrics exposition', async () => {
    const badge = await reqRaw(baseUrl, 'GET', `/api/public/posture/${createdEntityId}`, { apiKey: null });
    assert.equal(badge.status, 200);
    assert.equal(badge.headers.get('access-control-allow-origin'), '*');
    assert.equal(badge.json.decision, 'PASS');
    assert.equal(badge.json.readinessPct, '100.00');
    assert.equal(badge.json.ein, undefined);

    const metrics = await reqRaw(baseUrl, 'GET', '/metrics', { apiKey: null });
    assert.equal(metrics.status, 200);
    assert.match(metrics.text, /hipaaforge_entities_total \d+/);
    assert.match(metrics.text, /hipaaforge_audit_events_total \d+/);
  });

  await t.test('54. Official HIPAAForgeClient SDK & Express requireHipaaCompliant Middleware (200 / 451 / 423)', async () => {
    const sdk = new HIPAAForgeClient({ baseUrl, apiKey: 'hipaa_adm_demo_001' });
    const h = await sdk.getHealth();
    assert.equal(h.ok, true);

    // PASS entity -> next() called
    let calledPass = false;
    const mwPass = requireHipaaCompliant({ baseUrl, apiKey: 'hipaa_adm_demo_001', entityId: createdEntityId });
    const reqPass = {};
    await mwPass(reqPass, createMockExpressRes(), () => {
      calledPass = true;
    });
    assert.equal(calledPass, true);
    assert.equal(reqPass.hipaaGate.decision, 'PASS');

    // BLOCKED entity -> HTTP 451
    const mwBlocked = requireHipaaCompliant({ baseUrl, apiKey: 'hipaa_adm_demo_001', entityId: 'ent_midwest_002' });
    const res451 = createMockExpressRes();
    await mwBlocked({}, res451, () => assert.fail('Should not pass blocked entity'));
    assert.equal(res451.statusCode, 451);
    assert.equal(res451.body.code, 'HIPAA_COMPLIANCE_BLOCKED');

    // Freeze active -> HTTP 423
    await sdk.setGlobalFreeze(true, 'Middleware 423 Check');
    const res423 = createMockExpressRes();
    await mwPass({}, res423, () => assert.fail('Should not pass during OCR freeze'));
    assert.equal(res423.statusCode, 423);
    assert.equal(res423.body.code, 'GLOBAL_OCR_FREEZE_ACTIVE');
    await sdk.setGlobalFreeze(false, null);
  });

  await t.test('55. Official Async CLI offline commands: validate-npi, validate-ein, loproco-check, lint-baa, check-restore-drill', async () => {
    const r1 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-npi', '1457829103']);
    assert.equal(JSON.parse(r1.stdout).valid, true);
    await assert.rejects(execFileAsync(process.execPath, [CLI_PATH, 'validate-npi', '1457829109']), (e) => e.code === 2);

    const r2 = await execFileAsync(process.execPath, [CLI_PATH, 'validate-ein', '84-2910482']);
    assert.equal(JSON.parse(r2.stdout).valid, true);

    const r3 = await execFileAsync(process.execPath, [CLI_PATH, 'loproco-check', '--individuals', '900', '--encrypted']);
    assert.equal(JSON.parse(r3.stdout).determination, 'SAFE_HARBOR_EXEMPT');
    await assert.rejects(
      execFileAsync(process.execPath, [CLI_PATH, 'loproco-check', '--individuals', '900']),
      (e) => e.code === 2
    );

    const r4 = await execFileAsync(process.execPath, [
      CLI_PATH,
      'lint-baa',
      '--clauses',
      MANDATORY_BAA_CLAUSES.join(','),
      '--notice-hours',
      '24',
    ]);
    assert.equal(JSON.parse(r4.stdout).compliant, true);

    const r5 = await execFileAsync(process.execPath, [CLI_PATH, 'check-restore-drill', '--rto', '6']);
    assert.equal(JSON.parse(r5.stdout).compliant, true);
    await assert.rejects(
      execFileAsync(process.execPath, [CLI_PATH, 'check-restore-drill', '--rto', '80']),
      (e) => e.code === 2
    );
  });

  await t.test('56. Official Async CLI live commands: hipaa-gate (exit 0/2), ocr-protocol & verify-cert', async () => {
    const passRes = await execFileAsync(process.execPath, [
      CLI_PATH,
      'hipaa-gate',
      '--entity',
      createdEntityId,
      '--url',
      baseUrl,
      '--api-key',
      'hipaa_adm_demo_001',
    ]);
    assert.equal(JSON.parse(passRes.stdout).decision, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [
        CLI_PATH,
        'hipaa-gate',
        '--entity',
        'ent_midwest_002',
        '--url',
        baseUrl,
        '--api-key',
        'hipaa_adm_demo_001',
      ]),
      (e) => e.code === 2
    );

    const proto = await execFileAsync(process.execPath, [
      CLI_PATH,
      'ocr-protocol',
      '--entity',
      createdEntityId,
      '--url',
      baseUrl,
      '--api-key',
      'hipaa_adm_demo_001',
    ]);
    assert.equal(JSON.parse(proto.stdout).schema, 'HHS-OCR-HIPAA-AUDIT-PROTOCOL-v2026.1');

    const verOk = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--cert',
      oldSraCertToken,
      '--jwks',
      `${baseUrl}/.well-known/jwks.json`,
      '--prefix',
      'HPRA1',
    ]);
    assert.equal(JSON.parse(verOk.stdout).valid, true);
  });

  await t.test('57. Strict CSP Hygiene: zero inline scripts, zero inline styles, zero on*= handlers, zero innerHTML', () => {
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', htmlFile), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `Inline <script> found in ${htmlFile}`);
      assert.equal(/<style\b/i.test(content), false, `Inline <style> found in ${htmlFile}`);
      assert.equal(/\bon[a-z]+\s*=/i.test(content), false, `Inline event handler found in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', jsFile), 'utf8');
      assert.equal(/\.innerHTML\b/.test(content), false, `innerHTML found in ${jsFile}`);
    }
  });

  await t.test('58. 100% UI-to-API Route Parity between public/app.js + public/portal.js + public/widget.js and src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiSrc = [
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'app.js'), 'utf8'),
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'portal.js'), 'utf8'),
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'widget.js'), 'utf8'),
    ].join('\n');

    const routeMatches = [...uiSrc.matchAll(/['"`](\/api\/[^'"`?]+)/g)].map((m) => m[1]);
    assert.ok(routeMatches.length >= 20, `Expected >= 20 UI API route calls, found ${routeMatches.length}`);

    for (const rawRoute of routeMatches) {
      const normalized = rawRoute.replace(/\$\{[^}]+\}/g, ':param');
      const staticPrefix = normalized.split('/:param')[0];
      const escapedPrefix = staticPrefix.replace(/\//g, '\\/');
      const foundDirect = serverSrc.includes(staticPrefix);
      const foundRegex = serverSrc.includes(escapedPrefix);
      assert.ok(foundDirect || foundRegex, `UI route "${rawRoute}" has no matching handler in src/server.js`);
    }
  });

  await t.test('59. Tamper-evident SHA-256 audit chain verifies 100% intact & detects single-field tampering', async () => {
    const aud = await reqRaw(baseUrl, 'GET', '/api/audit');
    assert.equal(aud.status, 200);
    assert.equal(aud.json.verification.valid, true);
    assert.ok(aud.json.verification.count >= 20);

    const copy = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    copy[1].action = 'TAMPERED_HIPAA_EVENT';
    assert.equal(verifyAuditChain(copy).valid, false);
  });

  await t.test('60. AtomicStore cold-restart persistence preserves entities, certs, vault, revocations & audit chain', async () => {
    const reloaded = createApp({ dataPath, allowLoopbackWebhooks: true });
    const { url: reloadedUrl } = await reloaded.listen(0, '127.0.0.1');
    try {
      const gate = await reqRaw(reloadedUrl, 'GET', `/api/entities/${createdEntityId}/hipaa-gate`);
      assert.equal(gate.status, 200);
      assert.equal(gate.json.decision, 'PASS');

      const jwks = (await reqRaw(reloadedUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
      assert.equal(verifySraCertificate(oldSraCertToken, jwks).valid, true);

      const revokedCheck = await reqRaw(reloadedUrl, 'GET', '/api/portal/summary', {
        apiKey: null,
        headers: { Authorization: `Bearer ${createdInviteToken}` },
      });
      assert.equal(revokedCheck.status, 401);

      const aud = await reqRaw(reloadedUrl, 'GET', '/api/audit');
      assert.equal(aud.json.verification.valid, true);
    } finally {
      await reloaded.close();
    }
  });
});
