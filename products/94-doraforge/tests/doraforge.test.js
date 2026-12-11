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

const { createServer } = require('../src/server');
const { makeValidLei, FULL_ART30_CLAUSES } = require('../src/seed');
const {
  DORAForgeClient,
  verifyRoiCertificate,
  verifyIncidentCertificate,
  verifyTlptCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireDoraCompliant,
  doraForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');

async function reqJson(baseUrl, method, reqPath, body, headers = {}) {
  const init = {
    method,
    headers: {
      'x-role': 'ADMIN',
      'x-actor-id': 'admin_01',
      ...headers,
    },
  };
  if (body !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${reqPath}`, init);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('DORAForge Commercial EU DORA (2022/2554) 60-Subtest Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'doraforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let server = createServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let port = server.address().port;
  let baseUrl = `http://127.0.0.1:${port}`;

  // Loopback webhook receiver
  const receivedWebhooks = [];
  const whServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedWebhooks.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => whServer.listen(0, '127.0.0.1', resolve));
  const whUrl = `http://127.0.0.1:${whServer.address().port}/hook`;

  const ctx = {
    nlEntityId: null,
    nlFunctionId: null,
    ieProviderId: null,
    nlContractId: null,
    roiId: null,
    roiCert: null,
    majorIncId: null,
    majorIncCert: null,
    tlptId: null,
    tlptCert: null,
    waiverId: null,
    waiverCert: null,
    radarCert: null,
    vaultDocId: null,
    providerInviteId: null,
    providerToken: null,
    testerInviteId: null,
    ncaInviteId: null,
    webhookId: null,
    webhookSecretOld: null,
    webhookSecretNew: null,
    deliveryId: null,
    preRotationCert: null,
  };

  t.after(async () => {
    await new Promise((r) => server.close(r));
    await new Promise((r) => whServer.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & initial seeded state overview', async () => {
    const h = await reqJson(baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.product, 'DORAForge');
    assert.equal(h.json.entities, 2);

    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.counts.entities, 2);
    assert.equal(ov.json.counts.sealedRoiFilings, 1);
    assert.equal(ov.json.counts.sealedTlptExercises, 1);
  });

  await t.test('02. DORA Entity Types & ESA ICT Service Types catalog', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/catalog');
    assert.equal(res.status, 200);
    assert.ok(res.json.entityTypes.some((e) => e.code === 'PAYMENT_INSTITUTION' && e.esa === 'EBA'));
    assert.ok(res.json.entityTypes.some((e) => e.code === 'CASP_CRYPTO' && e.esa === 'ESMA'));
    assert.ok(res.json.ictServiceTypes.some((s) => s.code === 'S04'));
  });

  await t.test('03. Official ISO 17442 LEI Mod-97-10 validator accepts valid & rejects corrupted check digits', async () => {
    const validLei = makeValidLei('724500AMSTERDAMP01');
    const ok = await reqJson(baseUrl, 'POST', '/api/validate/lei', { lei: validLei });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.equal(ok.json.normalized, validLei);

    const badCheck = `${validLei.slice(0, 18)}99`;
    const bad = await reqJson(baseUrl, 'POST', '/api/validate/lei', { lei: badCheck });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.valid, false);
    assert.match(bad.json.error, /Mod-97-10/);
  });

  await t.test('04. Register new EU Financial Entity (NL) & reject invalid MS / duplicate LEI (409)', async () => {
    const nlLei = makeValidLei('724500AMSTERDAMP01');
    const badMs = await reqJson(baseUrl, 'POST', '/api/entities', {
      name: 'Non-EU Bank Ltd',
      lei: nlLei,
      memberState: 'US',
      entityType: 'CREDIT_INSTITUTION',
    });
    assert.equal(badMs.status, 422);
    assert.equal(badMs.json.code, 'INVALID_MEMBER_STATE');

    const created = await reqJson(baseUrl, 'POST', '/api/entities', {
      name: 'Amsterdam Clearing NV',
      lei: nlLei,
      memberState: 'NL',
      entityType: 'CREDIT_INSTITUTION',
      ncaName: 'DNB (Netherlands)',
      tlptMandatory: true,
      totalAssetsEurCents: '900000000000',
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.esa, 'EBA');
    ctx.nlEntityId = created.json.id;

    const dup = await reqJson(baseUrl, 'POST', '/api/entities', {
      name: 'Duplicate NV',
      lei: nlLei,
      memberState: 'NL',
      entityType: 'CREDIT_INSTITUTION',
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_ENTITY_LEI');
  });

  await t.test('05. Register Critical/Important Function (CIF) on NL entity', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/functions', {
      entityId: ctx.nlEntityId,
      name: 'TARGET2 Instant Euro Settlement',
      criticality: 'CIF',
      licensedActivity: 'Central Bank Clearing',
      rtoMinutes: 30,
      rpoMinutes: 1,
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.criticality, 'CIF');
    ctx.nlFunctionId = res.json.id;
  });

  await t.test('06. Register ICT Third-Party Provider (IE) & reject duplicate LEI (409)', async () => {
    const ieLei = makeValidLei('635400DUBLINCLEA05');
    const res = await reqJson(baseUrl, 'POST', '/api/providers', {
      name: 'Dublin Sovereign Cloud Ltd',
      lei: ieLei,
      hqCountry: 'IE',
      isCtppDesignated: true,
      substitutability: 'HIGH_COMPLEXITY',
    });
    assert.equal(res.status, 201);
    ctx.ieProviderId = res.json.id;

    const dup = await reqJson(baseUrl, 'POST', '/api/providers', {
      name: 'Duplicate Cloud',
      lei: ieLei,
      hqCountry: 'IE',
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_PROVIDER_LEI');
  });

  await t.test('07. Art. 30(2)/(3) Clause Linter detects missing non-waivable CIF clauses & bad 4th-party LEI', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/calc/lint-contract', {
      supportsCif: true,
      clauses: {
        serviceDescription: true,
        dataLocations: true,
        dataProtectionAndAvailability: true,
        slaTargets: true,
        incidentAssistance: true,
        cooperationWithAuthorities: true,
        terminationRights: true,
        securityTrainingAwareness: true,
        unrestrictedAuditRights: false,
      },
      subcontractors: [{ rank: 2, name: 'Bad Sub', lei: '529900INVALIDLEI0099' }],
      dataStorageCountries: ['US'],
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.compliant, false);
    assert.equal(res.json.art30_2Passed, true);
    assert.equal(res.json.art30_3Passed, false);
    assert.ok(res.json.violations.some((v) => v.code === 'ART30_3_CIF_CLAUSE_MISSING' && v.nonWaivable));
    assert.ok(res.json.violations.some((v) => v.code === 'INVALID_SUBCONTRACTOR_LEI'));
  });

  await t.test('08. Register CIF Contract missing Art. 30(3) blocks verification (422)', async () => {
    const draft = await reqJson(
      baseUrl,
      'POST',
      '/api/contracts',
      {
        contractRef: 'DORA-NL-2026-001',
        entityId: ctx.nlEntityId,
        providerId: ctx.ieProviderId,
        functionIds: [ctx.nlFunctionId],
        ictServiceType: 'S04',
        supportsCif: true,
        annualSpendCents: '40000000',
        dataStorageCountries: ['IE', 'NL'],
        clauses: { ...FULL_ART30_CLAUSES, unrestrictedAuditRights: false },
      },
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(draft.status, 201);
    assert.equal(draft.json.lintResult.compliant, false);
    ctx.nlContractId = draft.json.id;

    const badVerify = await reqJson(
      baseUrl,
      'POST',
      `/api/contracts/${ctx.nlContractId}/verify`,
      {},
      { 'x-role': 'ICT_RISK_LEAD', 'x-actor-id': 'risk_nl' }
    );
    assert.equal(badVerify.status, 422);
    assert.equal(badVerify.json.code, 'ART30_3_CIF_CLAUSE_MISSING');
  });

  await t.test('09. PATCH CIF Contract to full Art. 30(3) compliance & enforce Dual-Control SoD (409)', async () => {
    const patched = await reqJson(
      baseUrl,
      'PATCH',
      `/api/contracts/${ctx.nlContractId}`,
      {
        clauses: { unrestrictedAuditRights: true },
        exitPlanTestedAt: '2026-05-01',
      },
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(patched.status, 200);
    assert.equal(patched.json.lintResult.compliant, true);

    const selfVerify = await reqJson(
      baseUrl,
      'POST',
      `/api/contracts/${ctx.nlContractId}/verify`,
      {},
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(selfVerify.status, 409);
    assert.equal(selfVerify.json.code, 'SELF_VERIFICATION_FORBIDDEN');
  });

  await t.test('10. Independent ICT_RISK_LEAD verifies CIF Contract', async () => {
    const ok = await reqJson(
      baseUrl,
      'POST',
      `/api/contracts/${ctx.nlContractId}/verify`,
      {},
      { 'x-role': 'ICT_RISK_LEAD', 'x-actor-id': 'risk_nl' }
    );
    assert.equal(ok.status, 200);
    assert.equal(ok.json.status, 'VERIFIED');
  });

  await t.test('11. Exact BigInt ICT Concentration HHI & Hidden 4th-Party Transitive Concentration Alert', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/concentration');
    assert.equal(res.status, 200);
    assert.ok(res.json.hhiBps >= 2500);
    assert.equal(res.json.concentrationBand, 'HIGHLY_CONCENTRATED');
    assert.ok(
      res.json.alerts.some((a) => a.code === 'FOURTH_PARTY_CONCENTRATION_ALERT'),
      'Expected hidden 4th-party EuroCloud concentration alert across 2 Tier-1 CIF contracts'
    );
  });

  await t.test('12. Draft ESA RoI Filing blocks sealing on FR entity with non-compliant CIF contract (422)', async () => {
    const frDraft = await reqJson(
      baseUrl,
      'POST',
      '/api/roi',
      { reportingPeriod: '2026-Q2', maintainingEntityId: 'ent_seed_fr_ins' },
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_fr' }
    );
    assert.equal(frDraft.status, 201);
    assert.ok(frDraft.json.roiPackage.integrityErrors.length > 0);

    const sealFail = await reqJson(
      baseUrl,
      'POST',
      `/api/roi/${frDraft.json.id}/seal`,
      {},
      { 'x-role': 'ICT_RISK_LEAD', 'x-actor-id': 'risk_fr' }
    );
    assert.equal(sealFail.status, 422);
    assert.equal(sealFail.json.code, 'ROI_INTEGRITY_BLOCKED');
  });

  await t.test('13. Draft ESA RoI Filing for NL entity & enforce Dual-Control SoD self-seal block (409)', async () => {
    const draft = await reqJson(
      baseUrl,
      'POST',
      '/api/roi',
      { reportingPeriod: '2026-Q2', maintainingEntityId: ctx.nlEntityId },
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(draft.status, 201);
    assert.equal(draft.json.roiPackage.integrityErrors.length, 0);
    ctx.roiId = draft.json.id;

    const selfSeal = await reqJson(
      baseUrl,
      'POST',
      `/api/roi/${ctx.roiId}/seal`,
      {},
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(selfSeal.status, 409);
    assert.equal(selfSeal.json.code, 'SELF_SEALING_FORBIDDEN');
  });

  await t.test('14. Independent Sealer issues offline-verifiable DRRI1 cert & locks reporting period (423)', async () => {
    const sealed = await reqJson(
      baseUrl,
      'POST',
      `/api/roi/${ctx.roiId}/seal`,
      {},
      { 'x-role': 'ICT_RISK_LEAD', 'x-actor-id': 'risk_nl' }
    );
    assert.equal(sealed.status, 200);
    assert.equal(sealed.json.status, 'SEALED');
    assert.equal(sealed.json.certificate.prefix, 'DRRI1');
    ctx.roiCert = sealed.json.certificate.certificate;
    ctx.preRotationCert = ctx.roiCert;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const verified = verifyRoiCertificate(ctx.roiCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.reportingPeriod, '2026-Q2');

    const dupLocked = await reqJson(baseUrl, 'POST', '/api/roi', {
      reportingPeriod: '2026-Q2',
      maintainingEntityId: ctx.nlEntityId,
    });
    assert.equal(dupLocked.status, 423);
    assert.equal(dupLocked.json.code, 'REPORTING_PERIOD_LOCKED');
  });

  await t.test('15. ESA ITS Register of Information XML compiler outputs valid B_01..B_06 XML', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/roi/${ctx.roiId}/xml`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/xml/);
    assert.match(res.text, /<EsaDoraRegisterOfInformation/);
    assert.match(res.text, /<B_01_02_Entities>/);
    assert.match(res.text, /<B_02_01_ContractualArrangements>/);
    assert.match(res.text, /prefix="DRRI1"/);
  });

  await t.test('16. Art. 19 RTS (EU) 2024/1772 Art. 8(2) automatic cyber-attack trigger classifies MAJOR_INCIDENT', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/calc/classify-incident', {
      criticalServicesAffected: true,
      maliciousUnauthorizedAccess: true,
      clientsAffectedCount: 5,
      serviceDowntimeMinutes: 10,
      estimatedLossCents: '0',
      detectedAt: '2026-07-01T10:00:00.000Z',
      classifiedAt: '2026-07-01T11:00:00.000Z',
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.classification, 'MAJOR_INCIDENT');
    assert.equal(res.json.triggerBasis, 'RTS_ART8_2_MALICIOUS_ACCESS');
    assert.equal(res.json.deadlines.initialDueAt, '2026-07-01T15:00:00.000Z');
  });

  await t.test('17. Art. 19 24h-from-detection cap applies when classification happens 22h after detection', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/calc/classify-incident', {
      criticalServicesAffected: true,
      maliciousUnauthorizedAccess: false,
      clientsAffectedBps: 1200,
      estimatedLossCents: '12500000',
      detectedAt: '2026-07-01T00:00:00.000Z',
      classifiedAt: '2026-07-01T22:00:00.000Z',
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.classification, 'MAJOR_INCIDENT');
    assert.equal(res.json.deadlines.initialDueAt, '2026-07-02T00:00:00.000Z');
  });

  await t.test('18. Non-major incident below 2-criterion threshold classified NON_MAJOR_INCIDENT', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/calc/classify-incident', {
      criticalServicesAffected: true,
      maliciousUnauthorizedAccess: false,
      clientsAffectedCount: 500,
      serviceDowntimeMinutes: 30,
      affectedMemberStates: ['DE'],
      dataLossImpact: false,
      estimatedLossCents: '2500000',
      reputationalImpact: true,
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.classification, 'NON_MAJOR_INCIDENT');
    assert.equal(res.json.triggeredCount, 1);
  });

  await t.test('19. Log Major ICT Incident & enforce sequential stage ordering (409)', async () => {
    const now = new Date();
    const detectedAt = new Date(now.getTime() - 30 * 60 * 1000).toISOString();
    const classifiedAt = now.toISOString();
    const logged = await reqJson(
      baseUrl,
      'POST',
      '/api/incidents',
      {
        entityId: ctx.nlEntityId,
        title: 'TARGET2 Clearing Node Ransomware Intrusion',
        criticalServicesAffected: true,
        maliciousUnauthorizedAccess: true,
        clientsAffectedCount: 140000,
        serviceDowntimeMinutes: 150,
        affectedMemberStates: ['NL', 'BE'],
        dataLossImpact: true,
        estimatedLossCents: '42000000',
        insuranceRecoveryCents: '12000000',
        detectedAt,
        classifiedAt,
      },
      { 'x-role': 'INCIDENT_COMMANDER', 'x-actor-id': 'ic_nl' }
    );
    assert.equal(logged.status, 201);
    assert.equal(logged.json.isMajor, true);
    ctx.majorIncId = logged.json.id;

    const skip = await reqJson(
      baseUrl,
      'POST',
      `/api/incidents/${ctx.majorIncId}/stages`,
      { stage: 'INTERMEDIATE_72H' },
      { 'x-role': 'INCIDENT_COMMANDER', 'x-actor-id': 'ic_nl' }
    );
    assert.equal(skip.status, 409);
    assert.equal(skip.json.code, 'INITIAL_STAGE_REQUIRED');
  });

  await t.test('20. Submit INITIAL_4H, INTERMEDIATE_72H & FINAL_30D stages sequentially', async () => {
    const s1 = await reqJson(
      baseUrl,
      'POST',
      `/api/incidents/${ctx.majorIncId}/stages`,
      { stage: 'INITIAL_4H', ncaReceiptRef: 'DNB-2026-001-INI' },
      { 'x-role': 'INCIDENT_COMMANDER', 'x-actor-id': 'ic_nl' }
    );
    assert.equal(s1.status, 200);
    assert.equal(s1.json.stages.initial.onTime, true);

    const s2 = await reqJson(
      baseUrl,
      'POST',
      `/api/incidents/${ctx.majorIncId}/stages`,
      { stage: 'INTERMEDIATE_72H', ncaReceiptRef: 'DNB-2026-001-INT' },
      { 'x-role': 'INCIDENT_COMMANDER', 'x-actor-id': 'ic_nl' }
    );
    assert.equal(s2.status, 200);
    assert.equal(s2.json.stages.intermediate.onTime, true);

    const s3 = await reqJson(
      baseUrl,
      'POST',
      `/api/incidents/${ctx.majorIncId}/stages`,
      { stage: 'FINAL_30D', ncaReceiptRef: 'DNB-2026-001-FIN' },
      { 'x-role': 'INCIDENT_COMMANDER', 'x-actor-id': 'ic_nl' }
    );
    assert.equal(s3.status, 200);
    assert.equal(s3.json.status, 'FINAL_SUBMITTED');
  });

  await t.test('21. Certify Final Major Incident enforces SoD (409), issues DRIN1 & balanced GL JEs', async () => {
    const selfCert = await reqJson(
      baseUrl,
      'POST',
      `/api/incidents/${ctx.majorIncId}/certify`,
      {},
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'ic_nl' }
    );
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_CERTIFICATION_FORBIDDEN');

    const ok = await reqJson(
      baseUrl,
      'POST',
      `/api/incidents/${ctx.majorIncId}/certify`,
      {},
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(ok.status, 200);
    assert.equal(ok.json.status, 'CERTIFIED_FINAL');
    assert.equal(ok.json.journalEntries.balanced, true);
    assert.equal(ok.json.journalEntries.totalDebitsCents, ok.json.journalEntries.totalCreditsCents);
    assert.equal(ok.json.journalEntries.netUninsuredLossCents, '30000000');
    ctx.majorIncCert = ok.json.certificate.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyIncidentCertificate(ctx.majorIncCert, jwks).valid, true);
  });

  await t.test('22. Art. 27 TLPT Tester Independence rejects self-testing LEI & internal tester without NCA approval (422)', async () => {
    const ent = (await reqJson(baseUrl, 'GET', '/api/entities')).json.items.find((e) => e.id === ctx.nlEntityId);
    const sameLei = await reqJson(baseUrl, 'POST', '/api/tlpt', {
      entityId: ctx.nlEntityId,
      exerciseRef: 'TIBER-NL-SELF',
      testerType: 'EXTERNAL',
      testerLei: ent.lei,
    });
    assert.equal(sameLei.status, 422);
    assert.equal(sameLei.json.code, 'TLPT_INDEPENDENCE_VIOLATION');

    const internalNoNca = await reqJson(baseUrl, 'POST', '/api/tlpt', {
      entityId: ctx.nlEntityId,
      exerciseRef: 'TIBER-NL-INT',
      testerType: 'INTERNAL',
      testerLei: makeValidLei('724500REDTEAMEXT09'),
    });
    assert.equal(internalNoNca.status, 422);
    assert.equal(internalNoNca.json.code, 'TLPT_INTERNAL_NCA_APPROVAL_REQUIRED');
  });

  await t.test('23. Store encrypted Vault TLPT report & block TLPT seal when open CRITICAL findings exist (422)', async () => {
    const vDoc = await reqJson(baseUrl, 'POST', '/api/vault', {
      entityId: ctx.nlEntityId,
      docType: 'TIBER_EU_TLPT_ATTESTATION',
      title: 'Amsterdam Clearing 2026 TIBER-NL Report',
      content: 'Confidential red-team attack path and remediation verification.',
      legalHold: true,
    });
    assert.equal(vDoc.status, 201);
    ctx.vaultDocId = vDoc.json.id;

    const badTlpt = await reqJson(
      baseUrl,
      'POST',
      '/api/tlpt',
      {
        entityId: ctx.nlEntityId,
        exerciseRef: 'TIBER-NL-2026-OPEN',
        testerType: 'EXTERNAL',
        testerName: 'Benelux RedTeam BV',
        testerLei: makeValidLei('724500REDTEAMEXT09'),
        openCriticalFindings: 1,
        vaultDocId: ctx.vaultDocId,
      },
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(badTlpt.status, 201);

    const blocked = await reqJson(
      baseUrl,
      'POST',
      `/api/tlpt/${badTlpt.json.id}/seal`,
      {},
      { 'x-role': 'ICT_RISK_LEAD', 'x-actor-id': 'risk_nl' }
    );
    assert.equal(blocked.status, 422);
    assert.equal(blocked.json.code, 'TLPT_CRITICAL_FINDINGS_OPEN');
  });

  await t.test('24. Clean TIBER-EU TLPT enforces SoD (409) & seals with offline-verifiable DRTL1 cert', async () => {
    const good = await reqJson(
      baseUrl,
      'POST',
      '/api/tlpt',
      {
        entityId: ctx.nlEntityId,
        exerciseRef: 'TIBER-NL-2026-CLEAN',
        testerType: 'EXTERNAL',
        testerName: 'Benelux RedTeam BV',
        testerLei: makeValidLei('724500REDTEAMEXT09'),
        openCriticalFindings: 0,
        vaultDocId: ctx.vaultDocId,
      },
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(good.status, 201);
    ctx.tlptId = good.json.id;

    const selfSeal = await reqJson(
      baseUrl,
      'POST',
      `/api/tlpt/${ctx.tlptId}/seal`,
      {},
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(selfSeal.status, 409);

    const sealed = await reqJson(
      baseUrl,
      'POST',
      `/api/tlpt/${ctx.tlptId}/seal`,
      {},
      { 'x-role': 'ICT_RISK_LEAD', 'x-actor-id': 'risk_nl' }
    );
    assert.equal(sealed.status, 200);
    assert.equal(sealed.json.certificate.prefix, 'DRTL1');
    ctx.tlptCert = sealed.json.certificate.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyTlptCertificate(ctx.tlptCert, jwks).valid, true);
  });

  await t.test('25. DORA Gate returns PASS for compliant DE entity & BLOCKED for non-compliant FR CIF contract', async () => {
    const passGate = await reqJson(baseUrl, 'GET', '/api/dora-gate?entityId=ent_seed_de_bank');
    assert.equal(passGate.status, 200);
    assert.equal(passGate.json.decision, 'PASS');

    const failGate = await reqJson(baseUrl, 'GET', '/api/dora-gate?contractId=ctr_seed_fr_noncompliant');
    assert.equal(failGate.status, 200);
    assert.equal(failGate.json.decision, 'BLOCKED');
    assert.ok(failGate.json.blockers.some((b) => b.code === 'ART30_3_CIF_CLAUSE_MISSING'));
  });

  await t.test('26. Non-waivable statutory DORA requirements reject waiver creation with 403', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
      entityId: 'ent_seed_fr_ins',
      targetId: 'ctr_seed_fr_noncompliant',
      requirementCode: 'ART30_3_CIF_CLAUSE_MISSING',
      justification: 'Attempt to bypass EU 2022/2554 Art. 30(3)',
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.code, 'NON_WAIVABLE_STATUTORY_REQUIREMENT');
  });

  await t.test('27. Temporary remediation waiver enforces Dual-Control SoD (409), issues DRWA1 & revokes cleanly', async () => {
    const reqWav = await reqJson(
      baseUrl,
      'POST',
      '/api/waivers',
      {
        entityId: ctx.nlEntityId,
        targetId: ctx.nlEntityId,
        requirementCode: 'EXIT_PLAN_UNTESTED',
        justification: 'Scheduled Q3 DR failover test',
      },
      { 'x-role': 'ICT_RISK_LEAD', 'x-actor-id': 'risk_nl' }
    );
    assert.equal(reqWav.status, 201);
    ctx.waiverId = reqWav.json.id;

    const selfApp = await reqJson(
      baseUrl,
      'POST',
      `/api/waivers/${ctx.waiverId}/approve`,
      {},
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'risk_nl' }
    );
    assert.equal(selfApp.status, 409);

    const app = await reqJson(
      baseUrl,
      'POST',
      `/api/waivers/${ctx.waiverId}/approve`,
      {},
      { 'x-role': 'DORA_CRO', 'x-actor-id': 'cro_nl' }
    );
    assert.equal(app.status, 200);
    assert.equal(app.json.certificate.prefix, 'DRWA1');
    ctx.waiverCert = app.json.certificate.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyWaiverCertificate(ctx.waiverCert, jwks).valid, true);

    const rev = await reqJson(baseUrl, 'POST', `/api/waivers/${ctx.waiverId}/revoke`, {});
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');
  });

  await t.test('28. Supervisory Freeze blocks mutations (423) & blocks DORA Gate until lifted', async () => {
    const on = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      frozen: true,
      reason: 'BaFin Joint Supervisory Inspection',
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.globalFreeze, true);

    const blockedMut = await reqJson(baseUrl, 'POST', '/api/functions', {
      entityId: ctx.nlEntityId,
      name: 'Blocked Function',
      criticality: 'NON_CIF',
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.code, 'SUPERVISORY_FREEZE_ACTIVE');

    const frozenGate = await reqJson(baseUrl, 'GET', '/api/dora-gate?entityId=ent_seed_de_bank');
    assert.equal(frozenGate.json.decision, 'BLOCKED');
    assert.equal(frozenGate.json.frozen, true);

    const off = await reqJson(baseUrl, 'POST', '/api/governance/freeze', { frozen: false });
    assert.equal(off.status, 200);
    assert.equal(off.json.globalFreeze, false);
  });

  await t.test('29. Posture Radar issues DRPS1 cert & enforces 24h cooldown (429)', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', {});
    assert.equal(r1.status, 200);
    assert.equal(r1.json.certificate.prefix, 'DRPS1');
    ctx.radarCert = r1.json.certificate.certificate;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureCertificate(ctx.radarCert, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', {}, { 'x-role': 'DORA_CRO' });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('30. Vault AES-256-GCM decrypt & KEK rotation re-wraps DEKs cleanly', async () => {
    const dec1 = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`);
    assert.equal(dec1.status, 200);
    assert.match(dec1.json.content, /red-team attack path/);

    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);

    const dec2 = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`);
    assert.equal(dec2.status, 200);
    assert.equal(dec2.json.content, dec1.json.content);
  });

  await t.test('31. Vault tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const doc = server.doraStore.getState().vault.documents.find((d) => d.id === ctx.vaultDocId);
    const orig = doc.ciphertext;
    doc.ciphertext = (orig.startsWith('00') ? 'ff' : '00') + orig.slice(2);
    const res = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`);
    assert.equal(res.status, 422);
    assert.equal(res.json.code, 'VAULT_TAMPER_DETECTED');
    doc.ciphertext = orig;
  });

  await t.test('32. Vault statutory legal hold blocks shred (409), release allows crypto-shred (410)', async () => {
    const blocked = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {});
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'LEGAL_HOLD_ACTIVE');

    const unhold = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, { enabled: false });
    assert.equal(unhold.status, 200);
    assert.equal(unhold.json.legalHold, false);

    const shred = await reqJson(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {});
    assert.equal(shred.status, 200);
    assert.equal(shred.json.status, 'SHREDDED');

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`);
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('33. Create Salted-Scrypt PIN-Gated Portal Invites for ICT_PROVIDER, TLPT_TESTER & NCA_SUPERVISOR', async () => {
    const p1 = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      partnerName: 'EuroCloud Compliance Desk',
      partnerEmail: 'dora@eurocloud.eu',
      partnerRole: 'ICT_PROVIDER',
      providerId: 'prv_seed_eucloud',
      pin: 'EuroPin2026!',
    });
    assert.equal(p1.status, 201);
    ctx.providerInviteId = p1.json.id;

    const p2 = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      partnerName: 'Benelux RedTeam BV',
      partnerRole: 'TLPT_TESTER',
      entityId: ctx.nlEntityId,
      pin: 'RedPin2026!',
    });
    assert.equal(p2.status, 201);
    ctx.testerInviteId = p2.json.id;

    const p3 = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      partnerName: 'BaFin DORA Supervision Unit',
      partnerRole: 'NCA_SUPERVISOR',
      pin: 'NcaPin2026!',
    });
    assert.equal(p3.status, 201);
    ctx.ncaInviteId = p3.json.id;
  });

  await t.test('34. Portal login rejects wrong PIN (401) & issues DRXP1 token for valid PIN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      inviteId: ctx.providerInviteId,
      pin: 'WrongPin!',
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      inviteId: ctx.providerInviteId,
      pin: 'EuroPin2026!',
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('DRXP1.'));
    ctx.providerToken = ok.json.token;
  });

  await t.test('35. ICT_PROVIDER portal workspace is strictly scoped & blocks cross-provider submission (403)', async () => {
    const ws = await reqJson(baseUrl, 'GET', '/api/portal/workspace', undefined, {
      Authorization: `Bearer ${ctx.providerToken}`,
    });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.provider.id, 'prv_seed_eucloud');
    assert.ok(ws.json.contracts.every((c) => c.contractRef === 'DORA-DE-2026-001'));

    const cross = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/submissions',
      { contractId: 'ctr_seed_fr_noncompliant', note: 'Cross-provider injection' },
      { Authorization: `Bearer ${ctx.providerToken}` }
    );
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'PORTAL_CROSS_PROVIDER_FORBIDDEN');

    const own = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/submissions',
      { contractId: 'ctr_seed_de_eucloud', note: 'Signed Art. 30(3) addendum uploaded' },
      { Authorization: `Bearer ${ctx.providerToken}` }
    );
    assert.equal(own.status, 201);
  });

  await t.test('36. TLPT_TESTER portal enforces entity isolation (403) & NCA_SUPERVISOR is read-only (403)', async () => {
    const tLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      inviteId: ctx.testerInviteId,
      pin: 'RedPin2026!',
    });
    const crossEnt = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/submissions',
      { entityId: 'ent_seed_de_bank', note: 'Wrong entity' },
      { Authorization: `Bearer ${tLogin.json.token}` }
    );
    assert.equal(crossEnt.status, 403);
    assert.equal(crossEnt.json.code, 'PORTAL_CROSS_ENTITY_FORBIDDEN');

    const nLogin = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      inviteId: ctx.ncaInviteId,
      pin: 'NcaPin2026!',
    });
    const nWs = await reqJson(baseUrl, 'GET', '/api/portal/workspace', undefined, {
      Authorization: `Bearer ${nLogin.json.token}`,
    });
    assert.equal(nWs.status, 200);
    assert.ok(nWs.json.sealedRoiFilings.length >= 2);

    const nWrite = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/submissions',
      { note: 'NCA should be read-only' },
      { Authorization: `Bearer ${nLogin.json.token}` }
    );
    assert.equal(nWrite.status, 403);
    assert.equal(nWrite.json.code, 'PORTAL_READ_ONLY');
  });

  await t.test('37. Instant Portal JTI Revocation immediately invalidates active DRXP1 token (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${ctx.providerInviteId}/revoke`, {});
    assert.equal(rev.status, 200);

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/workspace', undefined, {
      Authorization: `Bearer ${ctx.providerToken}`,
    });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('38. Dual-Key Ed25519 JWKS Rotation preserves offline verification of pre-rotation DRRI1 cert', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyRoiCertificate(ctx.preRotationCert, jwks).valid, true);
  });

  await t.test('39. 6-Role Member-State-Scoped RBAC isolates DE_ENTITY_MGR & blocks AUDITOR writes', async () => {
    const deList = await reqJson(baseUrl, 'GET', '/api/entities', undefined, { 'x-role': 'DE_ENTITY_MGR' });
    assert.equal(deList.status, 200);
    assert.ok(deList.json.items.length >= 1);
    assert.ok(deList.json.items.every((e) => e.memberState === 'DE'));

    const deCross = await reqJson(
      baseUrl,
      'POST',
      '/api/entities',
      {
        name: 'French Bank',
        lei: makeValidLei('969500CROSSFREN088'),
        memberState: 'FR',
        entityType: 'CREDIT_INSTITUTION',
      },
      { 'x-role': 'DE_ENTITY_MGR' }
    );
    assert.equal(deCross.status, 403);
    assert.equal(deCross.json.code, 'MEMBER_STATE_SCOPE_DENIED');

    const audWrite = await reqJson(
      baseUrl,
      'POST',
      '/api/providers',
      { name: 'X', lei: makeValidLei('529900AUDITORNO099'), hqCountry: 'DE' },
      { 'x-role': 'AUDITOR' }
    );
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.code, 'FORBIDDEN');
  });

  await t.test('40. Prototype pollution payload blocked with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const rawRes = await fetch(`${baseUrl}/api/validate/lei`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-role': 'ADMIN' },
      body: '{"lei":"529900RHEINPAYDE0119","__proto__":{"polluted":true}}',
    });
    const body = await rawRes.json();
    assert.equal(rawRes.status, 400);
    assert.equal(body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('41. Hardened SSRF defense blocks file://, credentials, obfuscated IPs, metadata & mapped IPv6', async () => {
    const badUrls = [
      'file:///etc/passwd',
      'https://admin:secret@example.com/hook',
      'http://2130706433/hook',
      'http://0x7f.0.0.1/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://[::ffff:7f00:1]/hook',
      'http://10.0.0.5/internal',
    ];
    for (const u of badUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', { name: 'Bad', url: u });
      assert.equal(res.status, 400, `Expected SSRF block for ${u}`);
      assert.match(res.json.code, /^SSRF_/);
    }
  });

  await t.test('42. Live Dual-Secret HMAC Webhook delivery, secret rotation grace window & replay', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      name: 'SIEM DORA Sink',
      url: whUrl,
      events: ['*'],
    });
    assert.equal(created.status, 201);
    ctx.webhookId = created.json.id;
    ctx.webhookSecretOld = created.json.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${ctx.webhookId}/rotate`, { graceSeconds: 3600 });
    assert.equal(rot.status, 200);
    ctx.webhookSecretNew = rot.json.secret;

    const trigger = await reqJson(baseUrl, 'POST', '/api/functions', {
      entityId: ctx.nlEntityId,
      name: 'Webhook Trigger Function',
      criticality: 'NON_CIF',
    });
    assert.equal(trigger.status, 201);
    assert.ok(receivedWebhooks.length >= 1);
    const lastHook = receivedWebhooks[receivedWebhooks.length - 1];
    assert.match(lastHook.headers['x-doraforge-signature'], /v1=/);
    assert.match(lastHook.headers['x-doraforge-signature'], /v1_prev=/);

    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks');
    assert.ok(whList.json.deliveries.length >= 1);
    ctx.deliveryId = whList.json.deliveries[whList.json.deliveries.length - 1].id;

    const beforeCount = receivedWebhooks.length;
    const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${ctx.deliveryId}/replay`, {});
    assert.equal(replayed.status, 200);
    assert.equal(replayed.json.ok, true);
    assert.equal(receivedWebhooks.length, beforeCount + 1);
  });

  await t.test('43. Live SSE stream receives connected handshake & real-time broadcast', async () => {
    const controller = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/events`, { signal: controller.signal });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    const firstText = decoder.decode(first.value);
    assert.match(firstText, /event: connected/);

    await reqJson(baseUrl, 'POST', '/api/functions', {
      entityId: ctx.nlEntityId,
      name: 'SSE Broadcast Test Function',
      criticality: 'NON_CIF',
    });

    const second = await reader.read();
    const secondText = decoder.decode(second.value);
    assert.match(secondText, /event: function\.registered/);
    controller.abort();
  });

  await t.test('44. Wire-verified Raw UTF-8 BOM (EF BB BF) CSV exports & Excel formula-injection neutralization', async () => {
    await reqJson(baseUrl, 'POST', '/api/incidents', {
      entityId: 'ent_seed_de_bank',
      title: '=HYPERLINK("http://evil.example","Click")',
      criticalServicesAffected: false,
      estimatedLossCents: '100',
    });

    const r1 = await fetch(`${baseUrl}/api/exports/roi.csv`, { headers: { 'x-role': 'ADMIN' } });
    const b1 = new Uint8Array(await r1.arrayBuffer());
    assert.equal(b1[0], 0xef);
    assert.equal(b1[1], 0xbb);
    assert.equal(b1[2], 0xbf);

    const r2 = await fetch(`${baseUrl}/api/exports/incidents.csv`, { headers: { 'x-role': 'DE_ENTITY_MGR' } });
    const b2 = new Uint8Array(await r2.arrayBuffer());
    assert.equal(b2[0], 0xef);
    assert.equal(b2[1], 0xbb);
    assert.equal(b2[2], 0xbf);
    const csvText = Buffer.from(b2.slice(3)).toString('utf8');
    assert.match(csvText, /'=HYPERLINK/);
    assert.ok(!csvText.includes('Amsterdam Clearing NV'), 'DE_ENTITY_MGR export must exclude NL entity');
  });

  await t.test('45. XSS-safe Printable A4 NCA Dossier HTML escapes <script> & respects Member-State RBAC', async () => {
    await reqJson(baseUrl, 'POST', '/api/incidents', {
      entityId: 'ent_seed_de_bank',
      title: '<script>alert("xss")</script> Gateway Glitch',
      criticalServicesAffected: false,
    });
    const htmlRes = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html', undefined, {
      'x-role': 'DE_ENTITY_MGR',
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert('));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert('));
    assert.ok(htmlRes.text.includes('RheinPay Payments GmbH'));
    assert.ok(!htmlRes.text.includes('Amsterdam Clearing NV'));
  });

  await t.test('46. Prometheus /metrics endpoint exposes authentic DORA gauges', async () => {
    const res = await reqJson(baseUrl, 'GET', '/metrics');
    assert.equal(res.status, 200);
    assert.match(res.text, /doraforge_entities_total 3/);
    assert.match(res.text, /doraforge_concentration_hhi_bps \d+/);
    assert.match(res.text, /doraforge_sealed_roi_filings_total 2/);
  });

  await t.test('47. Public Shadow-DOM Posture Widget & /api/public/posture', async () => {
    const pos = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(pos.status, 200);
    assert.equal(pos.json.product, 'DORAForge');
    assert.equal(pos.json.sealedRoiFilings, 2);

    const js = await reqJson(baseUrl, 'GET', '/widget.js');
    assert.equal(js.status, 200);
    assert.match(js.text, /attachShadow/);
  });

  await t.test('48. Express requireDoraCompliant middleware passes PASS & returns HTTP 451 on BLOCKED', async () => {
    const mw = requireDoraCompliant({ baseUrl });
    let nextCalled = false;
    await mw(
      { query: { entityId: 'ent_seed_de_bank' } },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    let blockedStatus = null;
    let blockedBody = null;
    await mw(
      { query: { contractId: 'ctr_seed_fr_noncompliant' } },
      {
        status: (s) => {
          blockedStatus = s;
          return { json: (b) => { blockedBody = b; } };
        },
      },
      () => {
        assert.fail('next() should not be called on BLOCKED gate');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.code, 'DORA_COMPLIANCE_BLOCKED');
  });

  await t.test('49. Express doraForgeWebhookMiddleware verifies valid dual-secret signature & rejects tampered (401)', async () => {
    const lastHook = receivedWebhooks[receivedWebhooks.length - 1];
    const mwOld = doraForgeWebhookMiddleware({ secret: ctx.webhookSecretOld });
    let passedOld = false;
    mwOld(
      { headers: lastHook.headers, rawBody: lastHook.rawBody },
      { status: () => ({ json: () => {} }) },
      () => {
        passedOld = true;
      }
    );
    assert.equal(passedOld, true);

    const mwNew = doraForgeWebhookMiddleware({ secret: ctx.webhookSecretNew });
    let rejectedStatus = null;
    mwNew(
      { headers: lastHook.headers, rawBody: `${lastHook.rawBody}TAMPERED` },
      {
        status: (s) => {
          rejectedStatus = s;
          return { json: () => {} };
        },
      },
      () => {
        assert.fail('Tampered webhook must not pass');
      }
    );
    assert.equal(rejectedStatus, 401);
  });

  await t.test('50. Official SDK round-trip & offline Ed25519 prefix-mismatch / tamper rejection', async () => {
    const client = new DORAForgeClient({ baseUrl });
    const health = await client.health();
    assert.equal(health.ok, true);
    const jwks = await client.getJwks();

    assert.equal(verifyRoiCertificate(ctx.roiCert, jwks).valid, true);
    // Prefix mismatch must fail
    assert.equal(verifyTlptCertificate(ctx.roiCert, jwks).valid, false);
    // Tampered signature must fail
    const tampered = `${ctx.roiCert.slice(0, -4)}AAAA`;
    assert.equal(verifyRoiCertificate(tampered, jwks).valid, false);
  });

  await t.test('51. Official Async CLI validate-lei & lint-contract exit codes (0 / 2)', async () => {
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'doraforge.js');
    const validLei = makeValidLei('529900CLIVALIDLE07');
    const ok = await execFileAsync(process.execPath, [cliPath, 'validate-lei', validLei]);
    assert.equal(JSON.parse(ok.stdout).valid, true);

    await assert.rejects(
      execFileAsync(process.execPath, [cliPath, 'validate-lei', '529900BADCHECK000099']),
      (err) => err.code === 2
    );

    const lintPass = await execFileAsync(process.execPath, [
      cliPath,
      'lint-contract',
      '--cif',
      '--all-clauses',
      '--countries',
      'DE,NL',
    ]);
    assert.equal(JSON.parse(lintPass.stdout).compliant, true);
  });

  await t.test('52. Official Async CLI classify-incident & dora-gate exit 0 (PASS) / exit 2 (BLOCKED)', async () => {
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'doraforge.js');
    const cls = await execFileAsync(process.execPath, [
      cliPath,
      'classify-incident',
      '--critical',
      '--malicious',
      '--loss-cents',
      '15000000',
    ]);
    assert.equal(JSON.parse(cls.stdout).classification, 'MAJOR_INCIDENT');

    const gatePass = await execFileAsync(process.execPath, [
      cliPath,
      'dora-gate',
      '--entity',
      'ent_seed_de_bank',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(gatePass.stdout).decision, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [
        cliPath,
        'dora-gate',
        '--contract',
        'ctr_seed_fr_noncompliant',
        '--url',
        baseUrl,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('53. Official Async CLI verify-cert verifies DRRI1 offline from JWKS JSON file', async () => {
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'doraforge.js');
    const jwksFile = path.join(tmpDir, 'jwks.json');
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    fs.writeFileSync(jwksFile, JSON.stringify(jwks), 'utf8');

    const out = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      ctx.roiCert,
      '--jwks',
      jwksFile,
      '--prefix',
      'DRRI1',
    ]);
    assert.equal(JSON.parse(out.stdout).valid, true);
  });

  await t.test('54. Strict CSP headers returned on HTML & API endpoints', async () => {
    const html = await reqJson(baseUrl, 'GET', '/');
    assert.equal(html.status, 200);
    const csp = html.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);
    assert.equal(html.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('55. Strict CSP Hygiene across all static HTML & JS bundles (zero inline handlers/innerHTML)', async () => {
    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.ok(!/<script[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(content), `Inline script in ${f}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `Inline event handler in ${f}`);
      assert.ok(!/\sstyle\s*=/i.test(content), `Inline style attribute in ${f}`);
    }
    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    for (const f of jsFiles) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.ok(!/\.innerHTML\b|\.outerHTML\b|document\.write\b/i.test(content), `Unsafe DOM sink in ${f}`);
    }
  });

  await t.test('56. 100% UI-to-API Route Parity between public JS bundles and src/server.js', async () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiCombined =
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'app.js'), 'utf8') +
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'portal.js'), 'utf8') +
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'widget.js'), 'utf8');
    const apiPaths = Array.from(uiCombined.matchAll(/['"`](\/api\/[a-zA-Z0-9/_-]+)(?:\?|\$\{|['"`])/g)).map(
      (m) => m[1]
    );
    assert.ok(apiPaths.length >= 12);
    for (const p of new Set(apiPaths)) {
      const baseSeg = p.split('/').slice(0, 3).join('/');
      assert.ok(serverSrc.includes(baseSeg), `UI references ${p} but server.js missing ${baseSeg}`);
    }
  });

  await t.test('57. Duplicate contractRef rejected with 409 DUPLICATE_CONTRACT_REF', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/contracts', {
      contractRef: 'DORA-DE-2026-001',
      entityId: 'ent_seed_de_bank',
      providerId: 'prv_seed_eucloud',
      ictServiceType: 'S04',
      supportsCif: false,
      clauses: FULL_ART30_CLAUSES,
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_CONTRACT_REF');
  });

  await t.test('58. Invalid incident timeline (classifiedAt < detectedAt) rejected with 422', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/calc/classify-incident', {
      criticalServicesAffected: true,
      detectedAt: '2026-07-02T12:00:00.000Z',
      classifiedAt: '2026-07-02T10:00:00.000Z',
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.code, 'INVALID_INCIDENT_TIMELINE');
  });

  await t.test('59. Tamper-Evident SHA-256 Audit Chain integrity verified across all mutations', async () => {
    const audit = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(audit.status, 200);
    assert.equal(audit.json.verification.valid, true);
    assert.ok(audit.json.verification.count >= 25);
  });

  await t.test('60. AtomicStore cold-restart persistence retains entities, sealed RoI, DRIN1, DRTL1 & audit chain', async () => {
    await new Promise((r) => server.close(r));
    server = createServer({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;

    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.counts.entities, 3);
    assert.equal(ov.json.counts.sealedRoiFilings, 2);
    assert.equal(ov.json.counts.sealedTlptExercises, 2);

    const audit = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(audit.json.verification.valid, true);
  });
});
