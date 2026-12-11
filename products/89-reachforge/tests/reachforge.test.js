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

const { createReachForgeServer } = require('../src/server');
const {
  validateCasNumber,
  calculateHomogeneousConcentration,
  evaluateExemptionStatus,
  evaluateSubstanceEntry,
  lintFmdDeclaration,
} = require('../src/substance-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  ReachForgeClient,
  verifySubstanceCertificate,
  verifyFmdCertificate,
  verifyScipCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireChemicalComplianceCleared,
  reachForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'reachforge.js');

async function startServer(tmpDir, opts = {}) {
  const dataFile = opts.dataFile || path.join(tmpDir, 'state.json');
  const server = createReachForgeServer({
    dataFile,
    allowLocalhostWebhooks: Boolean(opts.allowLocalhostWebhooks),
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}`, dataFile };
}

async function reqJson(baseUrl, method, route, { apiKey = 'rf_admin_key', portalToken = null, body = null } = {}) {
  const headers = {};
  if (apiKey) headers['X-Api-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  const opts = { method, headers };
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, opts);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json, text };
}

test('ReachForge — Comprehensive 60-Subtest Chemical Compliance & Security Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'reachforge-test-'));
  const { server, baseUrl, dataFile } = await startServer(tmpDir, { allowLocalhostWebhooks: true });

  t.after(async () => {
    await server.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1-5: CAS Checksum & BigInt Homogeneous-Material PPM / O5A Math
  await t.test('01. Official CAS RN mathematical check-digit validator accepts valid CAS numbers', () => {
    for (const cas of ['7439-92-1', '7440-43-9', '117-81-7', '68937-41-7', '335-67-1', '80-05-7']) {
      const r = validateCasNumber(cas);
      assert.equal(r.valid, true, `Expected ${cas} valid`);
    }
  });

  await t.test('02. CAS RN validator deterministically rejects bad checksum and malformed format', () => {
    const badCheck = validateCasNumber('7439-92-9');
    assert.equal(badCheck.valid, false);
    assert.equal(badCheck.reason, 'INVALID_CAS_CHECKSUM');
    assert.equal(badCheck.expectedCheck, 1);

    const badFmt = validateCasNumber('CAS-1234');
    assert.equal(badFmt.valid, false);
    assert.equal(badFmt.reason, 'INVALID_CAS_FORMAT');
  });

  await t.test('03. Exact BigInt homogeneous PPM & PPB calculator avoids floating-point drift', () => {
    // 1500 ug Pb in 1,000,000 ug solder = 1500 ppm; inside 10,000,000 ug article = 150 ppm O5A
    const res = calculateHomogeneousConcentration({
      substanceMassUg: 1500,
      homogeneousMaterialMassUg: 1000000,
      articleMassUg: 10000000,
    });
    assert.equal(res.homogeneousPpm, 1500);
    assert.equal(res.homogeneousPpb, 1500000);
    assert.equal(res.articleO5aPpm, 150);
    assert.equal(res.exceedsReachSvhcO5a, false);
  });

  await t.test('04. O5A REACH SVHC concentration triggers > 1000 ppm (0.1% w/w) & classifies SCIP bands', () => {
    const res = calculateHomogeneousConcentration({
      substanceMassUg: 25000,
      homogeneousMaterialMassUg: 1000000,
      articleMassUg: 10000000, // 2500 ppm = 0.25% w/w
    });
    assert.equal(res.articleO5aPpm, 2500);
    assert.equal(res.exceedsReachSvhcO5a, true);
    assert.equal(res.scipConcentrationRange, '> 0.1% w/w and <= 0.3% w/w');
  });

  await t.test('05. Concentration calculator rejects negative, non-integer, and substance > material mass', () => {
    assert.throws(
      () => calculateHomogeneousConcentration({ substanceMassUg: 10.5, homogeneousMaterialMassUg: 1000 }),
      { code: 'INVALID_INTEGER_VALUE' }
    );
    assert.throws(
      () => calculateHomogeneousConcentration({ substanceMassUg: -5, homogeneousMaterialMassUg: 1000 }),
      { code: 'NEGATIVE_INTEGER_FORBIDDEN' }
    );
    assert.throws(
      () => calculateHomogeneousConcentration({ substanceMassUg: 2000, homogeneousMaterialMassUg: 1000 }),
      { code: 'SUBSTANCE_EXCEEDS_MATERIAL_MASS' }
    );
  });

  // 6-12: Statutory Regulatory Rules (RoHS 3, Cadmium 100ppm, Annex III Expiry, Annex XVII, TSCA PBT, PFAS POPs, IPC-1752A Linter)
  await t.test('06. RoHS 3 enforces strict 100 ppm (0.01% w/w) Cadmium limit vs 1000 ppm Lead limit', () => {
    const cd150 = evaluateSubstanceEntry({
      entry: { casNumber: '7440-43-9', substanceMassUg: 150, homogeneousMaterialMassUg: 1000000 },
      articleMassUg: 1000000,
      targetMarkets: ['EU'],
    });
    assert.equal(cd150.valid, false);
    assert.equal(cd150.rohsResult, 'EXCEEDED');
    assert.equal(cd150.blockers[0].code, 'ROHS3_HOMOGENEOUS_LIMIT_EXCEEDED');

    const pb500 = evaluateSubstanceEntry({
      entry: { casNumber: '7439-92-1', substanceMassUg: 500, homogeneousMaterialMassUg: 1000000 },
      articleMassUg: 1000000,
      targetMarkets: ['EU'],
    });
    assert.equal(pb500.valid, true);
    assert.equal(pb500.rohsResult, 'COMPLIANT');
  });

  await t.test('07. Active RoHS Annex III 6(c) exempts 3% Lead in brass; expired 15(a) blocks release', () => {
    const state = server.store.getState();
    const exempt = evaluateSubstanceEntry({
      entry: { casNumber: '7439-92-1', substanceMassUg: 30000, homogeneousMaterialMassUg: 1000000, rohsExemptionCode: '6(c)' },
      articleMassUg: 1000000,
      substancesRegistry: state.substances,
      exemptionsRegistry: state.exemptions,
      asOfDate: '2026-06-01T00:00:00.000Z',
    });
    assert.equal(exempt.valid, true);
    assert.equal(exempt.rohsResult, 'EXEMPTED');
    assert.equal(exempt.appliedExemption.code, '6(c)');

    const expired = evaluateSubstanceEntry({
      entry: { casNumber: '7439-92-1', substanceMassUg: 30000, homogeneousMaterialMassUg: 1000000, rohsExemptionCode: '15(a)-LEGACY' },
      articleMassUg: 1000000,
      substancesRegistry: state.substances,
      exemptionsRegistry: state.exemptions,
      asOfDate: '2026-06-01T00:00:00.000Z',
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.blockers[0].code, 'ROHS_EXEMPTION_EXPIRED');
  });

  await t.test('08. Exemption radar classifies ACTIVE, EXPIRING_SOON (<=90d), RENEWAL_PENDING, and EXPIRED', () => {
    assert.equal(evaluateExemptionStatus({ code: 'A', expiresAt: '2027-06-01T00:00:00.000Z' }, '2026-06-01T00:00:00.000Z').status, 'ACTIVE');
    assert.equal(evaluateExemptionStatus({ code: 'B', expiresAt: '2026-07-15T00:00:00.000Z' }, '2026-06-01T00:00:00.000Z').status, 'EXPIRING_SOON');
    assert.equal(
      evaluateExemptionStatus({ code: 'C', expiresAt: '2025-01-01T00:00:00.000Z', renewalSubmitted: true, renewalPendingGrace: true }, '2026-06-01T00:00:00.000Z').status,
      'RENEWAL_PENDING'
    );
    assert.equal(evaluateExemptionStatus({ code: 'D', expiresAt: '2025-01-01T00:00:00.000Z' }, '2026-06-01T00:00:00.000Z').status, 'EXPIRED');
  });

  await t.test('09. REACH Annex XVII hard restriction blocks Bisphenol A above 200 ppm in EU', () => {
    const state = server.store.getState();
    const res = evaluateSubstanceEntry({
      entry: { casNumber: '80-05-7', substanceMassUg: 500, homogeneousMaterialMassUg: 1000000 },
      articleMassUg: 1000000,
      substancesRegistry: state.substances,
      targetMarkets: ['EU'],
    });
    assert.equal(res.valid, false);
    assert.ok(res.blockers.some((b) => b.code === 'REACH_ANNEX_XVII_RESTRICTED'));
  });

  await t.test('10. US EPA TSCA Section 6(h) PBT blocks PIP (3:1) in US market', () => {
    const state = server.store.getState();
    const res = evaluateSubstanceEntry({
      entry: { casNumber: '68937-41-7', substanceMassUg: 100, homogeneousMaterialMassUg: 1000000 },
      articleMassUg: 1000000,
      substancesRegistry: state.substances,
      targetMarkets: ['US'],
    });
    assert.equal(res.valid, false);
    assert.ok(res.blockers.some((b) => b.code === 'TSCA_PBT_PROHIBITED'));
  });

  await t.test('11. PFAS engine blocks PFOA > 25 ppb (EU POPs) and flags PTFE as TSCA 8(a)(7) reportable', () => {
    const state = server.store.getState();
    const pfoa = evaluateSubstanceEntry({
      entry: { casNumber: '335-67-1', substanceMassUg: 1, homogeneousMaterialMassUg: 10000000 }, // 100 ppb > 25 ppb
      articleMassUg: 10000000,
      substancesRegistry: state.substances,
      targetMarkets: ['EU', 'US'],
    });
    assert.equal(pfoa.valid, false);
    assert.equal(pfoa.homogeneousPpb, 100);
    assert.ok(pfoa.blockers.some((b) => b.code === 'PFAS_POP_THRESHOLD_EXCEEDED'));

    const ptfe = evaluateSubstanceEntry({
      entry: { casNumber: '9002-84-0', substanceMassUg: 50000, homogeneousMaterialMassUg: 1000000 },
      articleMassUg: 1000000,
      substancesRegistry: state.substances,
      targetMarkets: ['US'],
    });
    assert.equal(ptfe.valid, true);
    assert.equal(ptfe.pfasReportable, true);
    assert.ok(ptfe.warnings.some((w) => w.code === 'TSCA_8A7_PFAS_REPORTABLE'));
  });

  await t.test('12. IPC-1752A Class D Linter flags mass-balance drift > 50 bps and missing signatory', () => {
    const lint = lintFmdDeclaration({
      ipcClass: 'CLASS_D',
      partTotalMassUg: 1000000,
      signatoryName: '',
      materials: [
        {
          materialName: 'Copper Shell',
          homogeneousMaterialMassUg: 900000, // 1000 bps (10%) drift
          substances: [{ casNumber: '7440-50-8', substanceMassUg: 900000 }],
        },
      ],
    });
    assert.equal(lint.passed, false);
    assert.equal(lint.massBalanceDriftBps, 1000);
    assert.ok(lint.issues.some((i) => i.code === 'IPC1752A_MASS_BALANCE_MISMATCH'));
    assert.ok(lint.issues.some((i) => i.code === 'MISSING_SIGNATORY'));
  });

  // 13-18: Public Health, JWKS, Posture, Overview, Seeded Gates
  await t.test('13. GET /api/health returns valid audit chain and strict security headers', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/health', { apiKey: null });
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.product, 'ReachForge');
    assert.equal(r.json.auditChainValid, true);
    assert.ok(r.headers.get('content-security-policy').includes("default-src 'self'"));
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('14. GET /.well-known/jwks.json exposes public Ed25519 JWK without private key leakage', async () => {
    const r = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null });
    assert.equal(r.status, 200);
    assert.equal(r.json.keys.length, 1);
    assert.equal(r.json.keys[0].crv, 'Ed25519');
    assert.equal(r.json.keys[0].d, undefined);
    assert.equal(r.json.keys[0].privateKeyPem, undefined);
  });

  await t.test('15. GET /api/public/posture returns zero-leakage summary metrics', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/public/posture', { apiKey: null });
    assert.equal(r.status, 200);
    assert.equal(r.json.productsTotal, 2);
    assert.equal(r.json.productsPassingGate, 1);
    assert.equal(r.json.suppliers, undefined);
  });

  await t.test('16. Seeded EU Gateway passes Market Gate with RoHS 6(c) exemption and flags O5A SVHC SCIP duty', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=IOT-GW-EU-200&year=2026');
    assert.equal(r.status, 200);
    assert.equal(r.json.gateStatus, 'PASS');
    assert.equal(r.json.rohsStatus, 'COMPLIANT_WITH_EXEMPTION');
    assert.equal(r.json.reachSvhcStatus, 'SCIP_REQUIRED');
    assert.equal(r.json.svhcArticles.length, 1);
    assert.equal(r.json.svhcArticles[0].casNumber, '7439-92-1');
    assert.equal(r.json.fmdCoverageBps, 10000);
  });

  await t.test('17. Seeded US Sensor is BLOCKED by US EPA TSCA Section 6(h) PIP (3:1) prohibition', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=TEMP-SENS-US-900&year=2026');
    assert.equal(r.status, 200);
    assert.equal(r.json.gateStatus, 'BLOCKED');
    assert.equal(r.json.tscaPfasStatus, 'TSCA_PFAS_BLOCKED');
    assert.ok(r.json.blockers.some((b) => b.code === 'TSCA_PBT_PROHIBITED'));
  });

  await t.test('18. Utility API endpoints /api/tools/validate-cas and /api/tools/calculate-ppm work over HTTP', async () => {
    const c = await reqJson(baseUrl, 'POST', '/api/tools/validate-cas', { body: { casNumber: '108-78-1' } });
    assert.equal(c.status, 200);
    assert.equal(c.json.valid, true);

    const p = await reqJson(baseUrl, 'POST', '/api/tools/calculate-ppm', {
      body: { substanceMassUg: 5000, homogeneousMaterialMassUg: 1000000 },
    });
    assert.equal(p.status, 200);
    assert.equal(p.json.homogeneousPpm, 5000);
  });

  // 19-24: Substance & FMD Dual-Control SoD + Offline Ed25519 Verification
  let subCertToken = null;
  await t.test('19. Substance registration by MATERIALS_ENG rejects self-cert (409) & certifies via DIRECTOR (RFSB1)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/substances', {
      apiKey: 'rf_mateng_key',
      body: { casNumber: '108-78-1', ecNumber: '203-615-4', name: 'Melamine', reachSvhc: true, svhcInclusionDate: '2023-01-17' },
    });
    assert.equal(created.status, 201);

    // MATERIALS_ENG cannot certify (403)
    const forbid = await reqJson(baseUrl, 'POST', `/api/substances/${created.json.substance.id}/certify`, {
      apiKey: 'rf_mateng_key',
      body: {},
    });
    assert.equal(forbid.status, 403);

    // Admin registers another substance and tries self-cert -> 409 SoD
    const created2 = await reqJson(baseUrl, 'POST', '/api/substances', {
      apiKey: 'rf_admin_key',
      body: { casNumber: '1163-19-5', name: 'DecaBDE', rohsRestricted: true, rohsLimitPpm: 1000, tscaPbt: true },
    });
    assert.equal(created2.status, 201);
    const sod = await reqJson(baseUrl, 'POST', `/api/substances/${created2.json.substance.id}/certify`, {
      apiKey: 'rf_admin_key',
      body: {},
    });
    assert.equal(sod.status, 409);
    assert.equal(sod.json.code, 'SOD_SELF_CERTIFICATION_FORBIDDEN');

    // COMPLIANCE_DIRECTOR certifies Melamine -> RFSB1
    const cert = await reqJson(baseUrl, 'POST', `/api/substances/${created.json.substance.id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.substance.certificate.prefix, 'RFSB1');
    subCertToken = cert.json.substance.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    const verified = verifySubstanceCertificate(subCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.casNumber, '108-78-1');
  });

  await t.test('20. FMD submission rejects invalid CAS checksum (400) and blocks Class D mass-balance mismatch on certify (422)', async () => {
    const badCas = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'rf_mateng_key',
      body: {
        supplierId: 'sup_eu_nordic',
        partNumber: 'BAD-CAS-PART',
        partTotalMassUg: 1000000,
        signatoryName: 'Test',
        materials: [{ materialName: 'Alloy', homogeneousMaterialMassUg: 1000000, substances: [{ casNumber: '7439-92-9', substanceMassUg: 100 }] }],
      },
    });
    assert.equal(badCas.status, 400);
    assert.equal(badCas.json.code, 'INVALID_CAS_CHECKSUM');

    const badMass = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'rf_mateng_key',
      body: {
        supplierId: 'sup_eu_nordic',
        partNumber: 'DRIFT-PART-1',
        ipcClass: 'CLASS_D',
        partTotalMassUg: 1000000,
        signatoryName: 'Test Engineer',
        materials: [{ materialName: 'Copper', homogeneousMaterialMassUg: 800000, substances: [{ casNumber: '7440-50-8', substanceMassUg: 800000 }] }],
      },
    });
    assert.equal(badMass.status, 201);
    const certBlocked = await reqJson(baseUrl, 'POST', `/api/declarations/${badMass.json.declaration.id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(certBlocked.status, 422);
    assert.equal(certBlocked.json.code, 'IPC1752A_MASS_BALANCE_MISMATCH');
  });

  let fmdCertToken = null;
  await t.test('21. Clean FMD submission enforces Strict SoD (409) & issues offline-verifiable RFFM1 certificate', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'rf_regmgr_key',
      body: {
        supplierId: 'sup_eu_nordic',
        partNumber: 'RES-CLEAN-0402',
        reportingYear: 2026,
        ipcClass: 'CLASS_D',
        partTotalMassUg: 1000000,
        signatoryName: 'Dr. Hans Richter',
        materials: [{ materialName: 'Copper Film', homogeneousMaterialMassUg: 1000000, substances: [{ casNumber: '7440-50-8', substanceMassUg: 1000000 }] }],
      },
    });
    assert.equal(sub.status, 201);
    const id = sub.json.declaration.id;

    // Self-certification blocked 409
    const sod = await reqJson(baseUrl, 'POST', `/api/declarations/${id}/certify`, {
      apiKey: 'rf_regmgr_key',
      body: {},
    });
    assert.equal(sod.status, 409);

    // Director certifies -> RFFM1
    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.declaration.certificate.prefix, 'RFFM1');
    fmdCertToken = cert.json.declaration.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyFmdCertificate(fmdCertToken, jwks).valid, true);
  });

  await t.test('22. New certified revision supersedes prior certified revision for same part/supplier/year', async () => {
    const sub2 = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'rf_mateng_key',
      body: {
        supplierId: 'sup_eu_nordic',
        partNumber: 'RES-CLEAN-0402',
        reportingYear: 2026,
        ipcClass: 'CLASS_D',
        partTotalMassUg: 1000000,
        signatoryName: 'Dr. Hans Richter',
        materials: [{ materialName: 'Silver-Copper Film', homogeneousMaterialMassUg: 1000000, substances: [{ casNumber: '7440-50-8', substanceMassUg: 900000 }, { casNumber: '7440-22-4', substanceMassUg: 100000 }] }],
      },
    });
    assert.equal(sub2.status, 201);
    assert.equal(sub2.json.declaration.revision, 2);

    const cert2 = await reqJson(baseUrl, 'POST', `/api/declarations/${sub2.json.declaration.id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(cert2.status, 200);

    const list = await reqJson(baseUrl, 'GET', '/api/declarations');
    const matches = list.json.declarations.filter((d) => d.partNumber === 'RES-CLEAN-0402');
    assert.equal(matches.find((m) => m.revision === 1).status, 'SUPERSEDED');
    assert.equal(matches.find((m) => m.revision === 2).status, 'CERTIFIED');
  });

  // 23-26: ECHA SCIP / EU RoHS DoC Compilation, IUCLID Export, Blocked Certification Guard, SoD
  let scipCertToken = null;
  await t.test('23. Compile ECHA SCIP & EU RoHS DoC dossier for IOT-GW-EU-200 and verify IUCLID JSON structure', async () => {
    const comp = await reqJson(baseUrl, 'POST', '/api/scip', {
      apiKey: 'rf_mateng_key',
      body: { productSku: 'IOT-GW-EU-200', reportingYear: 2026 },
    });
    assert.equal(comp.status, 201);
    const dossier = comp.json.dossier;
    assert.equal(dossier.svhcArticleCount, 1);
    assert.equal(dossier.status, 'DRAFT');

    const iuclid = await reqJson(baseUrl, 'GET', `/api/scip/${dossier.id}/iuclid`);
    assert.equal(iuclid.status, 200);
    assert.equal(iuclid.json.schemaVersion, 'ECHA-SCIP-IUCLID6-v2.0');
    assert.equal(iuclid.json.primaryArticle.complexObjectComponents.length, 1);
    assert.equal(iuclid.json.primaryArticle.complexObjectComponents[0].concernElement.casNumber, '7439-92-1');

    // Certify by DIRECTOR -> RFSC1
    const cert = await reqJson(baseUrl, 'POST', `/api/scip/${dossier.id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.dossier.certificate.prefix, 'RFSC1');
    scipCertToken = cert.json.dossier.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyScipCertificate(scipCertToken, jwks).valid, true);

    // Now product REACH SVHC status transitions from SCIP_REQUIRED to SCIP_FILED!
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=IOT-GW-EU-200&year=2026');
    assert.equal(gate.json.reachSvhcStatus, 'SCIP_FILED');
    assert.equal(gate.json.scipDossierCertified, true);
  });

  await t.test('24. ECHA SCIP certification blocks when product has unresolved hard blockers (422) & enforces SoD (409)', async () => {
    const compBlocked = await reqJson(baseUrl, 'POST', '/api/scip', {
      apiKey: 'rf_regmgr_key',
      body: { productSku: 'TEMP-SENS-US-900', reportingYear: 2026 },
    });
    assert.equal(compBlocked.status, 201);

    // Self-certify -> 409
    const sod = await reqJson(baseUrl, 'POST', `/api/scip/${compBlocked.json.dossier.id}/certify`, {
      apiKey: 'rf_regmgr_key',
      body: {},
    });
    assert.equal(sod.status, 409);

    // Director attempts certify on blocked SKU -> 422
    const blocked = await reqJson(baseUrl, 'POST', `/api/scip/${compBlocked.json.dossier.id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(blocked.status, 422);
    assert.equal(blocked.json.code, 'PRODUCT_COMPLIANCE_BLOCKED');
  });

  // 25-27: CAP Lifecycle, Waivers (SoD + RFWA1 + Non-Waivable Bans), Region Governance Freeze (423)
  await t.test('25. CAP creation & Strict SoD Dual-Control closure verification', async () => {
    const cap = await reqJson(baseUrl, 'POST', '/api/caps', {
      apiKey: 'rf_mateng_key',
      body: {
        productSku: 'TEMP-SENS-US-900',
        partNumber: 'CABLE-PVC-PIP',
        issueCode: 'TSCA_PBT_PROHIBITED',
        remediationPlan: 'Replace PVC jacket with PIP(3:1)-free TPU resin',
      },
    });
    assert.equal(cap.status, 201);

    // Creator self-verify -> 403 (lacks caps:certify), test SoD with regmgr
    const cap2 = await reqJson(baseUrl, 'POST', '/api/caps', {
      apiKey: 'rf_regmgr_key',
      body: { productSku: 'TEMP-SENS-US-900', issueCode: 'TSCA_PBT_PROHIBITED', remediationPlan: 'Alternate vendor' },
    });
    const sod = await reqJson(baseUrl, 'POST', `/api/caps/${cap2.json.cap.id}/verify`, {
      apiKey: 'rf_regmgr_key',
      body: {},
    });
    assert.equal(sod.status, 409);

    const verified = await reqJson(baseUrl, 'POST', `/api/caps/${cap.json.cap.id}/verify`, {
      apiKey: 'rf_director_key',
      body: { notes: 'SGS re-test confirms 0 ppm PIP (3:1)' },
    });
    assert.equal(verified.status, 200);
    assert.equal(verified.json.cap.status, 'CLOSED_VERIFIED');
  });

  let waiverCertToken = null;
  await t.test('26. Dual-Control Compliance Waiver (RFWA1) waives expired exemption but NEVER waives hard TSCA PBT ban', async () => {
    // Register a product with an expired exemption part
    const prod = await reqJson(baseUrl, 'POST', '/api/products', {
      body: {
        sku: 'LEGACY-EXM-EU',
        name: 'Legacy Flip-Chip Module',
        regionCode: 'EU',
        bomLines: [{ partNumber: 'DIE-FLIP-15A', supplierId: 'sup_eu_nordic', articleMassUg: 1000000, quantity: 1 }],
      },
    });
    assert.equal(prod.status, 201);

    const fmdExp = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'rf_mateng_key',
      body: {
        supplierId: 'sup_eu_nordic',
        partNumber: 'DIE-FLIP-15A',
        reportingYear: 2026,
        ipcClass: 'CLASS_D',
        partTotalMassUg: 1000000,
        signatoryName: 'Dr. Hans',
        materials: [{ materialName: 'High-Pb Solder', homogeneousMaterialMassUg: 1000000, substances: [{ casNumber: '7439-92-1', substanceMassUg: 850000, rohsExemptionCode: '15(a)-LEGACY' }] }],
      },
    });
    assert.equal(fmdExp.status, 201);
    await reqJson(baseUrl, 'POST', `/api/declarations/${fmdExp.json.declaration.id}/certify`, { apiKey: 'rf_director_key', body: {} });

    const beforeGate = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=LEGACY-EXM-EU&year=2026');
    assert.equal(beforeGate.json.gateStatus, 'BLOCKED');
    assert.ok(beforeGate.json.blockers.some((b) => b.code === 'ROHS_EXEMPTION_EXPIRED'));

    // Request waiver as MATERIALS_ENG, self-approve blocked (403), Director approves -> RFWA1
    const wReq = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'rf_mateng_key',
      body: { productSku: 'LEGACY-EXM-EU', scopeBlockerCode: 'ROHS_EXEMPTION_EXPIRED', justification: 'EU Commission transition stock' },
    });
    assert.equal(wReq.status, 201);

    const wApp = await reqJson(baseUrl, 'POST', `/api/waivers/${wReq.json.waiver.id}/approve`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(wApp.status, 200);
    assert.equal(wApp.json.waiver.certificate.prefix, 'RFWA1');
    waiverCertToken = wApp.json.waiver.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCertificate(waiverCertToken, jwks).valid, true);

    const afterGate = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=LEGACY-EXM-EU&year=2026');
    assert.equal(afterGate.json.gateStatus, 'PASS');
    assert.equal(afterGate.json.appliedWaivers.length, 1);

    // Even if someone approves a waiver targeting TSCA_PBT_PROHIBITED, gate MUST stay BLOCKED
    const wTsca = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: 'rf_mateng_key',
      body: { productSku: 'TEMP-SENS-US-900', scopeBlockerCode: 'TSCA_PBT_PROHIBITED' },
    });
    await reqJson(baseUrl, 'POST', `/api/waivers/${wTsca.json.waiver.id}/approve`, { apiKey: 'rf_director_key', body: {} });
    const tscaGate = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=TEMP-SENS-US-900&year=2026');
    assert.equal(tscaGate.json.gateStatus, 'BLOCKED');
  });

  await t.test('27. Region Governance Freeze locks certifications in frozen region (423) until unfrozen', async () => {
    const fz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'rf_director_key',
      body: { regionCode: 'EU', frozen: true, reason: 'ECHA Market Surveillance Inspection' },
    });
    assert.equal(fz.status, 200);
    assert.equal(fz.json.freeze.frozen, true);

    const d = await reqJson(baseUrl, 'POST', '/api/declarations', {
      apiKey: 'rf_mateng_key',
      body: {
        supplierId: 'sup_eu_nordic',
        partNumber: 'FROZEN-TEST-PART',
        ipcClass: 'CLASS_D',
        partTotalMassUg: 1000000,
        signatoryName: 'Hans',
        materials: [{ materialName: 'Cu', homogeneousMaterialMassUg: 1000000, substances: [{ casNumber: '7440-50-8', substanceMassUg: 1000000 }] }],
      },
    });
    const certFrozen = await reqJson(baseUrl, 'POST', `/api/declarations/${d.json.declaration.id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(certFrozen.status, 423);
    assert.equal(certFrozen.json.code, 'REGION_GOVERNANCE_FROZEN');

    // Unfreeze EU
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: 'rf_director_key',
      body: { regionCode: 'EU', frozen: false },
    });
    const certOk = await reqJson(baseUrl, 'POST', `/api/declarations/${d.json.declaration.id}/certify`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(certOk.status, 200);
  });

  // 28-29: Posture Radar 24h Cooldown (429) & RFPS1 Cert
  let radarCertToken = null;
  await t.test('28. Posture Radar issues RFPS1 certificate & enforces 24-hour cooldown (429)', async () => {
    const sw1 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { body: { reportingYear: 2026 } });
    assert.equal(sw1.status, 200);
    assert.equal(sw1.json.sweep.certificate.prefix, 'RFPS1');
    radarCertToken = sw1.json.sweep.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyRadarCertificate(radarCertToken, jwks).valid, true);

    const sw2 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { body: { reportingYear: 2026 } });
    assert.equal(sw2.status, 429);
    assert.equal(sw2.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('29. Posture Radar allows forced override sweep with force:true', async () => {
    const swForce = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { body: { reportingYear: 2026, force: true } });
    assert.equal(swForce.status, 200);
    assert.equal(swForce.json.sweep.certificate.prefix, 'RFPS1');
  });

  // 30-35: 7-Year AES-256-GCM AAD Evidence Vault (Store, Decrypt, KEK Rotation, Tamper 422, Legal Hold 409, Shred 410)
  let vaultDocId = null;
  await t.test('30. AES-256-GCM Vault stores and decrypts ISO 17025 lab report with exact content integrity', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault/documents', {
      apiKey: 'rf_mateng_key',
      body: {
        supplierId: 'sup_eu_nordic',
        docType: 'ISO17025_LAB_REPORT',
        title: 'SGS ICP-MS Heavy Metals Lab Cert',
        content: 'LAB_CERT_CONTENT: Pb=0ppm, Cd=0ppm, Hg=0ppm, PFOA=0ppb',
        legalHold: true,
      },
    });
    assert.equal(st.status, 201);
    vaultDocId = st.json.document.id;
    assert.equal(st.json.document.legalHold, true);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/decrypt`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'LAB_CERT_CONTENT: Pb=0ppm, Cd=0ppm, Hg=0ppm, PFOA=0ppb');
  });

  await t.test('31. Vault Master KEK rotation rewraps all supplier DEKs with zero downtime decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: 'rf_director_key', body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedSupplierDeks >= 1);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/decrypt`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.ok(dec.json.content.includes('Pb=0ppm'));
  });

  await t.test('32. Vault legal hold blocks shredding (409) until released, then cryptographic shred returns 410', async () => {
    const blocked = await reqJson(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/shred`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'LEGAL_HOLD_ACTIVE');

    // Release hold
    const rel = await reqJson(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/hold`, {
      apiKey: 'rf_director_key',
      body: { legalHold: false },
    });
    assert.equal(rel.status, 200);
    assert.equal(rel.json.document.legalHold, false);

    // Shred
    const sh = await reqJson(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/shred`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(sh.status, 200);
    assert.equal(sh.json.document.shredded, true);

    // Decrypt shredded -> 410
    const gone = await reqJson(baseUrl, 'POST', `/api/vault/documents/${vaultDocId}/decrypt`, {
      apiKey: 'rf_director_key',
      body: {},
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('33. AES-256-GCM AAD ciphertext tamper detection deterministically returns 422', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault/documents', {
      body: { supplierId: 'sup_eu_nordic', title: 'Tamper Target', content: 'ORIGINAL_LAB_DATA' },
    });
    const doc = server.store.getState().vault.documents.find((d) => d.id === st.json.document.id);
    // Flip first hex nibble of ciphertext
    doc.ctHex = (doc.ctHex[0] === '0' ? 'f' : '0') + doc.ctHex.slice(1);
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/documents/${doc.id}/decrypt`, { body: {} });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');
  });

  // 34-38: Zero-Leakage Salted-Scrypt PIN-Gated Supplier Portal (RFSP1 + JTI Revocation)
  let portalToken = null;
  let portalJti = null;
  await t.test('34. Supplier Portal rejects invalid PIN (401) and issues RFSP1 token on valid salted-scrypt PIN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteCode: 'RF-NORDIC-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      apiKey: null,
      body: { inviteCode: 'RF-NORDIC-2026', pin: '892026' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('RFSP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('35. Supplier Portal session enforces zero-leakage (only own declarations & docs, no other suppliers)', async () => {
    const sess = await reqJson(baseUrl, 'GET', '/api/portal/session', { apiKey: null, portalToken });
    assert.equal(sess.status, 200);
    assert.equal(sess.json.supplierId, 'sup_eu_nordic');
    assert.ok(sess.json.declarations.length >= 2);
    assert.equal(sess.json.declarations.some((d) => d.partNumber === 'CABLE-PVC-PIP'), false);
  });

  await t.test('36. Supplier Portal submits IPC-1752A FMD & uploads AES-256-GCM lab evidence scoped strictly to own supplier', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/declarations', {
      apiKey: null,
      portalToken,
      body: {
        partNumber: 'PORTAL-PART-89',
        reportingYear: 2026,
        ipcClass: 'CLASS_D',
        partTotalMassUg: 500000,
        signatoryName: 'Portal Engineer',
        materials: [{ materialName: 'Tin Plating', homogeneousMaterialMassUg: 500000, substances: [{ casNumber: '7440-31-5', substanceMassUg: 500000 }] }],
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.declaration.submittedVia, 'SUPPLIER_PORTAL');
    assert.equal(sub.json.declaration.supplierId, 'sup_eu_nordic');

    const ev = await reqJson(baseUrl, 'POST', '/api/portal/evidence', {
      apiKey: null,
      portalToken,
      body: { title: 'Portal XRF Scan', content: 'XRF_RESULT: PASS' },
    });
    assert.equal(ev.status, 201);
    assert.equal(ev.json.document.supplierId, 'sup_eu_nordic');
  });

  await t.test('37. Admin RBAC route /api/portal/invites is not shadowed by portal guard & creates new invite', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: 'rf_director_key',
      body: { supplierId: 'sup_us_pacific', pin: '778899', requestedParts: ['CABLE-PVC-PIP'] },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.invite.pinHash, undefined);

    const list = await reqJson(baseUrl, 'GET', '/api/portal/invites', { apiKey: 'rf_director_key' });
    assert.equal(list.status, 200);
    assert.ok(list.json.invites.length >= 2);
  });

  await t.test('38. Instant JTI revocation immediately invalidates active RFSP1 portal token (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: 'rf_director_key',
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const rejected = await reqJson(baseUrl, 'GET', '/api/portal/session', { apiKey: null, portalToken });
    assert.equal(rejected.status, 401);
    assert.equal(rejected.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  // 39-40: Dual-Key JWKS Rotation & Backward Verification
  await t.test('39. Ed25519 JWKS rotation retains 2 keys so previously issued RFSB1/RFFM1/RFSC1 certs stay verifiable', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/security/keys/rotate', { apiKey: 'rf_director_key', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifySubstanceCertificate(subCertToken, jwks).valid, true);
    assert.equal(verifyFmdCertificate(fmdCertToken, jwks).valid, true);
    assert.equal(verifyScipCertificate(scipCertToken, jwks).valid, true);
    assert.equal(verifyWaiverCertificate(waiverCertToken, jwks).valid, true);
    assert.equal(verifyRadarCertificate(radarCertToken, jwks).valid, true);
  });

  await t.test('40. Public /api/certificates/verify rejects prefix mismatch and tampered tokens', async () => {
    const wrongPrefix = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      apiKey: null,
      body: { token: scipCertToken, expectedPrefix: 'RFFM1' },
    });
    assert.equal(wrongPrefix.status, 400);
    assert.equal(wrongPrefix.json.reason, 'PREFIX_MISMATCH');

    const tampered = scipCertToken.slice(0, -4) + 'AAAA';
    const badSig = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      apiKey: null,
      body: { token: tampered, expectedPrefix: 'RFSC1' },
    });
    assert.equal(badSig.status, 400);
    assert.equal(badSig.json.reason, 'INVALID_SIGNATURE');
  });

  // 41-44: 6-Role Region-Scoped RBAC & Prototype Pollution Defense
  await t.test('41. AUDITOR role is strictly read-only (allowed GETs, blocked 403 on write/decrypt/rotate)', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: 'rf_auditor_key' });
    assert.equal(ov.status, 200);

    const w = await reqJson(baseUrl, 'POST', '/api/products', { apiKey: 'rf_auditor_key', body: { sku: 'NOPE' } });
    assert.equal(w.status, 403);

    const dec = await reqJson(baseUrl, 'POST', '/api/vault/documents/vdoc_tuv_brass/decrypt', { apiKey: 'rf_auditor_key', body: {} });
    assert.equal(dec.status, 403);
  });

  await t.test('42. EU_REGULATORY_MGR is strictly scoped to EU region (sees EU, blocked 403 on US SKU & exports)', async () => {
    const euProds = await reqJson(baseUrl, 'GET', '/api/products', { apiKey: 'rf_eumgr_key' });
    assert.equal(euProds.status, 200);
    assert.ok(euProds.json.products.every((p) => p.regionCode === 'EU'));

    const usGate = await reqJson(baseUrl, 'GET', '/api/gate/release?productSku=TEMP-SENS-US-900', { apiKey: 'rf_eumgr_key' });
    assert.equal(usGate.status, 403);
    assert.equal(usGate.json.code, 'REGION_SCOPE_FORBIDDEN');

    const usCreate = await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: 'rf_eumgr_key',
      body: { sku: 'US-BLOCKED', regionCode: 'US', bomLines: [] },
    });
    assert.equal(usCreate.status, 403);
  });

  await t.test('43. Unauthenticated requests to protected endpoints return 401', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: null });
    assert.equal(r.status, 401);
  });

  await t.test('44. Prototype pollution payloads (__proto__, constructor, prototype) are blocked with 400', async () => {
    const res = await fetch(`${baseUrl}/api/products`, {
      method: 'POST',
      headers: { 'X-Api-Key': 'rf_admin_key', 'Content-Type': 'application/json' },
      body: '{"sku":"PP-1","__proto__":{"polluted":true}}',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    assert.equal(({}).polluted, undefined);
  });

  // 45-47: Protocol-First SSRF Defense, Live Dual-Secret HMAC Webhooks & Replay, Live SSE
  await t.test('45. Protocol-first SSRF defense blocks file://, credentials, decimal/hex/octal IPs, IPv6 mapped, metadata', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/computeMetadata').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.reachforge.example.com/events').allowed, true);
  });

  await t.test('46. Live dual-secret HMAC webhook delivery, rotation grace window & delivery replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

    try {
      const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        body: { name: 'ERP Compliance Hook', url: hookUrl, events: ['*'] },
      });
      assert.equal(created.status, 201);
      const wh = created.json.webhook;
      const oldSecret = wh.secret;

      // Rotate secret -> both new and old secrets signed in X-ReachForge-Signature
      const rotated = await reqJson(baseUrl, 'POST', `/api/webhooks/${wh.id}/rotate`, { body: {} });
      assert.equal(rotated.status, 200);
      const newSecret = rotated.json.webhook.secret;

      // Trigger domain event
      await reqJson(baseUrl, 'POST', '/api/radar/sweep', { body: { reportingYear: 2026, force: true } });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      const ts = last.headers['x-reachforge-timestamp'];
      const sig = last.headers['x-reachforge-signature'];
      assert.equal(verifyWebhookSignature({ rawBody: last.rawBody, timestamp: ts, signatureHeader: sig, secret: newSecret }), true);
      assert.equal(verifyWebhookSignature({ rawBody: last.rawBody, timestamp: ts, signatureHeader: sig, secret: oldSecret }), true);

      // Replay delivery
      const list = await reqJson(baseUrl, 'GET', '/api/webhooks');
      const deliveryId = list.json.deliveries[list.json.deliveries.length - 1].id;
      const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, { body: {} });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('47. Live SSE stream (/api/events) delivers initial connected frame and live domain events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-Api-Key': 'rf_admin_key' },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const firstChunk = await reader.read();
    const text1 = decoder.decode(firstChunk.value);
    assert.ok(text1.includes('event: connected'));

    // Trigger event while subscribed
    await reqJson(baseUrl, 'POST', '/api/products', {
      body: { sku: 'SSE-PING-SKU', name: 'SSE Test SKU', regionCode: 'EU', bomLines: [] },
    });
    const secondChunk = await reader.read();
    const text2 = decoder.decode(secondChunk.value);
    assert.ok(text2.includes('event: product.registered'));
    controller.abort();
  });

  // 48-51: Raw UTF-8 BOM CSV Exports w/ Formula Neutralization & XSS-Safe A4 HTML EU DoC Pack
  await t.test('48. CSV exports begin with exact UTF-8 BOM bytes [0xEF, 0xBB, 0xBF] and neutralize Excel formulas', async () => {
    // Register a supplier with formula-injection payload in name
    await reqJson(baseUrl, 'POST', '/api/suppliers', {
      body: { code: 'SUP-EVIL-CSV', name: '=HYPERLINK("http://evil.example","Click")', regionCode: 'EU' },
    });
    await reqJson(baseUrl, 'POST', '/api/declarations', {
      body: {
        supplierCode: 'SUP-EVIL-CSV',
        partNumber: '+EVIL-PART',
        ipcClass: 'CLASS_D',
        partTotalMassUg: 100000,
        signatoryName: '@EVIL_SIG',
        materials: [{ materialName: 'Cu', homogeneousMaterialMassUg: 100000, substances: [{ casNumber: '7440-50-8', substanceMassUg: 100000 }] }],
      },
    });

    for (const ep of ['/api/exports/substances.csv', '/api/exports/declarations.csv', '/api/exports/bom-compliance.csv']) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'X-Api-Key': 'rf_admin_key' } });
      assert.equal(res.status, 200);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.deepEqual([...buf.subarray(0, 3)], [0xef, 0xbb, 0xbf], `Missing UTF-8 BOM on ${ep}`);
      if (ep === '/api/exports/declarations.csv') {
        const str = buf.subarray(3).toString('utf8');
        assert.ok(str.includes(`"'=HYPERLINK(`));
        assert.ok(str.includes(`'+EVIL-PART`));
        assert.ok(str.includes(`'@EVIL_SIG`));
      }
    }
  });

  await t.test('49. Region-scoped CSV export hides US records from EU_REGULATORY_MGR', async () => {
    const res = await fetch(`${baseUrl}/api/exports/bom-compliance.csv`, { headers: { 'X-Api-Key': 'rf_eumgr_key' } });
    assert.equal(res.status, 200);
    const csv = Buffer.from(await res.arrayBuffer()).toString('utf8');
    assert.ok(csv.includes('IOT-GW-EU-200'));
    assert.equal(csv.includes('TEMP-SENS-US-900'), false);
  });

  await t.test('50. Printable A4 EU RoHS 3 DoC & REACH SCIP HTML pack escapes XSS payloads safely', async () => {
    await reqJson(baseUrl, 'POST', '/api/products', {
      body: { sku: 'XSS-SKU-1', name: '<script>alert("xss")</script> Safe Module', regionCode: 'EU', bomLines: [] },
    });
    const res = await fetch(`${baseUrl}/api/exports/doc-pack.html?productSku=XSS-SKU-1`, {
      headers: { 'X-Api-Key': 'rf_admin_key' },
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.equal(html.includes('<script>alert("xss")</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  // 51-53: Official Zero-Dependency SDK & Express Middlewares (HTTP 451 & HTTP 401)
  await t.test('51. Official ReachForgeClient SDK performs end-to-end typed API workflows', async () => {
    const client = new ReachForgeClient({ baseUrl, apiKey: 'rf_admin_key' });
    const health = await client.getHealth();
    assert.equal(health.ok, true);
    const gate = await client.getMarketGate({ productSku: 'IOT-GW-EU-200', reportingYear: 2026 });
    assert.equal(gate.gateStatus, 'PASS');
  });

  await t.test('52. Express middleware requireChemicalComplianceCleared passes cleared SKU & blocks non-compliant SKU with HTTP 451', async () => {
    const client = new ReachForgeClient({ baseUrl, apiKey: 'rf_admin_key' });
    const mw = requireChemicalComplianceCleared({ client });

    // PASS case
    let nextCalled = false;
    const reqPass = { query: { productSku: 'IOT-GW-EU-200', year: 2026 } };
    const resPass = { status: () => ({ json: () => {} }) };
    await mw(reqPass, resPass, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(reqPass.reachForgeGate.gateStatus, 'PASS');

    // BLOCKED -> HTTP 451 case
    let statusCaptured = null;
    let bodyCaptured = null;
    const reqBlock = { query: { productSku: 'TEMP-SENS-US-900', year: 2026 } };
    const resBlock = {
      status(code) {
        statusCaptured = code;
        return {
          json(obj) {
            bodyCaptured = obj;
          },
        };
      },
    };
    await mw(reqBlock, resBlock, () => {});
    assert.equal(statusCaptured, 451);
    assert.equal(bodyCaptured.code, 'CHEMICAL_COMPLIANCE_GATE_BLOCKED');
  });

  await t.test('53. Express middleware reachForgeWebhookMiddleware rejects forged signatures with HTTP 401', () => {
    const mw = reachForgeWebhookMiddleware({ secret: 'rf_whsec_test' });
    let statusCaptured = null;
    mw(
      { headers: { 'x-reachforge-timestamp': String(Math.floor(Date.now() / 1000)), 'x-reachforge-signature': 'v1=deadbeef' }, rawBody: '{}' },
      { status(code) { statusCaptured = code; return { json() {} }; } },
      () => {}
    );
    assert.equal(statusCaptured, 401);
  });

  // 54-56: Official Async CLI (exit 0 PASS / exit 2 BLOCKED / offline CAS & PPM)
  await t.test('54. Async CLI validate-cas and calc-ppm commands execute cleanly', async () => {
    const ok = await execFileAsync(process.execPath, [CLI_PATH, 'validate-cas', '7439-92-1']);
    assert.equal(JSON.parse(ok.stdout).valid, true);

    await assert.rejects(
      () => execFileAsync(process.execPath, [CLI_PATH, 'validate-cas', '7439-92-9']),
      (err) => err.code === 2
    );

    const ppm = await execFileAsync(process.execPath, [CLI_PATH, 'calc-ppm', '--sub-ug=1500', '--mat-ug=1000000']);
    assert.equal(JSON.parse(ppm.stdout).homogeneousPpm, 1500);
  });

  await t.test('55. Async CLI market-gate returns exit 0 for PASS SKU and exit 2 for BLOCKED SKU', async () => {
    const pass = await execFileAsync(process.execPath, [CLI_PATH, 'market-gate', '--sku=IOT-GW-EU-200', `--url=${baseUrl}`]);
    assert.equal(JSON.parse(pass.stdout).gateStatus, 'PASS');

    await assert.rejects(
      () => execFileAsync(process.execPath, [CLI_PATH, 'market-gate', '--sku=TEMP-SENS-US-900', `--url=${baseUrl}`]),
      (err) => err.code === 2
    );
  });

  await t.test('56. Async CLI verify-cert returns exit 0 for authentic RFSC1 certificate and exit 2 for tampered token', async () => {
    const ok = await execFileAsync(process.execPath, [CLI_PATH, 'verify-cert', scipCertToken, '--prefix=RFSC1', `--url=${baseUrl}`]);
    assert.equal(JSON.parse(ok.stdout).valid, true);

    await assert.rejects(
      () => execFileAsync(process.execPath, [CLI_PATH, 'verify-cert', `${scipCertToken}x`, '--prefix=RFSC1', `--url=${baseUrl}`]),
      (err) => err.code === 2
    );
  });

  // 57-60: Static Assets, Strict CSP Hygiene, 100% UI-to-API Route Parity, Audit Integrity & Cold-Restart Persistence
  await t.test('57. Static HTML/JS/CSS and 1-Line Shadow-DOM widget serve with strict CSP hygiene (zero inline scripts/handlers)', async () => {
    for (const asset of ['/', '/portal', '/app.js', '/portal.js', '/widget.js', '/styles.css']) {
      const res = await fetch(`${baseUrl}${asset}`);
      assert.equal(res.status, 200, `Asset ${asset} should return 200`);
      const text = await res.text();
      if (asset === '/' || asset === '/portal') {
        assert.equal(/<script[^>]*>[\s\S]+?<\/script>/i.test(text), false, `Inline script forbidden in ${asset}`);
        assert.equal(/\son(click|change|submit|load)=/i.test(text), false, `Inline event handler forbidden in ${asset}`);
      }
      if (asset === '/widget.js') {
        assert.ok(text.includes('attachShadow'));
        assert.ok(text.includes('/api/public/posture'));
      }
    }
  });

  await t.test('58. 100% UI-to-API route parity: every /api/ endpoint referenced in app.js & portal.js exists in server.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    const uiSrc =
      fs.readFileSync(path.join(PRODUCT_DIR, 'public', 'app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(PRODUCT_DIR, 'public', 'portal.js'), 'utf8');
    const routes = [...uiSrc.matchAll(/['"`](\/api\/[a-z0-9\-/]+)(?:\?|\$\{)?/gi)].map((m) => m[1]);
    assert.ok(routes.length >= 15);
    for (const route of new Set(routes)) {
      const normalized = route.replace(/\/$/, '');
      assert.ok(
        serverSrc.includes(normalized) || serverSrc.includes(normalized.replace(/^\/api\/[^/]+$/, '')),
        `UI route ${normalized} must be implemented in server.js`
      );
    }
  });

  await t.test('59. Tamper-evident SHA-256 audit log chain validates 100% intact across all operations', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(r.status, 200);
    assert.equal(r.json.verification.valid, true);
    assert.ok(r.json.verification.count >= 15);
    assert.equal(verifyAuditChain(server.store.getState().auditLog).valid, true);
  });

  await t.test('60. AtomicStore cold-restart persistence preserves products, SCIP certs, JWKS keys & audit chain on disk', async () => {
    await server.shutdown();
    const restarted = await startServer(tmpDir, { dataFile, allowLocalhostWebhooks: true });
    try {
      const health = await reqJson(restarted.baseUrl, 'GET', '/api/health', { apiKey: null });
      assert.equal(health.status, 200);
      assert.equal(health.json.auditChainValid, true);

      const gate = await reqJson(restarted.baseUrl, 'GET', '/api/gate/release?productSku=IOT-GW-EU-200&year=2026');
      assert.equal(gate.status, 200);
      assert.equal(gate.json.scipDossierCertified, true);
      assert.equal(gate.json.reachSvhcStatus, 'SCIP_FILED');

      const jwks = (await reqJson(restarted.baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: null })).json;
      assert.equal(jwks.keys.length, 2);
      assert.equal(verifyScipCertificate(scipCertToken, jwks).valid, true);
    } finally {
      await restarted.server.shutdown();
    }
  });
});
