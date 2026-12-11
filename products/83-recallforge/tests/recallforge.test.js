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

const { createRecallForgeServer } = require('../src/server');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  RecallForgeClient,
  verifyCertificateWithJwks,
  verifyRecallLaunchCertificate,
  verifyAgencyFilingCertificate,
  verifyRecallClosureCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireLotClearToShip,
  recallForgeWebhookMiddleware,
} = require('../sdk/index');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'recallforge.js');
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const SERVER_PATH = path.join(__dirname, '..', 'src', 'server.js');

async function reqJson(baseUrl, pathname, { method = 'GET', apiKey = 'rf_admin_key', headers = {}, body = undefined } = {}) {
  const h = { ...headers };
  if (apiKey) h['x-api-key'] = apiKey;
  if (body !== undefined && typeof body !== 'string') h['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers: h,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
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

test('RecallForge Commercial Verification Suite (58 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'recallforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const server = createRecallForgeServer({ dataFile, allowLocalhostWebhooks: true });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  let draftClass1RecallId = null;
  let draftClass2RecallId = null;
  let newLotNumber = 'LOT-2026-MED-99';
  let newShipmentId = null;
  let usFilingId = null;
  let euFilingId = null;
  let class2WaiverId = null;
  let launchCertToken = null;
  let filingCertToken = null;
  let closureCertToken = null;
  let waiverCertToken = null;
  let postureCertToken = null;
  let vaultDocId = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret = null;
  let webhookDeliveryId = null;

  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health, Ed25519 JWKS, Zero-Leakage Widget Posture/Lot-Check & Prometheus /metrics', async () => {
    const health = await reqJson(baseUrl, '/api/health', { apiKey: null });
    assert.equal(health.status, 200);
    assert.equal(health.json.ok, true);
    assert.equal(health.json.product, 'RecallForge');

    const jwks = await reqJson(baseUrl, '/.well-known/jwks.json', { apiKey: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');

    const posture = await reqJson(baseUrl, '/api/widget/posture', { apiKey: null });
    assert.equal(posture.status, 200);
    assert.equal(posture.json.activePublicAlertsCount, 1);
    assert.equal(posture.json.activeProductLiabilityCents, undefined);

    const lotHit = await reqJson(baseUrl, '/api/widget/lot-check?lotNumber=LOT-2026-B01', { apiKey: null });
    assert.equal(lotHit.status, 200);
    assert.equal(lotHit.json.recalled, true);
    assert.equal(lotHit.json.status, 'RECALLED_DO_NOT_USE');

    const lotClear = await reqJson(baseUrl, '/api/widget/lot-check?lotNumber=LOT-SAFE-999', { apiKey: null });
    assert.equal(lotClear.status, 200);
    assert.equal(lotClear.json.recalled, false);
    assert.equal(lotClear.json.status, 'CLEAR');

    const metrics = await fetch(`${baseUrl}/metrics`);
    assert.equal(metrics.status, 200);
    const metricsText = await metrics.text();
    assert.match(metricsText, /recallforge_recalls_total 3/);
    assert.match(metricsText, /recallforge_class1_active 1/);
  });

  await t.test('02. 6-Role RBAC & EU-Only Regional Ops Manager Isolation (403)', async () => {
    const euList = await reqJson(baseUrl, '/api/recalls', { apiKey: 'rf_eu_mgr_key' });
    assert.equal(euList.status, 200);
    assert.equal(euList.json.recalls.every((r) => r.region === 'EU'), true);

    const usDetailBlocked = await reqJson(baseUrl, '/api/recalls/rcl_demo_us_class1', { apiKey: 'rf_eu_mgr_key' });
    assert.equal(usDetailBlocked.status, 403);
    assert.equal(usDetailBlocked.json.code, 'REGION_SCOPE_FORBIDDEN');

    const auditorWriteBlocked = await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_auditor_key',
      body: { recallCode: 'RCL-AUD-1', sku: 'X', productName: 'X', defectSummary: 'X' },
    });
    assert.equal(auditorWriteBlocked.status, 403);
    assert.equal(auditorWriteBlocked.json.code, 'FORBIDDEN_ROLE');
  });

  await t.test('03. Prototype Pollution Defense (400 PROTOTYPE_POLLUTION_BLOCKED)', async () => {
    const res = await reqJson(baseUrl, '/api/hhe/evaluate', {
      method: 'POST',
      body: '{"authority":"CPSC_15B","__proto__":{"polluted":true}}',
      headers: { 'Content-Type': 'application/json' },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('04. Deterministic HHE Classifier: Fatality Override Triggers Class I (24h, Level A)', async () => {
    const res = await reqJson(baseUrl, '/api/hhe/evaluate', {
      method: 'POST',
      body: {
        authority: 'FDA_21CFR806',
        severity: 'MINOR_OR_QUALITY',
        probability: 'REMOTE',
        deathsReported: 1,
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.hhe.recallClass, 'CLASS_I');
    assert.equal(res.json.hhe.requiredEffectivenessLevel, 'LEVEL_A');
    assert.equal(res.json.hhe.statutoryClockHours, 24);
    assert.equal(res.json.hhe.recommendedDepth, 'USER_FACILITY');
    assert.equal(res.json.hhe.publicPressReleaseRequired, true);
  });

  await t.test('05. Deterministic HHE Classifier: Serious Reversible -> Class II, Minor Quality -> Class III', async () => {
    const c2 = await reqJson(baseUrl, '/api/hhe/evaluate', {
      method: 'POST',
      body: { authority: 'EU_SAFETY_GATE', severity: 'SERIOUS_REVERSIBLE', probability: 'MODERATE' },
    });
    assert.equal(c2.status, 200);
    assert.equal(c2.json.hhe.recallClass, 'CLASS_II');
    assert.equal(c2.json.hhe.requiredEffectivenessLevel, 'LEVEL_B');
    assert.equal(c2.json.hhe.statutoryClockHours, 72);

    const c3 = await reqJson(baseUrl, '/api/hhe/evaluate', {
      method: 'POST',
      body: { authority: 'FDA_21CFR7', severity: 'MINOR_OR_QUALITY', probability: 'LOW' },
    });
    assert.equal(c3.status, 200);
    assert.equal(c3.json.hhe.recallClass, 'CLASS_III');
    assert.equal(c3.json.hhe.requiredEffectivenessLevel, 'LEVEL_C');
    assert.equal(c3.json.hhe.statutoryClockHours, 240);
  });

  await t.test('06. Static Recall Strategy Linter Blocks Illegal Class I Downgrade & Suppressed Press Release (409)', async () => {
    const bad = await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallCode: 'RCL-BAD-CLASS1',
        sku: 'DEFIB-X1',
        productName: 'Defibrillator Lead X1',
        defectSummary: 'Sudden battery discharge failure during cardiac arrest.',
        authority: 'FDA_21CFR806',
        severity: 'FATAL_OR_PERMANENT',
        probability: 'HIGH',
        effectivenessLevel: 'LEVEL_C',
        recallDepth: 'WHOLESALE',
        publicPressRelease: false,
        agencyReportSlaHours: 72,
      },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.code, 'STRATEGY_LINT_BLOCKED');
    const codes = bad.json.details.issues.map((i) => i.code);
    assert.equal(codes.includes('CLASS_I_LEVEL_DOWNGRADE'), true);
    assert.equal(codes.includes('CLASS_I_MISSING_PUBLIC_ALERT'), true);
    assert.equal(codes.includes('CLASS_I_DEPTH_TOO_SHALLOW'), true);
    assert.equal(codes.includes('CLASS_I_CLOCK_EXCEEDED'), true);
  });

  await t.test('07. Create Clean Class I Medical Device Recall Draft & Reject Duplicate recallCode (409)', async () => {
    const created = await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallCode: 'RCL-2026-MED-010',
        sku: 'INF-PUMP-77',
        productName: 'Smart Infusion Pump 77',
        defectSummary: 'Occlusion sensor drift may delay alarm under high back-pressure.',
        authority: 'FDA_21CFR806',
        severity: 'FATAL_OR_PERMANENT',
        probability: 'MODERATE',
        vulnerablePopulation: true,
        injuriesReported: 1,
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.recall.recallClass, 'CLASS_I');
    assert.equal(created.json.recall.effectivenessLevel, 'LEVEL_A');
    assert.equal(created.json.recall.status, 'DRAFT_HHE_PENDING_APPROVAL');
    draftClass1RecallId = created.json.recall.id;

    const dup = await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallCode: 'RCL-2026-MED-010',
        sku: 'INF-PUMP-77',
        productName: 'Dup',
        defectSummary: 'Dup',
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_RECALL_CODE');
  });

  await t.test('08. Recall Launch Dual-Control SoD Enforcement (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const adminDraft = await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {
        recallCode: 'RCL-2026-EU-C2',
        sku: 'THERM-EU-22',
        productName: 'Clinical Thermometer EU-22',
        defectSummary: 'Display LCD contrast fade below 10C.',
        authority: 'EU_SAFETY_GATE',
        severity: 'SERIOUS_REVERSIBLE',
        probability: 'LOW',
      },
    });
    assert.equal(adminDraft.status, 201);
    draftClass2RecallId = adminDraft.json.recall.id;

    const selfApprove = await reqJson(baseUrl, `/api/recalls/${draftClass2RecallId}/launch`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('09. Independent Recall Launch Issues RFLC1 Certificate & Verifies Offline via SDK', async () => {
    const launched = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/launch`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { notes: 'VP QA verified HHE and authorized Class I FSCA launch' },
    });
    assert.equal(launched.status, 200);
    assert.equal(launched.json.recall.status, 'ACTIVE_RECALL');
    launchCertToken = launched.json.certificate.token;
    assert.equal(launchCertToken.startsWith('RFLC1.'), true);

    const jwks = (await reqJson(baseUrl, '/.well-known/jwks.json', { apiKey: null })).json;
    const verified = verifyRecallLaunchCertificate(launchCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.recallCode, 'RCL-2026-MED-010');

    // Also launch the Class II EU recall by Regulatory Counsel (independent of QA Director)
    const launchedC2 = await reqJson(baseUrl, `/api/recalls/${draftClass2RecallId}/launch`, {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: {},
    });
    assert.equal(launchedC2.status, 200);
  });

  await t.test('10. Lot Registration Enforces Manufactured Unit Bound (422) & Duplicate Lot Guard (409)', async () => {
    const badLot = await reqJson(baseUrl, '/api/lots', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass1RecallId,
        lotNumber: 'LOT-BAD-OVER',
        manufacturedUnits: 100,
        quarantinedInPlantUnits: 60,
        shippedUnits: 50,
      },
    });
    assert.equal(badLot.status, 422);
    assert.equal(badLot.json.code, 'LOT_UNITS_EXCEED_MANUFACTURED');

    const goodLot = await reqJson(baseUrl, '/api/lots', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass1RecallId,
        lotNumber: newLotNumber,
        manufacturingPlant: 'Boston-Med-03',
        manufacturedUnits: 500,
        quarantinedInPlantUnits: 100,
        shippedUnits: 400,
        unitCostCents: 12000,
      },
    });
    assert.equal(goodLot.status, 201);

    const dupLot = await reqJson(baseUrl, '/api/lots', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass1RecallId,
        lotNumber: newLotNumber,
        manufacturedUnits: 500,
        quarantinedInPlantUnits: 100,
        shippedUnits: 400,
      },
    });
    assert.equal(dupLot.status, 409);
    assert.equal(dupLot.json.code, 'DUPLICATE_LOT');
  });

  await t.test('11. Consignee Shipment Allocation Rejects Over-Shipped Lot Units (409 OVER_SHIPPED_LOT)', async () => {
    const s1 = await reqJson(baseUrl, '/api/shipments', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass1RecallId,
        lotNumber: newLotNumber,
        distributorId: 'hosp_metro_1',
        distributorName: 'Metro General Hospital System',
        distributorEmail: 'supply@metrogeneral.example',
        consigneeType: 'HOSPITAL',
        shippedUnits: 400,
      },
    });
    assert.equal(s1.status, 201);
    newShipmentId = s1.json.shipment.id;

    const over = await reqJson(baseUrl, '/api/shipments', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass1RecallId,
        lotNumber: newLotNumber,
        distributorId: 'hosp_extra',
        distributorName: 'Overflow Clinic',
        shippedUnits: 1,
      },
    });
    assert.equal(over.status, 409);
    assert.equal(over.json.code, 'OVER_SHIPPED_LOT');
  });

  await t.test('12. Level A Notice Dispatch Blocks Untracked Email (422) & Accepts Certified Mail + Phone', async () => {
    const badChannel = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/dispatch-notices`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { channel: 'UNTRACKED_EMAIL_ONLY' },
    });
    assert.equal(badChannel.status, 422);
    assert.equal(badChannel.json.code, 'VERIFIABLE_NOTICE_REQUIRED');

    const okDispatch = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/dispatch-notices`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { channel: 'CERTIFIED_MAIL_AND_PHONE' },
    });
    assert.equal(okDispatch.status, 200);
    assert.equal(okDispatch.json.dispatchedCount, 1);
  });

  await t.test('13. Effectiveness Response Blocks Over-Disposition (422 DISPOSITION_EXCEEDS_SHIPPED)', async () => {
    const bad = await reqJson(baseUrl, `/api/shipments/${newShipmentId}/respond`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { returnedUnits: 350, destroyedUnits: 100, destructionProofRef: 'CERT-1' },
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'DISPOSITION_EXCEEDS_SHIPPED');
  });

  await t.test('14. Effectiveness Response Requires Destruction Proof Ref (422 DESTRUCTION_PROOF_REQUIRED)', async () => {
    const bad = await reqJson(baseUrl, `/api/shipments/${newShipmentId}/respond`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { returnedUnits: 300, destroyedUnits: 100 },
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'DESTRUCTION_PROOF_REQUIRED');
  });

  await t.test('15. Effectiveness Response Enforces Sub-Recall Cascade When Sold to End-Users (422)', async () => {
    const bad = await reqJson(baseUrl, `/api/shipments/${newShipmentId}/respond`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { returnedUnits: 350, soldToEndUserUnits: 50, subRecallSent: false },
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'SUB_RECALL_CONFIRMATION_REQUIRED');
  });

  await t.test('16. Statutory 3-Attempt Contact Escalation Marks Non-Responsive Consignee', async () => {
    const a1 = await reqJson(baseUrl, '/api/shipments/shp_demo_eu_dach/followup', {
      method: 'POST',
      apiKey: 'rf_eu_mgr_key',
      body: { channel: 'PHONE_ESCALATION', outcome: 'NO_ANSWER' },
    });
    assert.equal(a1.status, 200);
    assert.equal(a1.json.shipment.responseStatus, 'PENDING_RESPONSE');

    await reqJson(baseUrl, '/api/shipments/shp_demo_eu_dach/followup', {
      method: 'POST',
      apiKey: 'rf_eu_mgr_key',
      body: { channel: 'CERTIFIED_LETTER', outcome: 'NO_REPLY' },
    });
    const a3 = await reqJson(baseUrl, '/api/shipments/shp_demo_eu_dach/followup', {
      method: 'POST',
      apiKey: 'rf_eu_mgr_key',
      body: { channel: 'FIELD_REP_VISIT', outcome: 'REFUSED_DELIVERY' },
    });
    assert.equal(a3.status, 200);
    assert.equal(a3.json.shipment.followUpAttempts.length, 3);
    assert.equal(a3.json.shipment.responseStatus, 'NON_RESPONSIVE_ESCALATED');
  });

  await t.test('17. Recall Termination Blocked Without Certified Agency Filing (409 AGENCY_FILING_PENDING)', async () => {
    const res = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/close`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'AGENCY_FILING_PENDING');
  });

  await t.test('18. Prepare FDA 21 CFR 806 Filing, Enforce Dual-Control SoD (409) & Certify RFDA1', async () => {
    const prep = await reqJson(baseUrl, '/api/filings', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass1RecallId,
        authority: 'FDA_21CFR806',
        filingType: 'INITIAL_806_CORRECTION_REMOVAL',
        agencyCaseRef: 'FDA-RES-2026-8812',
      },
    });
    assert.equal(prep.status, 201);
    usFilingId = prep.json.filing.id;

    // Counsel prepares an EU filing too, then attempts self-certify
    const prepEu = await reqJson(baseUrl, '/api/filings', {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: {
        recallId: draftClass2RecallId,
        authority: 'EU_SAFETY_GATE',
        agencyCaseRef: 'EU-SG-2026-441',
      },
    });
    assert.equal(prepEu.status, 201);
    euFilingId = prepEu.json.filing.id;

    const selfCert = await reqJson(baseUrl, `/api/filings/${euFilingId}/certify`, {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const certUs = await reqJson(baseUrl, `/api/filings/${usFilingId}/certify`, {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: { notes: 'Verified FDA 21 CFR 806 submission timestamp within 24h window' },
    });
    assert.equal(certUs.status, 200);
    assert.equal(certUs.json.filing.status, 'SUBMITTED_CERTIFIED');
    filingCertToken = certUs.json.certificate.token;

    const jwks = (await reqJson(baseUrl, '/.well-known/jwks.json', { apiKey: null })).json;
    const v = verifyAgencyFilingCertificate(filingCertToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.agencyCaseRef, 'FDA-RES-2026-8812');

    // Certified filing is locked (423 FILING_LOCKED)
    const relock = await reqJson(baseUrl, `/api/filings/${usFilingId}/certify`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(relock.status, 423);
    assert.equal(relock.json.code, 'FILING_LOCKED');
  });

  await t.test('19. Recall Termination Blocked When Effectiveness Threshold Unmet (409 EFFECTIVENESS_THRESHOLD_UNMET)', async () => {
    const res = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/close`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'EFFECTIVENESS_THRESHOLD_UNMET');
  });

  await t.test('20. Recall Termination Blocked When Mass Balance Below 95% Floor (409 MASS_BALANCE_UNRECONCILED)', async () => {
    // Distributor responds with only 100 of 400 units accounted (total accounted = 100 quar + 100 = 200/500 = 4000 bps < 9500 bps)
    const partial = await reqJson(baseUrl, `/api/shipments/${newShipmentId}/respond`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { returnedUnits: 100 },
    });
    assert.equal(partial.status, 200);

    const closeFail = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/close`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(closeFail.status, 409);
    assert.equal(closeFail.json.code, 'MASS_BALANCE_UNRECONCILED');
  });

  await t.test('21. Complete Mass Balance Reconciliation (10000 bps) Unlocks RFCL1 Termination & Immutability (423)', async () => {
    const full = await reqJson(baseUrl, `/api/shipments/${newShipmentId}/respond`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        returnedUnits: 250,
        destroyedUnits: 100,
        destructionProofRef: 'CERT-DEST-METRO-2026',
        soldToEndUserUnits: 50,
        subRecallSent: true,
      },
    });
    assert.equal(full.status, 200);

    const mb = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/mass-balance`);
    assert.equal(mb.status, 200);
    assert.equal(mb.json.massBalance.totalManufacturedUnits, '500');
    assert.equal(mb.json.massBalance.accountedTotalUnits, '500');
    assert.equal(mb.json.massBalance.unaccountedUnits, '0');
    assert.equal(mb.json.massBalance.massBalanceBps, 10000);
    assert.equal(mb.json.massBalance.effectivenessResponseBps, 10000);
    assert.equal(mb.json.massBalance.estimatedProductLiabilityCents, '6000000');

    const closed = await reqJson(baseUrl, `/api/recalls/${draftClass1RecallId}/close`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { agencyTerminationRef: 'FDA-TERM-2026-8812' },
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.recall.status, 'TERMINATED_CLOSED');
    closureCertToken = closed.json.certificate.token;

    const jwks = (await reqJson(baseUrl, '/.well-known/jwks.json', { apiKey: null })).json;
    const v = verifyRecallClosureCertificate(closureCertToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.massBalanceBps, 10000);

    // Closed recall rejects further mutations (423 RECALL_CLOSED)
    const mutateClosed = await reqJson(baseUrl, '/api/lots', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { recallId: draftClass1RecallId, lotNumber: 'LOT-LATE', manufacturedUnits: 10 },
    });
    assert.equal(mutateClosed.status, 423);
    assert.equal(mutateClosed.json.code, 'RECALL_CLOSED');
  });

  await t.test('22. Waivers Strictly Forbidden on Class I Life-Threatening Recalls (409 CLASS_I_WAIVER_FORBIDDEN)', async () => {
    const res = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: 'rcl_demo_us_class1',
        waiverType: 'EFFECTIVENESS_THRESHOLD',
        justification: 'Attempting illegal Class I waiver',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'CLASS_I_WAIVER_FORBIDDEN');
  });

  await t.test('23. Dual-Control Waiver (RFWA1) Allowed on Class II Recall, Enforces SoD & Can Be Revoked', async () => {
    const reqW = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass2RecallId,
        waiverType: 'FULL_CLOSURE_VARIANCE',
        justification: 'EU competent authority accepted 70% closure variance for minor display firmware patch.',
      },
    });
    assert.equal(reqW.status, 201);
    class2WaiverId = reqW.json.waiver.id;

    // Self-approval blocked (coordinator cannot approve anyway, test counsel requesting & self-approving)
    const counselReq = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: {
        recallId: draftClass2RecallId,
        waiverType: 'MASS_BALANCE_VARIANCE',
        justification: 'Test SoD',
      },
    });
    const selfApp = await reqJson(baseUrl, `/api/waivers/${counselReq.json.waiver.id}/approve`, {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const appW = await reqJson(baseUrl, `/api/waivers/${class2WaiverId}/approve`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(appW.status, 200);
    waiverCertToken = appW.json.certificate.token;

    const jwks = (await reqJson(baseUrl, '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyWaiverCertificate(waiverCertToken, jwks).valid, true);

    const revW = await reqJson(baseUrl, `/api/waivers/${class2WaiverId}/revoke`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { reason: 'Updated EU inspection feedback' },
    });
    assert.equal(revW.status, 200);
    assert.equal(revW.json.waiver.status, 'REVOKED');
  });

  await t.test('24. Overdue Regulatory Agency Filing Calculates CPSA §20 Penalty Exposure', async () => {
    const lateFiling = await reqJson(baseUrl, '/api/filings', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: 'rcl_demo_us_class1',
        authority: 'CPSC_15B',
        filingType: 'SECTION_15B_FULL_REPORT',
        agencyCaseRef: 'CPSC-15B-LATE-01',
        submittedAt: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
      },
    });
    assert.equal(lateFiling.status, 201);
    assert.equal(lateFiling.json.filing.isOverdue, true);
    assert.equal(lateFiling.json.filing.penaltyExposureCents, '1715000000');
  });

  await t.test('25. WMS/ERP Stop-Ship Gate: Recalled Lot BLOCKED vs Closed SKU PASS', async () => {
    const blocked = await reqJson(baseUrl, '/api/gate/stop-ship?lotNumber=LOT-2026-B01');
    assert.equal(blocked.status, 200);
    assert.equal(blocked.json.gateStatus, 'BLOCKED');
    assert.equal(blocked.json.blockers[0].code, 'LOT_UNDER_ACTIVE_RECALL');

    const passClosed = await reqJson(baseUrl, '/api/gate/stop-ship?sku=PKG-KIT-100');
    assert.equal(passClosed.status, 200);
    assert.equal(passClosed.json.gateStatus, 'PASS');

    const passNewlyClosed = await reqJson(baseUrl, `/api/gate/stop-ship?lotNumber=${newLotNumber}`);
    assert.equal(passNewlyClosed.status, 200);
    assert.equal(passNewlyClosed.json.gateStatus, 'PASS');
  });

  await t.test('26. Global Regulatory Hold Freeze Blocks Stop-Ship Gate & Recall Closure (423)', async () => {
    const on = await reqJson(baseUrl, '/api/governance/freeze', {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { enabled: true, reason: 'FDA Form 483 Site Inspection Hold' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.governance.globalFreeze, true);

    const gateFrozen = await reqJson(baseUrl, '/api/gate/stop-ship?sku=PKG-KIT-100');
    assert.equal(gateFrozen.json.gateStatus, 'BLOCKED');
    assert.equal(gateFrozen.json.blockers[0].code, 'GLOBAL_HOLD_ACTIVE');

    const closeFrozen = await reqJson(baseUrl, '/api/recalls/rcl_demo_us_class1/close', {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(closeFrozen.status, 423);
    assert.equal(closeFrozen.json.code, 'GLOBAL_HOLD_ACTIVE');

    const off = await reqJson(baseUrl, '/api/governance/freeze', {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { enabled: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.governance.globalFreeze, false);
  });

  await t.test('27. 24-Hour Cooldown Posture Radar (RFPS1), 429 Cooldown & Authorized Force Bypass', async () => {
    const run1 = await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: 'rf_counsel_key', body: {} });
    assert.equal(run1.status, 200);
    postureCertToken = run1.json.certificate.token;
    assert.equal(postureCertToken.startsWith('RFPS1.'), true);

    const jwks = (await reqJson(baseUrl, '/.well-known/jwks.json', { apiKey: null })).json;
    assert.equal(verifyPostureCertificate(postureCertToken, jwks).valid, true);

    const cooldownHit = await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: 'rf_counsel_key', body: { force: true } });
    assert.equal(cooldownHit.status, 429);
    assert.equal(cooldownHit.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const forceOk = await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: 'rf_qa_director_key', body: { force: true } });
    assert.equal(forceOk.status, 200);
  });

  await t.test('28. 7-Year AES-256-GCM AAD Regulatory Evidence Vault: Encrypt, Decrypt & KEK Rotation', async () => {
    const up = await reqJson(baseUrl, '/api/vault/documents', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: 'rcl_demo_us_class1',
        region: 'US',
        docType: 'DESTRUCTION_CERT',
        title: 'EPA Witnessed Lithium Cell Destruction Manifest',
        content: 'Manifest #EPA-2026-4412: 100 units BAT-PRO-9000 neutralized & recycled.',
        legalHold: true,
      },
    });
    assert.equal(up.status, 201);
    vaultDocId = up.json.document.id;

    const rot = await reqJson(baseUrl, '/api/vault/rotate-kek', { method: 'POST', apiKey: 'rf_qa_director_key', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeks >= 2, true);

    const dec = await reqJson(baseUrl, `/api/vault/documents/${vaultDocId}/decrypt`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /EPA-2026-4412/);
  });

  await t.test('29. Vault Tamper Detection Rejects Corrupted Ciphertext with 422 VAULT_TAMPER_DETECTED', async () => {
    const doc = server.recallForgeStore.getState().vault.documents.find((d) => d.id === vaultDocId);
    const origCt = doc.ctHex;
    doc.ctHex = (origCt[0] === 'a' ? 'b' : 'a') + origCt.slice(1);
    const tampered = await reqJson(baseUrl, `/api/vault/documents/${vaultDocId}/decrypt`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    doc.ctHex = origCt;
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('30. Vault 7-Year Legal Hold Blocks Shredding (409) Until Released -> Crypto-Shred (410)', async () => {
    const blocked = await reqJson(baseUrl, `/api/vault/documents/${vaultDocId}/shred`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { reason: 'Premature delete attempt' },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    const release = await reqJson(baseUrl, `/api/vault/documents/${vaultDocId}/legal-hold`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { enabled: false },
    });
    assert.equal(release.status, 200);

    const shredded = await reqJson(baseUrl, `/api/vault/documents/${vaultDocId}/shred`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { reason: 'Retention fulfilled' },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.document.shredded, true);

    const gone = await reqJson(baseUrl, `/api/vault/documents/${vaultDocId}/decrypt`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('31. Zero-Leakage Distributor Portal Auth (Salted Scrypt PIN -> RFDP1)', async () => {
    const badPin = await reqJson(baseUrl, '/api/portal/auth', {
      method: 'POST',
      apiKey: null,
      body: { inviteId: 'inv_demo_dist_east', pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const ok = await reqJson(baseUrl, '/api/portal/auth', {
      method: 'POST',
      apiKey: null,
      body: { inviteId: 'inv_demo_dist_east', pin: '842916' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.token.startsWith('RFDP1.'), true);
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('32. Distributor Portal Strict Isolation (403) & Zero-Leakage Field Stripping', async () => {
    const list = await reqJson(baseUrl, '/api/portal/shipments', {
      apiKey: null,
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(list.status, 200);
    assert.equal(list.json.shipments.length, 1);
    assert.equal(list.json.shipments[0].distributorId, 'dist_us_east');
    assert.equal(list.json.shipments[0].followUpAttempts, undefined);
    assert.equal(list.json.shipments[0].hheRiskScore, undefined);

    const crossDist = await reqJson(baseUrl, '/api/portal/shipments/shp_demo_us_west/respond', {
      method: 'POST',
      apiKey: null,
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { returnedUnits: 10 },
    });
    assert.equal(crossDist.status, 403);
    assert.equal(crossDist.json.code, 'PORTAL_DISTRIBUTOR_ISOLATION');
  });

  await t.test('33. Distributor Portal Live Effectiveness Submission & Instant JTI Token Revocation (401)', async () => {
    const submit = await reqJson(baseUrl, '/api/portal/shipments/shp_demo_us_east/respond', {
      method: 'POST',
      apiKey: null,
      headers: { Authorization: `Bearer ${portalToken}` },
      body: {
        returnedUnits: 250,
        destroyedUnits: 50,
        destructionProofRef: 'CERT-DEST-ATL-2026-09',
        notes: 'Quarantined and destroyed 50 damaged packs; 250 staged for return pickup.',
      },
    });
    assert.equal(submit.status, 200);
    assert.equal(submit.json.shipment.responseStatus, 'RESPONDED_VERIFIED');

    const revoke = await reqJson(baseUrl, '/api/portal/revoke', {
      method: 'POST',
      apiKey: 'rf_admin_key',
      body: { jti: portalJti, reason: 'Session completed' },
    });
    assert.equal(revoke.status, 200);

    const afterRevoke = await reqJson(baseUrl, '/api/portal/shipments', {
      apiKey: null,
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('34. Admin Portal Invite Creation & Listing Never Shadowed by Portal Token Guard', async () => {
    const created = await reqJson(baseUrl, '/api/portal/invites', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: 'rcl_demo_eu_class2',
        distributorId: 'dist_eu_dach',
        distributorName: 'RheinMed Klinik Versorgung GmbH',
        region: 'EU',
        pin: '551923',
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.invite.pinHash, undefined);

    const listed = await reqJson(baseUrl, '/api/portal/invites', { apiKey: 'rf_coord_key' });
    assert.equal(listed.status, 200);
    assert.equal(listed.json.invites.length >= 2, true);
  });

  await t.test('35. Zero-Downtime Dual-Key Ed25519 JWKS Rotation Verifies Both Old & New Certs', async () => {
    const rot = await reqJson(baseUrl, '/api/keys/rotate', { method: 'POST', apiKey: 'rf_qa_director_key', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    // Old cert signed before rotation still verifies
    const oldCheck = verifyRecallClosureCertificate(closureCertToken, rot.json.jwks);
    assert.equal(oldCheck.valid, true);

    // Issue a new posture cert under the new active kid
    const newRadar = await reqJson(baseUrl, '/api/radar/run', {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { force: true },
    });
    assert.equal(newRadar.status, 200);
    const newCheck = verifyPostureCertificate(newRadar.json.certificate.token, rot.json.jwks);
    assert.equal(newCheck.valid, true);
    assert.equal(newCheck.kid, rot.json.jwks.keys[0].kid);
  });

  await t.test('36. Hardened Protocol-First, Obfuscated-IP & Hex IPv4-Mapped IPv6 SSRF Defense', async () => {
    const cases = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['gopher://127.0.0.1:6379/', 'SSRF_PROTOCOL_BLOCKED'],
      ['http://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:7f00:1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://10.0.0.5/internal', 'SSRF_PRIVATE_IP_BLOCKED'],
    ];
    for (const [url, expectedCode] of cases) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.allowed, false, `Expected ${url} to be blocked`);
      assert.equal(check.code, expectedCode, `Wrong code for ${url}`);
    }
    const ok = validateOutboundUrl('https://erp.customer.example/webhooks/recallforge', { allowLocalhost: false });
    assert.equal(ok.allowed, true);
  });

  await t.test('37. Live Dual-Secret HMAC Webhook Delivery, Rotation, Replay & Express Middleware Verifier', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const recvUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

    try {
      const created = await reqJson(baseUrl, '/api/webhooks', {
        method: 'POST',
        apiKey: 'rf_admin_key',
        body: { name: 'WMS Stop-Ship Hook', url: recvUrl, events: ['*'] },
      });
      assert.equal(created.status, 201);
      webhookId = created.json.webhook.id;
      webhookSecret = created.json.webhook.secret;

      const rot = await reqJson(baseUrl, `/api/webhooks/${webhookId}/rotate`, {
        method: 'POST',
        apiKey: 'rf_admin_key',
        body: {},
      });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.webhook.secret;

      // Trigger an event (radar sweep)
      await reqJson(baseUrl, '/api/radar/run', { method: 'POST', apiKey: 'rf_qa_director_key', body: { force: true } });
      assert.equal(received.length >= 1, true);

      const last = received[received.length - 1];
      const sigs = String(last.headers['x-recallforge-signature'] || '').split(',');
      assert.equal(sigs.length, 2); // dual-secret grace header

      // Verify with Express middleware using both old and new secrets
      let nextCalled = false;
      const mw = recallForgeWebhookMiddleware({ secret: newSecret, previousSecret: webhookSecret });
      mw(
        { headers: last.headers, rawBody: last.rawBody },
        { status: () => ({ json: () => {} }) },
        () => {
          nextCalled = true;
        }
      );
      assert.equal(nextCalled, true);

      // Replay delivery
      const listWh = await reqJson(baseUrl, '/api/webhooks', { apiKey: 'rf_admin_key' });
      webhookDeliveryId = listWh.json.deliveries[0].id;
      const replayed = await reqJson(baseUrl, `/api/webhooks/deliveries/${webhookDeliveryId}/replay`, {
        method: 'POST',
        apiKey: 'rf_admin_key',
        body: {},
      });
      assert.equal(replayed.status, 200);
      assert.equal(replayed.json.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((r) => receiver.close(r));
    }
  });

  await t.test('38. Live Server-Sent Events (/api/events) Real-Time Broadcast', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=rf_admin_key`, { signal: controller.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    const firstChunk = await reader.read();
    const text1 = decoder.decode(firstChunk.value);
    assert.match(text1, /event: connected/);

    const triggerPromise = reqJson(baseUrl, '/api/governance/freeze', {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: { enabled: false },
    });
    const secondChunk = await reader.read();
    await triggerPromise;
    const text2 = decoder.decode(secondChunk.value);
    assert.match(text2, /event: governance\.freeze_updated/);
    controller.abort();
  });

  await t.test('39. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) CSVs & Excel Formula Neutralization', async () => {
    // Inject a recall with formula-injection attempt in productName
    await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallCode: 'RCL-CSV-SAFE-1',
        sku: 'CSV-100',
        productName: '=HYPERLINK("http://evil.example","Click")',
        defectSummary: 'Formula test',
        authority: 'FDA_21CFR7',
        severity: 'MINOR_OR_QUALITY',
        probability: 'LOW',
      },
    });

    for (const ep of ['/api/exports/recalls.csv', '/api/exports/shipments.csv', '/api/exports/filings.csv']) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'x-api-key': 'rf_admin_key' } });
      assert.equal(res.status, 200);
      const raw = new Uint8Array(await res.arrayBuffer());
      assert.equal(raw[0], 0xef, `${ep} missing BOM byte 0`);
      assert.equal(raw[1], 0xbb, `${ep} missing BOM byte 1`);
      assert.equal(raw[2], 0xbf, `${ep} missing BOM byte 2`);
      if (ep === '/api/exports/recalls.csv') {
        const str = Buffer.from(raw.slice(3)).toString('utf8');
        assert.match(str, /'=HYPERLINK\(/);
      }
    }
  });

  await t.test('40. Authentic FDA 21 CFR 7.46 / CPSC / EU Text Dossier Export with SHA-256 Digest Header', async () => {
    const res = await fetch(`${baseUrl}/api/exports/agency-dossier/rcl_demo_us_class1.txt`, {
      headers: { 'x-api-key': 'rf_admin_key' },
    });
    assert.equal(res.status, 200);
    assert.equal(String(res.headers.get('x-recallforge-dossier-sha256') || '').length, 64);
    const body = await res.text();
    assert.match(body, /RECALL_CODE: RCL-2026-US-001/);
    assert.match(body, /MASS_BALANCE: MANUFACTURED=1000/);
  });

  await t.test('41. XSS-Safe Printable A4 Recall & FSCA Audit Pack HTML Escapes Script Tags', async () => {
    await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallCode: 'RCL-XSS-TEST',
        sku: 'XSS-1',
        productName: '<script>alert(1)</script>Sensor',
        defectSummary: 'XSS test',
        authority: 'FDA_21CFR7',
        severity: 'MINOR_OR_QUALITY',
        probability: 'LOW',
      },
    });
    const res = await fetch(`${baseUrl}/api/exports/audit-pack.html`, {
      headers: { 'x-api-key': 'rf_admin_key' },
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.equal(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), true);
  });

  await t.test('42. Express requireLotClearToShip Middleware (HTTP 451 Blocked / 200 Pass)', async () => {
    const mw = requireLotClearToShip({ baseUrl, apiKey: 'rf_admin_key' });

    let blockedStatus = 0;
    let blockedBody = null;
    await mw(
      { query: { lotNumber: 'LOT-2026-B01' } },
      {
        status(code) {
          blockedStatus = code;
          return { json(b) { blockedBody = b; } };
        },
      },
      () => assert.fail('Should not call next for recalled lot')
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.code, 'RECALL_STOP_SHIP_BLOCKED');

    let passed = false;
    const passReq = { query: { sku: 'PKG-KIT-100' } };
    await mw(passReq, { status: () => ({ json: () => {} }) }, () => {
      passed = true;
    });
    assert.equal(passed, true);
    assert.equal(passReq.recallForgeGate.gateStatus, 'PASS');
  });

  await t.test('43. Official Async CLI: status, triage-hhe, lint-strategy (0/2), stop-ship-gate (0/2), verify-cert', async () => {
    const st = await execFileAsync(process.execPath, [CLI_PATH, 'status', `--url=${baseUrl}`, '--key=rf_admin_key']);
    assert.equal(JSON.parse(st.stdout).activeRecalls >= 1, true);

    const hhe = await execFileAsync(process.execPath, [
      CLI_PATH,
      'triage-hhe',
      '--authority=CPSC_15B',
      '--severity=FATAL_OR_PERMANENT',
      '--probability=HIGH',
    ]);
    assert.equal(JSON.parse(hhe.stdout).recallClass, 'CLASS_I');

    let lintExit = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH,
        'lint-strategy',
        '--class=CLASS_I',
        '--level=LEVEL_C',
        '--press-release=false',
      ]);
    } catch (err) {
      lintExit = err.code;
    }
    assert.equal(lintExit, 2);

    let gateBlockedExit = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH,
        'stop-ship-gate',
        '--lot=LOT-2026-B01',
        `--url=${baseUrl}`,
        '--key=rf_admin_key',
      ]);
    } catch (err) {
      gateBlockedExit = err.code;
    }
    assert.equal(gateBlockedExit, 2);

    const gatePass = await execFileAsync(process.execPath, [
      CLI_PATH,
      'stop-ship-gate',
      '--sku=PKG-KIT-100',
      `--url=${baseUrl}`,
      '--key=rf_admin_key',
    ]);
    assert.equal(JSON.parse(gatePass.stdout).gateStatus, 'PASS');

    const certOk = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      closureCertToken,
      '--prefix=RFCL1',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(certOk.stdout).valid, true);
  });

  await t.test('44. Strict Integer Validation Rejects Fractional Floating-Point Units & Negative Cents (400)', async () => {
    const frac = await reqJson(baseUrl, '/api/lots', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: 'rcl_demo_us_class1',
        lotNumber: 'LOT-FRAC',
        manufacturedUnits: 12.5,
      },
    });
    assert.equal(frac.status, 400);
    assert.equal(frac.json.code, 'INVALID_INTEGER_VALUE');

    const neg = await reqJson(baseUrl, '/api/lots', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: 'rcl_demo_us_class1',
        lotNumber: 'LOT-NEG',
        manufacturedUnits: 10,
        unitCostCents: -50,
      },
    });
    assert.equal(neg.status, 400);
    assert.equal(neg.json.code, 'NEGATIVE_INTEGER_FORBIDDEN');
  });

  await t.test('45. Invalid Regulatory Authority Rejection (400 INVALID_REGULATORY_AUTHORITY)', async () => {
    const res = await reqJson(baseUrl, '/api/hhe/evaluate', {
      method: 'POST',
      body: { authority: 'MARS_SAFETY_BOARD', severity: 'MINOR_OR_QUALITY', probability: 'LOW' },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'INVALID_REGULATORY_AUTHORITY');
  });

  await t.test('46. Non-Existent Recall Agency Dossier Export Returns 404 RECALL_NOT_FOUND', async () => {
    const res = await reqJson(baseUrl, '/api/exports/agency-dossier/rcl_does_not_exist.txt');
    assert.equal(res.status, 404);
    assert.equal(res.json.code, 'RECALL_NOT_FOUND');
  });

  await t.test('47. Certificate Verification Rejects Tampered Payload & Wrong Prefix', async () => {
    const jwks = (await reqJson(baseUrl, '/.well-known/jwks.json', { apiKey: null })).json;
    const wrongPrefix = verifyCertificateWithJwks(closureCertToken, jwks, 'RFLC1');
    assert.equal(wrongPrefix.valid, false);
    assert.equal(wrongPrefix.reason, 'PREFIX_MISMATCH');

    const parts = closureCertToken.split('.');
    parts[2] = parts[2].slice(0, -2) + (parts[2].endsWith('AA') ? 'BB' : 'AA');
    const tampered = verifyCertificateWithJwks(parts.join('.'), jwks, 'RFCL1');
    assert.equal(tampered.valid, false);
  });

  await t.test('48. Unauthenticated Private API Calls Return 401 UNAUTHORIZED', async () => {
    const res = await reqJson(baseUrl, '/api/overview', { apiKey: null });
    assert.equal(res.status, 401);
    assert.equal(res.json.code, 'UNAUTHORIZED');
  });

  await t.test('49. Regulatory Authorities Directory Covers FDA 7/806, CPSC 15(b), EU Safety Gate & UK OPSS', async () => {
    const res = await reqJson(baseUrl, '/api/authorities');
    assert.equal(res.status, 200);
    const codes = res.json.authorities.map((a) => a.code);
    for (const reqCode of ['FDA_21CFR7', 'FDA_21CFR806', 'CPSC_15B', 'EU_SAFETY_GATE', 'UK_OPSS']) {
      assert.equal(codes.includes(reqCode), true, `Missing authority ${reqCode}`);
    }
  });

  await t.test('50. Class II Recall Closure Succeeds With Active Approved RFWA1 Waiver + Certified EU Filing', async () => {
    // Certify the EU filing prepared by counsel using QA Director
    const certEu = await reqJson(baseUrl, `/api/filings/${euFilingId}/certify`, {
      method: 'POST',
      apiKey: 'rf_qa_director_key',
      body: {},
    });
    assert.equal(certEu.status, 200);

    // Add a lot & shipment with 0% response, then grant an approved FULL_CLOSURE_VARIANCE waiver
    await reqJson(baseUrl, '/api/lots', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass2RecallId,
        lotNumber: 'LOT-EU-WAV-01',
        manufacturedUnits: 100,
        quarantinedInPlantUnits: 20,
        shippedUnits: 80,
      },
    });
    await reqJson(baseUrl, '/api/shipments', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass2RecallId,
        lotNumber: 'LOT-EU-WAV-01',
        distributorId: 'dist_eu_small',
        distributorName: 'Nordic Clinic AB',
        shippedUnits: 80,
      },
    });

    const wav = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallId: draftClass2RecallId,
        waiverType: 'FULL_CLOSURE_VARIANCE',
        justification: 'Regulatory agency approved administrative closure for Class II firmware update',
      },
    });
    await reqJson(baseUrl, `/api/waivers/${wav.json.waiver.id}/approve`, {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: {},
    });

    const closed = await reqJson(baseUrl, `/api/recalls/${draftClass2RecallId}/close`, {
      method: 'POST',
      apiKey: 'rf_counsel_key',
      body: { agencyTerminationRef: 'EU-TERM-2026-441' },
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.recall.status, 'TERMINATED_CLOSED');
  });

  await t.test('51. Public Certificate Verify Endpoint Validates RFDA1 & Rejects Junk Tokens', async () => {
    const ok = await reqJson(baseUrl, '/api/certificates/verify', {
      method: 'POST',
      apiKey: null,
      body: { token: filingCertToken, expectedPrefix: 'RFDA1' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const bad = await reqJson(baseUrl, '/api/certificates/verify', {
      method: 'POST',
      apiKey: null,
      body: { token: 'not.a.real.cert', expectedPrefix: 'RFDA1' },
    });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.valid, false);
  });

  await t.test('52. Notice Dispatch Rejected on Unlaunched Draft Recall (409 RECALL_NOT_ACTIVE)', async () => {
    const draft = await reqJson(baseUrl, '/api/recalls', {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: {
        recallCode: 'RCL-DRAFT-ONLY',
        sku: 'DRF-01',
        productName: 'Draft Device',
        defectSummary: 'Pending HHE',
        authority: 'FDA_21CFR7',
        severity: 'MINOR_OR_QUALITY',
        probability: 'LOW',
      },
    });
    const disp = await reqJson(baseUrl, `/api/recalls/${draft.json.recall.id}/dispatch-notices`, {
      method: 'POST',
      apiKey: 'rf_coord_key',
      body: { channel: 'CERTIFIED_MAIL_AND_PHONE' },
    });
    assert.equal(disp.status, 409);
    assert.equal(disp.json.code, 'RECALL_NOT_ACTIVE');
  });

  await t.test('53. Official RecallForgeClient SDK Methods Work End-to-End', async () => {
    const client = new RecallForgeClient({ baseUrl, apiKey: 'rf_admin_key' });
    const h = await client.getHealth();
    assert.equal(h.ok, true);
    const ov = await client.getOverview();
    assert.equal(ov.totalRecalls >= 5, true);
    const gate = await client.getStopShipGate({ sku: 'PKG-KIT-100' });
    assert.equal(gate.gateStatus, 'PASS');
  });

  await t.test('54. Tamper-Evident SHA-256 Audit Log Chain Verification & Tamper Detection', async () => {
    const res = await reqJson(baseUrl, '/api/audit');
    assert.equal(res.status, 200);
    assert.equal(res.json.verification.valid, true);
    assert.equal(res.json.verification.count > 10, true);

    const copy = JSON.parse(JSON.stringify(server.recallForgeStore.getState().auditLog));
    copy[1].action = 'tampered.action';
    const broken = verifyAuditChain(copy);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'HASH_TAMPER_DETECTED');
  });

  await t.test('55. Strict CSP Header & Frontend Hygiene Audit (Zero Inline JS/CSS/innerHTML)', async () => {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy') || '';
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);

    for (const f of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      assert.equal(/<script[^>]*>[\s\S]+?<\/script>/i.test(content), false, `${f} contains inline script`);
      assert.equal(/<style/i.test(content), false, `${f} contains inline style tag`);
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `${f} contains inline event handler`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `${f} contains inline style attribute`);
    }
    for (const f of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      assert.equal(/innerHTML|outerHTML|insertAdjacentHTML/i.test(content), false, `${f} uses unsafe HTML sink`);
    }
  });

  await t.test('56. 100% UI-to-API Route Parity Verification', async () => {
    const serverSrc = fs.readFileSync(SERVER_PATH, 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const uiRoutes = new Set();
    for (const f of uiFiles) {
      const txt = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      const matches = txt.match(/\/api\/[a-zA-Z0-9_.\-${}/]+/g) || [];
      for (const m of matches) {
        const base = m.split('?')[0].replace(/\$\{[^}]+\}/g, ':id');
        uiRoutes.add(base);
      }
    }
    assert.equal(uiRoutes.size >= 15, true);
    for (const route of uiRoutes) {
      const segments = route.split('/').filter(Boolean);
      const literalPrefix = `/${segments[0]}/${segments[1]}`;
      assert.equal(
        serverSrc.includes(literalPrefix),
        true,
        `UI route ${route} (prefix ${literalPrefix}) not found in server.js`
      );
    }
  });

  await t.test('57. Static Assets Served Cleanly (/, /portal, /styles.css, /app.js, /portal.js, /widget.js)', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await fetch(`${baseUrl}${p}`);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      const txt = await r.text();
      assert.equal(txt.length > 100, true, `Expected non-empty body for ${p}`);
    }
  });

  await t.test('58. AtomicStore Cold-Restart Disk Persistence Verification', async () => {
    const server2 = createRecallForgeServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => server2.listen(0, '127.0.0.1', resolve));
    const url2 = `http://127.0.0.1:${server2.address().port}`;
    try {
      const detail = await reqJson(url2, `/api/recalls/${draftClass1RecallId}`);
      assert.equal(detail.status, 200);
      assert.equal(detail.json.recall.status, 'TERMINATED_CLOSED');
      assert.equal(detail.json.recall.closureCertificate.token, closureCertToken);

      const audit = await reqJson(url2, '/api/audit');
      assert.equal(audit.status, 200);
      assert.equal(audit.json.verification.valid, true);
    } finally {
      await new Promise((resolve) => server2.close(resolve));
    }
  });
});
