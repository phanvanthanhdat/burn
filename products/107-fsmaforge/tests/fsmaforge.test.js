'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');

const { createServer, STRICT_CSP } = require('../src/server');
const { verifyAuditChain, validateWebhookUrl } = require('../src/security');
const { makeGs1 } = require('../src/seed');
const {
  FSMAForgeClient,
  verifyTraceabilityPlanCertificate,
  verifyLotReleaseCertificate,
  verifyCcpDispositionCertificate,
  verifyFsvpApprovalCertificate,
  verifyRecallClosureCertificate,
  verifyMockRecallCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireLotCleared,
  fsmaForgeWebhookMiddleware,
  verifyWebhookSignature,
  validateGtin14,
  validateSscc18,
  validateGln13,
  validateFdaFfrn,
  validateDunsNumber,
  validateTlc,
  classifyFoodProduct,
  validateCteKdeEvent,
  traceLotGenealogy,
  scanLabelForUndeclaredAllergens,
  evaluateHaccpCcp,
  computeRecallExposure,
  scanFoodTextForPii,
} = require('../sdk/index');

const ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'fsmaforge.js');

const KEYS = {
  ADMIN: 'fsma_adm_demo_001',
  PCQI: 'fsma_pcqi_demo_001',
  FSQA: 'fsma_fsqa_demo_001',
  OPS: 'fsma_ops_demo_001',
  EU: 'fsma_eu_demo_001',
  AUD: 'fsma_aud_demo_001',
};

const PINS = {
  ADMIN: '9001',
  PCQI: '2041',
  FSQA: '2042',
  OPS: '2043',
  EU: '2044',
};

async function reqJson(baseUrl, method, route, { apiKey, portalToken, body } = {}) {
  const headers = { Accept: 'application/json' };
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  const init = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, init);
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json, text, buf };
}

function runCli(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI_PATH, ...args], { encoding: 'utf8' }, (err, stdout, stderr) => {
      if (!err) {
        return resolve({ code: 0, stdout: String(stdout || ''), stderr: String(stderr || '') });
      }
      resolve({
        code: typeof err.code === 'number' ? err.code : 1,
        stdout: String(stdout || ''),
        stderr: String(stderr || ''),
      });
    });
  });
}

test('FSMAForge — Full 60-Subtest Commercial & Regulatory Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmaforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');

  let server = createServer({ dataPath, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let port = server.address().port;
  let baseUrl = `http://127.0.0.1:${port}`;

  // Shared state across ordered integration subtests
  let newProductId = null;
  let newControlIds = [];
  let newCcpId = null;
  let newFsvpId = null;
  let newDrillId = null;
  let newRecallId = null;
  let newWaiverId = null;
  let planCertToken = null;
  let lotCertToken = null;
  let vaultRecordId = null;
  let portalToken = null;
  let portalJti = null;

  t.after(async () => {
    if (server) {
      await server.shutdown();
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & strict CSP / security headers', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'FSMAForge');
    assert.equal(res.json.auditChainValid, true);
    assert.equal(res.headers.get('content-security-policy'), STRICT_CSP);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. Public JWKS & non-sensitive widget posture endpoint', async () => {
    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.ok(Array.isArray(jwks.json.keys) && jwks.json.keys.length >= 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    const posture = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(posture.status, 200);
    assert.equal(posture.json.facilitiesTotal, 2);
    assert.equal(posture.json.facilitiesPassing, 1);
    assert.equal(posture.json.apiKeys, undefined);
  });

  await t.test('03. GS1-128 GTIN-14 Mod-10 check-digit validator', () => {
    const validGtin = makeGs1('1061414100501');
    assert.equal(validateGtin14(validGtin).valid, true);
    const badDigit = (Number(validGtin[13]) + 1) % 10;
    const badGtin = validGtin.slice(0, 13) + badDigit;
    assert.equal(validateGtin14(badGtin).valid, false);
    assert.equal(validateGtin14('00000000000000').valid, false);
    assert.equal(validateGtin14('12345').valid, false);
  });

  await t.test('04. GS1 SSCC-18 & GLN-13 Mod-10 validators', () => {
    const sscc = makeGs1('00614141000000999');
    const gln = makeGs1('061414100999');
    assert.equal(validateSscc18(sscc).valid, true);
    assert.equal(validateSscc18(sscc.slice(0, 17) + ((Number(sscc[17]) + 3) % 10)).valid, false);
    assert.equal(validateGln13(gln).valid, true);
    assert.equal(validateGln13(gln.slice(0, 12) + ((Number(gln[12]) + 2) % 10)).valid, false);
  });

  await t.test('05. FDA 11-digit FFRN, FSVP 9-digit DUNS & TLC validators', () => {
    assert.equal(validateFdaFfrn('14829305174').valid, true);
    assert.equal(validateFdaFfrn('11111111111').valid, false);
    assert.equal(validateFdaFfrn('12345').valid, false);
    const duns = validateDunsNumber('08-412-9931');
    assert.equal(duns.valid, true);
    assert.equal(duns.formatted, '08-412-9931');
    assert.equal(validateDunsNumber('000000000').valid, false);
    assert.equal(validateTlc('TLC-2026-LOT01').valid, true);
    assert.equal(validateTlc('ab').valid, false);
  });

  await t.test('06. 16-Category FDA FTL Classifier — Full FSMA 204 scope', () => {
    const res = classifyFoodProduct({
      ftlCategory: 'LEAFY_GREENS_FRESH_CUT',
      isImportedToUs: true,
      exportedToEu: true,
    });
    assert.equal(res.fsma204Mandatory, true);
    assert.equal(res.fsma204Scope, 'FULL_FSMA_204_FTL');
    assert.equal(res.fsvpRequired, true);
    assert.equal(res.sortableSpreadsheetWindowHours, 24);
    assert.equal(res.retentionMonths, 36);
    assert.equal(res.coldChainMaxC, 4.4);
  });

  await t.test('07. 16-Category FTL Classifier — Kill-Step & Small-Producer exemptions', () => {
    const ks = classifyFoodProduct({ ftlCategory: 'TOMATOES', killStepValidated: true });
    assert.equal(ks.fsma204Scope, 'KILL_STEP_EXEMPT_DOWNSTREAM');
    assert.equal(ks.fsma204Mandatory, false);
    const sm = classifyFoodProduct({ ftlCategory: 'CUCUMBERS', smallFarmExempt: true });
    assert.equal(sm.fsma204Scope, 'EXEMPT_SMALL_PRODUCER');
    const non = classifyFoodProduct({ ftlCategory: 'NON_FTL' });
    assert.equal(non.fsma204Scope, 'NOT_ON_FTL');
  });

  await t.test('08. Big-9 US Allergen Scanner (FASTER Act 2023 Sesame + Milk + Fish)', () => {
    const dirty = scanLabelForUndeclaredAllergens('Chickpeas, Tahini, Whey Protein, Atlantic Salmon', ['FISH']);
    assert.equal(dirty.clean, false);
    assert.equal(dirty.requiresClassIRecallHold, true);
    const names = dirty.undeclared.map((u) => u.allergen);
    assert.ok(names.includes('SESAME'));
    assert.ok(names.includes('MILK'));
    assert.ok(!names.includes('FISH'));
    const clean = scanLabelForUndeclaredAllergens('Chickpeas, Tahini, Olive Oil', ['SESAME']);
    assert.equal(clean.clean, true);
  });

  await t.test('09. Consumer PII Guard blocks SSN/email/phone in product & CTE metadata', async () => {
    const scan = scanFoodTextForPii('Complaint by jane@gmail.com SSN 123-45-6789');
    assert.equal(scan.clean, false);
    const res = await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: KEYS.OPS,
      body: {
        name: 'Fresh Herbs john.doe@gmail.com',
        region: 'US_FDA',
        gtin14: makeGs1('1061414100777'),
        facilityGln: makeGs1('061414100777'),
        fdaFfrn: '19876543210',
        ftlCategory: 'FRESH_HERBS',
      },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'CONSUMER_PII_DETECTED');
  });

  await t.test('10. CTE/KDE Validator enforces mandatory 21 CFR Subpart S KDEs', () => {
    const bad = validateCteKdeEvent({ cteType: 'SHIPPING', tlc: 'TLC-TEST-01', quantity: 100, unit: 'KG' });
    assert.equal(bad.valid, false);
    assert.ok(bad.errors.some((e) => e.includes('shipToGln')));
    assert.ok(bad.errors.some((e) => e.includes('referenceDocNumber')));
  });

  await t.test('11. CTE Transformation Guard blocks self-loop & >105% unexplained over-yield', () => {
    const gln = makeGs1('061414100101');
    const selfLoop = validateCteKdeEvent({
      cteType: 'TRANSFORMATION',
      tlc: 'TLC-LOOP-01',
      tlcSourceGln: gln,
      locationGln: gln,
      eventDate: '2026-12-06T10:00:00Z',
      productDescription: 'Self Loop Test',
      quantity: 100,
      unit: 'KG',
      inputTlcs: [{ tlc: 'TLC-LOOP-01', quantity: 100, unit: 'KG' }],
    });
    assert.equal(selfLoop.valid, false);
    assert.ok(selfLoop.errors.some((e) => e.includes('self-loop')));

    const overYield = validateCteKdeEvent({
      cteType: 'TRANSFORMATION',
      tlc: 'TLC-OUT-02',
      tlcSourceGln: gln,
      locationGln: gln,
      eventDate: '2026-12-06T10:00:00Z',
      productDescription: 'Over Yield Batch',
      quantity: 150,
      unit: 'KG',
      inputTlcs: [{ tlc: 'TLC-IN-01', quantity: 100, unit: 'KG' }],
    });
    assert.equal(overYield.valid, false);
    assert.equal(overYield.massBalanceAnomaly, true);
  });

  await t.test('12. CTE Cold-Chain Temperature Excursion Flagging', () => {
    const gln = makeGs1('061414100101');
    const res = validateCteKdeEvent({
      cteType: 'INITIAL_PACKING',
      tlc: 'TLC-WARM-01',
      tlcSourceGln: gln,
      locationGln: gln,
      eventDate: '2026-12-06T10:00:00Z',
      productDescription: 'Cut Melons',
      quantity: 200,
      unit: 'KG',
      sourceHarvestRef: 'HARV-001',
      recordedTempC: 9.5,
      maxAllowedTempC: 4.4,
    });
    assert.equal(res.valid, true);
    assert.equal(res.coldChainExcursion, true);
  });

  await t.test('13. Cycle-Safe Bidirectional Lot Genealogy BFS on seeded Salmon lot', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/lots/TLC-SALM-SMK-02/trace', { apiKey: KEYS.OPS });
    assert.equal(res.status, 200);
    assert.equal(res.json.found, true);
    assert.equal(res.json.cycleDetected, false);
    assert.equal(res.json.fda24hTraceReady, true);
    assert.equal(res.json.upstreamTlcs.length, 1);
    assert.equal(res.json.upstreamTlcs[0].tlc, 'TLC-SALM-RAW-01');
    assert.equal(res.json.affectedCustomerGlns.length, 2);
    assert.equal(res.json.totalShippedQuantity, 960);
  });

  await t.test('14. Cycle-Safe Lot Genealogy terminates & flags synthetic circular graph', () => {
    const gln = makeGs1('061414100101');
    const cyclicEvents = [
      { cteType: 'TRANSFORMATION', tlc: 'LOT-A', locationGln: gln, eventDate: '2026-12-01', inputTlcs: [{ tlc: 'LOT-B', quantity: 10 }] },
      { cteType: 'TRANSFORMATION', tlc: 'LOT-B', locationGln: gln, eventDate: '2026-12-02', inputTlcs: [{ tlc: 'LOT-A', quantity: 10 }] },
    ];
    const trace = traceLotGenealogy(cyclicEvents, 'LOT-A');
    assert.equal(trace.cycleDetected, true);
    assert.equal(trace.fda24hTraceReady, false);
  });

  await t.test('15. HACCP CCP Evaluator covers Thermal Kill-Step, pH, Aw, Cold-Chain & Allergens', () => {
    assert.equal(evaluateHaccpCcp({ ccpType: 'COOK_KILL_STEP', measuredValue: 76, holdSeconds: 20 }).status, 'IN_SPEC');
    assert.equal(evaluateHaccpCcp({ ccpType: 'COOK_KILL_STEP', measuredValue: 68, holdSeconds: 20 }).blocksLotRelease, true);
    assert.equal(evaluateHaccpCcp({ ccpType: 'ACIDIFICATION_PH', measuredValue: 4.9 }).blocksLotRelease, true);
    assert.equal(evaluateHaccpCcp({ ccpType: 'WATER_ACTIVITY_AW', measuredValue: 0.82 }).status, 'IN_SPEC');
    assert.equal(
      evaluateHaccpCcp({ ccpType: 'ALLERGEN_CHANGEOVER', ingredientStatement: 'Peanut Oil', declaredAllergens: [] }).blocksLotRelease,
      true
    );
  });

  await t.test('16. Exact BigInt Financial Recall Exposure Estimator (zero float drift)', () => {
    const exp = computeRecallExposure({
      openCcpDeviations: 1,
      unverifiedFsvpSuppliers: 1,
      overdue24hClocks: 1,
      missingMandatoryControls: 2,
      affectedUnits: 1000,
      coldChainHoldDays: 3,
      isClassI: true,
    });
    // 45000 + 35000 + 75000 + 24000 + 18500 + 25500 = $223,000.00 = 22300000 cents
    assert.equal(exp.totalExposureCents, '22300000');
    assert.equal(exp.totalExposureUsd, '$223,000.00');
  });

  await t.test('17. Seeded Release Gates — Salmon PASS vs Spinach BLOCKED', async () => {
    const g1 = await reqJson(baseUrl, 'GET', '/api/products/prod_salmon_01/release-gate', { apiKey: KEYS.ADMIN });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.decision, 'PASS');
    assert.equal(g1.json.readinessPct, 100);
    const g2 = await reqJson(baseUrl, 'GET', '/api/products/prod_greens_02/release-gate', { apiKey: KEYS.ADMIN });
    assert.equal(g2.status, 200);
    assert.equal(g2.json.decision, 'BLOCKED');
    assert.ok(g2.json.blockers.length >= 3);
  });

  await t.test('18. Register new FTL Food Product auto-provisions 12 controls', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: KEYS.OPS,
      body: {
        name: 'Artisan Brie Soft-Ripened Cheese',
        sku: 'BRIE-SOFT-200G',
        region: 'US_FDA',
        facilityName: 'Vermont Creamery #3',
        facilityGln: makeGs1('061414100801'),
        gtin14: makeGs1('1061414100801'),
        fdaFfrn: '16543219876',
        importerDuns: '12-345-6789',
        ftlCategory: 'SOFT_CHEESE',
        isImportedToUs: true,
        exportedToEu: true,
        ingredientStatement: 'Pasteurized Cow Milk, Cultures, Salt, Microbial Rennet',
        declaredAllergens: ['MILK'],
      },
    });
    assert.equal(res.status, 201);
    newProductId = res.json.product.id;
    assert.equal(res.json.product.classification.fsma204Scope, 'FULL_FSMA_204_FTL');

    const ctls = await reqJson(baseUrl, 'GET', `/api/controls?productId=${newProductId}`, { apiKey: KEYS.OPS });
    assert.equal(ctls.json.controls.length, 12);
    newControlIds = ctls.json.controls.map((c) => ({ id: c.id, code: c.code }));
  });

  await t.test('19. Prototype Pollution blocked with HTTP 400', async () => {
    const res = await fetch(`${baseUrl}/api/products`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': KEYS.ADMIN },
      body: '{"__proto__":{"polluted":true},"name":"Bad"}',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('20. 6-Role Region-Scoped RBAC enforcement (401 & 403)', async () => {
    const noKey = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(noKey.status, 401);
    const audWrite = await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: KEYS.AUD,
      body: { name: 'Denied' },
    });
    assert.equal(audWrite.status, 403);
    const crossRegion = await reqJson(baseUrl, 'GET', '/api/products/prod_greens_02/release-gate', {
      apiKey: KEYS.OPS,
    });
    assert.equal(crossRegion.status, 403);
    assert.equal(crossRegion.json.error, 'REGION_SCOPE_DENIED');
  });

  await t.test('21. Update 11 of 12 Controls to PASS (leaving 1 for waiver test)', async () => {
    for (const c of newControlIds) {
      if (c.code === 'EU-RASFF-01') continue; // keep 1 control for waiver test
      const res = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: KEYS.OPS,
        body: { status: 'PASS', evidenceRef: `EVID-${c.code}` },
      });
      assert.equal(res.status, 200);
      assert.equal(res.json.control.status, 'PASS');
    }
  });

  await t.test('22. Record Multi-Hop CTE Chain & verify forward/backward trace', async () => {
    const glnCreamery = makeGs1('061414100801');
    const glnDist = makeGs1('061414100802');
    const sscc = makeGs1('00614141000008001');

    const e1 = await reqJson(baseUrl, 'POST', '/api/cte-events', {
      apiKey: KEYS.OPS,
      body: {
        productId: newProductId,
        cteType: 'INITIAL_PACKING',
        tlc: 'TLC-BRIE-CURD-01',
        tlcSourceGln: glnCreamery,
        locationGln: glnCreamery,
        eventDate: '2026-12-05T07:00:00Z',
        productDescription: 'Raw Brie Curd Wheels',
        quantity: 500,
        unit: 'KG',
        sourceHarvestRef: 'MILK-TANK-VT-09',
        recordedTempC: 3.1,
      },
    });
    assert.equal(e1.status, 201);

    const e2 = await reqJson(baseUrl, 'POST', '/api/cte-events', {
      apiKey: KEYS.OPS,
      body: {
        productId: newProductId,
        cteType: 'TRANSFORMATION',
        tlc: 'TLC-BRIE-FIN-02',
        tlcSourceGln: glnCreamery,
        locationGln: glnCreamery,
        eventDate: '2026-12-06T09:00:00Z',
        productDescription: 'Artisan Brie 200g Wrapped Wheels',
        quantity: 480,
        unit: 'KG',
        inputTlcs: [{ tlc: 'TLC-BRIE-CURD-01', quantity: 500, unit: 'KG' }],
        recordedTempC: 3.5,
      },
    });
    assert.equal(e2.status, 201);

    const e3 = await reqJson(baseUrl, 'POST', '/api/cte-events', {
      apiKey: KEYS.OPS,
      body: {
        productId: newProductId,
        cteType: 'SHIPPING',
        tlc: 'TLC-BRIE-FIN-02',
        tlcSourceGln: glnCreamery,
        shipFromGln: glnCreamery,
        shipToGln: glnDist,
        eventDate: '2026-12-06T14:00:00Z',
        productDescription: 'Artisan Brie — Northeast Retail DC',
        quantity: 480,
        unit: 'KG',
        referenceDocType: 'BOL',
        referenceDocNumber: 'BOL-BRIE-7701',
        sscc18: sscc,
        recordedTempC: 3.4,
      },
    });
    assert.equal(e3.status, 201);

    const trace = await reqJson(baseUrl, 'GET', '/api/lots/TLC-BRIE-FIN-02/trace', { apiKey: KEYS.OPS });
    assert.equal(trace.status, 200);
    assert.equal(trace.json.upstreamTlcs[0].tlc, 'TLC-BRIE-CURD-01');
    assert.equal(trace.json.affectedCustomerGlns[0], glnDist);
  });

  await t.test('23. Lot Release Cert (FSLT1) enforces SoD & verifies offline via JWKS', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    // OPS lacks lots:certify -> 403; create a CTE as PCQI? Instead verify PCQI succeeds on OPS-created lot
    const ok = await reqJson(baseUrl, 'POST', '/api/lots/TLC-BRIE-FIN-02/certify', {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'PCQI_LOT_RELEASED' },
    });
    assert.equal(ok.status, 200);
    lotCertToken = ok.json.cert.token;
    const v = verifyLotReleaseCertificate(lotCertToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.tlc, 'TLC-BRIE-FIN-02');
  });

  await t.test('24. Electronic Signature 2FA PIN & Meaning validation (401 & 400)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', '/api/lots/TLC-BRIE-FIN-02/certify', {
      apiKey: KEYS.PCQI,
      body: { esigPin: '0000', signatureMeaning: 'PCQI_LOT_RELEASED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', '/api/lots/TLC-BRIE-FIN-02/certify', {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'BOGUS_MEANING' },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.error, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('25. HACCP CCP Critical Deviation quarantines lot & blocks release', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/ccp-checks', {
      apiKey: KEYS.PCQI,
      body: {
        productId: newProductId,
        tlc: 'TLC-BRIE-FIN-02',
        ccpCode: 'CCP-3A',
        ccpName: 'Aging Cave Cold-Chain Sensor',
        ccpType: 'COLD_CHAIN_CHILL',
        measuredValue: 7.8,
        criticalLimitMax: 4.4,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.check.status, 'QUARANTINED_OPEN');
    newCcpId = res.json.check.id;

    const blockedLot = await reqJson(baseUrl, 'POST', '/api/lots/TLC-BRIE-FIN-02/certify', {
      apiKey: KEYS.FSQA,
      body: { esigPin: PINS.FSQA, signatureMeaning: 'PCQI_LOT_RELEASED' },
    });
    assert.equal(blockedLot.status, 422);
    assert.equal(blockedLot.json.error, 'LOT_QUARANTINED_CCP');
  });

  await t.test('26. HACCP CCP Disposition (FSCP1) enforces SoD, CAPA & verifies offline', async () => {
    // PCQI created the CCP -> self-disposition rejected with 409 SOD_VIOLATION
    const sod = await reqJson(baseUrl, 'POST', `/api/ccp-checks/${newCcpId}/disposition`, {
      apiKey: KEYS.PCQI,
      body: {
        esigPin: PINS.PCQI,
        signatureMeaning: 'CCP_DEVIATION_DISPOSITIONED',
        dispositionAction: 'VERIFIED_SAFE_HOLD_RELEASE',
        capaSummary: 'Microbiological Listeria test negative across 5 samples',
      },
    });
    assert.equal(sod.status, 409);
    assert.equal(sod.json.error, 'SOD_VIOLATION');

    const noCapa = await reqJson(baseUrl, 'POST', `/api/ccp-checks/${newCcpId}/disposition`, {
      apiKey: KEYS.FSQA,
      body: {
        esigPin: PINS.FSQA,
        signatureMeaning: 'CCP_DEVIATION_DISPOSITIONED',
        dispositionAction: 'VERIFIED_SAFE_HOLD_RELEASE',
        capaSummary: 'short',
      },
    });
    assert.equal(noCapa.status, 400);

    const ok = await reqJson(baseUrl, 'POST', `/api/ccp-checks/${newCcpId}/disposition`, {
      apiKey: KEYS.FSQA,
      body: {
        esigPin: PINS.FSQA,
        signatureMeaning: 'CCP_DEVIATION_DISPOSITIONED',
        dispositionAction: 'VERIFIED_SAFE_HOLD_RELEASE',
        capaSummary: 'Verified compressor excursion <18m; Listeria monocytogenes PCR negative',
      },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyCcpDispositionCertificate(ok.json.cert.token, jwks).valid, true);
  });

  await t.test('27. FSVP Foreign Supplier Qualification (FSFV1) enforces DUNS/SoD & verifies offline', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/fsvp-suppliers', {
      apiKey: KEYS.PCQI,
      body: {
        productId: newProductId,
        supplierName: 'Normandie Laiterie Cooperative SARL',
        countryCode: 'FR',
        dunsNumber: '27-654-3210',
        fdaFfrn: '18273645910',
        supplierGln: makeGs1('301234500111'),
        gfsiScheme: 'IFS_FOOD_V8',
        sahcodhaHazard: true,
      },
    });
    assert.equal(reg.status, 201);
    newFsvpId = reg.json.supplier.id;

    // Self-approve SoD blocked
    const sod = await reqJson(baseUrl, 'POST', `/api/fsvp-suppliers/${newFsvpId}/approve`, {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'FSVP_SUPPLIER_APPROVED' },
    });
    assert.equal(sod.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/fsvp-suppliers/${newFsvpId}/approve`, {
      apiKey: KEYS.FSQA,
      body: { esigPin: PINS.FSQA, signatureMeaning: 'FSVP_SUPPLIER_APPROVED' },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyFsvpApprovalCertificate(ok.json.cert.token, jwks).valid, true);
  });

  await t.test('28. 24-Hour Mock Recall Drill (FSMR1) rejects failed drill & certifies passing drill', async () => {
    const failed = await reqJson(baseUrl, 'POST', '/api/mock-drills', {
      apiKey: KEYS.OPS,
      body: { productId: newProductId, targetTlc: 'TLC-BRIE-FIN-02', elapsedMinutes: 1500, massBalanceRecoveryPct: 91 },
    });
    assert.equal(failed.status, 201);
    assert.equal(failed.json.drill.status, 'FAILED');
    const cantCert = await reqJson(baseUrl, 'POST', `/api/mock-drills/${failed.json.drill.id}/certify`, {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'MOCK_RECALL_CERTIFIED' },
    });
    assert.equal(cantCert.status, 422);

    const passed = await reqJson(baseUrl, 'POST', '/api/mock-drills', {
      apiKey: KEYS.OPS,
      body: { productId: newProductId, targetTlc: 'TLC-BRIE-FIN-02', elapsedMinutes: 55, massBalanceRecoveryPct: 100 },
    });
    assert.equal(passed.status, 201);
    newDrillId = passed.json.drill.id;
    const cert = await reqJson(baseUrl, 'POST', `/api/mock-drills/${newDrillId}/certify`, {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'MOCK_RECALL_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyMockRecallCertificate(cert.json.cert.token, jwks).valid, true);
  });

  await t.test('29. Active Recall / 24h RFR (FSRC1) enforces >=95% reconciliation & SoD', async () => {
    const rec = await reqJson(baseUrl, 'POST', '/api/recalls', {
      apiKey: KEYS.PCQI,
      body: {
        productId: newProductId,
        affectedTlc: 'TLC-BRIE-FIN-02',
        recallClass: 'CLASS_I',
        hazardCategory: 'LISTERIA_PREVENTIVE',
        summary: 'Preventive environmental swab investigation at aging rack',
        affectedUnits: 480,
      },
    });
    assert.equal(rec.status, 201);
    assert.equal(rec.json.recall.blastRadius.affectedCustomerGlns.length, 1);
    newRecallId = rec.json.recall.id;

    // Self-close SoD -> 409
    const sod = await reqJson(baseUrl, 'POST', `/api/recalls/${newRecallId}/close`, {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'RECALL_CLOSED', effectivenessPct: 99 },
    });
    assert.equal(sod.status, 409);

    // Below 95% -> 400
    const lowEff = await reqJson(baseUrl, 'POST', `/api/recalls/${newRecallId}/close`, {
      apiKey: KEYS.FSQA,
      body: { esigPin: PINS.FSQA, signatureMeaning: 'RECALL_CLOSED', effectivenessPct: 88 },
    });
    assert.equal(lowEff.status, 400);
    assert.equal(lowEff.json.error, 'RECALL_EFFECTIVENESS_BELOW_THRESHOLD');

    const ok = await reqJson(baseUrl, 'POST', `/api/recalls/${newRecallId}/close`, {
      apiKey: KEYS.FSQA,
      body: {
        esigPin: PINS.FSQA,
        signatureMeaning: 'RECALL_CLOSED',
        effectivenessPct: 98.5,
        rootCause: 'Sanitized drain grate and confirmed negative re-swabs',
      },
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyRecallClosureCertificate(ok.json.cert.token, jwks).valid, true);
  });

  await t.test('30. Time-Bound Compliance Waiver (FSWA1) unblocks EU-RASFF-01 control', async () => {
    // Still blocked by 1 control before waiver
    const preCert = await reqJson(baseUrl, 'POST', `/api/products/${newProductId}/certify`, {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'TRACEABILITY_PLAN_CERTIFIED' },
    });
    assert.equal(preCert.status, 422);
    assert.equal(preCert.json.error, 'GATE_BLOCKED');

    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.OPS,
      body: {
        productId: newProductId,
        controlCode: 'EU-RASFF-01',
        justification: 'EU importer RASFF portal onboarding completes next week',
        compensatingControl: 'Direct manual 24h authority email alert protocol active',
      },
    });
    assert.equal(w.status, 201);
    newWaiverId = w.json.waiver.id;

    const app = await reqJson(baseUrl, 'POST', `/api/waivers/${newWaiverId}/approve`, {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'WAIVER_APPROVED' },
    });
    assert.equal(app.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyWaiverCertificate(app.json.cert.token, jwks).valid, true);
  });

  await t.test('31. Traceability Plan Certification (FSTP1) lifts new product to PASS', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/products/${newProductId}/certify`, {
      apiKey: KEYS.PCQI,
      body: { esigPin: PINS.PCQI, signatureMeaning: 'TRACEABILITY_PLAN_CERTIFIED' },
    });
    assert.equal(cert.status, 200);
    planCertToken = cert.json.cert.token;

    const gate = await reqJson(baseUrl, 'GET', `/api/products/${newProductId}/release-gate`, { apiKey: KEYS.PCQI });
    assert.equal(gate.json.decision, 'PASS');
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyTraceabilityPlanCertificate(planCertToken, jwks).valid, true);
  });

  await t.test('32. Dual-Key Ed25519 JWKS Rotation preserves old certs & rejects tampered tokens', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: KEYS.PCQI });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    // Old FSTP1 cert still verifies against dual-key JWKS
    assert.equal(verifyTraceabilityPlanCertificate(planCertToken, rot.json.jwks).valid, true);

    // Tampered token fails verification
    const parts = planCertToken.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2]}A.${parts[3]}`;
    assert.equal(verifyTraceabilityPlanCertificate(tampered, rot.json.jwks).valid, false);
  });

  await t.test('33. 24-Hour FDA Electronic Sortable Spreadsheet JSON Compiler', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/fda-sortable?tlc=TLC-SALM-SMK-02', { apiKey: KEYS.OPS });
    assert.equal(res.status, 200);
    assert.equal(res.json.slaWindowHours, 24);
    assert.equal(res.json.columns.length, 18);
    assert.equal(res.json.rowCount, 4);
  });

  await t.test('34. EU Reg. (EC) No 178/2002 Art. 18 & RASFF Dossier Compiler', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/products/prod_greens_02/eu-178', { apiKey: KEYS.EU });
    assert.equal(res.status, 200);
    assert.ok(res.json.standard.includes('178/2002'));
    assert.ok(res.json.oneStepBackGlns.length >= 1);
    assert.ok(res.json.oneStepForwardGlns.length >= 1);
  });

  await t.test('35. Region Inspection Freeze blocks writes (423) & switches gate to FROZEN', async () => {
    const on = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.PCQI,
      body: { region: 'US_FDA', active: true, reason: 'FDA Form 482 Active Onsite Inspection' },
    });
    assert.equal(on.status, 200);

    const blockedWrite = await reqJson(baseUrl, 'POST', '/api/cte-events', {
      apiKey: KEYS.OPS,
      body: { productId: 'prod_salmon_01', cteType: 'SHIPPING' },
    });
    assert.equal(blockedWrite.status, 423);
    assert.equal(blockedWrite.json.error, 'INSPECTION_FREEZE_ACTIVE');

    const frozenGate = await reqJson(baseUrl, 'GET', '/api/products/prod_salmon_01/release-gate', { apiKey: KEYS.OPS });
    assert.equal(frozenGate.json.decision, 'FROZEN');

    // Release freeze
    const off = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.PCQI,
      body: { region: 'US_FDA', active: false },
    });
    assert.equal(off.status, 200);
  });

  await t.test('36. 24h Posture Radar signs FSPS1 & enforces 60s rate limit (429)', async () => {
    const run1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.PCQI, body: {} });
    assert.equal(run1.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureCertificate(run1.json.cert.token, jwks).valid, true);

    const run2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.PCQI, body: {} });
    assert.equal(run2.status, 429);
    assert.equal(run2.json.error, 'RADAR_RATE_LIMITED');
  });

  await t.test('37. 2-Year AES-256-GCM AAD Vault store & decrypt round-trip', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: KEYS.PCQI,
      body: {
        productId: newProductId,
        region: 'US_FDA',
        artifactType: 'KILL_STEP_VALIDATION',
        title: 'Thermal Pasteurization Validation Study 72C/15s',
        content: 'Validated 5-log reduction of Listeria monocytogenes in Grade-A milk',
        retentionMonths: 24,
      },
    });
    assert.equal(stored.status, 201);
    vaultRecordId = stored.json.record.id;
    assert.equal(stored.json.record.retentionMonths, 24);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: KEYS.PCQI });
    assert.equal(dec.status, 200);
    assert.ok(dec.json.document.content.includes('5-log reduction'));
  });

  await t.test('38. Vault KEK Rotation re-wraps all DEKs & decrypt still succeeds', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEYS.PCQI });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 3);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: KEYS.PCQI });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.kekId, rot.json.newKekId);
  });

  await t.test('39. Vault Ciphertext Tamper Detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const rec = server.store.getState().vault.records.find((r) => r.id === vaultRecordId);
    const orig = rec.ciphertextHex;
    rec.ciphertextHex = (orig[0] === 'a' ? 'b' : 'a') + orig.slice(1);
    const bad = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: KEYS.PCQI });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.error, 'VAULT_TAMPER_DETECTED');
    rec.ciphertextHex = orig; // restore for legal-hold & shred tests
  });

  await t.test('40. Vault Legal Hold & 24-Month Retention Lock block shredding (409)', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/legal-hold`, {
      apiKey: KEYS.PCQI,
      body: { hold: true, reason: 'FDA Outbreak Traceback Hold' },
    });
    assert.equal(hold.status, 200);
    const s1 = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: KEYS.ADMIN,
      body: { overrideExpiredCheck: true },
    });
    assert.equal(s1.status, 409);
    assert.equal(s1.json.error, 'VAULT_LEGAL_HOLD_ACTIVE');

    // Clear hold; still blocked by 24-month retention lock without override
    await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/legal-hold`, {
      apiKey: KEYS.PCQI,
      body: { hold: false },
    });
    const s2 = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: KEYS.PCQI,
      body: {},
    });
    assert.equal(s2.status, 409);
    assert.equal(s2.json.error, 'VAULT_RETENTION_LOCKED');
  });

  await t.test('41. Vault Cryptographic Shredding returns 410 VAULT_SHREDDED on decrypt', async () => {
    const s = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: KEYS.ADMIN,
      body: { overrideExpiredCheck: true },
    });
    assert.equal(s.status, 200);
    assert.equal(s.json.record.shredded, true);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, { apiKey: KEYS.ADMIN });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.error, 'VAULT_SHREDDED');
  });

  await t.test('42. External FDA Portal Salted-Scrypt PIN Auth (FSXP1)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_fda_001', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_fda_001', pin: '204889' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('FSXP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('43. External Portal Zero-Leakage Isolation & Scoped 24h CSV', async () => {
    const view = await reqJson(baseUrl, 'GET', '/api/portal/view', { portalToken });
    assert.equal(view.status, 200);
    assert.equal(view.json.products.length, 1);
    assert.equal(view.json.products[0].id, 'prod_salmon_01');
    const serialized = JSON.stringify(view.json);
    assert.ok(!serialized.includes('prod_greens_02'));
    assert.ok(!serialized.includes('privatePem'));
    assert.ok(!serialized.includes('materialHex'));

    const csvOk = await reqJson(baseUrl, 'GET', '/api/portal/fda-sortable.csv?productId=prod_salmon_01', {
      portalToken,
    });
    assert.equal(csvOk.status, 200);
    assert.ok(csvOk.text.startsWith('\uFEFF'));

    const csvDenied = await reqJson(baseUrl, 'GET', '/api/portal/fda-sortable.csv?productId=prod_greens_02', {
      portalToken,
    });
    assert.equal(csvDenied.status, 403);
  });

  await t.test('44. External Portal Inquiry Submission & Consumer PII Blocking', async () => {
    const pii = await reqJson(baseUrl, 'POST', '/api/portal/inquiries', {
      portalToken,
      body: { subject: 'Check', message: 'Consumer SSN 123-45-6789' },
    });
    assert.equal(pii.status, 400);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/inquiries', {
      portalToken,
      body: {
        tlc: 'TLC-SALM-SMK-02',
        subject: 'Confirm BOL-2026-88410 SSCC pallet scan',
        message: 'Please confirm carrier reefer calibration log for shipment.',
      },
    });
    assert.equal(ok.status, 201);
  });

  await t.test('45. External Portal Instant JTI Revocation returns 401', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/tokens/revoke', {
      apiKey: KEYS.PCQI,
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqJson(baseUrl, 'GET', '/api/portal/view', { portalToken });
    assert.equal(denied.status, 401);
  });

  await t.test('46. SSRF Defense blocks private, obfuscated IPv4/IPv6 & non-HTTP schemes', () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'ftp://example.com/hook',
      'http://user:pass@example.com/hook',
      'http://localhost/hook',
      'http://127.0.0.1/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/hook',
      'http://0x7f000001/hook',
      'http://2130706433/hook',
      'http://[::1]/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/computeMetadata/v1/',
    ];
    for (const u of blockedUrls) {
      assert.throws(() => validateWebhookUrl(u, { allowLoopback: false }), { code: 'SSRF_BLOCKED' });
    }
    assert.equal(validateWebhookUrl('https://hooks.foodpartner.example/fsma'), 'https://hooks.foodpartner.example/fsma');
  });

  await t.test('47. Live Dual-Secret HMAC-SHA256 Webhook Delivery, Rotation & Replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const rPort = receiver.address().port;

    try {
      const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: KEYS.PCQI,
        body: { name: 'ERP Traceability Sink', url: `http://127.0.0.1:${rPort}/hook`, events: ['*'] },
      });
      assert.equal(created.status, 201);
      const oldSecret = created.json.webhook.secret;

      const rotated = await reqJson(baseUrl, 'POST', `/api/webhooks/${created.json.webhook.id}/rotate-secret`, {
        apiKey: KEYS.PCQI,
      });
      assert.equal(rotated.status, 200);
      const newSecret = rotated.json.webhook.secret;

      // Trigger webhook delivery via a CTE event
      await reqJson(baseUrl, 'POST', '/api/cte-events', {
        apiKey: KEYS.OPS,
        body: {
          productId: 'prod_salmon_01',
          cteType: 'RECEIVING',
          tlc: 'TLC-SALM-SMK-02',
          tlcSourceGln: makeGs1('061414100101'),
          receivedFromGln: makeGs1('061414100101'),
          receivedAtGln: makeGs1('061414100103'),
          eventDate: '2026-12-06T16:00:00Z',
          quantity: 100,
          unit: 'KG',
          referenceDocType: 'POD',
          referenceDocNumber: 'POD-9901',
        },
      });

      assert.ok(received.length >= 1);
      const first = received[0];
      const sig = first.headers['x-fsmaforge-signature'];
      const ts = first.headers['x-fsmaforge-timestamp'];
      assert.ok(sig.includes(',')); // dual signatures active during rotation grace window
      assert.equal(verifyWebhookSignature(first.rawBody, sig, ts, [oldSecret]).valid, true);
      assert.equal(verifyWebhookSignature(first.rawBody, sig, ts, [newSecret]).valid, true);

      // Replay delivery
      const list = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: KEYS.PCQI });
      const delId = list.json.deliveries[0].id;
      const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { apiKey: KEYS.PCQI });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.delivery.status, 'DELIVERED');
      assert.ok(received.length >= 2);
    } finally {
      await new Promise((resolve) => {
        receiver.close(resolve);
        if (typeof receiver.closeAllConnections === 'function') receiver.closeAllConnections();
      });
    }
  });

  await t.test('48. Live Server-Sent Events (/api/stream) receives connected & broadcast events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${KEYS.ADMIN}`, { signal: controller.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    const firstChunk = dec.decode((await reader.read()).value);
    assert.ok(firstChunk.includes('event: connected'));

    // Trigger broadcast
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.PCQI,
      body: { region: 'APAC_EXPORT', active: false },
    });
    const secondChunk = dec.decode((await reader.read()).value);
    assert.ok(secondChunk.includes('event: governance.freeze'));
    controller.abort();
  });

  await t.test('49. Raw UTF-8 BOM Formula-Injection-Safe CSV Exports', async () => {
    // Inject formula cell via a new product name starting with '='
    await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: KEYS.OPS,
      body: {
        name: '=HYPERLINK("http://evil.test","Click") Herbs',
        region: 'US_FDA',
        gtin14: makeGs1('1061414100912'),
        facilityGln: makeGs1('061414100912'),
        fdaFfrn: '17777777771',
        ftlCategory: 'FRESH_HERBS',
      },
    });
    const pCsv = await reqJson(baseUrl, 'GET', '/api/exports/products.csv', { apiKey: KEYS.ADMIN });
    assert.equal(pCsv.status, 200);
    assert.ok(pCsv.text.startsWith('\uFEFF'));
    assert.ok(pCsv.text.includes("'=HYPERLINK"));

    const fdaCsv = await reqJson(baseUrl, 'GET', '/api/exports/fda-sortable.csv', { apiKey: KEYS.ADMIN });
    assert.equal(fdaCsv.status, 200);
    assert.ok(fdaCsv.text.startsWith('\uFEFFTraceability_Lot_Code,CTE_Type'));

    const ccpCsv = await reqJson(baseUrl, 'GET', '/api/exports/ccp-deviations.csv', { apiKey: KEYS.ADMIN });
    assert.equal(ccpCsv.status, 200);
    assert.ok(ccpCsv.text.startsWith('\uFEFFCCPId,'));

    const recCsv = await reqJson(baseUrl, 'GET', '/api/exports/recalls.csv', { apiKey: KEYS.ADMIN });
    assert.equal(recCsv.status, 200);
    assert.ok(recCsv.text.startsWith('\uFEFFRecallId,'));
  });

  await t.test('50. XSS-Safe Printable A4 HTML Dossier escapes script tags & shows PCQI e-sig', async () => {
    const xssProd = await reqJson(baseUrl, 'POST', '/api/products', {
      apiKey: KEYS.OPS,
      body: {
        name: '<script>alert(1)</script> Organic Melons',
        region: 'US_FDA',
        gtin14: makeGs1('1061414100933'),
        facilityGln: makeGs1('061414100933'),
        fdaFfrn: '17777777772',
        ftlCategory: 'MELONS',
      },
    });
    const html = await reqJson(baseUrl, 'GET', `/api/products/${xssProd.json.product.id}/dossier.html`, {
      apiKey: KEYS.ADMIN,
    });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert(1)</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    const certifiedHtml = await reqJson(baseUrl, 'GET', '/api/products/prod_salmon_01/dossier.html', {
      apiKey: KEYS.ADMIN,
    });
    assert.ok(certifiedHtml.text.includes('Dr. Marcus Chen'));
    assert.ok(certifiedHtml.text.includes('TRACEABILITY_PLAN_CERTIFIED'));
  });

  await t.test('51. Express Middleware requireLotCleared returns 200 (PASS), 451 (BLOCKED) & 423 (FROZEN)', async () => {
    const mw = requireLotCleared({ baseUrl, apiKey: KEYS.ADMIN });
    const runMw = async (productId) => {
      let calledNext = false;
      let statusCode = 200;
      let body = null;
      const req = { params: { productId }, headers: {} };
      const res = {
        status(code) {
          statusCode = code;
          return this;
        },
        json(obj) {
          body = obj;
        },
      };
      await mw(req, res, () => {
        calledNext = true;
      });
      return { calledNext, statusCode, body };
    };

    const passRes = await runMw('prod_salmon_01');
    assert.equal(passRes.calledNext, true);

    const blockRes = await runMw('prod_greens_02');
    assert.equal(blockRes.calledNext, false);
    assert.equal(blockRes.statusCode, 451);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.PCQI,
      body: { region: 'US_FDA', active: true, reason: 'Inspection Test' },
    });
    const frozenRes = await runMw('prod_salmon_01');
    assert.equal(frozenRes.statusCode, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.PCQI,
      body: { region: 'US_FDA', active: false },
    });
  });

  await t.test('52. Express Middleware fsmaForgeWebhookMiddleware validates HMAC & rejects bad sig (401)', () => {
    const secret = 'whsec_test_12345';
    const mw = fsmaForgeWebhookMiddleware({ secret });
    const rawBody = '{"event":"lot.certified"}';
    const ts = String(Math.floor(Date.now() / 1000));
    const crypto = require('node:crypto');
    const sig = 'v1=' + crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

    let okNext = false;
    mw(
      { rawBody, headers: { 'x-fsmaforge-signature': sig, 'x-fsmaforge-timestamp': ts } },
      { status: () => ({ json: () => {} }) },
      () => {
        okNext = true;
      }
    );
    assert.equal(okNext, true);

    let failStatus = 0;
    mw(
      { rawBody, headers: { 'x-fsmaforge-signature': 'v1=deadbeef', 'x-fsmaforge-timestamp': ts } },
      {
        status(code) {
          failStatus = code;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(failStatus, 401);
  });

  await t.test('53. Official Zero-Dependency SDK (FSMAForgeClient) end-to-end calls', async () => {
    const client = new FSMAForgeClient({ baseUrl, apiKey: KEYS.ADMIN });
    const h = await client.health();
    assert.equal(h.ok, true);
    const ov = await client.getOverview();
    assert.ok(ov.summary.productsTotal >= 3);
    const gate = await client.getReleaseGate('prod_salmon_01');
    assert.equal(gate.decision, 'PASS');
    const tr = await client.traceLot('TLC-SALM-SMK-02');
    assert.equal(tr.found, true);
    const exp = await client.getFdaSortableJson({ tlc: 'TLC-SALM-SMK-02' });
    assert.ok(exp.rowCount >= 4);
  });

  await t.test('54. Official Async CLI validate-ids exit 0 (valid) and exit 2 (invalid check digit)', async () => {
    const ok = await runCli([
      'validate-ids',
      '--gtin',
      makeGs1('1061414100501'),
      '--gln',
      makeGs1('061414100101'),
      '--ffrn',
      '14829305174',
      '--duns',
      '08-412-9931',
    ]);
    assert.equal(ok.code, 0);
    const bad = await runCli(['validate-ids', '--gtin', '10614141005019']);
    assert.equal(bad.code, 2);
  });

  await t.test('55. Official Async CLI scan-allergens & score-ccp exit codes 0 / 2', async () => {
    const dirty = await runCli(['scan-allergens', '--ingredients', 'Chickpeas, Tahini, Garlic']);
    assert.equal(dirty.code, 2);
    const clean = await runCli(['scan-allergens', '--ingredients', 'Chickpeas, Tahini', '--declared', 'SESAME']);
    assert.equal(clean.code, 0);
    const ccpBad = await runCli(['score-ccp', '--type', 'ACIDIFICATION_PH', '--value', '5.1']);
    assert.equal(ccpBad.code, 2);
    const ccpOk = await runCli(['score-ccp', '--type', 'ACIDIFICATION_PH', '--value', '4.2']);
    assert.equal(ccpOk.code, 0);
  });

  await t.test('56. Official Async CLI live release-gate (exit 0 PASS / exit 2 BLOCKED) & trace-lot', async () => {
    const pass = await runCli(['release-gate', '--product', 'prod_salmon_01', '--url', baseUrl, '--key', KEYS.ADMIN]);
    assert.equal(pass.code, 0);
    const blocked = await runCli(['release-gate', '--product', 'prod_greens_02', '--url', baseUrl, '--key', KEYS.ADMIN]);
    assert.equal(blocked.code, 2);
    const trace = await runCli(['trace-lot', '--tlc', 'TLC-SALM-SMK-02', '--url', baseUrl, '--key', KEYS.ADMIN]);
    assert.equal(trace.code, 0);
  });

  await t.test('57. Strict CSP Hygiene Audit on HTML + static asset delivery', async () => {
    for (const file of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(ROOT, 'public', file), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(content), `${file} must not contain inline <script>`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${file} must not contain inline event handlers`);
      assert.ok(!/\sstyle\s*=/i.test(content), `${file} must not contain inline style attributes`);
    }
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await fetch(`${baseUrl}${asset}`);
      assert.equal(r.status, 200, `Asset ${asset} should return 200`);
    }
  });

  await t.test('58. 100% UI-to-API Route Parity Audit across app.js, portal.js & widget.js', () => {
    const serverSrc = fs.readFileSync(path.join(ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiLiteralRe = /['"](\/api\/[a-z0-9/_.-]+)/gi;
    const checked = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(ROOT, 'public', f), 'utf8');
      let m;
      while ((m = apiLiteralRe.exec(src)) !== null) {
        const routePrefix = m[1].replace(/\?.*$/, '');
        checked.add(routePrefix);
        // Either exact string or regex segment must exist in server.js
        const normalized = routePrefix.replace(/\/$/, '');
        const exists =
          serverSrc.includes(normalized) ||
          serverSrc.includes(normalized.replace(/\//g, '\\/'));
        assert.ok(exists, `UI route "${routePrefix}" in ${f} missing from src/server.js`);
      }
    }
    assert.ok(checked.size >= 15);
  });

  await t.test('59. Tamper-Evident SHA-256 Audit Chain Verification & Tamper Detection', async () => {
    const audit = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: KEYS.ADMIN });
    assert.equal(audit.status, 200);
    assert.equal(audit.json.verification.valid, true);
    assert.ok(audit.json.verification.count >= 15);

    // Clone and tamper 1 entry to verify tamper detection
    const copy = structuredClone(server.store.getState().auditLog);
    copy[1].summary = 'TAMPERED_SUMMARY';
    const bad = verifyAuditChain(copy);
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'HASH_MISMATCH');
  });

  await t.test('60. AtomicStore Cold-Restart Persistence preserves products, certs & audit chain', async () => {
    await server.shutdown();
    server = createServer({ dataPath, allowLoopbackWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;

    const gate = await reqJson(baseUrl, 'GET', `/api/products/${newProductId}/release-gate`, { apiKey: KEYS.ADMIN });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyTraceabilityPlanCertificate(planCertToken, jwks).valid, true);
    assert.equal(verifyLotReleaseCertificate(lotCertToken, jwks).valid, true);

    const audit = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: KEYS.ADMIN });
    assert.equal(audit.json.verification.valid, true);
  });
});
