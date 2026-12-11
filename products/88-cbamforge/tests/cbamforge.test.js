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
const { verifyAuditChain } = require('../src/security');
const {
  CBAMForgeClient,
  verifyInstallationCertificate,
  verifyDeclarationCertificate,
  verifyHoldingCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireCbamCustomsCleared,
  cbamForgeWebhookMiddleware,
} = require('../sdk/index');

function httpReq(baseUrl, method, route, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(`${baseUrl}${route}`);
    const payload = body === null ? null : typeof body === 'string' ? body : JSON.stringify(body);
    const reqHeaders = { ...headers };
    if (payload !== null && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    if (payload !== null) {
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-json
          }
          resolve({ status: res.statusCode, headers: res.headers, buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

test('CBAMForge 60-Point Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbamforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const app = createApp({ dataPath, allowLoopbackWebhooks: true });

  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const ADMIN = { 'X-API-Key': 'cb_admin_key' };
  const CFO = { 'X-API-Key': 'cb_cfo_key' };
  const MGR = { 'X-API-Key': 'cb_mgr_key' };
  const CUSTOMS = { 'X-API-Key': 'cb_customs_key' };
  const DE_MGR = { 'X-API-Key': 'cb_de_key' };
  const AUDITOR = { 'X-API-Key': 'cb_auditor_key' };

  const ctx = {};

  t.after(async () => {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health, JWKS Ed25519 key structure & strict security headers', async () => {
    const health = await httpReq(baseUrl, 'GET', '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'CBAMForge');
    assert.ok(health.headers['content-security-policy'].includes("script-src 'self'"));
    assert.ok(!health.headers['content-security-policy'].includes('unsafe-inline'));
    assert.equal(health.headers['x-content-type-options'], 'nosniff');
    assert.equal(health.headers['x-frame-options'], 'DENY');

    const jwks = await httpReq(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    ctx.initialJwks = jwks.json;
  });

  await t.test('02. Seeded Overview KPIs, 6 Annex I Sectors & EU/UK CBAM Catalog', async () => {
    const ov = await httpReq(baseUrl, 'GET', '/api/overview', { headers: ADMIN });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.importerCount, 3);
    assert.equal(ov.json.kpis.installationCount, 4);
    assert.equal(ov.json.kpis.verifiedInstallationCount, 3);

    const cat = await httpReq(baseUrl, 'GET', '/api/catalog', { headers: ADMIN });
    assert.equal(cat.status, 200);
    assert.ok(cat.json.regimes.EU_CBAM);
    assert.ok(cat.json.regimes.UK_CBAM);
    assert.equal(cat.json.cnCodes['72081000'].sector, 'IRON_STEEL');
    assert.equal(cat.json.cnCodes['28041000'].deMinimisEligible, false);
  });

  await t.test('03. Exact BigInt Direct + Precursor SEE & EU Annex II Indirect Exclusion vs UK CBAM Inclusion', async () => {
    // Steel under EU_CBAM excludes indirect emissions; precursors roll up by exact mass-balance
    const euSteel = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: {
        regime: 'EU_CBAM',
        cnCode: '72081000',
        reportingYear: 2026,
        originCountry: 'VN',
        reportingMethod: 'ACTUAL_VERIFIED',
        massKg: 100000,
        directSeeGPerKg: 1200,
        indirectSeeGPerKg: 500,
        precursors: [{ massKg: 50000, seeGPerKg: 1000 }], // +500 g/kg output
      },
    });
    assert.equal(euSteel.status, 200);
    assert.equal(euSteel.json.indirectIncluded, false);
    assert.equal(euSteel.json.indirectSeeGPerKg, 0);
    assert.equal(euSteel.json.precursorSeeGPerKg, 500);
    assert.equal(euSteel.json.grossSeeGPerKg, 1700);
    // Free alloc 2026: floor(1328 * 9750 / 10000) = 1294 -> chargeable SEE = 406 g/kg -> 40,600,000 g -> 41 certs
    assert.equal(euSteel.json.freeAllocDeductionGPerKg, 1294);
    assert.equal(euSteel.json.chargeableSeeGPerKg, 406);
    assert.equal(euSteel.json.netCertificatesRequired, 41);

    // Same steel under UK_CBAM (2027) INCLUDES indirect emissions
    const ukSteel = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: {
        regime: 'UK_CBAM',
        cnCode: '72081000',
        reportingYear: 2027,
        originCountry: 'VN',
        reportingMethod: 'ACTUAL_VERIFIED',
        massKg: 100000,
        directSeeGPerKg: 1200,
        indirectSeeGPerKg: 500,
      },
    });
    assert.equal(ukSteel.status, 200);
    assert.equal(ukSteel.json.indirectIncluded, true);
    assert.equal(ukSteel.json.indirectSeeGPerKg, 500);
    assert.equal(ukSteel.json.grossSeeGPerKg, 1700);
  });

  await t.test('04. Exact BigInt Cement & Fertilizers include Indirect Emissions under EU_CBAM', async () => {
    const fert = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: {
        regime: 'EU_CBAM',
        cnCode: '31021010',
        reportingYear: 2026,
        originCountry: 'TR',
        reportingMethod: 'ACTUAL_VERIFIED',
        massKg: 100000,
        directSeeGPerKg: 1800,
        indirectSeeGPerKg: 250,
      },
    });
    assert.equal(fert.status, 200);
    assert.equal(fert.json.indirectIncluded, true);
    assert.equal(fert.json.grossSeeGPerKg, 2050);
  });

  await t.test('05. Statutory EU ETS 2026-2034 Free-Allocation Phase-Out Curve', async () => {
    const r2026 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', reportingYear: 2026, massKg: 100000, directSeeGPerKg: 2000 },
    });
    const r2030 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', reportingYear: 2030, massKg: 100000, directSeeGPerKg: 2000 },
    });
    const r2034 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', reportingYear: 2034, massKg: 100000, directSeeGPerKg: 2000 },
    });
    assert.equal(r2026.json.freeAllocFactorBps, 9750);
    assert.equal(r2030.json.freeAllocFactorBps, 5150);
    assert.equal(r2034.json.freeAllocFactorBps, 0);
    assert.equal(r2034.json.chargeableSeeGPerKg, 2000);
    assert.ok(r2034.json.netCertificatesRequired > r2030.json.netCertificatesRequired);
    assert.ok(r2030.json.netCertificatesRequired > r2026.json.netCertificatesRequired);
  });

  await t.test('06. EU Default Value Punitive Mark-Up (+10% 2026, +20% 2027, +30% 2028)', async () => {
    const d26 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', reportingYear: 2026, reportingMethod: 'DEFAULT_VALUE', massKg: 100000 },
    });
    const d27 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', reportingYear: 2027, reportingMethod: 'DEFAULT_VALUE', massKg: 100000 },
    });
    const d28 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', reportingYear: 2028, reportingMethod: 'DEFAULT_VALUE', massKg: 100000 },
    });
    assert.equal(d26.json.defaultMarkupAppliedBps, 1000);
    assert.equal(d27.json.defaultMarkupAppliedBps, 2000);
    assert.equal(d28.json.defaultMarkupAppliedBps, 3000);
    assert.equal(d26.json.directSeeGPerKg, 2365); // 2150 * 1.10
    assert.equal(d28.json.directSeeGPerKg, 2795); // 2150 * 1.30
  });

  await t.test('07. Annex III EU-Linked ETS Origin Exemption (CH & NO -> 0 certificates)', async () => {
    const ch = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '76011000', originCountry: 'CH', reportingYear: 2026, massKg: 500000, directSeeGPerKg: 1600 },
    });
    assert.equal(ch.status, 200);
    assert.equal(ch.json.cbamExempt, true);
    assert.equal(ch.json.exemptionReason, 'ANNEX_III_LINKED_ETS_EXEMPT');
    assert.equal(ch.json.netCertificatesRequired, 0);
  });

  await t.test('08. Art. 9 Foreign Carbon Price Deduction net of Export Rebates & Proof Verification', async () => {
    const verified = await httpReq(baseUrl, 'POST', '/api/calc/carbon-deduction', {
      headers: ADMIN,
      body: {
        chargeableEmissionsGrams: 100000000, // 100 tCO2e
        foreignCarbonPriceEurCentsPerTonne: 3000, // EUR 30
        exportRebateEurCentsPerTonne: 500, // EUR 5 rebate -> EUR 25 net
        euEtsPriceEurCentsPerTonne: 7500, // EUR 75 -> 1/3 reduction = 33.333333 certs deducted -> 67 net
        proofOfPaymentVerified: true,
      },
    });
    assert.equal(verified.status, 200);
    assert.equal(verified.json.netEffectiveForeignPriceEurCents, 2500);
    assert.equal(verified.json.netWholeCertificatesRequired, 67);

    const unverified = await httpReq(baseUrl, 'POST', '/api/calc/carbon-deduction', {
      headers: ADMIN,
      body: {
        chargeableEmissionsGrams: 100000000,
        foreignCarbonPriceEurCentsPerTonne: 3000,
        exportRebateEurCentsPerTonne: 0,
        euEtsPriceEurCentsPerTonne: 7500,
        proofOfPaymentVerified: false,
      },
    });
    assert.equal(unverified.json.deductibleMicroCertificates, 0);
    assert.equal(unverified.json.netWholeCertificatesRequired, 100);
    assert.equal(unverified.json.warning, 'ART9_UNVERIFIED_PAYMENT_PROOF_DISALLOWED');
  });

  await t.test('09. Omnibus 50-Tonne De Minimis: Exempt <=50t, Retroactively Taxable >50t, Excluded for Hydrogen', async () => {
    // Bavaria DE currently has 28,000 kg -> EXEMPT_DE_MINIMIS
    const g1 = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=DE9988776655443', { headers: ADMIN });
    assert.equal(g1.status, 200);
    assert.equal(g1.json.deMinimis.exempt, true);
    assert.equal(g1.json.deMinimis.status, 'EXEMPT_DE_MINIMIS');
    assert.equal(g1.json.holding.ytdRequiredCertificates, 0);

    // Import 100 kg of Hydrogen (28041000) for a new small importer -> excluded from 50t de minimis!
    const hImp = await httpReq(baseUrl, 'POST', '/api/importers', {
      headers: CFO,
      body: { eori: 'FR10000000001', legalName: 'Lyon Hydrogen SAS', memberState: 'FR', regime: 'EU_CBAM' },
    });
    assert.equal(hImp.status, 201);
    const hShp = await httpReq(baseUrl, 'POST', '/api/shipments', {
      headers: CUSTOMS,
      body: {
        importerId: hImp.json.id,
        customsMrn: '26FR000100000001',
        cnCode: '28041000',
        originCountry: 'US',
        reportingMethod: 'DEFAULT_VALUE',
        massKg: 1000, // Only 1 tonne, but Hydrogen has ZERO de minimis!
      },
    });
    assert.equal(hShp.status, 201);
    const hGate = await httpReq(baseUrl, 'GET', `/api/gate/customs?eori=${hImp.json.eori}`, { headers: ADMIN });
    assert.equal(hGate.json.deMinimis.exempt, false);
    assert.equal(hGate.json.deMinimis.hasNonDeMinimisSector, true);
    assert.equal(hGate.json.decision, 'BLOCKED');
  });

  await t.test('10. Art. 22(2) 80% Holding, Art. 23 1/3 Repurchase Cap, July-1 Cancellation & Art. 26 Penalty Math', async () => {
    const overHeld = await httpReq(baseUrl, 'POST', '/api/calc/holding-80pct', {
      headers: ADMIN,
      body: {
        ytdRequiredCertificates: 100,
        certificatesHeld: 210,
        certificatesPurchasedInYear: 210, // max repurchase = 70; remaining after surrender = 110 -> 40 cancelled July 1!
        euEtsPriceEurCentsPerTonne: 7500,
      },
    });
    assert.equal(overHeld.status, 200);
    assert.equal(overHeld.json.quarterly80PctCompliant, true);
    assert.equal(overHeld.json.maxRepurchaseableCertificates, 70);
    assert.equal(overHeld.json.july1AtRiskCancellationCertificates, 40);
    assert.equal(overHeld.json.july1CancellationRiskEurCents, 300000);

    const repeatOffender = await httpReq(baseUrl, 'POST', '/api/calc/holding-80pct', {
      headers: ADMIN,
      body: {
        ytdRequiredCertificates: 100,
        certificatesHeld: 50,
        certificatesPurchasedInYear: 50,
        euEtsPriceEurCentsPerTonne: 7500,
        priorNonComplianceCount: 1, // 3x escalated penalty = EUR 300/cert
      },
    });
    assert.equal(repeatOffender.json.quarterly80PctCompliant, false);
    assert.equal(repeatOffender.json.quarterlyShortfallCertificates, 30);
    assert.equal(repeatOffender.json.statutoryPenaltyEurCents, 50 * 30000);
  });

  await t.test('11. Negative, Non-Integer & Invalid CN/Year Inputs Rejected with 400/422', async () => {
    const badMass = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', massKg: -500, directSeeGPerKg: 1000 },
    });
    assert.equal(badMass.status, 400);

    const badCn = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '7208', massKg: 1000, directSeeGPerKg: 1000 },
    });
    assert.equal(badCn.status, 422);

    const badYear = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: { cnCode: '72081000', reportingYear: 2024, massKg: 1000, directSeeGPerKg: 1000 },
    });
    assert.equal(badYear.status, 400);
  });

  await t.test('12. Zero-Eval CBAM Linter flags Unverified Actuals, Unauthorized Declarant & Precursor Imbalance', async () => {
    const res = await httpReq(baseUrl, 'POST', '/api/lint/submission', {
      headers: ADMIN,
      body: {
        cnCode: '72081000',
        authorizedDeclarantStatus: 'PENDING',
        deMinimisExempt: false,
        reportingMethod: 'ACTUAL_UNVERIFIED',
        foreignCarbonPriceEurCentsPerTonne: 2000,
        proofOfPaymentVerified: false,
        massKg: 1000,
        precursors: [{ massKg: 3000, seeGPerKg: 0 }],
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.passed, false);
    const codes = res.json.findings.map((f) => f.code);
    assert.ok(codes.includes('UNAUTHORIZED_CBAM_DECLARANT'));
    assert.ok(codes.includes('UNVERIFIED_ACTUAL_EMISSIONS'));
    assert.ok(codes.includes('UNVERIFIED_FOREIGN_CARBON_DEDUCTION'));
    assert.ok(codes.includes('PRECURSOR_MASS_IMBALANCE'));
    assert.ok(codes.includes('PRECURSOR_MISSING_SEE'));
  });

  await t.test('13. EORI Format Validation (422) & Duplicate EORI Rejection (409)', async () => {
    const bad = await httpReq(baseUrl, 'POST', '/api/importers', {
      headers: CFO,
      body: { eori: 'BAD-123', legalName: 'Invalid Corp' },
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.code, 'INVALID_EORI');

    const dup = await httpReq(baseUrl, 'POST', '/api/importers', {
      headers: CFO,
      body: { eori: 'DE8123456789012', legalName: 'Dup GmbH', memberState: 'DE' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_EORI');
  });

  await t.test('14. Installation Creation, Duplicate Operator Code (409) & Strict SoD Self-Verification Block (409)', async () => {
    const created = await httpReq(baseUrl, 'POST', '/api/installations', {
      headers: MGR,
      body: {
        operatorCode: 'VN-ALU-DN-08',
        name: 'Da Nang Recycled Aluminium Co',
        country: 'VN',
        memberStateScope: 'DE',
        primaryCnCode: '76042100',
        directSeeGPerKg: 980,
        indirectSeeGPerKg: 1400,
      },
    });
    assert.equal(created.status, 201);
    ctx.newInstId = created.json.id;

    const dup = await httpReq(baseUrl, 'POST', '/api/installations', {
      headers: MGR,
      body: {
        operatorCode: 'VN-ALU-DN-08',
        name: 'Dup',
        country: 'VN',
        primaryCnCode: '76042100',
      },
    });
    assert.equal(dup.status, 409);

    const selfCert = await httpReq(baseUrl, 'POST', `/api/installations/${ctx.newInstId}/certify`, {
      headers: MGR,
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('15. Independent CFO verifies Installation & seals offline-verifiable Ed25519 CBIN1 Certificate', async () => {
    const certRes = await httpReq(baseUrl, 'POST', `/api/installations/${ctx.newInstId}/certify`, {
      headers: CFO,
      body: { accreditedVerifierId: 'BUREAU-VERITAS-EU-77' },
    });
    assert.equal(certRes.status, 200);
    assert.equal(certRes.json.verificationStatus, 'VERIFIED');
    assert.ok(certRes.json.verificationCert.token.startsWith('CBIN1.'));
    ctx.cbin1Token = certRes.json.verificationCert.token;

    const verify = verifyInstallationCertificate(ctx.cbin1Token, ctx.initialJwks);
    assert.equal(verify.valid, true);
    assert.equal(verify.payload.operatorCode, 'VN-ALU-DN-08');
  });

  await t.test('16. Duplicate Customs MRN Rejected with 409 DUPLICATE_MRN', async () => {
    const dup = await httpReq(baseUrl, 'POST', '/api/shipments', {
      headers: CUSTOMS,
      body: {
        eori: 'DE8123456789012',
        customsMrn: '26DE00019283746501',
        cnCode: '72081000',
        originCountry: 'VN',
        massKg: 10000,
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_MRN');
  });

  await t.test('17. Seeded RheinMetall DE PASSES Gate while Rotterdam NL is BLOCKED by 80% Holding Shortfall', async () => {
    const deGate = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=DE8123456789012', { headers: ADMIN });
    assert.equal(deGate.status, 200);
    assert.equal(deGate.json.decision, 'PASS');

    const nlGate = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=NL8543210987654', { headers: ADMIN });
    assert.equal(nlGate.status, 200);
    assert.equal(nlGate.json.decision, 'BLOCKED');
    assert.ok(nlGate.json.blockers.some((b) => b.code === 'QUARTERLY_80PCT_HOLDING_SHORTFALL'));
    ctx.nlRequiredCerts = nlGate.json.holding.ytdRequiredCertificates;
  });

  await t.test('18. Unverified Actual Emissions Shipment blocks Importer Customs Gate', async () => {
    const insts = await httpReq(baseUrl, 'GET', '/api/installations', { headers: ADMIN });
    const trInst = insts.json.installations.find((i) => i.operatorCode === 'TR-FERT-IZ-03');
    ctx.trInstId = trInst.id;

    const shp = await httpReq(baseUrl, 'POST', '/api/shipments', {
      headers: CUSTOMS,
      body: {
        eori: 'NL8543210987654',
        installationId: trInst.id,
        customsMrn: '26NL00088112233499',
        quarter: 'Q2',
        cnCode: '31021010',
        originCountry: 'TR',
        reportingMethod: 'ACTUAL_VERIFIED', // downgraded to ACTUAL_UNVERIFIED because TR mill isn't verified yet
        massKg: 20000,
      },
    });
    assert.equal(shp.status, 201);
    assert.equal(shp.json.reportingMethod, 'ACTUAL_UNVERIFIED');

    const nlGate = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=NL8543210987654', { headers: ADMIN });
    assert.ok(nlGate.json.blockers.some((b) => b.code === 'UNVERIFIED_ACTUAL_EMISSIONS'));
  });

  await t.test('19. Art. 23 Certificate Repurchase allows up to 1/3 & rejects excess with 409 REPURCHASE_LIMIT_EXCEEDED', async () => {
    // RheinMetall DE purchased 90 certs -> max repurchase = floor(90/3) = 30
    const tooMuch = await httpReq(baseUrl, 'POST', '/api/certificates/repurchase', {
      headers: CFO,
      body: { eori: 'DE8123456789012', quantity: 31 },
    });
    assert.equal(tooMuch.status, 409);
    assert.equal(tooMuch.json.code, 'REPURCHASE_LIMIT_EXCEEDED');

    const ok = await httpReq(baseUrl, 'POST', '/api/certificates/repurchase', {
      headers: CFO,
      body: { eori: 'DE8123456789012', quantity: 5 },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.certificatesHeld, 85);
    assert.equal(ok.json.journalEntry.balanced, true);

    // Replenish 5 certs so DE stays >=86 for Annual Surrender test later
    const rebuy = await httpReq(baseUrl, 'POST', '/api/certificates/purchase', {
      headers: CFO,
      body: { eori: 'DE8123456789012', quantity: 5 },
    });
    assert.equal(rebuy.status, 201);
  });

  await t.test('20. Certificate Purchase posts strictly balanced IAS 38 / IFRIC 3 Double-Entry JE', async () => {
    const buy = await httpReq(baseUrl, 'POST', '/api/certificates/purchase', {
      headers: CFO,
      body: { eori: 'NL8543210987654', quantity: 260, unitPriceEurCents: 7500 },
    });
    assert.equal(buy.status, 201);
    assert.equal(buy.json.journalEntry.balanced, true);
    assert.equal(buy.json.journalEntry.totalDebitsEurCents, 260 * 7500);
    assert.equal(buy.json.journalEntry.totalCreditsEurCents, 260 * 7500);
  });

  await t.test('21. Purchasing Sufficient Certificates clears NL 80% Holding Shortfall Blocker', async () => {
    const nlGate = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=NL8543210987654', { headers: ADMIN });
    assert.equal(nlGate.json.holding.quarterly80PctCompliant, true);
    assert.ok(!nlGate.json.blockers.some((b) => b.code === 'QUARTERLY_80PCT_HOLDING_SHORTFALL'));
  });

  await t.test('22. Compile Quarterly Declaration & Reject Duplicate Period with 409', async () => {
    const d1 = await httpReq(baseUrl, 'POST', '/api/declarations', {
      headers: CUSTOMS,
      body: { eori: 'DE8123456789012', reportingYear: 2026, periodType: 'QUARTERLY', quarter: 'Q1' },
    });
    assert.equal(d1.status, 201);
    ctx.deQ1DeclId = d1.json.id;

    const dup = await httpReq(baseUrl, 'POST', '/api/declarations', {
      headers: CUSTOMS,
      body: { eori: 'DE8123456789012', reportingYear: 2026, periodType: 'QUARTERLY', quarter: 'Q1' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_DECLARATION');
  });

  await t.test('23. Strict SoD blocks Declaration Preparer from Self-Certifying (409)', async () => {
    const dMgr = await httpReq(baseUrl, 'POST', '/api/declarations', {
      headers: MGR,
      body: { eori: 'DE8123456789012', reportingYear: 2026, periodType: 'QUARTERLY', quarter: 'Q2' },
    });
    assert.equal(dMgr.status, 201);
    const selfCert = await httpReq(baseUrl, 'POST', `/api/declarations/${dMgr.json.id}/certify`, {
      headers: MGR,
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('24. Certifying Declaration with 80% Holding Shortfall Blocked (409)', async () => {
    const dFr = await httpReq(baseUrl, 'POST', '/api/declarations', {
      headers: CUSTOMS,
      body: { eori: 'FR10000000001', reportingYear: 2026, periodType: 'QUARTERLY', quarter: 'Q1' },
    });
    assert.equal(dFr.status, 201);
    const cert = await httpReq(baseUrl, 'POST', `/api/declarations/${dFr.json.id}/certify`, {
      headers: CFO,
      body: {},
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.code, 'QUARTERLY_80PCT_HOLDING_SHORTFALL');
  });

  await t.test('25. Certifying Declaration with Unverified Actual Emissions Blocked (409)', async () => {
    const dNl = await httpReq(baseUrl, 'POST', '/api/declarations', {
      headers: CUSTOMS,
      body: { eori: 'NL8543210987654', reportingYear: 2026, periodType: 'QUARTERLY', quarter: 'Q2' },
    });
    assert.equal(dNl.status, 201);
    const cert = await httpReq(baseUrl, 'POST', `/api/declarations/${dNl.json.id}/certify`, {
      headers: CFO,
      body: {},
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.code, 'UNVERIFIED_ACTUAL_EMISSIONS');
  });

  await t.test('26. Independent CFO certifies Quarterly CBAM Declaration sealing CBDC1 + CBCH1 & IAS 37 JE', async () => {
    const cert = await httpReq(baseUrl, 'POST', `/api/declarations/${ctx.deQ1DeclId}/certify`, {
      headers: CFO,
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.status, 'CERTIFIED_SURRENDERED');
    assert.ok(cert.json.declarationCert.token.startsWith('CBDC1.'));
    assert.ok(cert.json.holdingCert.token.startsWith('CBCH1.'));
    ctx.cbdc1Token = cert.json.declarationCert.token;
    ctx.cbch1Token = cert.json.holdingCert.token;

    const vDecl = verifyDeclarationCertificate(ctx.cbdc1Token, ctx.initialJwks);
    const vHold = verifyHoldingCertificate(ctx.cbch1Token, ctx.initialJwks);
    assert.equal(vDecl.valid, true);
    assert.equal(vHold.valid, true);
  });

  await t.test('27. Certified Period Permanently Locked Against Late Shipments (423 PERIOD_LOCKED)', async () => {
    const late = await httpReq(baseUrl, 'POST', '/api/shipments', {
      headers: CUSTOMS,
      body: {
        eori: 'DE8123456789012',
        customsMrn: '26DE00019283746599',
        reportingYear: 2026,
        quarter: 'Q1',
        cnCode: '72081000',
        originCountry: 'VN',
        massKg: 10000,
      },
    });
    assert.equal(late.status, 423);
    assert.equal(late.json.code, 'PERIOD_LOCKED');
  });

  await t.test('28. Annual CBAM Declaration Surrenders Certificates & Posts Balanced IAS 37 / IFRIC 3 Settlement JE', async () => {
    const dAnn = await httpReq(baseUrl, 'POST', '/api/declarations', {
      headers: CUSTOMS,
      body: { eori: 'DE8123456789012', reportingYear: 2026, periodType: 'ANNUAL' },
    });
    assert.equal(dAnn.status, 201);
    const cert = await httpReq(baseUrl, 'POST', `/api/declarations/${dAnn.json.id}/certify`, {
      headers: CFO,
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.status, 'CERTIFIED_SURRENDERED');
    assert.ok(cert.json.journalEntryIds.length === 1);

    const jes = await httpReq(baseUrl, 'GET', '/api/journal-entries', { headers: ADMIN });
    const settleJe = jes.json.journalEntries.find((j) => j.id === cert.json.journalEntryIds[0]);
    assert.equal(settleJe.balanced, true);
    assert.equal(settleJe.totalDebitsEurCents, settleJe.totalCreditsEurCents);
  });

  await t.test('29. Statutory Prohibition Blocks Waivers for Unauthorized Declarant or Falsified Emissions (409)', async () => {
    const w1 = await httpReq(baseUrl, 'POST', '/api/waivers', {
      headers: CUSTOMS,
      body: { eori: 'NL8543210987654', waiverType: 'BYPASS_UNAUTHORIZED_DECLARANT', justification: 'Urgent port cargo' },
    });
    assert.equal(w1.status, 409);
    assert.equal(w1.json.code, 'STATUTORY_PROHIBITION');

    const w2 = await httpReq(baseUrl, 'POST', '/api/waivers', {
      headers: CUSTOMS,
      body: { eori: 'NL8543210987654', waiverType: 'BYPASS_EMISSIONS_FALSIFICATION', justification: 'Skip audit' },
    });
    assert.equal(w2.status, 409);
    assert.equal(w2.json.code, 'STATUTORY_PROHIBITION');
  });

  await t.test('30. Dual-Control Temporary Waiver enforces SoD, seals CBWA1, clears Gate & supports Revocation', async () => {
    const w = await httpReq(baseUrl, 'POST', '/api/waivers', {
      headers: MGR,
      body: {
        eori: 'NL8543210987654',
        waiverType: 'PENDING_SUPPLIER_VERIFICATION',
        justification: 'SGS onsite audit scheduled for next Monday',
        ttlDays: 14,
      },
    });
    assert.equal(w.status, 201);
    const selfApp = await httpReq(baseUrl, 'POST', `/api/waivers/${w.json.id}/approve`, { headers: MGR, body: {} });
    assert.equal(selfApp.status, 409);

    const appW = await httpReq(baseUrl, 'POST', `/api/waivers/${w.json.id}/approve`, { headers: CFO, body: {} });
    assert.equal(appW.status, 200);
    assert.ok(appW.json.waiverCert.token.startsWith('CBWA1.'));
    assert.equal(verifyWaiverCertificate(appW.json.waiverCert.token, ctx.initialJwks).valid, true);

    const gatePass = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=NL8543210987654', { headers: ADMIN });
    assert.equal(gatePass.json.decision, 'PASS');

    const rev = await httpReq(baseUrl, 'POST', `/api/waivers/${w.json.id}/revoke`, { headers: CFO, body: {} });
    assert.equal(rev.status, 200);
    const gateBlockedAgain = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=NL8543210987654', { headers: ADMIN });
    assert.equal(gateBlockedAgain.json.decision, 'BLOCKED');
  });

  await t.test('31. Global Customs Audit Freeze Blocks Mutations (423) & Forces Gate to BLOCKED', async () => {
    const on = await httpReq(baseUrl, 'POST', '/api/governance/freeze', {
      headers: CFO,
      body: { active: true, reason: 'German Zoll Competent Authority Spot Audit' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.auditFreezeActive, true);

    const blockedWrite = await httpReq(baseUrl, 'POST', '/api/certificates/purchase', {
      headers: CFO,
      body: { eori: 'DE8123456789012', quantity: 1 },
    });
    assert.equal(blockedWrite.status, 423);
    assert.equal(blockedWrite.json.code, 'AUDIT_FREEZE_ACTIVE');

    const gate = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=DE9988776655443', { headers: ADMIN });
    assert.equal(gate.json.decision, 'BLOCKED');

    const off = await httpReq(baseUrl, 'POST', '/api/governance/freeze', {
      headers: CFO,
      body: { active: false },
    });
    assert.equal(off.status, 200);
  });

  await t.test('32. 24h-Cooldown CBAM Posture Radar seals CBPS1, enforces 429 & allows ADMIN force', async () => {
    const r1 = await httpReq(baseUrl, 'POST', '/api/radar/run', { headers: MGR, body: {} });
    assert.equal(r1.status, 201);
    assert.ok(r1.json.radarCert.token.startsWith('CBPS1.'));
    assert.equal(verifyRadarCertificate(r1.json.radarCert.token, ctx.initialJwks).valid, true);

    const r2 = await httpReq(baseUrl, 'POST', '/api/radar/run', { headers: MGR, body: {} });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const r3 = await httpReq(baseUrl, 'POST', '/api/radar/run', { headers: ADMIN, body: { force: true } });
    assert.equal(r3.status, 201);
    assert.equal(r3.json.forced, true);
  });

  await t.test('33. Zero-Downtime Dual-Key Ed25519 JWKS Rotation retains Previous Key & Verifies Pre-Rotation Certs', async () => {
    const rot = await httpReq(baseUrl, 'POST', '/api/keys/rotate', { headers: CFO, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    assert.equal(verifyDeclarationCertificate(ctx.cbdc1Token, rot.json.jwks).valid, true);
    assert.equal(verifyInstallationCertificate(ctx.cbin1Token, rot.json.jwks).valid, true);
    ctx.rotatedJwks = rot.json.jwks;
  });

  await t.test('34. Tampered Ed25519 Certificate Payload Fails Offline Verification', async () => {
    const parts = ctx.cbdc1Token.split('.');
    const decoded = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    decoded.payload.ytdRequiredCertificates = 0;
    const tampered = `${parts[0]}.${Buffer.from(JSON.stringify(decoded)).toString('base64url')}.${parts[2]}`;
    const check = verifyDeclarationCertificate(tampered, ctx.rotatedJwks);
    assert.equal(check.valid, false);
    assert.equal(check.error, 'SIGNATURE_INVALID');
  });

  await t.test('35. 6-Role RBAC denies Unauthenticated (401) & Read-Only VERIFIER_AUDITOR Writes (403)', async () => {
    const unauth = await httpReq(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);

    const audWrite = await httpReq(baseUrl, 'POST', '/api/importers', {
      headers: AUDITOR,
      body: { eori: 'IT12345678901', legalName: 'Milan Steel Srl' },
    });
    assert.equal(audWrite.status, 403);
  });

  await t.test('36. Member-State-Scoped RBAC (EU_MEMBER_STATE_MGR DE-Only) Isolates API, Gate & Vault to DE', async () => {
    const imps = await httpReq(baseUrl, 'GET', '/api/importers', { headers: DE_MGR });
    assert.equal(imps.status, 200);
    assert.ok(imps.json.importers.length > 0);
    assert.ok(imps.json.importers.every((i) => i.memberState === 'DE'));

    const nlGateDenied = await httpReq(baseUrl, 'GET', '/api/gate/customs?eori=NL8543210987654', { headers: DE_MGR });
    assert.equal(nlGateDenied.status, 403);
    assert.equal(nlGateDenied.json.code, 'MEMBER_STATE_SCOPE_FORBIDDEN');
  });

  await t.test('37. Member-State-Scoped RBAC Strictly Filters CSV & A4 Audit Pack HTML Exports to DE Only', async () => {
    const csv = await httpReq(baseUrl, 'GET', '/api/exports/shipments.csv', { headers: DE_MGR });
    assert.equal(csv.status, 200);
    assert.ok(csv.text.includes('DE8123456789012'));
    assert.ok(!csv.text.includes('NL8543210987654'));

    const html = await httpReq(baseUrl, 'GET', '/api/exports/audit-pack.html', { headers: DE_MGR });
    assert.equal(html.status, 200);
    assert.ok(html.text.includes('DE8123456789012'));
    assert.ok(!html.text.includes('NL8543210987654'));
  });

  await t.test('38. 7-Year AES-256-GCM AAD Vault Encrypts & Decrypts Verifier Report with Verified SHA-256', async () => {
    const stored = await httpReq(baseUrl, 'POST', '/api/vault', {
      headers: CFO,
      body: {
        installationId: ctx.newInstId,
        memberState: 'DE',
        docType: 'ACCREDITED_VERIFIER_REPORT',
        title: 'BV 2026 Da Nang Aluminium Site Verification',
        content: 'VERIFIED-DIRECT-SEE=980;SIGNER=BUREAU-VERITAS-EU-77',
        retentionYears: 7,
      },
    });
    assert.equal(stored.status, 201);
    ctx.vaultDocId = stored.json.id;

    const dec = await httpReq(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`, { headers: CFO });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'VERIFIED-DIRECT-SEE=980;SIGNER=BUREAU-VERITAS-EU-77');
    assert.equal(dec.json.integrityVerified, true);
  });

  await t.test('39. Vault KEK Rotation Transparently Re-Wraps Installation DEKs & Preserves Decryption', async () => {
    const rot = await httpReq(baseUrl, 'POST', '/api/vault/rotate-kek', { headers: CFO, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekVersion, 2);
    assert.ok(rot.json.rewrappedDeks >= 2);

    const dec = await httpReq(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`, { headers: CFO });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.integrityVerified, true);
  });

  await t.test('40. Vault Ciphertext/AAD Tamper Detection Raises 422 VAULT_TAMPER_DETECTED', async () => {
    const rawState = app.getState();
    const rec = rawState.vault.records.find((r) => r.id === ctx.vaultDocId);
    const origCipher = rec.ciphertext;
    rec.ciphertext = (origCipher[0] === 'a' ? 'b' : 'a') + origCipher.slice(1);

    const tampered = await httpReq(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`, { headers: CFO });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');

    rec.ciphertext = origCipher;
  });

  await t.test('41. Vault Legal Hold Blocks Shredding (409); Releasing Hold Enables Irreversible Crypto-Shred (410)', async () => {
    const hold = await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      headers: CFO,
      body: { active: true, reason: 'EU Customs Tribunal Appeal' },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.legalHold, true);

    const blockedShred = await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, { headers: CFO, body: {} });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/legal-hold`, {
      headers: CFO,
      body: { active: false },
    });
    const shredded = await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, { headers: CFO, body: {} });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const gone = await httpReq(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`, { headers: CFO });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_CRYPTO_SHREDDED');
  });

  await t.test('42. Non-EU Supplier Portal Auth Rejects Wrong PIN (401) & Issues CBSP1 Token on Valid PIN', async () => {
    const bad = await httpReq(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_demo_inst_vn', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await httpReq(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_demo_inst_vn', pin: '618492' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('CBSP1.'));
    ctx.portalToken = ok.json.token;
    ctx.portalJti = ok.json.jti;
  });

  await t.test('43. Non-EU Supplier Portal Zero-Leakage Scoping & Anti-IDOR Across Installations (403)', async () => {
    const prof = await httpReq(baseUrl, 'GET', '/api/portal/profile', {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
    });
    assert.equal(prof.status, 200);
    assert.equal(prof.json.installation.operatorCode, 'VN-STEEL-HP-01');
    assert.equal(prof.json.installation.certificatesHeld, undefined);

    const idorRead = await httpReq(baseUrl, 'GET', `/api/portal/profile?installationId=${ctx.trInstId}`, {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
    });
    assert.equal(idorRead.status, 403);
    assert.equal(idorRead.json.code, 'PORTAL_INSTALLATION_ISOLATION');

    const idorWrite = await httpReq(baseUrl, 'POST', '/api/portal/emissions', {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
      body: { installationId: ctx.trInstId, directSeeGPerKg: 500 },
    });
    assert.equal(idorWrite.status, 403);
    assert.equal(idorWrite.json.code, 'PORTAL_INSTALLATION_ISOLATION');
  });

  await t.test('44. Supplier Portal Live SEE Submission & Admin JTI Revocation Invalidates Token (401)', async () => {
    const sub = await httpReq(baseUrl, 'POST', '/api/portal/emissions', {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
      body: { directSeeGPerKg: 1680, indirectSeeGPerKg: 210, precursors: [] },
    });
    assert.equal(sub.status, 200);
    assert.equal(sub.json.directSeeGPerKg, 1680);
    assert.equal(sub.json.verificationStatus, 'PENDING_VERIFICATION');

    const rev = await httpReq(baseUrl, 'POST', '/api/portal/revoke', {
      headers: ADMIN,
      body: { jti: ctx.portalJti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await httpReq(baseUrl, 'GET', '/api/portal/profile', {
      headers: { Authorization: `Bearer ${ctx.portalToken}` },
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('45. Admin Portal Invite Creation Works Without Being Shadowed by External Portal Token Guard', async () => {
    const inv = await httpReq(baseUrl, 'POST', '/api/portal/invites', {
      headers: ADMIN,
      body: { installationId: ctx.newInstId, contactEmail: 'mill@danang-alu.vn', pin: '445566' },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.pin, '445566');

    const list = await httpReq(baseUrl, 'GET', '/api/portal/invites', { headers: ADMIN });
    assert.equal(list.status, 200);
    assert.ok(list.json.invites.some((x) => x.id === inv.json.id));
  });

  await t.test('46. Hardened Protocol-First SSRF Guard Blocks Schemes, Metadata, Private, Obfuscated IPv4 & Hex IPv6', async () => {
    const strictApp = createApp({ dataPath: path.join(tmpDir, 'ssrf.json'), allowLoopbackWebhooks: false });
    await new Promise((resolve) => strictApp.server.listen(0, '127.0.0.1', resolve));
    const sUrl = `http://127.0.0.1:${strictApp.server.address().port}`;
    try {
      const badUrls = [
        'file:///etc/passwd',
        'gopher://127.0.0.1:6379/_INFO',
        'http://169.254.169.254/latest/meta-data/',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://10.0.0.1/internal',
        'http://192.168.1.50/hook',
        'http://2130706433/hook',
        'http://0177.0.0.1/hook',
        'http://[::ffff:7f00:1]/hook',
        'http://[::1]/hook',
      ];
      for (const u of badUrls) {
        const res = await httpReq(sUrl, 'POST', '/api/webhooks', { headers: ADMIN, body: { url: u } });
        assert.equal(res.status, 400, `Expected SSRF block for ${u}`);
        assert.ok(res.json.code.startsWith('SSRF_'), `Expected SSRF_* code for ${u}, got ${res.json.code}`);
      }
    } finally {
      await strictApp.close();
    }
  });

  await t.test('47. Live Dual-Secret HMAC-SHA256 Webhook Delivery, Signature Verification, Secret Rotation & Replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        received.push({ headers: req.headers, body });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/cbam-hook`;

    try {
      const wh = await httpReq(baseUrl, 'POST', '/api/webhooks', {
        headers: ADMIN,
        body: { url: sinkUrl, events: ['*'] },
      });
      assert.equal(wh.status, 201);
      const oldSecret = wh.json.secret;

      const rot = await httpReq(baseUrl, 'POST', `/api/webhooks/${wh.json.id}/rotate`, { headers: ADMIN, body: {} });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.secret;

      await httpReq(baseUrl, 'POST', '/api/certificates/purchase', {
        headers: CFO,
        body: { eori: 'DE8123456789012', quantity: 2 },
      });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.equal(
        verifyWebhookSignature(oldSecret, last.headers['x-cbamforge-timestamp'], last.body, last.headers['x-cbamforge-signature']),
        true
      );
      assert.equal(
        verifyWebhookSignature(newSecret, last.headers['x-cbamforge-timestamp'], last.body, last.headers['x-cbamforge-signature']),
        true
      );

      const whList = await httpReq(baseUrl, 'GET', '/api/webhooks', { headers: ADMIN });
      const deliveryId = whList.json.deliveries[whList.json.deliveries.length - 1].id;
      const replayed = await httpReq(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, { headers: ADMIN, body: {} });
      assert.equal(replayed.status, 200);
      assert.equal(replayed.json.status, 'DELIVERED');
    } finally {
      await new Promise((resolve) => sink.close(resolve));
    }
  });

  await t.test('48. Real-Time SSE Event Stream Emits Connected & Live Broadcast Frames', async () => {
    const frames = [];
    await new Promise((resolve, reject) => {
      const req = http.request(
        { hostname: '127.0.0.1', port, path: '/api/stream', method: 'GET', headers: ADMIN },
        (res) => {
          assert.equal(res.statusCode, 200);
          res.on('data', (chunk) => {
            frames.push(chunk.toString('utf8'));
            const joined = frames.join('');
            if (joined.includes('event: connected') && !joined.includes('event: certificates.purchased')) {
              httpReq(baseUrl, 'POST', '/api/certificates/purchase', {
                headers: CFO,
                body: { eori: 'DE8123456789012', quantity: 1 },
              }).catch(reject);
            }
            if (joined.includes('event: certificates.purchased')) {
              req.destroy();
              resolve();
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      req.end();
    });
    assert.ok(frames.join('').includes('event: certificates.purchased'));
  });

  await t.test('49. Wire-Verified Raw UTF-8 BOM (0xEF 0xBB 0xBF) CSVs Neutralize Formula Injection', async () => {
    await httpReq(baseUrl, 'POST', '/api/installations', {
      headers: ADMIN,
      body: {
        operatorCode: 'IN-XSS-99',
        name: '=HYPERLINK("http://evil.test","Click") <script>alert(1)</script>',
        country: 'IN',
        memberStateScope: 'DE',
        primaryCnCode: '72081000',
        directSeeGPerKg: 1500,
      },
    });
    const instCsv = await httpReq(baseUrl, 'GET', '/api/exports/installations.csv', { headers: ADMIN });
    assert.equal(instCsv.status, 200);
    assert.equal(instCsv.buf[0], 0xef);
    assert.equal(instCsv.buf[1], 0xbb);
    assert.equal(instCsv.buf[2], 0xbf);
    assert.ok(instCsv.text.includes("'=HYPERLINK"));
  });

  await t.test('50. Balanced IFRS/IAS 37 Journal Entries CSV Export Includes Wire UTF-8 BOM', async () => {
    const jeCsv = await httpReq(baseUrl, 'GET', '/api/exports/journal-entries.csv', { headers: ADMIN });
    assert.equal(jeCsv.status, 200);
    assert.equal(jeCsv.buf[0], 0xef);
    assert.equal(jeCsv.buf[1], 0xbb);
    assert.equal(jeCsv.buf[2], 0xbf);
    assert.ok(jeCsv.text.includes('IAS_38_IFRIC_3'));
    assert.ok(jeCsv.text.includes('IAS_37_IFRIC_3'));
  });

  await t.test('51. Authentic EU CBAM Registry XML Dossier Includes CBDC1, CBCH1 & SHA-256 Digest', async () => {
    const xml = await httpReq(baseUrl, 'GET', `/api/exports/declarations/${ctx.deQ1DeclId}/cbam.xml`, { headers: ADMIN });
    assert.equal(xml.status, 200);
    assert.ok(xml.text.includes('<CBAMRegistryDossier xmlns="urn:eu:cbam:reg:2023:956"'));
    assert.ok(xml.text.includes(ctx.cbdc1Token));
    assert.ok(xml.text.includes(ctx.cbch1Token));
    assert.ok(xml.text.includes('SHA-256-INTEGRITY-DIGEST:'));
  });

  await t.test('52. XSS-Safe Printable A4 CBAM Audit Pack HTML Escapes Malicious Script Tags', async () => {
    await httpReq(baseUrl, 'POST', '/api/importers', {
      headers: ADMIN,
      body: { eori: 'DE7777777777777', legalName: '<script>alert("xss")</script> Steel GmbH', memberState: 'DE' },
    });
    const html = await httpReq(baseUrl, 'GET', '/api/exports/audit-pack.html', { headers: ADMIN });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('53. Prometheus /metrics Endpoint Exposes CBAM Emissions, Holdings & Risk Gauges', async () => {
    const m = await httpReq(baseUrl, 'GET', '/metrics');
    assert.equal(m.status, 200);
    assert.ok(m.text.includes('cbamforge_chargeable_emissions_grams_total'));
    assert.ok(m.text.includes('cbamforge_certificates_held_total'));
    assert.ok(m.text.includes('cbamforge_quarterly_80pct_shortfall_certificates_total'));
    assert.ok(m.text.includes('cbamforge_july1_cancellation_risk_eur_cents'));
  });

  await t.test('54. Official SDK Client, Express 451 requireCbamCustomsCleared & Webhook Middleware', async () => {
    const client = new CBAMForgeClient({ baseUrl, apiKey: 'cb_admin_key' });
    const ov = await client.getOverview();
    assert.equal(ov.product, 'CBAMForge');

    const mw = requireCbamCustomsCleared({ client });
    let nextCalled = false;
    const mockResPass = { setHeader() {}, end() {} };
    await mw({ headers: { 'x-importer-eori': 'DE9988776655443' } }, mockResPass, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    let blockedBody = '';
    const mockResBlock = { statusCode: 200, setHeader() {}, end(b) { blockedBody = b; } };
    await mw({ headers: { 'x-importer-eori': 'NL8543210987654' } }, mockResBlock, () => {});
    assert.equal(mockResBlock.statusCode, 451);
    assert.ok(blockedBody.includes('CBAM_CUSTOMS_GATE_BLOCKED'));

    const whMw = cbamForgeWebhookMiddleware({ secret: 'top_secret' });
    let whRejected = 0;
    whMw(
      { headers: { 'x-cbamforge-timestamp': '100', 'x-cbamforge-signature': 'v1=deadbeef' }, rawBody: '{}' },
      { setHeader() {}, end() { whRejected = this.statusCode; } },
      () => {}
    );
    assert.equal(whRejected, 401);
  });

  await t.test('55. Official Async CLI (calc-see, check-80pct, lint-shipment, cbam-gate, verify-cert) Exit Codes 0 & 2', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'cbamforge.js');

    const seeOut = await execFileAsync(process.execPath, [
      cliPath,
      'calc-see',
      '--cn=72081000',
      '--mass-kg=100000',
      '--direct-see=1720',
      '--year=2026',
    ]);
    assert.equal(JSON.parse(seeOut.stdout).chargeableSeeGPerKg, 426);

    const gatePass = await execFileAsync(process.execPath, [
      cliPath,
      'cbam-gate',
      '--eori=DE9988776655443',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(gatePass.stdout).decision, 'PASS');

    let blockedCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'cbam-gate',
        '--eori=NL8543210987654',
        `--url=${baseUrl}`,
      ]);
    } catch (err) {
      blockedCode = err.code;
    }
    assert.equal(blockedCode, 2);

    const verifyOut = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      ctx.cbdc1Token,
      '--prefix=CBDC1',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(verifyOut.stdout).valid, true);
  });

  await t.test('56. Strict Prototype Pollution Guard Rejects __proto__ & constructor Payloads with 400', async () => {
    const r1 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: '{"__proto__":{"polluted":true},"cnCode":"72081000","massKg":1000}',
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    const r2 = await httpReq(baseUrl, 'POST', '/api/calc/see', {
      headers: ADMIN,
      body: '{"constructor":{"prototype":{"x":1}},"cnCode":"72081000","massKg":1000}',
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('57. Public Posture Endpoint & 1-Line Shadow-DOM Widget Expose Zero Importer Financial/Supplier PII', async () => {
    const pub = await httpReq(baseUrl, 'GET', '/api/public/posture');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.product, 'CBAMForge');
    assert.ok(!JSON.stringify(pub.json).includes('DE8123456789012'));
    assert.ok(!JSON.stringify(pub.json).includes('RheinMetall'));

    const widget = await httpReq(baseUrl, 'GET', '/widget.js');
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes('attachShadow'));
  });

  await t.test('58. Strict CSP Hygiene (Zero Inline Scripts/Styles/Handlers/innerHTML) & 100% UI-to-API Route Parity', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.ok(!/<script[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(content), `Inline script detected in ${f}`);
      assert.ok(!/\sstyle\s*=/i.test(content), `Inline style detected in ${f}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `Inline event handler detected in ${f}`);
    }
    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    for (const f of jsFiles) {
      const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.ok(!content.includes('innerHTML'), `innerHTML detected in ${f}`);
      const routes = [...content.matchAll(/['"`](\/api\/[a-z0-9/_-]+)['"`]/gi)].map((m) => m[1]);
      for (const route of routes) {
        const prefix = route.split('/').slice(0, 3).join('/');
        assert.ok(serverSrc.includes(prefix), `UI route ${route} missing in server.js`);
      }
    }
  });

  await t.test('59. Tamper-Evident Audit Log SHA-256 Chain Verifies Intact & Detects In-Memory Tampering', async () => {
    const aud = await httpReq(baseUrl, 'GET', '/api/audit', { headers: ADMIN });
    assert.equal(aud.status, 200);
    assert.equal(aud.json.verification.valid, true);
    assert.ok(aud.json.verification.count >= 15);

    const cloned = structuredClone(app.getState().auditLog);
    cloned[2].action = 'TAMPERED_ACTION';
    const tampered = verifyAuditChain(cloned);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'ENTRY_HASH_MISMATCH');
  });

  await t.test('60. AtomicStore Cold-Restart Persistence Preserves Importers, Certified Declarations, JWKS & Audit Chain', async () => {
    app.saveState();
    const restarted = createApp({ dataPath, allowLoopbackWebhooks: true });
    await new Promise((resolve) => restarted.server.listen(0, '127.0.0.1', resolve));
    const rUrl = `http://127.0.0.1:${restarted.server.address().port}`;
    try {
      const decls = await httpReq(rUrl, 'GET', '/api/declarations', { headers: ADMIN });
      assert.equal(decls.status, 200);
      assert.ok(decls.json.declarations.some((d) => d.id === ctx.deQ1DeclId && d.status === 'CERTIFIED_SURRENDERED'));

      const jwks = await httpReq(rUrl, 'GET', '/.well-known/jwks.json');
      assert.equal(jwks.json.keys.length, 2);
      assert.equal(verifyDeclarationCertificate(ctx.cbdc1Token, jwks.json).valid, true);

      const aud = await httpReq(rUrl, 'GET', '/api/audit', { headers: ADMIN });
      assert.equal(aud.json.verification.valid, true);
    } finally {
      await restarted.close();
    }
  });
});
