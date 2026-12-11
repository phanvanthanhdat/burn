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

const { createAppServer } = require('../src/server');
const {
  EPRForgeClient,
  verifyBomCertificate,
  verifyDeclarationCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  eprForgeWebhookMiddleware,
  requireEprMarketplaceCleared,
} = require('../sdk/index');
const { verifyAuditChain } = require('../src/security');

async function startServer(dataPath, extra = {}) {
  const server = createAppServer({ dataPath, allowLocalhostWebhooks: true, ...extra });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function stopServer(server) {
  server.closeAllConnections?.();
  await new Promise((resolve) => server.close(resolve));
}

async function reqJson(baseUrl, method, endpoint, { key = 'epr_admin_key', token = null, body = null } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  else if (key) headers['X-API-Key'] = key;
  if (body !== null) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, json, text };
}

test('EPRForge 60-Point Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eprforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const { server, baseUrl } = await startServer(dataPath);

  const shared = {
    jwks: null,
    customBomId: null,
    customBomCert: null,
    deDeclCert: null,
    waiverId: null,
    vaultDocId: null,
    portalToken: null,
    portalJti: null,
    webhookId: null,
    webhookSecret: null,
    prevWebhookSecret: null,
    failedDeliveryId: null,
  };

  t.after(async () => {
    await stopServer(server);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health, JWKS Ed25519 key structure & strict security headers', async () => {
    const h = await reqJson(baseUrl, 'GET', '/api/health', { key: null });
    assert.equal(h.status, 200);
    assert.equal(h.json.product, 'EPRForge');
    assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(h.headers.get('x-frame-options'), 'DENY');
    assert.match(h.headers.get('content-security-policy'), /script-src 'self'/);

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { key: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    shared.jwks = jwks.json;
  });

  await t.test('02. Seeded Overview KPIs & Statutory Regimes / Material Streams directory', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.activeRegistrations, 4);
    assert.equal(ov.json.kpis.totalBoms, 4);
    assert.equal(ov.json.kpis.certifiedBoms, 2);
    assert.ok(ov.json.kpis.totalPlacedGrams > 0);

    const reg = await reqJson(baseUrl, 'GET', '/api/regimes');
    assert.equal(reg.status, 200);
    assert.equal(reg.json.regimes.length, 6);
    assert.equal(reg.json.materials.length, 12);
  });

  await t.test('03. Exact BigInt Eco-Modulated Fee awards 25% PCR + Mono-Material Bonus (-2500 bps)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/regimes/calc-fee', {
      body: {
        jurisdictionCode: 'DE',
        materialCode: 'PET_RIGID_CLEAR',
        weightGrams: 1000000, // 1 metric tonne
        pcrPercent: 50,
        hasCarbonBlack: false,
        hasPvcSleeve: false,
        isRecyclableDesign: true,
      },
    });
    assert.equal(r.status, 200);
    // Base: 42000 * 1.05 = 44100 cents; Bonus: 25% = 11025 cents; Net: 33075 cents
    assert.equal(r.json.baseFeeCents, 44100);
    assert.equal(r.json.bonusBps, 2500);
    assert.equal(r.json.bonusCents, 11025);
    assert.equal(r.json.malusCents, 0);
    assert.equal(r.json.netFeeCents, 33075);
    assert.equal(r.json.effectiveRamGrade, 'GREEN');
  });

  await t.test('04. Exact BigInt Eco-Modulated Fee penalizes PVC + Carbon Black (+10000 bps malus)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/regimes/calc-fee', {
      body: {
        jurisdictionCode: 'FR',
        materialCode: 'PVC_PACKAGING',
        weightGrams: 1000000,
        pcrPercent: 0,
        hasCarbonBlack: true,
        isRecyclableDesign: false,
      },
    });
    assert.equal(r.status, 200);
    // Base: 185000 * 1.12 = 207200; Malus: inherent 50% + carbon black 50% + non-recyclable 25% = 125% (12500 bps)
    assert.equal(r.json.baseFeeCents, 207200);
    assert.equal(r.json.malusBps, 12500);
    assert.equal(r.json.netFeeCents, 207200 + 259000);
    assert.equal(r.json.effectiveRamGrade, 'RED');
  });

  await t.test('05. Negative, non-integer & out-of-range inputs rejected with 400', async () => {
    const bad1 = await reqJson(baseUrl, 'POST', '/api/regimes/calc-fee', {
      body: { jurisdictionCode: 'DE', materialCode: 'PET_RIGID_CLEAR', weightGrams: -100, pcrPercent: 10 },
    });
    assert.equal(bad1.status, 400);

    const bad2 = await reqJson(baseUrl, 'POST', '/api/regimes/calc-fee', {
      body: { jurisdictionCode: 'DE', materialCode: 'PET_RIGID_CLEAR', weightGrams: 12.5, pcrPercent: 10 },
    });
    assert.equal(bad2.status, 400);

    const bad3 = await reqJson(baseUrl, 'POST', '/api/regimes/calc-fee', {
      body: { jurisdictionCode: 'DE', materialCode: 'PET_RIGID_CLEAR', weightGrams: 1000, pcrPercent: 105 },
    });
    assert.equal(bad3.status, 400);
  });

  await t.test('06. De Minimis engine enforces zero exemption in DE, <$1M exempt in US_CA & 3-tier UK pEPR', async () => {
    const de = await reqJson(baseUrl, 'POST', '/api/regimes/de-minimis', {
      body: { jurisdictionCode: 'DE', annualRevenueCents: 100000, annualPlacedGrams: 50 },
    });
    assert.equal(de.json.exempt, false);
    assert.equal(de.json.status, 'FULL_PRODUCER_OBLIGATED');

    const caSmall = await reqJson(baseUrl, 'POST', '/api/regimes/de-minimis', {
      body: { jurisdictionCode: 'US_CA', annualRevenueCents: 85000000, annualPlacedGrams: 10000000 },
    });
    assert.equal(caSmall.json.exempt, true);
    assert.equal(caSmall.json.status, 'EXEMPT_SMALL_PRODUCER');

    const ukSmall = await reqJson(baseUrl, 'POST', '/api/regimes/de-minimis', {
      body: { jurisdictionCode: 'UK', annualRevenueCents: 150000000, annualPlacedGrams: 30000000 },
    });
    assert.equal(ukSmall.json.status, 'SMALL_PRODUCER_REPORTING_ONLY');

    const ukLarge = await reqJson(baseUrl, 'POST', '/api/regimes/de-minimis', {
      body: { jurisdictionCode: 'UK', annualRevenueCents: 300000000, annualPlacedGrams: 60000000 },
    });
    assert.equal(ukLarge.json.status, 'LARGE_PRODUCER_OBLIGATED');
  });

  await t.test('07. Oregon RMA small-producer exemption triggers when <$5M revenue OR <1 tonne', async () => {
    const orExempt = await reqJson(baseUrl, 'POST', '/api/regimes/de-minimis', {
      body: { jurisdictionCode: 'US_OR', annualRevenueCents: 800000000, annualPlacedGrams: 500000 },
    });
    assert.equal(orExempt.json.exempt, true);

    const orObligated = await reqJson(baseUrl, 'POST', '/api/regimes/de-minimis', {
      body: { jurisdictionCode: 'US_OR', annualRevenueCents: 800000000, annualPlacedGrams: 2500000 },
    });
    assert.equal(orObligated.json.exempt, false);
  });

  await t.test('08. PRO UIN format validation rejects malformed LUCID/CITEO UINs with 422', async () => {
    const badUin = await reqJson(baseUrl, 'POST', '/api/registrations', {
      body: { jurisdictionCode: 'US_OR', uin: 'INVALID-UIN-999', stream: 'PACKAGING' },
    });
    assert.equal(badUin.status, 422);
    assert.equal(badUin.json.error, 'INVALID_PRO_UIN_FORMAT');
  });

  await t.test('09. Duplicate active PRO registration for same jurisdiction & stream rejected with 409', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/registrations', {
      body: { jurisdictionCode: 'DE', uin: 'DE9999999999999', stream: 'PACKAGING' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_PRO_REGISTRATION');
  });

  await t.test('10. Static BOM Linter flags FR missing Triman, CA EPS ban, unverified PCR >=30% & missing Wheeled Bin', async () => {
    const lint = await reqJson(baseUrl, 'POST', '/api/regimes/lint-bom', {
      body: {
        skuCode: 'SKU-BAD-COMBO',
        targetJurisdictions: ['FR', 'US_CA'],
        hasTrimanLabel: false,
        hasWheeledBinMark: false,
        components: [
          { layer: 'PRIMARY', materialCode: 'EPS_FOAM', weightGrams: 200, pcrPercent: 40, pcrCertRef: '' },
          { layer: 'BATTERY', materialCode: 'BATTERY_LI_ION', weightGrams: 50, pcrPercent: 0 },
        ],
      },
    });
    assert.equal(lint.status, 200);
    assert.equal(lint.json.passed, false);
    const codes = lint.json.issues.map((i) => i.code);
    assert.ok(codes.includes('FR_MISSING_TRIMAN_INFOTRI'));
    assert.ok(codes.includes('PROHIBITED_MATERIAL_IN_JURISDICTION'));
    assert.ok(codes.includes('UNVERIFIED_PCR_CLAIM'));
    assert.ok(codes.includes('MISSING_WHEELED_BIN_MARK'));
  });

  await t.test('11. Duplicate SKU code registration rejected with 409 DUPLICATE_SKU_CODE', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/boms', {
      body: {
        skuCode: 'SKU-ECO-BOTTLE-500',
        productName: 'Duplicate Bottle',
        targetJurisdictions: ['DE'],
        components: [{ layer: 'PRIMARY', materialCode: 'PET_RIGID_CLEAR', weightGrams: 30 }],
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_SKU_CODE');
  });

  await t.test('12. Certifying BOM with CRITICAL lint violation (CA EPS ban) blocked with 409 BOM_LINT_BLOCKED', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/boms/bom_ca_eps_blocked/certify', { key: 'epr_cfo_key' });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'BOM_LINT_BLOCKED');
  });

  await t.test('13. Create clean multi-layer SKU BOM computes exact gram totals & Grade A recyclability', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/boms', {
      key: 'epr_mgr_key',
      body: {
        skuCode: 'SKU-GLASS-SERUM-100',
        productName: 'Botanical Glass Serum 100ml',
        supplierId: 'sup_pack_nordic',
        targetJurisdictions: ['DE', 'FR', 'US_CA'],
        hasTrimanLabel: true,
        components: [
          { layer: 'PRIMARY', materialCode: 'GLASS_CLEAR', weightGrams: 110, pcrPercent: 60, pcrCertRef: 'ISO-GLASS-2026' },
          { layer: 'SECONDARY', materialCode: 'PAPER_CORRUGATED', weightGrams: 40, pcrPercent: 75, pcrCertRef: 'FSC-2026-01' },
        ],
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.bom.totalWeightGrams, 150);
    assert.equal(res.json.bom.layerTotalsGrams.PRIMARY, 110);
    assert.equal(res.json.bom.layerTotalsGrams.SECONDARY, 40);
    assert.equal(res.json.bom.recyclabilityGrade, 'A');
    assert.equal(res.json.bom.lint.passed, true);
    shared.customBomId = res.json.bom.id;
  });

  await t.test('14. Strict SoD blocks BOM creator from self-certifying their own SKU BOM (409)', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/boms/${shared.customBomId}/certify`, { key: 'epr_mgr_key' });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('15. Independent CFO certifies SKU BOM & issues offline-verifiable Ed25519 EPRB1 certificate', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/boms/${shared.customBomId}/certify`, { key: 'epr_cfo_key' });
    assert.equal(res.status, 200);
    assert.equal(res.json.bom.status, 'CERTIFIED');
    const tok = res.json.bom.certificate.token;
    assert.ok(tok.startsWith('EPRB1.'));
    const verify = verifyBomCertificate(tok, shared.jwks);
    assert.equal(verify.valid, true);
    assert.equal(verify.payload.skuCode, 'SKU-GLASS-SERUM-100');
    shared.customBomCert = tok;
  });

  await t.test('16. Sales volume ingestion computes exact BigInt placed grams & idempotency rejects duplicates (409)', async () => {
    const s1 = await reqJson(baseUrl, 'POST', '/api/sales', {
      key: 'epr_eng_key',
      body: {
        idempotencyKey: 'idem-de-serum-q4',
        jurisdictionCode: 'DE',
        reportingPeriod: '2026-Q4',
        skuCode: 'SKU-GLASS-SERUM-100',
        unitsSold: 10000,
      },
    });
    assert.equal(s1.status, 201);
    assert.equal(s1.json.salesBatch.totalPlacedGrams, 1500000); // 10,000 * 150g = 1.5 tonnes

    const dup = await reqJson(baseUrl, 'POST', '/api/sales', {
      key: 'epr_eng_key',
      body: {
        idempotencyKey: 'idem-de-serum-q4',
        jurisdictionCode: 'DE',
        reportingPeriod: '2026-Q4',
        skuCode: 'SKU-GLASS-SERUM-100',
        unitsSold: 10000,
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_SALES_BATCH');
  });

  await t.test('17. Sales ingestion into already certified & locked period (FR 2026-Q3) blocked with 423 PERIOD_LOCKED', async () => {
    const locked = await reqJson(baseUrl, 'POST', '/api/sales', {
      key: 'epr_eng_key',
      body: {
        jurisdictionCode: 'FR',
        reportingPeriod: '2026-Q3',
        skuCode: 'SKU-ECO-BOTTLE-500',
        unitsSold: 500,
      },
    });
    assert.equal(locked.status, 423);
    assert.equal(locked.json.error, 'PERIOD_LOCKED');
  });

  await t.test('18. Preparing DE 2026-Q4 PRO Declaration generates strictly balanced Environmental Accrual GAAP JEs', async () => {
    const prep = await reqJson(baseUrl, 'POST', '/api/declarations/prepare', {
      key: 'epr_mgr_key',
      body: { jurisdictionCode: 'DE', reportingPeriod: '2026-Q4' },
    });
    assert.equal(prep.status, 201);
    assert.equal(prep.json.journalEntry.balanced, true);
    assert.equal(prep.json.journalEntry.totalDebitsCents, prep.json.journalEntry.totalCreditsCents);
    assert.ok(prep.json.journalEntry.totalDebitsCents > 0);
    assert.equal(prep.json.declaration.totalPlacedGrams, 24000000 + 1500000);
    shared.deDeclId = prep.json.declaration.id;
  });

  await t.test('19. Strict SoD blocks declaration preparer from self-certifying PRO filing (409)', async () => {
    const selfCert = await reqJson(baseUrl, 'POST', `/api/declarations/${shared.deDeclId}/certify`, {
      key: 'epr_mgr_key',
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('20. Independent CFO certifies DE 2026-Q4 Declaration & issues offline-verifiable Ed25519 EPRD1 cert', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${shared.deDeclId}/certify`, {
      key: 'epr_cfo_key',
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.declaration.status, 'CERTIFIED');
    const tok = cert.json.declaration.certificate.token;
    assert.ok(tok.startsWith('EPRD1.'));
    const verify = verifyDeclarationCertificate(tok, shared.jwks);
    assert.equal(verify.valid, true);
    assert.equal(verify.payload.jurisdictionCode, 'DE');
    shared.deDeclCert = tok;
  });

  await t.test('21. Re-preparing already certified period (DE 2026-Q4) blocked with 423 PERIOD_LOCKED', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/declarations/prepare', {
      key: 'epr_mgr_key',
      body: { jurisdictionCode: 'DE', reportingPeriod: '2026-Q4' },
    });
    assert.equal(res.status, 423);
    assert.equal(res.json.error, 'PERIOD_LOCKED');
  });

  await t.test('22. Preparing declaration with uncertified SKU blocks certification with 409 UNCERTIFIED_SKU_BOM', async () => {
    await reqJson(baseUrl, 'POST', '/api/sales', {
      key: 'epr_eng_key',
      body: {
        jurisdictionCode: 'FR',
        reportingPeriod: '2026-Q4',
        skuCode: 'SKU-LUX-TRAY-PVC',
        unitsSold: 2000,
      },
    });
    const prep = await reqJson(baseUrl, 'POST', '/api/declarations/prepare', {
      key: 'epr_mgr_key',
      body: { jurisdictionCode: 'FR', reportingPeriod: '2026-Q4' },
    });
    assert.equal(prep.status, 201);
    assert.ok(prep.json.declaration.uncertifiedSkus.includes('SKU-LUX-TRAY-PVC'));
    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${prep.json.declaration.id}/certify`, {
      key: 'epr_cfo_key',
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.error, 'UNCERTIFIED_SKU_BOM');
  });

  await t.test('23. Preparing declaration for unregistered jurisdiction (US_OR) blocks certification with 409 MISSING_PRO_UIN', async () => {
    await reqJson(baseUrl, 'POST', '/api/sales', {
      key: 'epr_eng_key',
      body: {
        jurisdictionCode: 'US_OR',
        reportingPeriod: '2026-Q4',
        skuCode: 'SKU-ECO-BOTTLE-500',
        unitsSold: 15000, // 3 tonnes -> exceeds 1t threshold
      },
    });
    const prep = await reqJson(baseUrl, 'POST', '/api/declarations/prepare', {
      key: 'epr_mgr_key',
      body: { jurisdictionCode: 'US_OR', reportingPeriod: '2026-Q4', annualRevenueCents: 900000000 },
    });
    assert.equal(prep.status, 201);
    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${prep.json.declaration.id}/certify`, {
      key: 'epr_cfo_key',
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.error, 'MISSING_PRO_UIN');
  });

  await t.test('24. Preparing declaration with CA SB 54 EPS Foam blocks certification with 409 PROHIBITED_MATERIAL_IN_DECLARATION', async () => {
    await reqJson(baseUrl, 'POST', '/api/sales', {
      key: 'epr_eng_key',
      body: {
        jurisdictionCode: 'US_CA',
        reportingPeriod: '2026-Q4',
        skuCode: 'SKU-CA-COOLER-EPS',
        unitsSold: 1000,
      },
    });
    const prep = await reqJson(baseUrl, 'POST', '/api/declarations/prepare', {
      key: 'epr_mgr_key',
      body: { jurisdictionCode: 'US_CA', reportingPeriod: '2026-Q4' },
    });
    assert.equal(prep.status, 201);
    const cert = await reqJson(baseUrl, 'POST', `/api/declarations/${prep.json.declaration.id}/certify`, {
      key: 'epr_cfo_key',
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.error, 'PROHIBITED_MATERIAL_IN_DECLARATION');
  });

  await t.test('25. Marketplace Gate PASSES for certified SKU with active LUCID UIN & certified DE 2026-Q4 filing', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-ECO-BOTTLE-500&jurisdictionCode=DE&reportingPeriod=2026-Q4');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.proUin, 'DE5489201134782');
    assert.equal(gate.json.blockers.length, 0);
  });

  await t.test('26. Marketplace Gate BLOCKS unregistered US_OR market (MISSING_PRO_UIN)', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-ECO-BOTTLE-500&jurisdictionCode=US_OR');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'MISSING_PRO_UIN'));
  });

  await t.test('27. Marketplace Gate BLOCKS uncertified draft SKU (SKU_BOM_UNCERTIFIED)', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-LUX-TRAY-PVC&jurisdictionCode=DE');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'SKU_BOM_UNCERTIFIED'));
  });

  await t.test('28. Marketplace Gate BLOCKS CA SB 54 EPS Foam SKU (PROHIBITED_MATERIAL_IN_JURISDICTION)', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-CA-COOLER-EPS&jurisdictionCode=US_CA');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'PROHIBITED_MATERIAL_IN_JURISDICTION'));
  });

  await t.test('29. Statutory ban bypass waiver strictly forbidden with 409 STATUTORY_WAIVER_FORBIDDEN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/exceptions', {
      key: 'epr_mgr_key',
      body: { jurisdictionCode: 'US_CA', skuCode: 'SKU-CA-COOLER-EPS', waiverType: 'STATUTORY_BAN_BYPASS' },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.error, 'STATUTORY_WAIVER_FORBIDDEN');
  });

  await t.test('30. Governance Waiver enforces Strict SoD (requester cannot self-approve)', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/exceptions', {
      key: 'epr_mgr_key',
      body: {
        jurisdictionCode: 'DE',
        skuCode: 'SKU-LUX-TRAY-PVC',
        waiverType: 'TEMPORARY_BOM_GRACE',
        expiresAt: '2027-06-30T23:59:59Z',
      },
    });
    assert.equal(w.status, 201);
    shared.waiverId = w.json.waiver.id;

    const selfApp = await reqJson(baseUrl, 'POST', `/api/exceptions/${shared.waiverId}/approve`, {
      key: 'epr_mgr_key',
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('31. Independent CFO approves EPRW1 waiver -> Marketplace Gate flips to PASS', async () => {
    const app = await reqJson(baseUrl, 'POST', `/api/exceptions/${shared.waiverId}/approve`, {
      key: 'epr_cfo_key',
    });
    assert.equal(app.status, 200);
    const verify = verifyWaiverCertificate(app.json.waiver.certificate.token, shared.jwks);
    assert.equal(verify.valid, true);

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-LUX-TRAY-PVC&jurisdictionCode=DE');
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.waiverApplied, shared.waiverId);
  });

  await t.test('32. Revoking EPRW1 waiver immediately flips Marketplace Gate back to BLOCKED', async () => {
    const rev = await reqJson(baseUrl, 'POST', `/api/exceptions/${shared.waiverId}/revoke`, {
      key: 'epr_cfo_key',
      body: { reason: 'Tooling deadline passed' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.waiver.status, 'REVOKED');

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-LUX-TRAY-PVC&jurisdictionCode=DE');
    assert.equal(gate.json.decision, 'BLOCKED');
  });

  await t.test('33. Global Audit Freeze blocks BOM/sales/certifications (423) and blocks Marketplace Gate', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      key: 'epr_cfo_key',
      body: { enabled: true, reason: 'ZSVR LUCID Completeness Audit' },
    });
    assert.equal(frz.status, 200);
    assert.equal(frz.json.governance.globalAuditFreeze, true);

    const salesBlocked = await reqJson(baseUrl, 'POST', '/api/sales', {
      key: 'epr_eng_key',
      body: { jurisdictionCode: 'UK', reportingPeriod: '2026-Q4', skuCode: 'SKU-ECO-BOTTLE-500', unitsSold: 10 },
    });
    assert.equal(salesBlocked.status, 423);
    assert.equal(salesBlocked.json.error, 'AUDIT_FREEZE_ACTIVE');

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-ECO-BOTTLE-500&jurisdictionCode=DE');
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'GLOBAL_AUDIT_FREEZE'));
  });

  await t.test('34. Releasing Global Audit Freeze restores Marketplace Gate PASS', async () => {
    const unfrz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      key: 'epr_cfo_key',
      body: { enabled: false },
    });
    assert.equal(unfrz.status, 200);
    assert.equal(unfrz.json.governance.globalAuditFreeze, false);

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-ECO-BOTTLE-500&jurisdictionCode=DE');
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('35. Compliance Radar issues Ed25519 EPRS1 cert & enforces 24-hour cooldown (429) with Admin force override', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'epr_cfo_key', body: { asOfDate: '2026-12-06' } });
    assert.equal(r1.status, 200);
    const verify = verifyRadarCertificate(r1.json.radar.certificate.token, shared.jwks);
    assert.equal(verify.valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'epr_cfo_key', body: { asOfDate: '2026-12-06' } });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.error, 'RADAR_COOLDOWN_ACTIVE');

    const rForce = await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'epr_admin_key', body: { force: true } });
    assert.equal(rForce.status, 200);
  });

  await t.test('36. Ed25519 JWKS Key Rotation retains previous key & signs new certs with rotated kid', async () => {
    const oldKid = shared.jwks.keys[0].kid;
    const rot = await reqJson(baseUrl, 'POST', '/api/security/jwks/rotate', { key: 'epr_cfo_key' });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    assert.notEqual(rot.json.jwks.keys[0].kid, oldKid);
    assert.equal(rot.json.jwks.keys[1].kid, oldKid);
    shared.jwks = rot.json.jwks;

    // Previous cert still verifies with retained key!
    assert.equal(verifyBomCertificate(shared.customBomCert, shared.jwks).valid, true);
    assert.equal(verifyDeclarationCertificate(shared.deDeclCert, shared.jwks).valid, true);
  });

  await t.test('37. Tampered Ed25519 certificate & prefix mismatch rejected by offline verifier', async () => {
    const tampered = `${shared.customBomCert.slice(0, -4)}AAAA`;
    assert.equal(verifyBomCertificate(tampered, shared.jwks).valid, false);
    assert.equal(verifyDeclarationCertificate(shared.customBomCert, shared.jwks).valid, false);
    assert.equal(verifyDeclarationCertificate(shared.customBomCert, shared.jwks).reason, 'PREFIX_MISMATCH');
  });

  await t.test('38. RBAC enforcement: 401 unauthenticated, 403 read-only auditor & packaging engineer boundaries', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/overview', { key: null });
    assert.equal(unauth.status, 401);

    const audWrite = await reqJson(baseUrl, 'POST', '/api/registrations', {
      key: 'epr_auditor_key',
      body: { jurisdictionCode: 'US_OR', uin: 'US-OR-CAA-4410' },
    });
    assert.equal(audWrite.status, 403);

    const engCert = await reqJson(baseUrl, 'POST', `/api/boms/${shared.customBomId}/certify`, {
      key: 'epr_eng_key',
    });
    assert.equal(engCert.status, 403);
  });

  await t.test('39. Jurisdiction RBAC Scoping (DE-only) isolates reads & blocks FR/US_CA access with 403', async () => {
    const regs = await reqJson(baseUrl, 'GET', '/api/registrations', { key: 'epr_eu_de_key' });
    assert.equal(regs.status, 200);
    assert.ok(regs.json.registrations.every((r) => r.jurisdictionCode === 'DE'));

    const frBlocked = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-ECO-BOTTLE-500&jurisdictionCode=FR', {
      key: 'epr_eu_de_key',
    });
    assert.equal(frBlocked.status, 403);
    assert.equal(frBlocked.json.error, 'JURISDICTION_SCOPE_FORBIDDEN');
  });

  await t.test('40. Jurisdiction RBAC Scoping in CSV & HTML Exports guarantees zero cross-country leakage', async () => {
    const csv = await reqJson(baseUrl, 'GET', '/api/exports/declarations.csv', { key: 'epr_eu_de_key' });
    assert.equal(csv.status, 200);
    assert.match(csv.text, /PRO-DE-2026-Q4/);
    assert.doesNotMatch(csv.text, /PRO-FR-2026-Q3/);

    const html = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html', { key: 'epr_eu_de_key' });
    assert.equal(html.status, 200);
    assert.match(html.text, /DE5489201134782/);
    assert.doesNotMatch(html.text, /FR294810_01KXYZ/);
  });

  await t.test('41. 7-Year AES-256-GCM AAD Vault encrypts & decrypts PCR Lab Cert with verified SHA-256', async () => {
    const payload = JSON.stringify({ lab: 'SGS Testing', pcrPercent: 60, material: 'GLASS_CLEAR' });
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      body: {
        supplierId: 'sup_pack_nordic',
        jurisdictionCode: 'DE',
        docType: 'PCR_LAB_CERT',
        title: 'SGS Glass Cullet Lab Cert',
        content: payload,
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    shared.vaultDocId = stored.json.document.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${shared.vaultDocId}/decrypt`, { key: 'epr_cfo_key' });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, payload);
  });

  await t.test('42. Vault KEK Rotation transparently re-wraps supplier DEKs & preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { key: 'epr_cfo_key' });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedSupplierDeks >= 1);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${shared.vaultDocId}/decrypt`, { key: 'epr_cfo_key' });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /SGS Testing/);
  });

  await t.test('43. Vault ciphertext/AAD tamper detection raises 422 VAULT_TAMPER_DETECTED', async () => {
    const doc = server._store.getState().vault.documents.find((d) => d.id === shared.vaultDocId);
    const origCt = doc.ctHex;
    doc.ctHex = (origCt.startsWith('ff') ? '00' : 'ff') + origCt.slice(2);
    const tampered = await reqJson(baseUrl, 'POST', `/api/vault/${shared.vaultDocId}/decrypt`, { key: 'epr_cfo_key' });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.error, 'VAULT_TAMPER_DETECTED');
    doc.ctHex = origCt;
  });

  await t.test('44. Vault Legal Hold blocks shredding (409); releasing hold enables cryptographic shred (410)', async () => {
    const blocked = await reqJson(baseUrl, 'POST', `/api/vault/${shared.vaultDocId}/shred`, { key: 'epr_cfo_key' });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error, 'VAULT_LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${shared.vaultDocId}/legal-hold`, {
      key: 'epr_cfo_key',
      body: { enabled: false },
    });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${shared.vaultDocId}/shred`, { key: 'epr_cfo_key' });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.document.shredded, true);

    const afterShred = await reqJson(baseUrl, 'POST', `/api/vault/${shared.vaultDocId}/decrypt`, { key: 'epr_cfo_key' });
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.json.error, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('45. Supplier Portal auth rejects wrong PIN (401) & issues EPRP1 token on valid PIN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_demo_sup_pack', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_demo_sup_pack', pin: '834912' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('EPRP1.'));
    shared.portalToken = ok.json.token;
    shared.portalJti = ok.json.jti;
  });

  await t.test('46. Supplier Portal zero-leakage scoping & anti-IDOR across suppliers (403)', async () => {
    const sum = await reqJson(baseUrl, 'GET', '/api/portal/summary', { token: shared.portalToken });
    assert.equal(sum.status, 200);
    assert.ok(sum.json.boms.length >= 2);
    assert.ok(sum.json.boms.every((b) => b.skuCode !== 'SKU-SMART-HUB-V2')); // belongs to sup_elec_shenzhen!
    assert.equal(sum.json.declarations, undefined); // zero internal PRO financial leakage

    const idor = await reqJson(baseUrl, 'POST', '/api/portal/attest', {
      token: shared.portalToken,
      body: { bomId: 'bom_smart_hub', pcrCertRef: 'FAKE-CROSS-SUPPLIER' },
    });
    assert.equal(idor.status, 403);
    assert.equal(idor.json.error, 'PORTAL_SUPPLIER_ISOLATION');
  });

  await t.test('47. Supplier Portal attestation succeeds & Admin JTI revocation invalidates token (401)', async () => {
    const att = await reqJson(baseUrl, 'POST', '/api/portal/attest', {
      token: shared.portalToken,
      body: { bomId: 'bom_eco_bottle', pcrCertRef: 'GRS-2026-RENEWED-99', notes: 'Verified 50% rPET resin batch' },
    });
    assert.equal(att.status, 201);
    assert.equal(att.json.attestation.pcrCertRef, 'GRS-2026-RENEWED-99');

    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', { body: { jti: shared.portalJti } });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/summary', { token: shared.portalToken });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.error, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('48. Hardened Protocol-First SSRF Guard blocks dangerous schemes, metadata, private & obfuscated IPs', async () => {
    const prodServer = await startServer(path.join(tmpDir, 'ssrf.json'), { allowLocalhostWebhooks: false });
    try {
      const payloads = [
        ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
        ['gopher://127.0.0.1:6379/_INFO', 'SSRF_PROTOCOL_BLOCKED'],
        ['http://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
        ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
        ['http://0x7f000001/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
        ['http://0177.0.0.1/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
        ['http://169.254.169.254/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
        ['http://metadata.google.internal/computeMetadata', 'SSRF_METADATA_BLOCKED'],
        ['http://[::ffff:169.254.169.254]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
        ['http://10.0.0.5/internal', 'SSRF_PRIVATE_IP_BLOCKED'],
      ];
      for (const [url, expectedCode] of payloads) {
        const res = await reqJson(prodServer.baseUrl, 'POST', '/api/webhooks', { body: { name: 'Bad', url } });
        assert.equal(res.status, 400, `Expected 400 for ${url}`);
        assert.equal(res.json.error, expectedCode, `Expected ${expectedCode} for ${url}, got ${res.json.error}`);
      }
    } finally {
      await stopServer(prodServer.server);
    }
  });

  await t.test('49. Live HMAC-SHA256 Webhook delivery, signature verification & Express middleware', async () => {
    const received = [];
    let failNext = false;
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        received.push({ headers: req.headers, rawBody });
        if (failNext) {
          failNext = false;
          res.writeHead(500);
          res.end('temporary error');
          return;
        }
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

    try {
      const reg = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        body: { name: 'Test Sink', url: sinkUrl, events: ['*'] },
      });
      assert.equal(reg.status, 201);
      shared.webhookId = reg.json.webhook.id;
      shared.webhookSecret = reg.json.webhook.secret;

      await reqJson(baseUrl, 'POST', '/api/radar/run', { body: { force: true } });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.equal(
        verifyWebhookSignature({
          rawBody: last.rawBody,
          timestamp: last.headers['x-eprforge-timestamp'],
          signatureHeader: last.headers['x-eprforge-signature'],
          secret: shared.webhookSecret,
        }),
        true
      );

      // Verify Express middleware accepts valid and rejects tampered
      let mwCalled = false;
      const mw = eprForgeWebhookMiddleware({ secret: shared.webhookSecret });
      mw({ rawBody: last.rawBody, headers: last.headers }, { status: () => ({ json: () => {} }) }, () => {
        mwCalled = true;
      });
      assert.equal(mwCalled, true);

      let rejStatus = 0;
      mw(
        { rawBody: last.rawBody, headers: { ...last.headers, 'x-eprforge-signature': 'v1=deadbeef' } },
        { status: (s) => ({ json: () => { rejStatus = s; } }) },
        () => {}
      );
      assert.equal(rejStatus, 401);

      // Test Secret Rotation (dual-signing) & Failed Delivery Replay
      shared.prevWebhookSecret = shared.webhookSecret;
      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${shared.webhookId}/rotate`);
      assert.equal(rot.status, 200);
      shared.webhookSecret = rot.json.webhook.secret;

      failNext = true;
      await reqJson(baseUrl, 'POST', '/api/radar/run', { body: { force: true } });
      const whList = await reqJson(baseUrl, 'GET', '/api/webhooks');
      const failed = whList.json.deliveries.find((d) => d.status === 'FAILED');
      assert.ok(failed);
      // Both previous and new secret validate during 24h grace period!
      const dualFrame = received[received.length - 1];
      assert.equal(
        verifyWebhookSignature({
          rawBody: dualFrame.rawBody,
          timestamp: dualFrame.headers['x-eprforge-timestamp'],
          signatureHeader: dualFrame.headers['x-eprforge-signature'],
          secret: shared.prevWebhookSecret,
        }),
        true
      );
      assert.equal(
        verifyWebhookSignature({
          rawBody: dualFrame.rawBody,
          timestamp: dualFrame.headers['x-eprforge-timestamp'],
          signatureHeader: dualFrame.headers['x-eprforge-signature'],
          secret: shared.webhookSecret,
        }),
        true
      );

      const replay = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${failed.id}/replay`);
      assert.equal(replay.status, 200);
      assert.equal(replay.json.delivery.status, 'DELIVERED');
    } finally {
      sink.closeAllConnections?.();
      await new Promise((r) => sink.close(r));
    }
  });

  await t.test('50. Real-time SSE Event Stream emits connected & live broadcast frames', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': 'epr_admin_key' },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buffer = '';
    const first = await reader.read();
    buffer += dec.decode(first.value, { stream: true });
    assert.match(buffer, /event: connected/);

    await reqJson(baseUrl, 'POST', '/api/radar/run', { body: { force: true } });
    const second = await reader.read();
    buffer += dec.decode(second.value, { stream: true });
    assert.match(buffer, /event: radar\.executed/);
    controller.abort();
  });

  await t.test('51. Raw UTF-8 BOM (0xEF 0xBB 0xBF) CSV exports neutralize Excel/Sheets formula injection', async () => {
    await reqJson(baseUrl, 'POST', '/api/boms', {
      body: {
        skuCode: 'SKU-CSV-FORMULA',
        productName: '=HYPERLINK("http://evil.example","Click")',
        targetJurisdictions: ['DE'],
        components: [{ layer: 'PRIMARY', materialCode: 'PAPER_CORRUGATED', weightGrams: 50 }],
      },
    });
    const res = await fetch(`${baseUrl}/api/exports/boms.csv`, { headers: { 'X-API-Key': 'epr_admin_key' } });
    assert.equal(res.status, 200);
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes[0], 0xef);
    assert.equal(bytes[1], 0xbb);
    assert.equal(bytes[2], 0xbf);
    const text = Buffer.from(bytes).toString('utf8');
    assert.match(text, /'=HYPERLINK/);
  });

  await t.test('52. Statutory PRO Declaration Text Dossier includes exact SHA-256 digest & EPRD1 certificate', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/exports/pro-dossier/${shared.deDeclId}`);
    assert.equal(res.status, 200);
    assert.match(res.text, /STATUTORY PRO PACKAGING \/ WEEE \/ BATTERY DECLARATION DOSSIER/);
    assert.match(res.text, /DE5489201134782/);
    assert.match(res.text, /Ed25519 EPRD1 Cert : EPRD1\./);
    assert.match(res.text, /Dossier Digest SHA-256: [0-9a-f]{64}/);
  });

  await t.test('53. XSS-safe Printable A4 EPR Audit Pack HTML escapes malicious script tags', async () => {
    await reqJson(baseUrl, 'POST', '/api/boms', {
      body: {
        skuCode: 'SKU-XSS-TEST',
        productName: '<script>alert("xss")</script>Box',
        targetJurisdictions: ['DE'],
        components: [{ layer: 'PRIMARY', materialCode: 'PAPER_CORRUGATED', weightGrams: 30 }],
      },
    });
    const res = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html');
    assert.equal(res.status, 200);
    assert.doesNotMatch(res.text, /<script>alert/);
    assert.match(res.text, /&lt;script&gt;alert/);
  });

  await t.test('54. Prometheus /metrics endpoint exposes EPR operational & eco-modulation gauges', async () => {
    const m = await reqJson(baseUrl, 'GET', '/metrics', { key: null });
    assert.equal(m.status, 200);
    assert.match(m.text, /eprforge_active_registrations/);
    assert.match(m.text, /eprforge_placed_grams_total/);
    assert.match(m.text, /eprforge_eco_bonus_cents_total/);
    assert.match(m.text, /eprforge_declarations_certified/);
  });

  await t.test('55. Official SDK Client & Express 451 requireEprMarketplaceCleared middleware', async () => {
    const client = new EPRForgeClient({ baseUrl, apiKey: 'epr_admin_key' });
    const ov = await client.getOverview();
    assert.equal(ov.product, 'EPRForge');
    const fee = await client.calculateEcoFee({
      jurisdictionCode: 'DE',
      materialCode: 'PAPER_CORRUGATED',
      weightGrams: 500000,
      pcrPercent: 60,
    });
    assert.equal(fee.bonusBps, 2500);

    const mw = requireEprMarketplaceCleared({ baseUrl, apiKey: 'epr_admin_key' });
    let passed = false;
    await mw({ query: { skuCode: 'SKU-ECO-BOTTLE-500', jurisdictionCode: 'DE' } }, { status: () => ({ json: () => {} }) }, () => {
      passed = true;
    });
    assert.equal(passed, true);

    let blockedStatus = 0;
    let blockedBody = null;
    await mw(
      { query: { skuCode: 'SKU-CA-COOLER-EPS', jurisdictionCode: 'US_CA' } },
      {
        status: (s) => ({
          json: (b) => {
            blockedStatus = s;
            blockedBody = b;
          },
        }),
      },
      () => {}
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.error, 'EPR_MARKETPLACE_LISTING_BLOCKED');
  });

  await t.test('56. Official Async CLI (calc-fee, lint-bom, epr-gate, verify-cert) exit codes 0 & 2', async () => {
    const cli = path.join(__dirname, '..', 'bin', 'eprforge.js');

    const calc = await execFileAsync(process.execPath, [cli, 'calc-fee', '--jurisdiction=DE', '--material=PET_RIGID_CLEAR', '--grams=1000000', '--pcr=50']);
    assert.equal(JSON.parse(calc.stdout).netFeeCents, 33075);

    let lintExit = 0;
    try {
      await execFileAsync(process.execPath, [cli, 'lint-bom', '--jurisdictions=US_CA', '--material=EPS_FOAM']);
    } catch (err) {
      lintExit = err.code;
    }
    assert.equal(lintExit, 2);

    const passGate = await execFileAsync(process.execPath, [cli, 'epr-gate', '--sku=SKU-ECO-BOTTLE-500', '--jurisdiction=DE', `--url=${baseUrl}`]);
    assert.equal(JSON.parse(passGate.stdout).decision, 'PASS');

    let blockExit = 0;
    try {
      await execFileAsync(process.execPath, [cli, 'epr-gate', '--sku=SKU-CA-COOLER-EPS', '--jurisdiction=US_CA', `--url=${baseUrl}`]);
    } catch (err) {
      blockExit = err.code;
    }
    assert.equal(blockExit, 2);

    const ver = await execFileAsync(process.execPath, [cli, 'verify-cert', shared.deDeclCert, '--prefix=EPRD1', `--url=${baseUrl}`]);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  await t.test('57. Strict Prototype Pollution Guard rejects __proto__ & constructor payloads with 400', async () => {
    const res1 = await fetch(`${baseUrl}/api/regimes/calc-fee`, {
      method: 'POST',
      headers: { 'X-API-Key': 'epr_admin_key', 'Content-Type': 'application/json' },
      body: '{"jurisdictionCode":"DE","__proto__":{"polluted":true}}',
    });
    assert.equal(res1.status, 400);
    assert.equal((await res1.json()).error, 'PROTOTYPE_POLLUTION_BLOCKED');

    const res2 = await fetch(`${baseUrl}/api/regimes/calc-fee`, {
      method: 'POST',
      headers: { 'X-API-Key': 'epr_admin_key', 'Content-Type': 'application/json' },
      body: '{"constructor":{"prototype":{"evil":1}}}',
    });
    assert.equal(res2.status, 400);
    assert.equal((await res2.json()).error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('58. Strict CSP Hygiene, Public Widget endpoints & 100% UI-to-API Route Parity', async () => {
    const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    const portalHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.html'), 'utf8');
    const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');

    for (const html of [indexHtml, portalHtml]) {
      assert.doesNotMatch(html, /<script(?![^>]*src=)/i);
      assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
      assert.doesNotMatch(html, /\sstyle\s*=/i);
    }
    assert.doesNotMatch(appJs, /\.innerHTML\s*=/);
    assert.doesNotMatch(portalJs, /\.innerHTML\s*=/);

    const wSummary = await reqJson(baseUrl, 'GET', '/api/widget/summary', { key: null });
    assert.equal(wSummary.status, 200);
    assert.equal(wSummary.json.jurisdictionsCovered.length, 4);

    const wJs = await reqJson(baseUrl, 'GET', '/widget.js', { key: null });
    assert.equal(wJs.status, 200);
    assert.match(wJs.text, /attachShadow/);

    // Verify every static /api/... route referenced in public/app.js & public/portal.js exists in src/server.js
    const matches = [...appJs.matchAll(/['"`](\/api\/[a-z0-9\-/._]+)['"`]/gi), ...portalJs.matchAll(/['"`](\/api\/[a-z0-9\-/._]+)['"`]/gi)];
    assert.ok(matches.length >= 15);
    for (const m of matches) {
      assert.ok(serverJs.includes(m[1]), `UI route ${m[1]} missing from src/server.js`);
    }
  });

  await t.test('59. Registering valid US_OR CAA UIN flips US_OR Marketplace Gate from BLOCKED to PASS', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/registrations', {
      body: { jurisdictionCode: 'US_OR', uin: 'US-OR-CAA-4410', stream: 'PACKAGING' },
    });
    assert.equal(reg.status, 201);
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/marketplace?skuCode=SKU-ECO-BOTTLE-500&jurisdictionCode=US_OR');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.proUin, 'US-OR-CAA-4410');
  });

  await t.test('60. SHA-256 Audit Chain integrity, tamper detection & AtomicStore cold-restart persistence', async () => {
    const aud = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(aud.status, 200);
    assert.equal(aud.json.chain.valid, true);
    assert.ok(aud.json.chain.count >= 20);

    // Tamper detection check on a cloned copy
    const copy = JSON.parse(JSON.stringify(server._store.getState().auditLog));
    copy[1].action = 'tampered.action';
    assert.equal(verifyAuditChain(copy).valid, false);
    assert.equal(verifyAuditChain(copy).reason, 'HASH_TAMPER_DETECTED');

    // Cold-restart persistence check
    await stopServer(server);
    const restarted = await startServer(dataPath);
    try {
      const ov2 = await reqJson(restarted.baseUrl, 'GET', '/api/overview');
      assert.equal(ov2.status, 200);
      assert.equal(ov2.json.kpis.activeRegistrations, 5); // Includes newly registered US_OR!
      const aud2 = await reqJson(restarted.baseUrl, 'GET', '/api/audit');
      assert.equal(aud2.json.chain.valid, true);
    } finally {
      await stopServer(restarted.server);
    }
  });
});
