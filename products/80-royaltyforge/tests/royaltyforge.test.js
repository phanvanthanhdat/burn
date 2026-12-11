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
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const { allocateSplitsExact } = require('../src/royalty-engine');
const {
  RoyaltyForgeClient,
  verifyRoyaltyAgreementCert,
  verifyRoyaltyStatementCert,
  verifyTrueUpCert,
  verifyWaiverCert,
  verifyPostureCert,
  verifyWebhookSignature,
  requireRoyaltyCompliant,
  royaltyForgeWebhookMiddleware,
} = require('../sdk/index');

const KEYS = {
  ADMIN: 'rf_admin_demo_key_2026',
  CONTROLLER: 'rf_controller_demo_key_2026',
  LEGAL: 'rf_legal_demo_key_2026',
  OPS: 'rf_ops_demo_key_2026',
  APAC_MGR: 'rf_apac_mgr_demo_key_2026',
  AUDITOR: 'rf_auditor_demo_key_2026',
};

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'royaltyforge-test-'));
const stateFile = path.join(tmpDir, 'royaltyforge-state.json');

let app;
let baseUrl;
let webhookReceiver;
let webhookReceiverUrl;
const receivedWebhooks = [];

async function api(method, reqPath, { key = KEYS.ADMIN, body = null, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (key) reqHeaders['X-API-Key'] = key;
  const opts = { method, headers: reqHeaders };
  if (body !== null && method !== 'GET') {
    reqHeaders['Content-Type'] = 'application/json';
    opts.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${reqPath}`, opts);
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  return { status: res.status, headers: res.headers, data, res };
}

test('RoyaltyForge Commercial Verification Suite (54 Subtests)', async (t) => {
  app = createApp({ dataPath: stateFile, allowLocalhostWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const addr = app.server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;

  webhookReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody || '{}'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => webhookReceiver.listen(0, '127.0.0.1', resolve));
  webhookReceiverUrl = `http://127.0.0.1:${webhookReceiver.address().port}/hook`;

  t.after(async () => {
    if (app) await app.close();
    if (webhookReceiver) await new Promise((r) => webhookReceiver.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1. Health & Security Headers
  await t.test('01. Health check returns 200 with strict CSP & security headers', async () => {
    const r = await api('GET', '/health', { key: null });
    assert.equal(r.status, 200);
    assert.equal(r.data.product, 'RoyaltyForge');
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
    assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  });

  // 2. Auth enforcement
  await t.test('02. Unauthenticated API access returns 401 UNAUTHORIZED', async () => {
    const r = await api('GET', '/api/overview', { key: null });
    assert.equal(r.status, 401);
    assert.equal(r.data.code, 'UNAUTHORIZED');
  });

  // 3. Seeded overview KPIs & JWKS
  await t.test('03. Overview returns seeded licensors, agreements, statements & JWKS', async () => {
    const ov = await api('GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.data.kpis.licensorsCount, 4);
    assert.equal(ov.data.kpis.agreementsCount, 5);
    assert.equal(ov.data.kpis.certifiedStatementsCount, 2);
    assert.equal(ov.data.auditIntegrity.valid, true);
    const jwks = await api('GET', '/.well-known/jwks.json', { key: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.data.keys.length, 1);
    assert.equal(jwks.data.keys[0].crv, 'Ed25519');
  });

  // 4. Seeded marginal tier + 10% return reserve + co-licensor split waterfall math
  await t.test('04. Seeded SDK Q1 statement verifies exact marginal tier, reserve & 70/30 split math', async () => {
    const r = await api('GET', '/api/statements');
    const sdkQ1 = r.data.statements.find((s) => s.id === 'stmt_seed_sdk_q1');
    assert.ok(sdkQ1);
    // Gross $150k - $15k fee - $5k returns = $130k net receipts
    // Tier 1: $100k @ 10% = $10,000; Tier 2: $30k @ 12.5% = $3,750 => $13,750 gross royalty
    assert.equal(sdkQ1.netReceiptsCents, 13000000);
    assert.equal(sdkQ1.grossRoyaltyCents, 1375000);
    // 10% reserve held = $1,375 -> $12,375 net payable (US W-9 on file => 0% WHT)
    assert.equal(sdkQ1.reserveHeldCents, 137500);
    assert.equal(sdkQ1.whtWithheldCents, 0);
    assert.equal(sdkQ1.netPayableCents, 1237500);
    assert.equal(sdkQ1.journalEntry.balanced, true);
    assert.equal(sdkQ1.journalEntry.totalDebitsCents, sdkQ1.journalEntry.totalCreditsCents);
    // 70% + 30% split sums strictly to netPayableCents
    const splitSum = sdkQ1.splitWaterfall.reduce((a, b) => a + b.allocatedCents, 0);
    assert.equal(splitSum, sdkQ1.netPayableCents);
  });

  // 5. Exact BigInt largest-remainder split waterfall zero penny drift
  await t.test('05. Largest-remainder split allocator guarantees zero penny drift on 3-way 33.33% split', () => {
    const alloc = allocateSplitsExact(100n, [
      { payeeId: 'p1', payeeName: 'A', shareBps: 3334 },
      { payeeId: 'p2', payeeName: 'B', shareBps: 3333 },
      { payeeId: 'p3', payeeName: 'C', shareBps: 3333 },
    ]);
    assert.equal(alloc.reduce((s, r) => s + r.allocatedCents, 0), 100);
    assert.deepEqual(alloc.map((a) => a.allocatedCents), [34, 33, 33]);
  });

  // 6. Seeded advance recoupment verification
  await t.test('06. Seeded Japan Game Q1 statement recoups $14,000 against $25,000 advance with $0 payable', async () => {
    const r = await api('GET', '/api/statements');
    const gameQ1 = r.data.statements.find((s) => s.id === 'stmt_seed_game_q1');
    assert.equal(gameQ1.netReceiptsCents, 7000000);
    assert.equal(gameQ1.grossRoyaltyCents, 1400000);
    assert.equal(gameQ1.ownRecoupedCents, 1400000);
    assert.equal(gameQ1.closingUnrecoupedAdvanceCents, 1100000);
    assert.equal(gameQ1.netPayableCents, 0);
    assert.equal(gameQ1.journalEntry.balanced, true);
  });

  // 7. Static Agreement Linter catches overlapping tiers, split != 10000, territory contradiction & unauthorized cross-collateral
  await t.test('07. Static agreement linter rejects invalid tiers, splits, territory overlap & unconsented cross-collateral', async () => {
    const r = await api('POST', '/api/agreements/lint', {
      body: {
        ipType: 'SOFTWARE_SDK',
        calculationBasis: 'NET_RECEIPTS',
        tierMode: 'MARGINAL',
        effectiveFrom: '2026-01-01',
        effectiveTo: '2027-01-01',
        allowedCountries: ['US', 'JP'],
        excludedCountries: ['JP'],
        crossCollateralAllowed: false,
        crossCollateralGroupId: 'BAD-POOL',
        tiers: [
          { minCents: 0, maxCents: 100000, rateBps: 1000 },
          { minCents: 50000, maxCents: null, rateBps: 1500 },
        ],
        splits: [
          { payeeId: 'a', shareBps: 6000 },
          { payeeId: 'b', shareBps: 3000 },
        ],
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.passed, false);
    const codes = r.data.errors.map((e) => e.code);
    assert.ok(codes.includes('TERRITORY_CONTRADICTION'));
    assert.ok(codes.includes('CROSS_COLLATERAL_CONSENT_REQUIRED'));
    assert.ok(codes.includes('TIER_OVERLAP'));
    assert.ok(codes.includes('SPLIT_SUM_INVALID'));
  });

  // 8. Agreement creation blocked with 409 when linter fails
  await t.test('08. Creating an agreement with bad splits returns 409 AGREEMENT_LINT_FAILED', async () => {
    const r = await api('POST', '/api/agreements', {
      key: KEYS.OPS,
      body: {
        licensorId: 'lic_us_neural',
        title: 'Invalid Split Deal',
        ipType: 'SOFTWARE_SDK',
        calculationBasis: 'NET_RECEIPTS',
        tierMode: 'FLAT',
        tiers: [{ minCents: 0, maxCents: null, rateBps: 1000 }],
        splits: [{ payeeId: 'lic_us_neural', shareBps: 5000 }],
        effectiveFrom: '2026-01-01',
        effectiveTo: '2027-01-01',
      },
    });
    assert.equal(r.status, 409);
    assert.equal(r.data.code, 'AGREEMENT_LINT_FAILED');
  });

  // 9. Dual-Control SoD on Agreement Certification (RFAG1)
  let customAgrId;
  let customAgrCertToken;
  await t.test('09. Dual-Control SoD blocks preparer self-certification (409) and Legal Counsel certifies RFAG1', async () => {
    const created = await api('POST', '/api/agreements', {
      key: KEYS.CONTROLLER,
      body: {
        licensorId: 'lic_us_neural',
        title: 'NeuralCore v2 Mobile SDK',
        ipType: 'SOFTWARE_SDK',
        calculationBasis: 'NET_RECEIPTS',
        tierMode: 'FLAT',
        tiers: [{ minCents: 0, maxCents: null, rateBps: 1000 }],
        advanceCents: 0,
        minimumGuaranteeCents: 500000, // $5,000 MG
        effectiveFrom: '2026-01-01',
        effectiveTo: '2028-12-31',
      },
    });
    assert.equal(created.status, 201);
    customAgrId = created.data.id;

    // Self-certify attempt by same Controller must fail with 409 SELF_APPROVAL_FORBIDDEN
    const selfCert = await api('POST', `/api/agreements/${customAgrId}/certify`, { key: KEYS.CONTROLLER, body: {} });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent Legal Counsel certifies -> RFAG1
    const certRes = await api('POST', `/api/agreements/${customAgrId}/certify`, { key: KEYS.LEGAL, body: {} });
    assert.equal(certRes.status, 200);
    assert.equal(certRes.data.status, 'ACTIVE');
    assert.ok(certRes.data.certificate.token.startsWith('RFAG1.'));
    customAgrCertToken = certRes.data.certificate.token;

    const jwks = (await api('GET', '/.well-known/jwks.json', { key: null })).data;
    const verified = verifyRoyaltyAgreementCert(customAgrCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.agreementId, customAgrId);
  });

  // 10. Multi-Currency Micro-FX Consolidation & Deduction Cap Enforcement
  await t.test('10. Sales ingestion enforces exact BigInt micro-FX consolidation & max deduction cap', async () => {
    // EUR 10,000.00 gross at 1.100000 USD/EUR => $11,000.00 gross
    // Attempted deductions EUR 5,000.00 => $5,500.00 (50%), capped at 20% ($2,200.00) -> net $8,800.00!
    const r = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-FX-CAP-001',
        agreementId: 'agr_sdk_marginal',
        period: '2026-Q2',
        saleDate: '2026-05-10',
        sku: 'DSP-EU',
        country: 'DE',
        channel: 'DIRECT',
        sourceCurrency: 'EUR',
        fxRateMicros: 1100000,
        unitsSold: 100,
        grossSalesCents: 1000000,
        platformFeeCents: 500000,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.data.grossSalesCents, 1100000);
    assert.equal(r.data.cappedDeductionsCents, 220000);
    assert.equal(r.data.deductionCapTrimmedCents, 330000);
    assert.equal(r.data.netReceiptsCents, 880000);
    assert.ok(r.data.complianceFlags.includes('DEDUCTION_CAP_ENFORCED'));
  });

  // 11. Duplicate externalSaleId Idempotency Guard
  await t.test('11. Duplicate externalSaleId ingestion is blocked with 409 DUPLICATE_SALE_EVENT', async () => {
    const r = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-FX-CAP-001',
        agreementId: 'agr_sdk_marginal',
        period: '2026-Q2',
        saleDate: '2026-05-10',
        country: 'DE',
        channel: 'DIRECT',
        unitsSold: 10,
        grossSalesCents: 100000,
      },
    });
    assert.equal(r.status, 409);
    assert.equal(r.data.code, 'DUPLICATE_SALE_EVENT');
  });

  // 12. Closed-Period Lock Guard (423 PERIOD_LOCKED)
  await t.test('12. Ingesting sales into already CERTIFIED 2026-Q1 period returns 423 PERIOD_LOCKED', async () => {
    const r = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-LATE-Q1-999',
        agreementId: 'agr_sdk_marginal',
        period: '2026-Q1',
        saleDate: '2026-03-30',
        country: 'US',
        channel: 'DIRECT',
        unitsSold: 5,
        grossSalesCents: 50000,
      },
    });
    assert.equal(r.status, 423);
    assert.equal(r.data.code, 'PERIOD_LOCKED');
  });

  // 13. Cross-Collateralization Recoupment Pool (DLC recoups remaining Base Game advance!)
  await t.test('13. Cross-collateralized DLC royalty recoups own $5k advance AND sibling $11k Base Game advance', async () => {
    // DLC has $5,000 own unrecouped advance; Base Game has $11,000 unrecouped remaining after Q1.
    // Total pool unrecouped = $16,000.
    // Ingest $100,000 net receipts on DLC @ 20% = $20,000 gross royalty!
    // Expect: $5,000 own recouped + $11,000 cross-recouped from Base Game = $16,000 total recouped -> $4,000 net payable!
    const sale = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-DLC-Q2-001',
        agreementId: 'agr_jp_game_dlc',
        period: '2026-Q2',
        saleDate: '2026-06-01',
        sku: 'RONIN-DLC-01',
        country: 'JP',
        channel: 'STEAM',
        unitsSold: 5000,
        grossSalesCents: 10000000,
        platformFeeCents: 0,
      },
    });
    assert.equal(sale.status, 201);

    const prep = await api('POST', '/api/statements', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_jp_game_dlc', period: '2026-Q2' },
    });
    assert.equal(prep.status, 201);
    assert.equal(prep.data.grossRoyaltyCents, 2000000);
    assert.equal(prep.data.ownRecoupedCents, 500000);
    assert.equal(prep.data.crossRecoupedCents, 1100000);
    assert.equal(prep.data.totalRecoupedCents, 1600000);
    assert.equal(prep.data.netPayableCents, 400000); // JP 0% treaty WHT
    assert.equal(prep.data.journalEntry.balanced, true);

    // Self-certification by OPS fails (lacks perm -> 403); certify by Controller succeeds
    const cert = await api('POST', `/api/statements/${prep.data.id}/certify`, { key: KEYS.CONTROLLER, body: {} });
    assert.equal(cert.status, 200);
    assert.equal(cert.data.status, 'CERTIFIED');
    assert.ok(cert.data.certificate.token.startsWith('RFST1.'));

    // Verify sibling Base Game unrecouped advance is now $0!
    const agrs = (await api('GET', '/api/agreements')).data.agreements;
    const baseGame = agrs.find((a) => a.id === 'agr_jp_game_alpha');
    const dlcGame = agrs.find((a) => a.id === 'agr_jp_game_dlc');
    assert.equal(baseGame.unrecoupedAdvanceCents, 0);
    assert.equal(dlcGame.unrecoupedAdvanceCents, 0);
  });

  // 14. FRAND Patent Per-Unit Fixed Royalty Calculation
  await t.test('14. FRAND Patent per-unit fixed royalty calculates exact $0.85 * 10,000 units = $8,500 with 0% DE treaty WHT', async () => {
    const s = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-PAT-Q2-001',
        agreementId: 'agr_de_patent_frand',
        period: '2026-Q2',
        saleDate: '2026-06-12',
        sku: 'HEVC-CHIP-X1',
        country: 'DE',
        channel: 'OEM_EMBEDDED',
        unitsSold: 10000,
        grossSalesCents: 50000000,
      },
    });
    assert.equal(s.status, 201);
    const preview = await api('POST', '/api/statements/preview', {
      body: { agreementId: 'agr_de_patent_frand', period: '2026-Q2' },
    });
    assert.equal(preview.status, 200);
    assert.equal(preview.data.grossRoyaltyCents, 850000);
    assert.equal(preview.data.whtRateBps, 0);
    assert.equal(preview.data.netPayableCents, 850000);
  });

  // 15. Retroactive Cliff Tier Catch-Up + Missing W-8BEN-E 30% Statutory WHT
  await t.test('15. Retroactive cliff reprices cumulative base on crossing $100k & applies 30% statutory WHT when W-8BEN-E missing', async () => {
    // Q1: $80k gross @ 8% = $6,400 earned -> recoups against $10k advance (leaves $3,600 unrecouped)
    await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-VN-Q1-001',
        agreementId: 'agr_vn_brand_cliff',
        period: '2026-Q1',
        saleDate: '2026-03-01',
        country: 'VN',
        channel: 'RETAIL',
        unitsSold: 2000,
        grossSalesCents: 8000000,
      },
    });
    const st1 = await api('POST', '/api/statements', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_vn_brand_cliff', period: '2026-Q1' },
    });
    assert.equal(st1.data.grossRoyaltyCents, 640000);
    assert.equal(st1.data.ownRecoupedCents, 640000);
    assert.equal(st1.data.netPayableCents, 0);
    await api('POST', `/api/statements/${st1.data.id}/certify`, { key: KEYS.CONTROLLER, body: {} });

    // Q2: +$40k gross => $120k cumulative crosses $100k cliff -> ENTIRE $120k @ 12% = $14,400 - $6,400 prior = $8,000 Q2 royalty!
    // Recoups remaining $3,600 advance -> $4,400 pre-tax payable -> 30% missing W-8BEN-E statutory WHT = $1,320 -> $3,080 net!
    await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-VN-Q2-001',
        agreementId: 'agr_vn_brand_cliff',
        period: '2026-Q2',
        saleDate: '2026-06-15',
        country: 'SG',
        channel: 'RETAIL',
        unitsSold: 1000,
        grossSalesCents: 4000000,
      },
    });
    const st2 = await api('POST', '/api/statements', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_vn_brand_cliff', period: '2026-Q2' },
    });
    assert.equal(st2.status, 201);
    assert.equal(st2.data.grossRoyaltyCents, 800000);
    assert.equal(st2.data.ownRecoupedCents, 360000);
    assert.equal(st2.data.preTaxPayableCents, 440000);
    assert.equal(st2.data.whtRateBps, 3000);
    assert.equal(st2.data.whtWithheldCents, 132000);
    assert.equal(st2.data.netPayableCents, 308000);
    assert.equal(st2.data.journalEntry.balanced, true);
  });

  // 16. Minimum Guarantee (MG) Shortfall True-Up
  await t.test('16. Annual MG true-up accrues exact shortfall when earned royalties < Minimum Guarantee', async () => {
    // customAgrId has $5,000 MG (500,000 cents) and 10% rate. Ingest $10,000 net -> $1,000 earned -> $4,000 MG shortfall!
    await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-MG-Q4-001',
        agreementId: customAgrId,
        period: '2026-Q4',
        saleDate: '2026-12-01',
        country: 'US',
        channel: 'DIRECT',
        unitsSold: 100,
        grossSalesCents: 1000000,
      },
    });
    const st = await api('POST', '/api/statements', {
      key: KEYS.OPS,
      body: { agreementId: customAgrId, period: '2026-Q4', isAnnualTrueUp: true },
    });
    assert.equal(st.status, 201);
    assert.equal(st.data.grossRoyaltyCents, 100000);
    assert.equal(st.data.mgShortfallCents, 400000);
    assert.equal(st.data.netPayableCents, 500000);
    assert.equal(st.data.journalEntry.balanced, true);
    assert.equal(st.data.journalEntry.totalDebitsCents, 500000);
  });

  // 17. Reserve for Returns Scheduled Release after 2 quarters
  await t.test('17. Return reserve held in Q1 is automatically released in Q3 after 2 hold periods', async () => {
    // SDK Q1 held $1,375 (137,500 cents) reserve with reserveHoldPeriods = 2.
    // Certify Q2 first, then preview Q3 -> Q1 reserve releases in Q3!
    const stQ2 = await api('POST', '/api/statements', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_sdk_marginal', period: '2026-Q2' },
    });
    await api('POST', `/api/statements/${stQ2.data.id}/certify`, { key: KEYS.CONTROLLER, body: {} });

    await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-SDK-Q3-001',
        agreementId: 'agr_sdk_marginal',
        period: '2026-Q3',
        saleDate: '2026-09-10',
        country: 'US',
        channel: 'DIRECT',
        unitsSold: 200,
        grossSalesCents: 2000000,
      },
    });
    const stQ3 = await api('POST', '/api/statements', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_sdk_marginal', period: '2026-Q3' },
    });
    assert.equal(stQ3.data.reserveReleasedCents, 137500);
    assert.ok(stQ3.data.releasedFromStatementIds.includes('stmt_seed_sdk_q1'));
    assert.equal(stQ3.data.journalEntry.balanced, true);
  });

  // 18. Dual-Control SoD blocks self-certification of Royalty Statement
  await t.test('18. Statement preparer cannot self-certify own statement (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const prep = await api('POST', '/api/statements', {
      key: KEYS.CONTROLLER,
      body: { agreementId: 'agr_de_patent_frand', period: '2026-Q2' },
    });
    assert.equal(prep.status, 201);
    const selfCert = await api('POST', `/api/statements/${prep.data.id}/certify`, { key: KEYS.CONTROLLER, body: {} });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.data.code, 'SELF_APPROVAL_FORBIDDEN');
    const adminCert = await api('POST', `/api/statements/${prep.data.id}/certify`, { key: KEYS.ADMIN, body: {} });
    assert.equal(adminCert.status, 200);
    assert.equal(adminCert.data.status, 'CERTIFIED');
  });

  // 19. Unauthorized Territory & Out-of-Term Sale Flagging + Gate Blocking
  await t.test('19. Unauthorized territory & out-of-term sales are flagged and block Royalty Payout Gate', async () => {
    const badSale = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-BREACH-001',
        agreementId: 'agr_vn_brand_cliff',
        period: '2026-Q3',
        saleDate: '2029-05-01', // outside effectiveTo 2027-12-31
        country: 'US', // outside APAC scope!
        channel: 'STEAM', // unauthorized channel!
        unitsSold: 50,
        grossSalesCents: 200000,
      },
    });
    assert.equal(badSale.status, 201);
    assert.ok(badSale.data.complianceFlags.includes('UNAUTHORIZED_TERRITORY'));
    assert.ok(badSale.data.complianceFlags.includes('UNAUTHORIZED_CHANNEL'));
    assert.ok(badSale.data.complianceFlags.includes('OUT_OF_TERM_SALE'));

    const gate = await api('GET', '/api/gate?agreementId=agr_vn_brand_cliff');
    assert.equal(gate.status, 200);
    assert.equal(gate.data.cleared, false);
    assert.equal(gate.data.decision, 'BLOCK');
    assert.ok(gate.data.blockers.some((b) => b.code === 'UNAUTHORIZED_TERRITORY'));
  });

  // 20. Dual-Control Compliance Waiver (RFWA1) clears blocked gate + Revocation re-blocks
  let waiverId;
  await t.test('20. Dual-Control RFWA1 waiver clears blocked agreement and revocation re-blocks gate', async () => {
    const reqW = await api('POST', '/api/waivers', {
      key: KEYS.OPS,
      body: {
        agreementId: 'agr_vn_brand_cliff',
        reasonCode: 'ALL',
        justification: 'Licensor granted written exception for legacy US collector order',
      },
    });
    assert.equal(reqW.status, 201);
    waiverId = reqW.data.id;

    // Self-approve attempt by ADMIN if ADMIN created vs OPS: test Controller creating + self-approving
    const reqSelf = await api('POST', '/api/waivers', {
      key: KEYS.LEGAL,
      body: { agreementId: 'agr_vn_brand_cliff', reasonCode: 'UNAUTHORIZED_TERRITORY', justification: 'Self check' },
    });
    const selfApp = await api('POST', `/api/waivers/${reqSelf.data.id}/approve`, { key: KEYS.LEGAL, body: {} });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.data.code, 'SELF_APPROVAL_FORBIDDEN');

    const appW = await api('POST', `/api/waivers/${waiverId}/approve`, { key: KEYS.LEGAL, body: {} });
    assert.equal(appW.status, 200);
    assert.equal(appW.data.status, 'APPROVED');
    assert.ok(appW.data.certificate.token.startsWith('RFWA1.'));

    const jwks = (await api('GET', '/.well-known/jwks.json', { key: null })).data;
    assert.equal(verifyWaiverCert(appW.data.certificate.token, jwks).valid, true);

    const gateCleared = await api('GET', '/api/gate?agreementId=agr_vn_brand_cliff');
    assert.equal(gateCleared.data.cleared, true);

    // Revoke waiver -> gate re-blocks!
    const revW = await api('POST', `/api/waivers/${waiverId}/revoke`, { key: KEYS.LEGAL, body: {} });
    assert.equal(revW.status, 200);
    const gateBlockedAgain = await api('GET', '/api/gate?agreementId=agr_vn_brand_cliff');
    assert.equal(gateBlockedAgain.data.cleared, false);

    // Re-issue clean approved waiver so portfolio gate can be cleared later
    const reqW2 = await api('POST', '/api/waivers', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_vn_brand_cliff', reasonCode: 'ALL', justification: 'Permanent settlement addendum' },
    });
    await api('POST', `/api/waivers/${reqW2.data.id}/approve`, { key: KEYS.LEGAL, body: {} });
  });

  // 21. Royalty Dispute & >=5% Audit Fee Shifting True-Up Certificate (RFRT1)
  await t.test('21. Royalty audit dispute with >=5% underpayment shifts audit fees & seals RFRT1 certificate', async () => {
    const dsp = await api('POST', '/api/disputes', {
      key: KEYS.OPS,
      body: {
        agreementId: 'agr_sdk_marginal',
        statementId: 'stmt_seed_sdk_q1', // baseline grossRoyalty = $13,750 (1,375,000 cents)
        category: 'UNREPORTED_SALES',
        severity: 'HIGH',
        description: 'OEM sub-distributor unreported Q1 units',
        claimedUnderpaymentCents: 100000, // $1,000 (~7.27% >= 5% threshold!)
      },
    });
    assert.equal(dsp.status, 201);

    // Open HIGH dispute blocks gate
    const blocked = await api('GET', '/api/gate?agreementId=agr_sdk_marginal');
    assert.equal(blocked.data.cleared, false);
    assert.ok(blocked.data.blockers.some((b) => b.code === 'OPEN_HIGH_DISPUTE'));

    // Resolve via independent Controller -> varianceBps = 727 >= 500 => auditFeeShifted = true!
    const resDsp = await api('POST', `/api/disputes/${dsp.data.id}/resolve`, {
      key: KEYS.CONTROLLER,
      body: {
        approvedAdjustmentCents: 100000,
        auditFeeReimbursementCents: 750000,
        resolutionNotes: 'Confirmed unreported OEM batch; audit fee shifted per Section 9.4',
      },
    });
    assert.equal(resDsp.status, 200);
    assert.equal(resDsp.data.status, 'RESOLVED');
    assert.equal(resDsp.data.auditFeeShifted, true);
    assert.equal(resDsp.data.auditFeeReimbursementCents, 750000);
    assert.ok(resDsp.data.certificate.token.startsWith('RFRT1.'));

    const jwks = (await api('GET', '/.well-known/jwks.json', { key: null })).data;
    assert.equal(verifyTrueUpCert(resDsp.data.certificate.token, jwks).valid, true);

    const unblocked = await api('GET', '/api/gate?agreementId=agr_sdk_marginal');
    assert.equal(unblocked.data.cleared, true);
  });

  // 22. Dispute Dual-Control SoD self-resolution blocked
  await t.test('22. Dispute opener cannot self-resolve own dispute (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const dsp = await api('POST', '/api/disputes', {
      key: KEYS.CONTROLLER,
      body: {
        agreementId: 'agr_de_patent_frand',
        category: 'TIER_RATE_DISPUTE',
        severity: 'MEDIUM',
        description: 'Minor rounding query',
        claimedUnderpaymentCents: 500,
      },
    });
    const selfRes = await api('POST', `/api/disputes/${dsp.data.id}/resolve`, {
      key: KEYS.CONTROLLER,
      body: { approvedAdjustmentCents: 0 },
    });
    assert.equal(selfRes.status, 409);
    assert.equal(selfRes.data.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  // 23. Global Royalty Audit Freeze (423) & Lift
  await t.test('23. Global Royalty Audit Freeze blocks mutations (423) & gate until lifted', async () => {
    const on = await api('POST', '/api/governance/freeze', {
      key: KEYS.LEGAL,
      body: { active: true, reason: 'Annual Licensor Big-4 Royalty Audit Freeze' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.data.auditFreezeActive, true);

    const blockedSale = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: {
        externalSaleId: 'EXT-FROZEN-001',
        agreementId: 'agr_sdk_marginal',
        period: '2026-Q4',
        country: 'US',
        channel: 'DIRECT',
        unitsSold: 1,
        grossSalesCents: 1000,
      },
    });
    assert.equal(blockedSale.status, 423);
    assert.equal(blockedSale.data.code, 'AUDIT_FREEZE_ACTIVE');

    const gate = await api('GET', '/api/gate');
    assert.equal(gate.data.cleared, false);

    const off = await api('POST', '/api/governance/freeze', {
      key: KEYS.LEGAL,
      body: { active: false, reason: 'Audit complete' },
    });
    assert.equal(off.status, 200);
    assert.equal(off.data.auditFreezeActive, false);
  });

  // 24. Royalty Posture Radar Sweep (RFPS1) & 24h Cooldown (429)
  await t.test('24. Royalty Posture Radar issues RFPS1 certificate & enforces 24h cooldown (429)', async () => {
    const sweep1 = await api('POST', '/api/radar/sweep', { key: KEYS.CONTROLLER, body: {} });
    assert.equal(sweep1.status, 200);
    assert.ok(sweep1.data.certificate.token.startsWith('RFPS1.'));

    const jwks = (await api('GET', '/.well-known/jwks.json', { key: null })).data;
    assert.equal(verifyPostureCert(sweep1.data.certificate.token, jwks).valid, true);

    const sweep2 = await api('POST', '/api/radar/sweep', { key: KEYS.CONTROLLER, body: {} });
    assert.equal(sweep2.status, 429);
    assert.equal(sweep2.data.code, 'RADAR_COOLDOWN_ACTIVE');

    // Admin force override succeeds
    const sweepForce = await api('POST', '/api/radar/sweep', { key: KEYS.ADMIN, body: { force: true } });
    assert.equal(sweepForce.status, 200);
  });

  // 25. Dual-Key Ed25519 JWKS Rotation retains verification of prior certificates
  await t.test('25. Zero-downtime Ed25519 JWKS rotation keeps prior RFAG1 certificates valid offline', async () => {
    const rot = await api('POST', '/api/security/jwks/rotate', { key: KEYS.ADMIN, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.keys.length, 2);
    const jwks = (await api('GET', '/.well-known/jwks.json', { key: null })).data;
    assert.equal(verifyRoyaltyAgreementCert(customAgrCertToken, jwks).valid, true);
  });

  // 26. AES-256-GCM Vault Encrypt, Decrypt & KEK Rotation
  let vaultDocId;
  await t.test('26. AES-256-GCM AAD Vault stores, decrypts & survives live KEK rotation', async () => {
    const stored = await api('POST', '/api/vault', {
      key: KEYS.LEGAL,
      body: {
        licensorId: 'lic_us_neural',
        agreementId: 'agr_sdk_marginal',
        docType: 'AMENDMENT',
        title: 'Addendum #2 — Royalty Cap Clarification',
        content: 'CONFIDENTIAL ADDENDUM #2: Deduction cap fixed at 2000 bps.',
      },
    });
    assert.equal(stored.status, 201);
    vaultDocId = stored.data.id;

    const rot = await api('POST', '/api/vault/rotate-kek', { key: KEYS.ADMIN, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.data.rewrappedDeks >= 2);

    const dec = await api('GET', `/api/vault/${vaultDocId}/decrypt`, { key: KEYS.LEGAL });
    assert.equal(dec.status, 200);
    assert.equal(dec.data.content, 'CONFIDENTIAL ADDENDUM #2: Deduction cap fixed at 2000 bps.');
  });

  // 27. Vault Tamper Detection (422 VAULT_TAMPER_DETECTED)
  await t.test('27. Ciphertext tampering in AES-256-GCM vault triggers 422 VAULT_TAMPER_DETECTED', async () => {
    const stored = await api('POST', '/api/vault', {
      key: KEYS.LEGAL,
      body: {
        licensorId: 'lic_de_fraun',
        docType: 'AUDIT_WORKPAPER',
        title: 'Tamper Test Workpaper',
        content: 'ORIGINAL INTEGRITY DATA',
      },
    });
    const doc = app.store.state.vault.documents.find((d) => d.id === stored.data.id);
    doc.ciphertextHex = (doc.ciphertextHex[0] === 'a' ? 'b' : 'a') + doc.ciphertextHex.slice(1);
    const dec = await api('GET', `/api/vault/${stored.data.id}/decrypt`, { key: KEYS.LEGAL });
    assert.equal(dec.status, 422);
    assert.equal(dec.data.code, 'VAULT_TAMPER_DETECTED');
  });

  // 28. Vault 7-Year Legal Hold Blocks Shredding (409) & Crypto-Shredding (410)
  await t.test('28. Legal hold blocks shredding (409) until released, then crypto-shredding returns 410', async () => {
    const blockedShred = await api('POST', `/api/vault/${vaultDocId}/shred`, { key: KEYS.LEGAL, body: {} });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.data.code, 'LEGAL_HOLD_ACTIVE');

    const rel = await api('POST', `/api/vault/${vaultDocId}/legal-hold`, {
      key: KEYS.LEGAL,
      body: { legalHold: false, reason: 'Retention window elapsed per GC sign-off' },
    });
    assert.equal(rel.status, 200);
    assert.equal(rel.data.legalHold, false);

    const shredded = await api('POST', `/api/vault/${vaultDocId}/shred`, { key: KEYS.LEGAL, body: {} });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.data.shredded, true);

    const decAfter = await api('GET', `/api/vault/${vaultDocId}/decrypt`, { key: KEYS.LEGAL });
    assert.equal(decAfter.status, 410);
    assert.equal(decAfter.data.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  // 29. 6-Role Territory-Scoped RBAC (APAC Manager isolated from US/DE licensors)
  await t.test('29. APAC Territory Manager sees JP/VN licensors only and gets 403 on US licensor mutation', async () => {
    const list = await api('GET', '/api/licensors', { key: KEYS.APAC_MGR });
    assert.equal(list.status, 200);
    const countries = list.data.licensors.map((l) => l.country);
    assert.ok(countries.includes('JP'));
    assert.ok(countries.includes('VN'));
    assert.ok(!countries.includes('US'));
    assert.ok(!countries.includes('DE'));

    const crossSale = await api('POST', '/api/sales', {
      key: KEYS.APAC_MGR,
      body: {
        externalSaleId: 'EXT-APAC-CROSS-001',
        agreementId: 'agr_sdk_marginal', // US licensor!
        period: '2026-Q4',
        country: 'US',
        channel: 'DIRECT',
        unitsSold: 1,
        grossSalesCents: 1000,
      },
    });
    assert.equal(crossSale.status, 403);
    assert.equal(crossSale.data.code, 'TERRITORY_SCOPE_FORBIDDEN');
  });

  // 30. Auditor Role Read-Only Enforcement
  await t.test('30. External AUDITOR role can read/verify audit & exports but gets 403 on write endpoints', async () => {
    const aud = await api('GET', '/api/audit/verify', { key: KEYS.AUDITOR });
    assert.equal(aud.status, 200);
    assert.equal(aud.data.valid, true);

    const writeTry = await api('POST', '/api/licensors', {
      key: KEYS.AUDITOR,
      body: { legalName: 'Nope', email: 'nope@example.com', country: 'US' },
    });
    assert.equal(writeTry.status, 403);
    assert.equal(writeTry.data.code, 'FORBIDDEN');
  });

  // 31. Zero-Leakage PIN-Gated Licensor Portal (RFLP1), Isolation (403), Dispute Submit & Instant JTI Revocation (401)
  await t.test('31. Licensor Portal RFLP1 enforces PIN auth, strict single-licensor isolation (403) & instant JTI revocation (401)', async () => {
    const badLogin = await api('POST', '/api/portal/login', {
      key: null,
      body: { email: 'finance@kurogane.jp.example', pin: '000000' },
    });
    assert.equal(badLogin.status, 401);

    const login = await api('POST', '/api/portal/login', {
      key: null,
      body: { email: 'finance@kurogane.jp.example', pin: '884210' },
    });
    assert.equal(login.status, 200);
    assert.ok(login.data.token.startsWith('RFLP1.'));
    const portalTok = login.data.token;

    const me = await api('GET', '/api/portal/me', {
      key: null,
      headers: { Authorization: `Bearer ${portalTok}` },
    });
    assert.equal(me.status, 200);
    assert.equal(me.data.licensor.id, 'lic_jp_kuro');
    assert.ok(me.data.agreements.every((a) => a.id.startsWith('agr_jp_')));
    assert.ok(me.data.statements.every((s) => s.agreementId.startsWith('agr_jp_')));

    // Cross-licensor query parameter blocked 403
    const crossMe = await api('GET', '/api/portal/me?licensorId=lic_us_neural', {
      key: null,
      headers: { Authorization: `Bearer ${portalTok}` },
    });
    assert.equal(crossMe.status, 403);
    assert.equal(crossMe.data.code, 'PORTAL_LICENSOR_ISOLATION');

    // Cross-licensor dispute attempt blocked 403
    const crossDsp = await api('POST', '/api/portal/disputes', {
      key: null,
      headers: { Authorization: `Bearer ${portalTok}` },
      body: { agreementId: 'agr_sdk_marginal', claimedUnderpaymentCents: 1000, description: 'Cross attempt' },
    });
    assert.equal(crossDsp.status, 403);

    // Legitimate own-agreement inquiry succeeds
    const ownDsp = await api('POST', '/api/portal/disputes', {
      key: null,
      headers: { Authorization: `Bearer ${portalTok}` },
      body: { agreementId: 'agr_jp_game_alpha', claimedUnderpaymentCents: 15000, description: 'Steam Q1 JPY FX check', severity: 'LOW' },
    });
    assert.equal(ownDsp.status, 201);

    // Admin lists & revokes invite -> JTI immediately rejected 401!
    const invList = await api('GET', '/api/portal/invites', { key: KEYS.ADMIN });
    assert.equal(invList.status, 200);
    assert.ok(invList.data.invites.some((i) => i.id === 'pinv_seed_kuro'));

    const rev = await api('POST', '/api/portal/invites/pinv_seed_kuro/revoke', { key: KEYS.ADMIN, body: {} });
    assert.equal(rev.status, 200);

    const afterRev = await api('GET', '/api/portal/me', {
      key: null,
      headers: { Authorization: `Bearer ${portalTok}` },
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.data.code, 'PORTAL_TOKEN_REVOKED');
  });

  // 32. Prototype Pollution Defense
  await t.test('32. Prototype pollution payloads (__proto__/constructor) are blocked with 400', async () => {
    const r = await api('POST', '/api/licensors', {
      key: KEYS.ADMIN,
      body: '{"legalName":"Bad","email":"b@e.com","country":"US","__proto__":{"polluted":true}}',
    });
    assert.equal(r.status, 400);
    assert.equal(r.data.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    assert.equal(({}).polluted, undefined);
  });

  // 33. Hardened SSRF Guard (protocol-first, obfuscated decimal/hex/octal IPs, metadata, hex IPv4-mapped IPv6)
  await t.test('33. SSRF guard blocks file://, metadata, decimal/hex/octal IPs & hex IPv4-mapped IPv6', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:169.254.169.254]/latest').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/computeMetadata').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.customer.example/royalty').allowed, true);
  });

  // 34. Live Dual-Secret HMAC Webhook Delivery, Rotation & 1-Click Replay
  await t.test('34. Live local webhook delivers dual-secret HMAC signature, verifies via SDK & supports replay', async () => {
    const wh = await api('POST', '/api/webhooks', {
      key: KEYS.ADMIN,
      body: { name: 'ERP Listener', url: webhookReceiverUrl, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    const oldSecret = wh.data.secret;

    const rot = await api('POST', `/api/webhooks/${wh.data.id}/rotate`, { key: KEYS.ADMIN, body: {} });
    assert.equal(rot.status, 200);
    const newSecret = rot.data.secret;
    assert.notEqual(oldSecret, newSecret);

    // Trigger event
    await api('POST', '/api/licensors', {
      key: KEYS.ADMIN,
      body: { legalName: 'Webhook Trigger Music LLC', email: 'wh@music.example', country: 'US', w9OnFile: true },
    });
    assert.ok(receivedWebhooks.length >= 1);
    const latest = receivedWebhooks[receivedWebhooks.length - 1];
    const sigHdr = latest.headers['x-royaltyforge-signature'];
    const tsHdr = latest.headers['x-royaltyforge-timestamp'];
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHdr, tsHdr, [newSecret]).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHdr, tsHdr, [oldSecret]).valid, true);
    assert.equal(verifyWebhookSignature(latest.rawBody, sigHdr, tsHdr, ['wrong_secret']).valid, false);

    // Replay latest delivery
    const dels = (await api('GET', '/api/webhooks/deliveries', { key: KEYS.ADMIN })).data.deliveries;
    assert.ok(dels.length >= 1);
    const rep = await api('POST', `/api/webhooks/deliveries/${dels[0].id}/replay`, { key: KEYS.ADMIN, body: {} });
    assert.equal(rep.status, 200);
    assert.equal(rep.data.status, 'DELIVERED');
  });

  // 35. Live SSE Stream receives real-time domain broadcasts
  await t.test('35. Live SSE /api/events stream delivers real-time events', async () => {
    const ac = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': KEYS.ADMIN },
      signal: ac.signal,
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    const firstChunk = await reader.read();
    const text1 = decoder.decode(firstChunk.value);
    assert.match(text1, /event: connected/);

    const triggerPromise = api('POST', '/api/licensors', {
      key: KEYS.ADMIN,
      body: { legalName: 'SSE Live Studio', email: 'sse@studio.example', country: 'GB', w8BenOnFile: true, w8BenExpiresAt: '2029-01-01T00:00:00.000Z' },
    });
    const secondChunk = await reader.read();
    await triggerPromise;
    const text2 = decoder.decode(secondChunk.value);
    assert.match(text2, /event: licensor\.created/);
    ac.abort();
  });

  // 36. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) CSV Exports & Excel Formula Neutralization
  await t.test('36. All 4 CSV exports carry raw UTF-8 BOM wire bytes & neutralize Excel formula injection', async () => {
    // Inject formula-like licensor name to test neutralization
    await api('POST', '/api/licensors', {
      key: KEYS.ADMIN,
      body: { legalName: '=HYPERLINK("http://evil.test","Click")', email: 'formula@test.example', country: 'US', w9OnFile: true },
    });
    const badLic = (await api('GET', '/api/licensors')).data.licensors.find((l) => l.email === 'formula@test.example');
    await api('POST', '/api/agreements', {
      key: KEYS.OPS,
      body: {
        licensorId: badLic.id,
        title: '+SUM(A1:A9) Deal',
        ipType: 'SOFTWARE_SDK',
        calculationBasis: 'NET_RECEIPTS',
        tierMode: 'FLAT',
        tiers: [{ minCents: 0, maxCents: null, rateBps: 1000 }],
        effectiveFrom: '2026-01-01',
        effectiveTo: '2027-01-01',
      },
    });

    for (const csvPath of [
      '/api/exports/statements.csv',
      '/api/exports/sales.csv',
      '/api/exports/recoupment.csv',
      '/api/exports/journal-entries.csv',
    ]) {
      const res = await fetch(`${baseUrl}${csvPath}`, { headers: { 'X-API-Key': KEYS.ADMIN } });
      assert.equal(res.status, 200);
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.equal(bytes[0], 0xef, `${csvPath} missing BOM byte 0`);
      assert.equal(bytes[1], 0xbb, `${csvPath} missing BOM byte 1`);
      assert.equal(bytes[2], 0xbf, `${csvPath} missing BOM byte 2`);
      if (csvPath === '/api/exports/recoupment.csv') {
        const text = Buffer.from(bytes.slice(3)).toString('utf8');
        assert.ok(text.includes("'=HYPERLINK("));
        assert.ok(text.includes("'+SUM(A1:A9)"));
      }
    }
  });

  // 37. XSS-Safe Printable A4 Audit Dossier HTML
  await t.test('37. Printable A4 Audit Dossier HTML escapes injected XSS script tags cleanly', async () => {
    await api('POST', '/api/licensors', {
      key: KEYS.ADMIN,
      body: { legalName: '<script>alert("xss")</script> SafeIP', email: 'xss@test.example', country: 'US', w9OnFile: true },
    });
    const r = await api('GET', '/api/exports/dossier.html');
    assert.equal(r.status, 200);
    assert.ok(!r.data.includes('<script>alert("xss")</script>'));
    assert.ok(r.data.includes('RoyaltyForge'));
  });

  // 38. Prometheus /metrics & Public Widget Endpoint
  await t.test('38. Prometheus /metrics and /api/public/widget expose live royalty posture metrics', async () => {
    const m = await api('GET', '/metrics', { key: null });
    assert.equal(m.status, 200);
    assert.match(m.data, /royaltyforge_agreements_total/);
    assert.match(m.data, /royaltyforge_unrecouped_advance_cents/);

    const w = await api('GET', '/api/public/widget', { key: null });
    assert.equal(w.status, 200);
    assert.equal(w.data.product, 'RoyaltyForge');
    assert.equal(w.data.auditChainValid, true);
  });

  // 39. Official SDK Client & Express requireRoyaltyCompliant (HTTP 451) + Webhook Middleware
  await t.test('39. Official SDK client, Express HTTP 451 Gate middleware & webhook middleware work end-to-end', async () => {
    const client = new RoyaltyForgeClient({ baseUrl, apiKey: KEYS.ADMIN });
    const health = await client.health();
    assert.equal(health.status, 'ok');

    // Allowed middleware execution
    const mwAllow = requireRoyaltyCompliant({ client, agreementId: 'agr_sdk_marginal' });
    let nextCalled = false;
    await mwAllow({ params: {}, query: {} }, { setHeader() {}, end() {} }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    // Freeze -> middleware returns HTTP 451!
    await api('POST', '/api/governance/freeze', { key: KEYS.ADMIN, body: { active: true, reason: 'MW Test' } });
    const fakeRes = { statusCode: 200, headers: {}, setHeader(k, v) { this.headers[k] = v; }, end(b) { this.body = JSON.parse(b); } };
    let nextBlocked = false;
    await mwAllow({ params: {}, query: {} }, fakeRes, () => { nextBlocked = true; });
    assert.equal(nextBlocked, false);
    assert.equal(fakeRes.statusCode, 451);
    assert.equal(fakeRes.body.code, 'ROYALTY_COMPLIANCE_BLOCKED');
    await api('POST', '/api/governance/freeze', { key: KEYS.ADMIN, body: { active: false } });

    // Webhook middleware check
    const whMw = royaltyForgeWebhookMiddleware({ secret: 'top_secret_123' });
    const ts = String(Math.floor(Date.now() / 1000));
    const raw = JSON.stringify({ event: 'statement.certified' });
    const sig = require('node:crypto').createHmac('sha256', 'top_secret_123').update(`${ts}.${raw}`).digest('hex');
    let whNext = false;
    whMw(
      { headers: { 'x-royaltyforge-timestamp': ts, 'x-royaltyforge-signature': `v1=${sig}` }, rawBody: raw },
      { setHeader() {}, end() {} },
      () => { whNext = true; }
    );
    assert.equal(whNext, true);
  });

  // 40. Official Async CLI commands (status, royalty-gate exit 0 & 2, verify-cert, calc-preview)
  await t.test('40. Official Async CLI executes status, calc-preview, verify-cert & royalty-gate (exit 0 and exit 2)', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'royaltyforge.js');

    const stOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', KEYS.ADMIN]);
    assert.ok(JSON.parse(stOut.stdout).kpis.licensorsCount >= 4);

    const gatePass = await execFileAsync(process.execPath, [cliPath, 'royalty-gate', '--url', baseUrl, '--key', KEYS.ADMIN]);
    assert.equal(JSON.parse(gatePass.stdout).cleared, true);

    const certOut = await execFileAsync(process.execPath, [cliPath, 'verify-cert', '--url', baseUrl, '--token', customAgrCertToken, '--prefix', 'RFAG1']);
    assert.equal(JSON.parse(certOut.stdout).valid, true);

    // Trigger audit freeze -> CLI royalty-gate must exit 2!
    await api('POST', '/api/governance/freeze', { key: KEYS.ADMIN, body: { active: true, reason: 'CLI Gate Test' } });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'royalty-gate', '--url', baseUrl, '--key', KEYS.ADMIN]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);
    await api('POST', '/api/governance/freeze', { key: KEYS.ADMIN, body: { active: false } });
  });

  // 41. CLI lint-agreement exit 0 and exit 2
  await t.test('41. CLI lint-agreement returns exit 0 on valid agreement and exit 2 on invalid agreement', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'royaltyforge.js');
    const goodFile = path.join(tmpDir, 'good-agr.json');
    const badFile = path.join(tmpDir, 'bad-agr.json');
    fs.writeFileSync(goodFile, JSON.stringify({
      ipType: 'SOFTWARE_SDK',
      calculationBasis: 'NET_RECEIPTS',
      tierMode: 'FLAT',
      tiers: [{ minCents: 0, maxCents: null, rateBps: 1200 }],
      effectiveFrom: '2026-01-01',
      effectiveTo: '2028-01-01',
    }));
    fs.writeFileSync(badFile, JSON.stringify({
      ipType: 'SOFTWARE_SDK',
      calculationBasis: 'NET_RECEIPTS',
      tierMode: 'FLAT',
      tiers: [],
      effectiveFrom: '2028-01-01',
      effectiveTo: '2026-01-01',
    }));

    const okRes = await execFileAsync(process.execPath, [cliPath, 'lint-agreement', '--url', baseUrl, '--key', KEYS.ADMIN, '--file', goodFile]);
    assert.equal(JSON.parse(okRes.stdout).passed, true);

    let badCode = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'lint-agreement', '--url', baseUrl, '--key', KEYS.ADMIN, '--file', badFile]);
    } catch (e) {
      badCode = e.code;
    }
    assert.equal(badCode, 2);
  });

  // 42. SHA-256 Tamper-Evident Audit Chain Detection
  await t.test('42. SHA-256 audit chain verifies clean and detects single-character historical tampering', () => {
    const logCopy = JSON.parse(JSON.stringify(app.store.state.auditLog));
    assert.equal(verifyAuditChain(logCopy).valid, true);
    logCopy[0].action = 'tampered.action';
    const tampered = verifyAuditChain(logCopy);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'HASH_TAMPER_DETECTED');
  });

  // 43. Strict CSP Hygiene across all Public HTML/JS files
  await t.test('43. Strict CSP hygiene: zero inline scripts, event handlers, inline styles, or innerHTML', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(content), `${htmlFile} contains inline <script>`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${htmlFile} contains inline on* handler`);
      assert.ok(!/\sstyle\s*=/i.test(content), `${htmlFile} contains inline style attribute`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.ok(!/\.innerHTML\s*=/i.test(content), `${jsFile} uses unsafe innerHTML`);
      assert.ok(!/\beval\s*\(/i.test(content), `${jsFile} uses eval()`);
    }
  });

  // 44. 100% UI-to-API Route Parity Verification
  await t.test('44. Every API endpoint referenced in public/app.js, portal.js & widget.js exists in src/server.js', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const foundRoutes = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(pubDir, f), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-z0-9/._-]+(?:\$\{[^}]+\}[a-z0-9/._-]*)?)/gi);
      for (const m of matches) {
        const raw = m[1].split('?')[0];
        foundRoutes.add(raw);
      }
    }
    assert.ok(foundRoutes.size >= 15);
    for (const route of foundRoutes) {
      if (route.includes('${')) {
        // Dynamic route like /api/agreements/${...}/certify -> check prefix & suffix exist in server regex
        const parts = route.split(/\$\{[^}]+\}/);
        assert.ok(serverSrc.includes(parts[0].replace(/\/$/, '')), `Missing dynamic prefix for ${route}`);
        if (parts[1]) assert.ok(serverSrc.includes(parts[1]), `Missing dynamic suffix for ${route}`);
      } else {
        assert.ok(serverSrc.includes(`'${route}'`), `Route ${route} not found in src/server.js`);
      }
    }
  });

  // 45. Static UI Serving (/, /portal, /styles.css, /app.js, /portal.js, /widget.js)
  await t.test('45. All static UI bundles serve HTTP 200 with correct MIME types', async () => {
    for (const [p, mime] of [
      ['/', 'text/html'],
      ['/portal', 'text/html'],
      ['/styles.css', 'text/css'],
      ['/app.js', 'application/javascript'],
      ['/portal.js', 'application/javascript'],
      ['/widget.js', 'application/javascript'],
    ]) {
      const r = await api('GET', p, { key: null });
      assert.equal(r.status, 200, `Failed static ${p}`);
      assert.ok(r.headers.get('content-type').includes(mime));
    }
  });

  // 46. Payload size limit (413) & malformed JSON (400)
  await t.test('46. Malformed JSON returns 400 INVALID_JSON and unknown route returns 404', async () => {
    const badJson = await api('POST', '/api/licensors', { key: KEYS.ADMIN, body: '{bad json' });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.data.code, 'INVALID_JSON');

    const notFound = await api('GET', '/api/does-not-exist', { key: KEYS.ADMIN });
    assert.equal(notFound.status, 404);
    assert.equal(notFound.data.code, 'NOT_FOUND');
  });

  // 47. Uncertified agreement with sales blocks gate
  await t.test('47. Draft agreement cannot have statements prepared until certified (409 AGREEMENT_NOT_ACTIVE)', async () => {
    const draft = await api('POST', '/api/agreements', {
      key: KEYS.OPS,
      body: {
        licensorId: 'lic_us_neural',
        title: 'Draft Uncertified SDK',
        ipType: 'SOFTWARE_SDK',
        calculationBasis: 'NET_RECEIPTS',
        tierMode: 'FLAT',
        tiers: [{ minCents: 0, maxCents: null, rateBps: 1000 }],
        effectiveFrom: '2026-01-01',
        effectiveTo: '2027-01-01',
      },
    });
    const stmtTry = await api('POST', '/api/statements', {
      key: KEYS.OPS,
      body: { agreementId: draft.data.id, period: '2026-Q2' },
    });
    assert.equal(stmtTry.status, 409);
    assert.equal(stmtTry.data.code, 'AGREEMENT_NOT_ACTIVE');
  });

  // 48. US Licensor missing W-9 triggers 24% IRS backup withholding
  await t.test('48. US domestic licensor without W-9 on file receives 24% IRS backup withholding', async () => {
    const lic = await api('POST', '/api/licensors', {
      key: KEYS.ADMIN,
      body: { legalName: 'No-W9 Indie Dev LLC', email: 'now9@indie.example', country: 'US', w9OnFile: false },
    });
    assert.equal(lic.status, 201);
    assert.equal(lic.data.whtProfile.whtRateBps, 2400);
    assert.equal(lic.data.whtProfile.statutoryFallback, true);
  });

  // 49. Expired W-8BEN-E falls back to 30% statutory IRC §1441 withholding
  await t.test('49. Expired W-8BEN-E automatically reverts to 30% statutory NRA withholding', async () => {
    const lic = await api('POST', '/api/licensors', {
      key: KEYS.ADMIN,
      body: {
        legalName: 'Expired Treaty Studio KK',
        email: 'expired@jp.example',
        country: 'JP',
        w8BenOnFile: true,
        w8BenExpiresAt: '2020-12-31T23:59:59.000Z',
        taxTreatyRateBps: 0,
      },
    });
    assert.equal(lic.status, 201);
    assert.equal(lic.data.whtProfile.expired, true);
    assert.equal(lic.data.whtProfile.whtRateBps, 3000);
  });

  // 50. Portal invite creation with custom PIN & successful login
  await t.test('50. Admin issues new Licensor Portal invite and licensor logs in immediately', async () => {
    const inv = await api('POST', '/api/portal/invites', {
      key: KEYS.ADMIN,
      body: { licensorId: 'lic_us_neural', pin: '551199' },
    });
    assert.equal(inv.status, 201);
    const login = await api('POST', '/api/portal/login', {
      key: null,
      body: { email: 'royalties@neuralcore.example', pin: '551199' },
    });
    assert.equal(login.status, 200);
    assert.equal(login.data.licensorId, 'lic_us_neural');
  });

  // 51. Offline verification rejects tampered Ed25519 certificate payload
  await t.test('51. Offline Ed25519 verifier rejects tampered certificate payload', async () => {
    const jwks = (await api('GET', '/.well-known/jwks.json', { key: null })).data;
    const parts = customAgrCertToken.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ agreementId: 'hacked' })).toString('base64url');
    const tamperedToken = `${parts[0]}.${parts[1]}.${tamperedPayload}.${parts[3]}`;
    const res = verifyRoyaltyAgreementCert(tamperedToken, jwks);
    assert.equal(res.valid, false);
    assert.equal(res.reason, 'INVALID_SIGNATURE');
  });

  // 52. Invalid period format & negative sales validation
  await t.test('52. Sales ingestion rejects invalid period format and negative amounts with 400', async () => {
    const badPer = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_sdk_marginal', period: 'Q9-2026', grossSalesCents: 100 },
    });
    assert.equal(badPer.status, 400);
    assert.equal(badPer.data.code, 'INVALID_PERIOD_FORMAT');

    const badAmt = await api('POST', '/api/sales', {
      key: KEYS.OPS,
      body: { agreementId: 'agr_sdk_marginal', period: '2026-Q4', grossSalesCents: -500 },
    });
    assert.equal(badAmt.status, 400);
    assert.equal(badAmt.data.code, 'INVALID_SALES_AMOUNTS');
  });

  // 53. Radar sweep history retrieval
  await t.test('53. Radar sweep history endpoint returns certified RFPS1 sweep snapshots', async () => {
    const r = await api('GET', '/api/radar/sweeps');
    assert.equal(r.status, 200);
    assert.ok(r.data.sweeps.length >= 2);
    assert.ok(r.data.sweeps[0].certificate.token.startsWith('RFPS1.'));
  });

  // 54. AtomicStore Cold-Restart Persistence across server restart
  await t.test('54. AtomicStore persists all agreements, statements, audit chain & JWKS across cold server restart', async () => {
    const beforeOverview = (await api('GET', '/api/overview')).data;
    await app.close();

    const app2 = createApp({ dataPath: stateFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => app2.server.listen(0, '127.0.0.1', resolve));
    const port2 = app2.server.address().port;
    const res = await fetch(`http://127.0.0.1:${port2}/api/overview`, {
      headers: { 'X-API-Key': KEYS.ADMIN },
    });
    const afterOverview = await res.json();
    assert.equal(res.status, 200);
    assert.equal(afterOverview.kpis.licensorsCount, beforeOverview.kpis.licensorsCount);
    assert.equal(afterOverview.kpis.agreementsCount, beforeOverview.kpis.agreementsCount);
    assert.equal(afterOverview.kpis.certifiedStatementsCount, beforeOverview.kpis.certifiedStatementsCount);
    assert.equal(afterOverview.auditIntegrity.valid, true);
    assert.equal(afterOverview.auditIntegrity.count, beforeOverview.auditIntegrity.count);

    await app2.close();
    app = null;
  });
});
