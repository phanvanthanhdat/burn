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
const { DEMO_KEYS } = require('../src/seed');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  RebateForgeClient,
  verifyAgreementCert,
  verifyAccrualCert,
  verifySettlementCert,
  verifyWaiverCert,
  verifyPostureCert,
  verifyWebhookSignature,
  requireRebatePayoutCleared,
  rebateForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'rebateforge.js');

function startServer(app) {
  return new Promise((resolve) => {
    app.server.listen(0, '127.0.0.1', () => {
      const { port } = app.server.address();
      resolve(`http://127.0.0.1:${port}`);
    });
  });
}

async function reqJson(baseUrl, method, endpoint, { apiKey, portalToken, body, rawBody } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (portalToken) headers['X-Portal-Token'] = portalToken;
  let payload;
  if (rawBody !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = rawBody;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${endpoint}`, { method, headers, body: payload });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json, text };
}

test('RebateForge v1.0.0 — Complete 50-Test Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rebateforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createApp({ dataFile, allowLocalhostWebhooks: true });
  const baseUrl = await startServer(app);

  const adminClient = new RebateForgeClient({ baseUrl, apiKey: DEMO_KEYS.ADMIN });
  const controllerClient = new RebateForgeClient({ baseUrl, apiKey: DEMO_KEYS.CONTROLLER });
  const channelClient = new RebateForgeClient({ baseUrl, apiKey: DEMO_KEYS.CHANNEL_OPS });
  const analystClient = new RebateForgeClient({ baseUrl, apiKey: DEMO_KEYS.FINANCE_ANALYST });

  let createdAgrId = null;
  let signedAgrCert = null;
  let createdSettlementId = null;
  let certifiedSettlementCert = null;
  let portalToken = null;
  let portalJti = null;
  let createdVaultId = null;

  t.after(async () => {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & seeded portfolio overview (2026-Q4 & 2026-Q3)', async () => {
    const health = await adminClient.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.product, 'RebateForge');
    assert.equal(health.partners, 3);

    const q4 = await adminClient.getOverview('2026-Q4');
    assert.equal(q4.auditChain.valid, true);
    assert.equal(q4.summary.partnerCount, 3);
    assert.ok(q4.summary.cliffAlerts.length >= 1, 'Apex NA should trigger approaching cliff alert');

    const q3 = await adminClient.getOverview('2026-Q3');
    const apexQ3 = q3.summary.partnerSummaries.find((p) => p.partnerId === 'prt_apex_na');
    assert.equal(apexQ3.locked, true);
    assert.equal(apexQ3.gateDecision, 'CLEARED');
  });

  await t.test('02. Zero-eval Agreement Linter rejects overlapping tiers, inverted dates & invalid bps', async () => {
    const badRes = await reqJson(baseUrl, 'POST', '/api/agreements', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        partnerId: 'prt_apex_na',
        name: 'Broken Overlap Plan',
        period: '2026-Q4',
        rebateType: 'RETROACTIVE_TIER',
        effectiveFrom: '2026-12-31',
        effectiveTo: '2026-10-01',
        tiers: [
          { label: 'T1', minCents: 0, maxCents: 20000000, rateBps: 200 },
          { label: 'T2', minCents: 15000000, maxCents: null, rateBps: 7500 },
        ],
      },
    });
    assert.equal(badRes.status, 409);
    assert.equal(badRes.json.error, 'AGREEMENT_LINT_FAILED');
    const codes = badRes.json.details.errors.map((e) => e.code);
    assert.ok(codes.includes('INVERTED_DATE_RANGE'));
    assert.ok(codes.includes('OVERLAPPING_TIER_RANGE'));
    assert.ok(codes.includes('RATE_BPS_OUT_OF_RANGE'));
  });

  await t.test('03. Exact BigInt Retroactive Tier math & approaching cliff preview (Apex NA)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/agreements/agr_apex_retro_q4/calculate', {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(res.status, 200);
    const calc = res.json.calculation;
    // $140k + $90k - $10k CM = $220,000 net eligible => Tier 2 (400 bps) = $8,800 gross
    assert.equal(calc.netEligibleVolumeCents, 22000000);
    assert.equal(calc.returnClawbackVolumeCents, 1000000);
    assert.equal(calc.netRebateCents, 880000);
    // 5% ASC 606 constraint haircut => $440 haircut, $8,360 accrual
    assert.equal(calc.asc606HaircutCents, 44000);
    assert.equal(calc.asc606AccrualCents, 836000);
    // $30k away from $250k Tier 3 (600 bps -> $15,000 => +$6,200 cliff jump)
    assert.equal(calc.amountToNextTierCents, 3000000);
    assert.equal(calc.cliffJumpPreviewCents, 620000);
  });

  await t.test('04. Exact BigInt Marginal Stepped Tier math (Nordic EU)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/agreements/agr_nordic_marginal_q4/calculate', {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(res.status, 200);
    const calc = res.json.calculation;
    // €160k: first €100k @ 3% (€3,000) + next €60k @ 5% (€3,000) = €6,000
    assert.equal(calc.netEligibleVolumeCents, 16000000);
    assert.equal(calc.netRebateCents, 600000);
    assert.equal(calc.breakdown.length, 2);
  });

  await t.test('05. Exact BigInt YoY Growth Kicker math (Saigon VN)', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/agreements/agr_saigon_yoy_q4/calculate', {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(res.status, 200);
    const calc = res.json.calculation;
    // $100k vs $80k baseline (+25% >= +15%) => incremental $20k * 500 bps = $1,000
    assert.equal(calc.netEligibleVolumeCents, 10000000);
    assert.equal(calc.netRebateCents, 100000);
  });

  await t.test('06. Per-Unit Fixed Rebate math & Max Payout Cap clamping', async () => {
    const sim = await adminClient.simulateTier({
      rebateType: 'PER_UNIT_FIXED',
      perUnitCents: 2500, // $25/unit
      volumeCents: 50000000,
      units: 1000, // uncapped = $25,000
      maxPayoutCents: 1500000, // capped at $15,000
    });
    assert.equal(sim.uncappedRebateCents, 2500000);
    assert.equal(sim.netRebateCents, 1500000);
    assert.equal(sim.capApplied, true);
  });

  await t.test('07. Excluded SKU & SPA Anti-Stacking exclusion prevents double-dipping', async () => {
    await analystClient.ingestTransaction({
      partnerId: 'prt_apex_na',
      period: '2026-Q4',
      invoiceNumber: 'INV-PROMO-99',
      sku: 'PROMO-CLEARANCE',
      txType: 'INVOICE',
      txDate: '2026-11-25',
      amountCents: 5000000,
      units: 50,
    });
    await analystClient.ingestTransaction({
      partnerId: 'prt_apex_na',
      period: '2026-Q4',
      invoiceNumber: 'INV-SPA-99',
      sku: 'HW-EDGE-900',
      txType: 'INVOICE',
      txDate: '2026-11-26',
      amountCents: 4800000,
      units: 40,
      isSpaClaimed: true,
    });
    const res = await reqJson(baseUrl, 'GET', '/api/agreements/agr_apex_retro_q4/calculate', {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(res.json.calculation.netEligibleVolumeCents, 22000000, 'Promo & SPA-claimed volume must be excluded');
    assert.equal(res.json.calculation.spaExcludedVolumeCents, 4800000);
    assert.equal(res.json.calculation.excludedTransactionCount, 2);
  });

  await t.test('08. Credit Memo return clawback reduces eligible volume & posts balanced reversal JE', async () => {
    // Post initial JE for Nordic EU (€6,000)
    const je1 = await analystClient.postAccrualJournal('prt_nordic_eu', '2026-Q4', 'Initial Nordic accrual');
    assert.equal(je1.journalEntry.netAccrualDeltaCents, 600000);
    assert.equal(je1.journalEntry.balanced, true);
    assert.equal(je1.journalEntry.totalDebitsCents, je1.journalEntry.totalCreditsCents);

    // Return €20k credit memo -> net €140k -> €100k*3% + €40k*5% = €5,000 => delta = -€1,000 reversal!
    await analystClient.ingestTransaction({
      partnerId: 'prt_nordic_eu',
      period: '2026-Q4',
      invoiceNumber: 'CM-EU-2099',
      sku: 'SW-ENT-LIC',
      txType: 'CREDIT_MEMO',
      txDate: '2026-11-29',
      amountCents: 2000000,
      units: 20,
      currency: 'EUR',
    });
    const je2 = await analystClient.postAccrualJournal('prt_nordic_eu', '2026-Q4', 'Return clawback true-up');
    assert.equal(je2.journalEntry.netAccrualDeltaCents, -100000);
    assert.equal(je2.journalEntry.totalDebitsCents, 100000);
    assert.equal(je2.journalEntry.totalCreditsCents, 100000);
    assert.equal(je2.journalEntry.lines[0].accountCode, '2150');
  });

  await t.test('09. Dual-Control SoD Agreement Signing blocks self-approval & issues RFAG1 cert', async () => {
    const agr = await channelClient.createAgreement({
      partnerId: 'prt_saigon_vn',
      name: 'Saigon VN Q4 Extra Per-Unit Bonus',
      period: '2026-Q4',
      rebateType: 'PER_UNIT_FIXED',
      perUnitCents: 500,
      effectiveFrom: '2026-10-01',
      effectiveTo: '2026-12-31',
    });
    createdAgrId = agr.id;
    assert.equal(agr.status, 'DRAFT');

    // Admin creates another draft to test self-sign SoD block directly
    const selfDraft = await adminClient.createAgreement({
      partnerId: 'prt_saigon_vn',
      name: 'Admin Self-Test Draft',
      period: '2026-Q4',
      rebateType: 'PER_UNIT_FIXED',
      perUnitCents: 100,
      effectiveFrom: '2026-10-01',
      effectiveTo: '2026-12-31',
    });
    const selfRes = await reqJson(baseUrl, 'POST', `/api/agreements/${selfDraft.id}/sign`, {
      apiKey: DEMO_KEYS.ADMIN,
      body: { notes: 'Attempting self-sign' },
    });
    assert.equal(selfRes.status, 409);
    assert.equal(selfRes.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Controller signs both cleanly
    const signed1 = await controllerClient.signAgreement(createdAgrId, 'Approved by Controller');
    await controllerClient.signAgreement(selfDraft.id, 'Approved by Controller');
    assert.equal(signed1.agreement.status, 'ACTIVE');
    signedAgrCert = signed1.certificate.token;

    const jwks = await adminClient.getJwks();
    const verified = verifyAgreementCert(signedAgrCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.agreementId, createdAgrId);
  });

  await t.test('10. Transaction Idempotency Key deduplication prevents double-counting', async () => {
    const r1 = await analystClient.ingestTransaction({
      partnerId: 'prt_saigon_vn',
      period: '2026-Q4',
      invoiceNumber: 'VN-IDEMP-01',
      sku: 'SW-PRO-BUNDLE',
      txType: 'INVOICE',
      txDate: '2026-12-01',
      amountCents: 500000,
      units: 10,
      idempotencyKey: 'vn-idem-key-999',
    });
    assert.equal(r1.duplicate, false);
    const r2 = await analystClient.ingestTransaction({
      partnerId: 'prt_saigon_vn',
      period: '2026-Q4',
      invoiceNumber: 'VN-IDEMP-01',
      sku: 'SW-PRO-BUNDLE',
      txType: 'INVOICE',
      txDate: '2026-12-01',
      amountCents: 500000,
      units: 10,
      idempotencyKey: 'vn-idem-key-999',
    });
    assert.equal(r2.duplicate, true);
    assert.equal(r2.transaction.id, r1.transaction.id);
  });

  await t.test('11. ASC 606 Variable-Consideration Accrual & strictly balanced Double-Entry JE', async () => {
    const acc = await analystClient.getAccruals('2026-Q4', 'prt_apex_na');
    // Apex Q4: $8,360 volume accrual + $6,000 approved MDF + $10,000 approved SPA = $24,360 already accrued in seed
    assert.equal(acc.accrual.totalCombinedAccrualCents, 2436000);
    assert.equal(acc.accrual.trueUpDeltaCents, 0);
    assert.ok(acc.journals.every((j) => j.balanced && j.totalDebitsCents === j.totalCreditsCents));
  });

  await t.test('12. Retroactive Cliff Jump True-Up when Apex NA crosses $250,000 threshold', async () => {
    // Push Apex NA from $220k to $260k (+$40k) -> jumps from 400 bps ($8,800) to 600 bps ($15,600)!
    // With 5% ASC 606 constraint: $15,600 * 0.95 = $14,820 (was $8,360 => +$6,460 true-up delta!)
    await analystClient.ingestTransaction({
      partnerId: 'prt_apex_na',
      period: '2026-Q4',
      invoiceNumber: 'INV-Q4-CLIFF-01',
      sku: 'HW-CORE-500',
      txType: 'INVOICE',
      txDate: '2026-12-03',
      amountCents: 4000000,
      units: 40,
    });
    const res = await analystClient.postAccrualJournal('prt_apex_na', '2026-Q4', 'Retroactive Tier 3 cliff catch-up');
    assert.equal(res.noOp, false);
    assert.equal(res.journalEntry.netAccrualDeltaCents, 646000);
    assert.equal(res.journalEntry.totalDebitsCents, 646000);
    assert.equal(res.journalEntry.totalCreditsCents, 646000);
    assert.equal(res.summary.totalCombinedAccrualCents, 3082000);
  });

  await t.test('13. Period Lock Guard blocks locking with unposted ASC 606 accrual delta', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/accruals/lock', {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { partnerId: 'prt_saigon_vn', period: '2026-Q4' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'UNPOSTED_ACCRUAL_DELTA');
  });

  await t.test('14. Dual-Control SoD Period Lock blocks JE preparer & issues RFAC1 via Controller', async () => {
    // Controller posts JE for Saigon VN to test self-lock block
    await controllerClient.postAccrualJournal('prt_saigon_vn', '2026-Q4', 'Saigon VN Q4 accrual');
    const selfLock = await reqJson(baseUrl, 'POST', '/api/accruals/lock', {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { partnerId: 'prt_saigon_vn', period: '2026-Q4' },
    });
    assert.equal(selfLock.status, 409);
    assert.equal(selfLock.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Admin (distinct actor) locks cleanly and issues RFAC1
    const locked = await adminClient.lockPeriodAccrual('prt_saigon_vn', '2026-Q4');
    assert.equal(locked.lock.status, 'LOCKED');
    const jwks = await adminClient.getJwks();
    const check = verifyAccrualCert(locked.certificate.token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.partnerId, 'prt_saigon_vn');
  });

  await t.test('15. Locked Period Immutability blocks retroactive transaction ingestion (423 PERIOD_LOCKED)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/transactions', {
      apiKey: DEMO_KEYS.FINANCE_ANALYST,
      body: {
        partnerId: 'prt_saigon_vn',
        period: '2026-Q4',
        invoiceNumber: 'INV-LATE-LOCKED',
        sku: 'SW-PRO-BUNDLE',
        txType: 'INVOICE',
        amountCents: 100000,
        units: 1,
      },
    });
    assert.equal(res.status, 423);
    assert.equal(res.json.error, 'PERIOD_LOCKED');
  });

  await t.test('16. Channel MDF Budget Allocation & Utilization tracking', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/mdf/budgets', { apiKey: DEMO_KEYS.ADMIN });
    assert.equal(res.status, 200);
    const apexMdf = res.json.budgets.find((b) => b.id === 'mdf_apex_q4');
    assert.equal(apexMdf.allocatedCents, 2500000);
    assert.equal(apexMdf.approvedCents, 600000);
    assert.equal(apexMdf.remainingCents, 1900000);
  });

  await t.test('17. MDF Claim Window Expiry Guard blocks late submissions (409 CLAIM_WINDOW_EXPIRED)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/mdf/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        budgetId: 'mdf_nordic_q4',
        activityName: 'Late Webinar',
        category: 'WEBINAR',
        vendorInvoiceNumber: 'LATE-INV-01',
        spendCents: 200000,
        proofSummary: 'Late webinar recording',
        submittedDate: '2027-02-15',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'CLAIM_WINDOW_EXPIRED');
  });

  await t.test('18. MDF Category & Budget Cap Guards enforce eligibility and remaining balance', async () => {
    const badCat = await reqJson(baseUrl, 'POST', '/api/mdf/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        budgetId: 'mdf_nordic_q4',
        activityName: 'Golf Outing',
        category: 'ENTERTAINMENT_GOLF',
        vendorInvoiceNumber: 'GOLF-01',
        spendCents: 200000,
        proofSummary: 'Golf receipt',
        submittedDate: '2026-12-05',
      },
    });
    assert.equal(badCat.status, 422);
    assert.equal(badCat.json.error, 'INELIGIBLE_MDF_CATEGORY');

    const overCap = await reqJson(baseUrl, 'POST', '/api/mdf/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        budgetId: 'mdf_nordic_q4',
        activityName: 'Massive Billboard',
        category: 'CO_BRANDED_CAMPAIGN',
        vendorInvoiceNumber: 'BIG-01',
        spendCents: 5000000, // 50% = €25k > €15k budget
        proofSummary: 'Billboard contract',
        submittedDate: '2026-12-05',
      },
    });
    assert.equal(overCap.status, 422);
    assert.equal(overCap.json.error, 'MDF_BUDGET_EXCEEDED');
  });

  await t.test('19. MDF Anti-Duplicate Fraud Guard blocks duplicate normalized vendor invoice', async () => {
    // Seeded Apex claim used EXPO-2026-7712; try "expo 2026 7712" with different casing/punctuation
    const dupInv = await reqJson(baseUrl, 'POST', '/api/mdf/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        budgetId: 'mdf_apex_q4',
        activityName: 'Duplicate Booth Resubmission',
        category: 'TRADESHOW',
        vendorInvoiceNumber: 'expo 2026 7712',
        spendCents: 400000,
        proofSummary: 'Different proof text',
        submittedDate: '2026-12-05',
      },
    });
    assert.equal(dupInv.status, 409);
    assert.equal(dupInv.json.error, 'DUPLICATE_MDF_CLAIM');
    assert.equal(dupInv.json.details.reason, 'DUPLICATE_VENDOR_INVOICE');
  });

  await t.test('20. MDF Anti-Duplicate Fraud Guard blocks duplicate Proof-of-Performance SHA-256 digest', async () => {
    const dupPop = await reqJson(baseUrl, 'POST', '/api/mdf/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        budgetId: 'mdf_nordic_q4',
        activityName: 'Cross-Partner Recycled Receipt',
        category: 'TRADESHOW',
        vendorInvoiceNumber: 'BRAND-NEW-INV-99',
        spendCents: 400000,
        proofSummary: 'Booth photo, badge scan CSV (214 MQLs), paid wire receipt EXPO-2026-7712',
        submittedDate: '2026-12-05',
      },
    });
    assert.equal(dupPop.status, 409);
    assert.equal(dupPop.json.error, 'DUPLICATE_MDF_CLAIM');
    assert.equal(dupPop.json.details.reason, 'DUPLICATE_POP_DIGEST');
  });

  await t.test('21. MDF Dual-Control Approval blocks submitter self-approval & approves via Controller', async () => {
    const claim = await adminClient.submitMdfClaim({
      budgetId: 'mdf_nordic_q4',
      activityName: 'Stockholm Cloud Security Workshop',
      category: 'CUSTOMER_WORKSHOP',
      vendorInvoiceNumber: 'STO-2026-441',
      spendCents: 600000, // 50% = €3,000
      proofSummary: 'Attendee list (48 CIOs) + venue receipt STO-2026-441',
      submittedDate: '2026-12-05',
    });
    assert.equal(claim.reimbursableCents, 300000);

    const selfApp = await reqJson(baseUrl, 'POST', `/api/mdf/claims/${claim.id}/review`, {
      apiKey: DEMO_KEYS.ADMIN,
      body: { decision: 'APPROVED' },
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error, 'SELF_APPROVAL_FORBIDDEN');

    const approved = await controllerClient.reviewMdfClaim(claim.id, 'APPROVED', 'Verified workshop PoP');
    assert.equal(approved.status, 'APPROVED');
    assert.equal(approved.approvedCents, 300000);
  });

  await t.test('22. Ship-and-Debit SPA Billback computes exact integer-cent credit', async () => {
    const claim = await channelClient.submitSpaClaim({
      agreementId: 'agr_apex_spa_q4',
      sku: 'HW-EDGE-900',
      endCustomer: 'Acme Manufacturing',
      distributorInvoiceNumber: 'POS-ACME-4499',
      shipDate: '2026-12-02',
      units: 20, // 20 * ($1,200 - $950) = $5,000
    });
    assert.equal(claim.unitCreditCents, 25000);
    assert.equal(claim.billbackCents, 500000);
    assert.equal(claim.status, 'APPROVED');
  });

  await t.test('23. SPA Guardrails reject unauthorized SKU/customer, bad date window & cap overrun', async () => {
    const unauth = await reqJson(baseUrl, 'POST', '/api/spa/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        agreementId: 'agr_apex_spa_q4',
        sku: 'HW-EDGE-900',
        endCustomer: 'Unauthorized Competitor Inc',
        shipDate: '2026-12-02',
        units: 10,
      },
    });
    assert.equal(unauth.status, 422);
    assert.equal(unauth.json.error, 'SPA_UNAUTHORIZED_ITEM');

    const badDate = await reqJson(baseUrl, 'POST', '/api/spa/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        agreementId: 'agr_apex_spa_q4',
        sku: 'HW-EDGE-900',
        endCustomer: 'Acme Manufacturing',
        shipDate: '2027-01-15',
        units: 10,
      },
    });
    assert.equal(badDate.status, 422);
    assert.equal(badDate.json.error, 'SPA_OUTSIDE_DATE_WINDOW');

    // Already used 40 + 20 = 60 units out of max 200; requesting 150 exceeds cap
    const capOver = await reqJson(baseUrl, 'POST', '/api/spa/claims', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        agreementId: 'agr_apex_spa_q4',
        sku: 'HW-EDGE-900',
        endCustomer: 'Acme Manufacturing',
        shipDate: '2026-12-04',
        units: 150,
      },
    });
    assert.equal(capOver.status, 422);
    assert.equal(capOver.json.error, 'SPA_CAP_EXCEEDED');
  });

  await t.test('24. Consolidated Settlement Statement combines Volume + MDF + SPA accurately', async () => {
    // Post Nordic EU MDF true-up JE and lock Nordic EU Q4 period
    await analystClient.postAccrualJournal('prt_nordic_eu', '2026-Q4', 'Nordic MDF accrual sync');
    await controllerClient.lockPeriodAccrual('prt_nordic_eu', '2026-Q4');

    const stl = await analystClient.generateSettlement('prt_nordic_eu', '2026-Q4', 'CREDIT_MEMO');
    createdSettlementId = stl.id;
    // €5,000 volume + €3,000 MDF + €0 SPA = €8,000 net payable
    assert.equal(stl.volumeRebateCents, 500000);
    assert.equal(stl.mdfReimbursementCents, 300000);
    assert.equal(stl.netPayableCents, 800000);
    assert.equal(stl.status, 'DRAFT');
  });

  await t.test('25. Open Partner Dispute blocks Payout Gate (451) & Settlement Certification (409)', async () => {
    const dspRes = await reqJson(baseUrl, 'POST', '/api/disputes', {
      apiKey: DEMO_KEYS.CHANNEL_OPS,
      body: {
        partnerId: 'prt_nordic_eu',
        period: '2026-Q4',
        settlementId: createdSettlementId,
        category: 'MISSING_INVOICE',
        disputedAmountCents: 150000,
        reason: 'Missing November Stockholm enterprise invoice',
      },
    });
    assert.equal(dspRes.status, 201);
    const disputeId = dspRes.json.dispute.id;

    const gate = await adminClient.evaluatePayoutGate('prt_nordic_eu', '2026-Q4');
    assert.equal(gate.allowed, false);
    assert.equal(gate.status, 451);
    assert.ok(gate.blockers.some((b) => b.code === 'OPEN_DISPUTE_BLOCK'));

    const certBlocked = await reqJson(baseUrl, 'POST', `/api/settlements/${createdSettlementId}/certify`, {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { notes: 'Should block' },
    });
    assert.equal(certBlocked.status, 409);
    assert.equal(certBlocked.json.error, 'OPEN_DISPUTE_BLOCK');

    // Resolve dispute for next test
    const resolved = await reqJson(baseUrl, 'POST', `/api/disputes/${disputeId}/resolve`, {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { notes: 'Invoice verified as Q1 2027 delivery' },
    });
    assert.equal(resolved.status, 200);
    assert.equal(resolved.json.dispute.status, 'RESOLVED');
  });

  await t.test('26. Dual-Control Settlement Certification blocks self-cert & issues RFST1 + Clearance JE', async () => {
    // Generate a second draft by Admin to prove self-cert block
    const adminDraft = await adminClient.generateSettlement('prt_saigon_vn', '2026-Q4', 'ACH_WIRE');
    const selfCert = await reqJson(baseUrl, 'POST', `/api/settlements/${adminDraft.id}/certify`, {
      apiKey: DEMO_KEYS.ADMIN,
      body: { notes: 'Self-cert attempt' },
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Controller certifies Nordic EU settlement prepared by Analyst
    const certified = await controllerClient.certifySettlement(createdSettlementId, 'Reconciled and approved for credit memo');
    assert.equal(certified.settlement.status, 'CERTIFIED');
    assert.equal(certified.clearanceJournal.balanced, true);
    assert.equal(certified.clearanceJournal.totalDebitsCents, 800000);
    assert.equal(certified.clearanceJournal.lines[0].accountCode, '2150');
    assert.equal(certified.clearanceJournal.lines[1].accountCode, '1210');

    certifiedSettlementCert = certified.certificate.token;
    const jwks = await adminClient.getJwks();
    const check = verifySettlementCert(certifiedSettlementCert, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.netPayableCents, 800000);
  });

  await t.test('27. Payout Release Gate returns CLEARED (200) vs BLOCKED (451)', async () => {
    const cleared = await adminClient.evaluatePayoutGate('prt_nordic_eu', '2026-Q4');
    assert.equal(cleared.allowed, true);
    assert.equal(cleared.status, 200);
    assert.equal(cleared.decision, 'CLEARED');

    // Apex Q4 is still unlocked -> BLOCKED (451)
    const blocked = await adminClient.evaluatePayoutGate('prt_apex_na', '2026-Q4');
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.status, 451);
    assert.ok(blocked.blockers.some((b) => b.code === 'PERIOD_ACCRUAL_UNLOCKED'));
  });

  await t.test('28. Dual-Control Exception Waivers (RFWA1) override non-freeze blockers & revoke cleanly', async () => {
    const reqW = await reqJson(baseUrl, 'POST', '/api/governance/waivers', {
      apiKey: DEMO_KEYS.FINANCE_ANALYST,
      body: {
        partnerId: 'prt_apex_na',
        period: '2026-Q4',
        waivedCodes: ['PERIOD_ACCRUAL_UNLOCKED'],
        reason: 'CFO early advance credit authorization before period close',
        ttlDays: 7,
      },
    });
    assert.equal(reqW.status, 201);
    const waiverId = reqW.json.waiver.id;

    // Self-approval test by Admin requesting & approving own waiver
    const adminW = await reqJson(baseUrl, 'POST', '/api/governance/waivers', {
      apiKey: DEMO_KEYS.ADMIN,
      body: { partnerId: 'prt_apex_na', period: '2026-Q4', waivedCodes: ['PERIOD_ACCRUAL_UNLOCKED'], reason: 'Self test' },
    });
    const selfApp = await reqJson(baseUrl, 'POST', `/api/governance/waivers/${adminW.json.waiver.id}/approve`, {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Controller approves Analyst waiver
    const appW = await reqJson(baseUrl, 'POST', `/api/governance/waivers/${waiverId}/approve`, {
      apiKey: DEMO_KEYS.CONTROLLER,
    });
    assert.equal(appW.status, 200);
    const jwks = await adminClient.getJwks();
    assert.equal(verifyWaiverCert(appW.json.certificate.token, jwks).valid, true);

    const clearedByWaiver = await adminClient.evaluatePayoutGate('prt_apex_na', '2026-Q4');
    assert.equal(clearedByWaiver.allowed, true);
    assert.equal(clearedByWaiver.waivedBy, waiverId);

    // Revoke waiver -> gate re-blocks
    await reqJson(baseUrl, 'POST', `/api/governance/waivers/${waiverId}/revoke`, {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { reason: 'Advance settled' },
    });
    const reBlocked = await adminClient.evaluatePayoutGate('prt_apex_na', '2026-Q4');
    assert.equal(reBlocked.allowed, false);
  });

  await t.test('29. Global Finance Audit Freeze (423) overrides waivers and blocks mutations until lifted', async () => {
    const on = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { active: true, reason: 'FY2026 Big-4 external audit cut-off' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.auditFreeze.active, true);

    const gateFrozen = await adminClient.evaluatePayoutGate('prt_nordic_eu', '2026-Q4');
    assert.equal(gateFrozen.allowed, false);
    assert.equal(gateFrozen.status, 423);
    assert.ok(gateFrozen.blockers.some((b) => b.code === 'AUDIT_FREEZE_ACTIVE'));

    const txFrozen = await reqJson(baseUrl, 'POST', '/api/transactions', {
      apiKey: DEMO_KEYS.FINANCE_ANALYST,
      body: { partnerId: 'prt_apex_na', period: '2026-Q4', amountCents: 10000, sku: 'HW-CORE-500' },
    });
    assert.equal(txFrozen.status, 423);
    assert.equal(txFrozen.json.error, 'AUDIT_FREEZE_ACTIVE');

    // Lift freeze
    const off = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { active: false },
    });
    assert.equal(off.json.auditFreeze.active, false);
  });

  await t.test('30. 24-Hour Cooldown Posture Radar Sweep issues RFPS1 & enforces 429 cooldown', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/governance/radar-sweep', {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { period: '2026-Q4' },
    });
    assert.equal(r1.status, 200);
    const jwks = await adminClient.getJwks();
    assert.equal(verifyPostureCert(r1.json.certificate.token, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/governance/radar-sweep', {
      apiKey: DEMO_KEYS.CONTROLLER,
      body: { period: '2026-Q4' },
    });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.error, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('31. Dual-Key Ed25519 JWKS Rotation keeps old certs valid while issuing new kid', async () => {
    const jwksBefore = await adminClient.getJwks();
    const oldKid = jwksBefore.keys[0].kid;

    const rot = await reqJson(baseUrl, 'POST', '/api/security/rotate-signing-key', {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.activeKid, oldKid);
    assert.equal(rot.json.keys.length, 2);

    const jwksAfter = await adminClient.getJwks();
    assert.equal(verifyAgreementCert(signedAgrCert, jwksAfter).valid, true, 'Old RFAG1 cert must remain valid');
    assert.equal(verifySettlementCert(certifiedSettlementCert, jwksAfter).valid, true, 'Old RFST1 cert must remain valid');
  });

  await t.test('32. AES-256-GCM AAD Vault encrypt/decrypt round-trip & SHA-256 integrity', async () => {
    const secretText = 'CONFIDENTIAL MSA ADDENDUM: Apex NA Q4 Tier 3 6% Retroactive Schedule';
    const up = await reqJson(baseUrl, 'POST', '/api/vault/artifacts', {
      apiKey: DEMO_KEYS.ADMIN,
      body: {
        partnerId: 'prt_apex_na',
        referenceId: 'agr_apex_retro_q4',
        category: 'MDF_POP_RECEIPT',
        filename: 'apex-addendum.txt',
        content: secretText,
        legalHold: true,
        retentionYears: 7,
      },
    });
    assert.equal(up.status, 201);
    createdVaultId = up.json.artifact.id;

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.CONTROLLER,
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.artifact.content, secretText);
  });

  await t.test('33. Vault KEK Re-Wrap Rotation re-wraps all partner DEKs seamlessly', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: DEMO_KEYS.ADMIN });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek_v2');
    assert.ok(rot.json.rewrappedDeks >= 1);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.CONTROLLER,
    });
    assert.equal(dec.status, 200);
    assert.ok(dec.json.artifact.content.includes('CONFIDENTIAL MSA ADDENDUM'));
  });

  await t.test('34. Vault AAD/Ciphertext Tamper Detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const art = app.store.getState().vault.artifacts.find((a) => a.id === createdVaultId);
    const origCipher = art.ciphertextHex;
    art.ciphertextHex = (origCipher[0] === 'a' ? 'b' : 'a') + origCipher.slice(1);

    const tamRes = await reqJson(baseUrl, 'GET', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.CONTROLLER,
    });
    assert.equal(tamRes.status, 422);
    assert.equal(tamRes.json.error, 'VAULT_TAMPER_DETECTED');

    // Restore original ciphertext
    art.ciphertextHex = origCipher;
  });

  await t.test('35. Vault 7-Year Legal Hold blocks shred (409) & lifts to allow crypto-shred (410)', async () => {
    const blocked = await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/shred`, {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/legal-hold`, {
      apiKey: DEMO_KEYS.ADMIN,
      body: { legalHold: false },
    });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/shred`, {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.artifact.shredded, true);

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      apiKey: DEMO_KEYS.CONTROLLER,
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.error, 'ARTIFACT_SHREDDED');
  });

  await t.test('36. Zero-Leakage Salted-Scrypt PIN-Gated Partner Portal Auth (RFPP1)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteCode: 'APEX-Q4-PORTAL', pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteCode: 'APEX-Q4-PORTAL', pin: '482910' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('RFPP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('37. Partner Portal Zero-Leakage Isolation blocks cross-partner inspection (403)', async () => {
    const own = await reqJson(baseUrl, 'GET', '/api/portal/summary?period=2026-Q4', { portalToken });
    assert.equal(own.status, 200);
    assert.equal(own.json.partner.id, 'prt_apex_na');

    const cross = await reqJson(baseUrl, 'GET', '/api/portal/summary?period=2026-Q4&partnerId=prt_nordic_eu', {
      portalToken,
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.error, 'PORTAL_CROSS_PARTNER_FORBIDDEN');

    const ownClaim = await reqJson(baseUrl, 'POST', '/api/portal/mdf-claims', {
      portalToken,
      body: {
        budgetId: 'mdf_apex_q4',
        activityName: 'Partner Self-Service Webinar',
        category: 'WEBINAR',
        vendorInvoiceNumber: 'WEB-PORTAL-2026-88',
        spendCents: 400000,
        proofSummary: 'Zoom webinar attendee report (112 leads) + receipt WEB-PORTAL-2026-88',
        submittedDate: '2026-12-05',
      },
    });
    assert.equal(ownClaim.status, 201);
  });

  await t.test('38. Partner Portal Instant JTI Revocation immediately invalidates active session (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: DEMO_KEYS.ADMIN,
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const after = await reqJson(baseUrl, 'GET', '/api/portal/summary?period=2026-Q4', { portalToken });
    assert.equal(after.status, 401);
    assert.equal(after.json.error, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('39. 6-Role Partner-Scoped RBAC isolates VN Partner Manager & restricts Auditor', async () => {
    const vnList = await reqJson(baseUrl, 'GET', '/api/partners', { apiKey: DEMO_KEYS.PARTNER_MANAGER_VN });
    assert.equal(vnList.status, 200);
    assert.equal(vnList.json.partners.length, 1);
    assert.equal(vnList.json.partners[0].id, 'prt_saigon_vn');

    const vnCross = await reqJson(baseUrl, 'GET', '/api/gate/payout?partnerId=prt_apex_na&period=2026-Q4', {
      apiKey: DEMO_KEYS.PARTNER_MANAGER_VN,
    });
    assert.equal(vnCross.status, 403);
    assert.equal(vnCross.json.error, 'PARTNER_SCOPE_FORBIDDEN');

    const audWrite = await reqJson(baseUrl, 'POST', '/api/partners', {
      apiKey: DEMO_KEYS.AUDITOR,
      body: { name: 'Auditor Blocked Corp' },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.error, 'RBAC_FORBIDDEN');
  });

  await t.test('40. Prototype-Pollution Defense blocks __proto__, constructor & prototype keys (400)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/partners', {
      apiKey: DEMO_KEYS.ADMIN,
      rawBody: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
    assert.equal(({}).polluted, undefined);
  });

  await t.test('41. Protocol-First, Obfuscated-IP & Hex IPv4-Mapped IPv6 SSRF Defense', async () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/_INFO').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:7f00:1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('https://erp.partner.example/rebate-hook').allowed, true);
  });

  await t.test('42. Live Dual-Secret HMAC Webhook Delivery, Secret Rotation & Replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const recvPort = receiver.address().port;

    try {
      const wh = await adminClient.registerWebhook({
        url: `http://127.0.0.1:${recvPort}/hook`,
        events: ['partner.registered'],
      });
      const oldSecret = wh.secret;
      const rot = await adminClient.rotateWebhookSecret(wh.id);
      const newSecret = rot.secret;

      await adminClient.registerPartner({
        id: 'prt_webhook_test',
        code: 'WH-TEST',
        name: 'Webhook Verified Partner',
        region: 'NA',
        currency: 'USD',
      });

      assert.equal(received.length, 1);
      const sigHeader = received[0].headers['x-rebateforge-signature'];
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, [newSecret]).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, [oldSecret]).valid, true, 'v1_prev must verify');

      const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: DEMO_KEYS.ADMIN });
      const dlvId = whList.json.deliveries[0].id;
      const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${dlvId}/replay`, {
        apiKey: DEMO_KEYS.ADMIN,
      });
      assert.equal(rep.status, 200);
      assert.equal(received.length, 2);
      assert.equal(received[1].headers['x-rebateforge-replay'], 'true');
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('43. Live Server-Sent Events (/api/events) delivers connected & live event frames', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=${encodeURIComponent(DEMO_KEYS.ADMIN)}`, {
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    const chunk1 = decoder.decode(first.value);
    assert.ok(chunk1.includes('event: connected'));

    // Trigger a live event
    const pPromise = adminClient.registerPartner({
      id: 'prt_sse_test',
      code: 'SSE-01',
      name: 'SSE Live Partner',
      region: 'EU',
      currency: 'EUR',
    });
    const second = await reader.read();
    await pPromise;
    const chunk2 = decoder.decode(second.value);
    assert.ok(chunk2.includes('event: partner.registered'));
    controller.abort();
  });

  await t.test('44. Raw Wire-Byte UTF-8 BOM CSV Export & Formula-Injection Neutralization', async () => {
    await adminClient.registerPartner({
      id: 'prt_csv_evil',
      code: 'EVIL-CSV',
      name: '=HYPERLINK("http://evil.test","Click")',
      region: 'NA',
      currency: 'USD',
    });
    await channelClient.createAgreement({
      partnerId: 'prt_csv_evil',
      name: '+SUM(A1:A99) Evil Formula Program',
      period: '2026-Q4',
      rebateType: 'PER_UNIT_FIXED',
      perUnitCents: 100,
      effectiveFrom: '2026-10-01',
      effectiveTo: '2026-12-31',
    });

    const wireRes = await fetch(`${baseUrl}/api/exports/agreements.csv`, {
      headers: { 'X-API-Key': DEMO_KEYS.ADMIN },
    });
    assert.equal(wireRes.status, 200);
    const bytes = new Uint8Array(await wireRes.arrayBuffer());
    assert.deepEqual(Array.from(bytes.slice(0, 3)), [0xef, 0xbb, 0xbf], 'Must emit raw UTF-8 BOM on wire');
    const csvStr = Buffer.from(bytes).toString('utf8');
    assert.ok(csvStr.includes("'=HYPERLINK("), 'Leading = must be neutralized');
    assert.ok(csvStr.includes("'+SUM(A1:A99)"), 'Leading + must be neutralized');

    const sdkCsv = await adminClient.exportAgreementsCsv();
    assert.deepEqual(Array.from(sdkCsv.rawBytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);
  });

  await t.test('45. XSS-Safe Printable A4 Audit Dossier HTML & Prometheus /metrics', async () => {
    await adminClient.registerPartner({
      id: 'prt_xss_test',
      code: 'XSS-01',
      name: '<script>alert("xss")</script> Partner',
      region: 'NA',
      currency: 'USD',
    });
    const htmlRes = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html?period=2026-Q4', {
      apiKey: DEMO_KEYS.ADMIN,
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const metRes = await reqJson(baseUrl, 'GET', '/metrics');
    assert.equal(metRes.status, 200);
    assert.ok(metRes.text.includes('rebateforge_partners_total'));
    assert.ok(metRes.text.includes('rebateforge_accrual_liability_cents'));
  });

  await t.test('46. Express Middlewares (requireRebatePayoutCleared 451/200 & webhook signature middleware)', async () => {
    const mw = requireRebatePayoutCleared({ client: adminClient });
    let blockedStatus = null;
    let blockedPayload = null;
    await mw(
      { params: { partnerId: 'prt_apex_na' }, query: { period: '2026-Q4' } },
      {
        status(code) {
          blockedStatus = code;
          return {
            json(p) {
              blockedPayload = p;
            },
          };
        },
      },
      () => assert.fail('Blocked partner must not call next()')
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedPayload.error, 'REBATE_PAYOUT_GATE_BLOCKED');

    let passed = false;
    await mw(
      { params: { partnerId: 'prt_nordic_eu' }, query: { period: '2026-Q4' } },
      { status: () => ({ json: () => {} }) },
      () => {
        passed = true;
      }
    );
    assert.equal(passed, true);

    const whMw = rebateForgeWebhookMiddleware({ secret: 'whsec_test_123' });
    let whRejected = null;
    whMw(
      { rawBody: '{"ok":1}', headers: { 'x-rebateforge-signature': 't=1,v1=deadbeef' } },
      {
        status(code) {
          whRejected = code;
          return { json: () => {} };
        },
      },
      () => assert.fail('Invalid webhook must not pass')
    );
    assert.equal(whRejected, 401);
  });

  await t.test('47. Official Async CLI (status, simulate-tier, lint-agreement, rebate-gate 0/2, verify-cert)', async () => {
    const sim = await execFileAsync(process.execPath, [
      CLI_PATH,
      'simulate-tier',
      '--type',
      'RETROACTIVE_TIER',
      '--volume-cents',
      '25000000',
    ]);
    const simJson = JSON.parse(sim.stdout);
    assert.equal(simJson.netRebateCents, 1500000);

    const passGate = await execFileAsync(process.execPath, [
      CLI_PATH,
      'rebate-gate',
      '--partner',
      'prt_nordic_eu',
      '--period',
      '2026-Q4',
      '--url',
      baseUrl,
      '--api-key',
      DEMO_KEYS.ADMIN,
    ]);
    assert.equal(JSON.parse(passGate.stdout).decision, 'CLEARED');

    await assert.rejects(
      execFileAsync(process.execPath, [
        CLI_PATH,
        'rebate-gate',
        '--partner',
        'prt_apex_na',
        '--period',
        '2026-Q4',
        '--url',
        baseUrl,
        '--api-key',
        DEMO_KEYS.ADMIN,
      ]),
      (err) => err.code === 2
    );

    const verCert = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--token',
      certifiedSettlementCert,
      '--prefix',
      'RFST1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(verCert.stdout).valid, true);
  });

  await t.test('48. Strict CSP Security Headers & Static Asset Hygiene (zero inline JS/CSS/handlers/innerHTML)', async () => {
    const page = await fetch(`${baseUrl}/`);
    assert.equal(page.status, 200);
    const csp = page.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));

    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const txt = fs.readFileSync(path.join(PRODUCT_DIR, 'public', f), 'utf8');
      assert.ok(!/<script[^>]*>[^<]+<\/script>/i.test(txt), `${f} must not have inline script`);
      assert.ok(!/<style[\s>]/i.test(txt), `${f} must not have inline style block`);
      assert.ok(!/\sstyle\s*=/i.test(txt), `${f} must not have inline style attribute`);
      assert.ok(!/\son[a-z]+\s*=/i.test(txt), `${f} must not have inline event handlers`);
    }

    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    for (const f of jsFiles) {
      const txt = fs.readFileSync(path.join(PRODUCT_DIR, 'public', f), 'utf8');
      assert.ok(!txt.includes('innerHTML'), `${f} must not use innerHTML`);
    }
  });

  await t.test('49. 100% UI-to-API Route Parity & SHA-256 Tamper-Evident Audit Chain Integrity', async () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPathRegex = /['"`](\/api\/[a-z0-9\-/]+)/gi;
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_DIR, 'public', f), 'utf8');
      let m;
      while ((m = apiPathRegex.exec(src)) !== null) {
        const routePrefix = m[1];
        assert.ok(
          serverSrc.includes(routePrefix) || serverSrc.includes(routePrefix.replace(/\/$/, '')),
          `UI file ${f} references ${routePrefix} which must exist in server.js`
        );
      }
    }

    const audit = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: DEMO_KEYS.ADMIN });
    assert.equal(audit.status, 200);
    assert.equal(audit.json.chain.valid, true);
    assert.ok(audit.json.chain.count >= 25);

    // Verify tamper detection on a cloned audit chain
    const tampered = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    tampered[2].action = 'TAMPERED_ACTION';
    assert.equal(verifyAuditChain(tampered).valid, false);
    assert.equal(verifyAuditChain(tampered).reason, 'HASH_TAMPER_DETECTED');
  });

  await t.test('50. AtomicStore Cold-Restart Disk Persistence preserves full state & audit chain', async () => {
    const beforeAuditCount = app.store.getState().auditLog.length;
    const beforePartnerCount = app.store.getState().partners.length;
    await app.close();

    const restarted = createApp({ dataFile, allowLocalhostWebhooks: true });
    const restartedUrl = await startServer(restarted);
    try {
      const health = await reqJson(restartedUrl, 'GET', '/api/health');
      assert.equal(health.status, 200);
      assert.equal(health.json.partners, beforePartnerCount);

      const audit = await reqJson(restartedUrl, 'GET', '/api/audit', { apiKey: DEMO_KEYS.ADMIN });
      assert.equal(audit.json.chain.valid, true);
      assert.equal(audit.json.chain.count, beforeAuditCount);

      const stl = await reqJson(restartedUrl, 'GET', '/api/settlements', { apiKey: DEMO_KEYS.ADMIN });
      assert.ok(stl.json.settlements.some((s) => s.id === createdSettlementId && s.status === 'CERTIFIED'));
    } finally {
      await restarted.close();
    }
  });
});
