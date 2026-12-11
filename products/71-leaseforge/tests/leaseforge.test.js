'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer, STRICT_CSP, DEMO_KEYS } = require('../src/server');
const { classifyLease, computePresentValueCents } = require('../src/classification-engine');
const { validateOutboundUrl } = require('../src/security');
const {
  LeaseForgeClient,
  verifyCertificate,
  verifyWebhookSignature,
  requirePeriodCloseGate,
  leaseForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_ROOT = path.resolve(__dirname, '..');

async function reqJson(baseUrl, route, options = {}) {
  const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
  if (options.apiKey) headers.Authorization = `Bearer ${options.apiKey}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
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

async function reqRaw(baseUrl, route, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (options.apiKey) headers.Authorization = `Bearer ${options.apiKey}`;
  const res = await fetch(`${baseUrl}${route}`, {
    method: options.method || 'GET',
    headers,
  });
  const buf = Buffer.from(await res.arrayBuffer());
  return { status: res.status, headers: res.headers, buf, text: buf.toString('utf8') };
}

describe('LeaseForge (71-leaseforge) — Commercial ASC 842 & IFRS 16 Verification Suite', () => {
  let server;
  let baseUrl;
  let tmpDir;
  let dataFile;
  let webhookSinkServer;
  let webhookSinkUrl;
  let webhookReceived = [];
  let clientAdmin;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'leaseforge-test-'));
    dataFile = path.join(tmpDir, 'state.json');

    webhookSinkServer = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        webhookReceived.push({
          headers: req.headers,
          rawBody,
          json: JSON.parse(rawBody || '{}'),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ received: true }));
      });
    });
    await new Promise((resolve) => webhookSinkServer.listen(0, '127.0.0.1', resolve));
    const sinkPort = webhookSinkServer.address().port;
    webhookSinkUrl = `http://127.0.0.1:${sinkPort}/hook`;

    server = createServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    baseUrl = `http://127.0.0.1:${port}`;
    clientAdmin = new LeaseForgeClient({ baseUrl, apiKey: DEMO_KEYS.admin });
  });

  after(async () => {
    if (server) await server.closeAll();
    if (webhookSinkServer) await new Promise((resolve) => webhookSinkServer.close(resolve));
    if (tmpDir && fs.existsSync(tmpDir)) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('01. Health endpoint & strict CSP security headers', async () => {
    const res = await reqJson(baseUrl, '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.equal(res.json.product, 'LeaseForge');
    assert.equal(res.json.entities, 2);
    assert.equal(res.json.leases, 5);
    assert.equal(res.headers.get('content-security-policy'), STRICT_CSP);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });

  it('02. ASC 842 5-test classifier distinguishes Operating vs Finance leases + IBR sensitivity', () => {
    const op = classifyLease({
      standard: 'ASC_842',
      termMonths: 60,
      monthlyPaymentCents: 2000000,
      ibrBps: 600,
      fairValueCents: 500000000,
      remainingEconomicLifeMonths: 360,
    });
    assert.equal(op.classification, 'OPERATING');
    assert.equal(op.onBalanceSheet, true);
    assert.equal(op.ibrSensitivity.length, 5);
    // Higher IBR strictly lowers Present Value
    assert.ok(op.ibrSensitivity[0].presentValueCents > op.ibrSensitivity[4].presentValueCents);

    const finByLife = classifyLease({
      standard: 'ASC_842',
      termMonths: 48,
      monthlyPaymentCents: 1000000,
      ibrBps: 650,
      remainingEconomicLifeMonths: 60, // 80% >= 75%
    });
    assert.equal(finByLife.classification, 'FINANCE');
    assert.equal(finByLife.tests.economicLifeMajorPart, true);

    const finByFv = classifyLease({
      standard: 'ASC_842',
      termMonths: 36,
      monthlyPaymentCents: 1000000,
      ibrBps: 600,
      fairValueCents: 35000000, // PV ~33M / 35M >= 90%
    });
    assert.equal(finByFv.classification, 'FINANCE');
    assert.equal(finByFv.tests.fairValueSubstantiallyAll, true);
  });

  it('03. Practical expedients: Short-Term (ASC 842 & IFRS 16) vs IFRS-only Low-Value exemption', () => {
    const st = classifyLease({
      standard: 'ASC_842',
      termMonths: 12,
      monthlyPaymentCents: 300000,
      ibrBps: 600,
      electShortTermExpedient: true,
    });
    assert.equal(st.classification, 'EXEMPT_SHORT_TERM');
    assert.equal(st.onBalanceSheet, false);

    // IFRS 16 Low-Value (<= $5,000) is exempt
    const ifrsLv = classifyLease({
      standard: 'IFRS_16',
      termMonths: 36,
      monthlyPaymentCents: 15000,
      ibrBps: 500,
      fairValueCents: 450000,
      electLowValueExpedient: true,
    });
    assert.equal(ifrsLv.classification, 'EXEMPT_LOW_VALUE');
    assert.equal(ifrsLv.onBalanceSheet, false);

    // ASC 842 MUST NOT permit low-value exemption!
    const ascLv = classifyLease({
      standard: 'ASC_842',
      termMonths: 36,
      monthlyPaymentCents: 15000,
      ibrBps: 500,
      fairValueCents: 450000,
      electLowValueExpedient: true,
    });
    assert.notEqual(ascLv.classification, 'EXEMPT_LOW_VALUE');
    assert.equal(ascLv.onBalanceSheet, true);
  });

  it('04. Advance (annuity due) PV is strictly greater than Arrears (ordinary annuity) PV', () => {
    const flows = Array.from({ length: 24 }, () => 1000000);
    const pvAdv = computePresentValueCents(flows, 600, 'ADVANCE');
    const pvArr = computePresentValueCents(flows, 600, 'ARREARS');
    assert.ok(pvAdv > pvArr);
    // Ratio should be approximately (1 + 0.06/12) = 1.005
    const ratio = pvAdv / pvArr;
    assert.ok(ratio > 1.0045 && ratio < 1.0055);
  });

  it('05. Seeded ASC 842 Operating Lease (lse_sf_hq) achieves zero-penny-drift closing balances & straight-line expense', async () => {
    const res = await reqJson(baseUrl, '/api/leases/lse_sf_hq', { apiKey: DEMO_KEYS.admin });
    assert.equal(res.status, 200);
    const lease = res.json;
    assert.equal(lease.classification, 'OPERATING');
    assert.equal(lease.schedule.length, 60);
    // First 2 months rent-free abatement
    assert.equal(lease.schedule[0].cashPaymentCents, 0);
    assert.equal(lease.schedule[1].cashPaymentCents, 0);
    assert.equal(lease.schedule[2].cashPaymentCents, 2500000);
    // ROU initial = Liability + IDC ($18k) - TI Allowance ($30k)
    assert.equal(
      lease.initialRouAssetCents,
      lease.initialLiabilityCents + 1800000 - 3000000
    );
    // Zero-drift final closing balance
    const last = lease.schedule[lease.schedule.length - 1];
    assert.equal(last.endingLiabilityCents, 0);
    assert.equal(last.endingRouAssetCents, 0);
    // Total lease expense equals total net cash outflow (Payments + IDC - TI)
    assert.equal(
      lease.totalLeaseExpenseCents,
      lease.totalCashPaymentsCents + lease.initialDirectCostsCents - lease.leaseIncentivesCents
    );
    // Period 1..59 operating lease expense is straight-line constant
    assert.equal(lease.schedule[0].totalLeaseExpenseCents, lease.schedule[25].totalLeaseExpenseCents);
  });

  it('06. Seeded ASC 842 Finance Lease (lse_gpu_cluster) & IFRS 16 Lease (lse_berlin_hub) achieve zero-drift & front-loaded expense', async () => {
    const finRes = await reqJson(baseUrl, '/api/leases/lse_gpu_cluster', { apiKey: DEMO_KEYS.admin });
    assert.equal(finRes.status, 200);
    const fin = finRes.json;
    assert.equal(fin.classification, 'FINANCE');
    assert.equal(fin.schedule[fin.schedule.length - 1].endingLiabilityCents, 0);
    assert.equal(fin.schedule[fin.schedule.length - 1].endingRouAssetCents, 0);
    // Front-loaded expense: period 1 total expense > final period total expense
    assert.ok(fin.schedule[0].totalLeaseExpenseCents > fin.schedule[fin.schedule.length - 2].totalLeaseExpenseCents);

    const ifrsRes = await reqJson(baseUrl, '/api/leases/lse_berlin_hub', { apiKey: DEMO_KEYS.admin });
    assert.equal(ifrsRes.status, 200);
    assert.equal(ifrsRes.json.classification, 'IFRS16_FINANCE');
    assert.equal(ifrsRes.json.schedule[ifrsRes.json.schedule.length - 1].endingLiabilityCents, 0);
    assert.equal(ifrsRes.json.schedule[ifrsRes.json.schedule.length - 1].endingRouAssetCents, 0);
  });

  it('07. Current (Short-Term) + Non-Current (Long-Term) liability split sums exactly to Ending Liability every month', async () => {
    const res = await reqJson(baseUrl, '/api/leases/lse_sf_hq', { apiKey: DEMO_KEYS.admin });
    for (const r of res.json.schedule) {
      assert.equal(r.shortTermLiabilityCents + r.longTermLiabilityCents, r.endingLiabilityCents);
      assert.ok(r.shortTermLiabilityCents >= 0);
      assert.ok(r.longTermLiabilityCents >= 0);
    }
    // In final 12 months, long-term liability must be 0
    assert.equal(res.json.schedule[50].longTermLiabilityCents, 0);
  });

  it('08. Ed25519 LFSC1 schedule certificate verifies offline via /.well-known/leaseforge-keys.json JWKS', async () => {
    const leaseRes = await reqJson(baseUrl, '/api/leases/lse_sf_hq', { apiKey: DEMO_KEYS.admin });
    const jwksRes = await reqJson(baseUrl, '/.well-known/leaseforge-keys.json');
    assert.equal(jwksRes.status, 200);
    const verified = verifyCertificate(leaseRes.json.scheduleCertificate.token, jwksRes.json);
    assert.equal(verified.valid, true);
    assert.equal(verified.prefix, 'LFSC1');
    assert.equal(verified.payload.leaseId, 'lse_sf_hq');

    // Tampered token must fail verification
    const tampered = `${leaseRes.json.scheduleCertificate.token.slice(0, -4)}AAAA`;
    const bad = verifyCertificate(tampered, jwksRes.json);
    assert.equal(bad.valid, false);
  });

  it('09. ASC 842-20-50 Footnote Disclosures & 5-Year Undiscounted Maturity Analysis reconcile penny-for-penny to Balance Sheet', async () => {
    const res = await reqJson(baseUrl, '/api/footnotes?entityId=ent_us_hq&asOfPeriodYm=2026-12', {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(res.status, 200);
    const fn = res.json;
    assert.equal(fn.maturityAnalysis.reconcilesExactToBalanceSheet, true);
    assert.equal(
      fn.maturityAnalysis.reconciledLeaseLiabilityCents,
      fn.balanceSheetSummary.totalLeaseLiabilityCents
    );
    assert.ok(fn.maturityAnalysis.year1Cents > 0);
    assert.ok(fn.maturityAnalysis.year2Cents > 0);
    assert.ok(fn.maturityAnalysis.lessImputedInterestCents > 0);
    assert.ok(fn.weightedAverages.combinedRemainingTermMonths > 0);
    assert.ok(fn.weightedAverages.combinedDiscountRateBps > 0);
  });

  it('10. Zero-Drift Double-Entry Journal Entries (Initial Recognition + Monthly Accrual) balance exactly', async () => {
    const res = await reqJson(baseUrl, '/api/journal-entries?entityId=ent_us_hq&periodYm=2026-01', {
      apiKey: DEMO_KEYS.controller,
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.trialBalanceZeroDrift, true);
    assert.equal(res.json.grandTotalDebitCents, res.json.grandTotalCreditCents);
    assert.ok(res.json.entryCount >= 4);
    for (const je of res.json.entries) {
      assert.equal(je.balanced, true);
      assert.equal(je.totalDebitCents, je.totalCreditCents);
    }
  });

  it('11. Period Close Lock enforces Strict SoD (409 SELF_APPROVAL_FORBIDDEN) and issues Ed25519 LFJE1 cert', async () => {
    const sub = await reqJson(baseUrl, '/api/period-closes', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: { entityId: 'ent_us_hq', periodYm: '2026-01', notes: 'Jan 2026 close' },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.status, 'PENDING_LOCK');

    // Controller cannot self-lock their own prepared close
    const selfLock = await reqJson(baseUrl, `/api/period-closes/${sub.json.id}/lock`, {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
    });
    assert.equal(selfLock.status, 409);
    assert.equal(selfLock.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // CFO locks the period close -> issues LFJE1
    const cfoLock = await reqJson(baseUrl, `/api/period-closes/${sub.json.id}/lock`, {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
    });
    assert.equal(cfoLock.status, 200);
    assert.equal(cfoLock.json.status, 'LOCKED');
    assert.equal(cfoLock.json.certificate.prefix, 'LFJE1');

    const jwks = (await reqJson(baseUrl, '/.well-known/leaseforge-keys.json')).json;
    assert.equal(verifyCertificate(cfoLock.json.certificate.token, jwks).valid, true);
  });

  it('12. Locked period blocks retroactive lease modification (423 PERIOD_CLOSED_LOCKED)', async () => {
    // 2026-01 is locked; modifying at effectivePeriod=2 (2026-02) works, but let's lock 2026-02 first to test period 2 block
    const subFeb = await reqJson(baseUrl, '/api/period-closes', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: { entityId: 'ent_us_hq', periodYm: '2026-02' },
    });
    assert.equal(subFeb.status, 201);
    const lockFeb = await reqJson(baseUrl, `/api/period-closes/${subFeb.json.id}/lock`, {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
    });
    assert.equal(lockFeb.status, 200);

    // Attempt modification effective period 2 (2026-02) -> MUST return 423 PERIOD_CLOSED_LOCKED
    const blocked = await reqJson(baseUrl, '/api/leases/lse_sf_hq/modifications', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        modificationType: 'RENT_CONCESSION',
        effectivePeriod: 2,
        newMonthlyPaymentCents: 2400000,
        newIbrBps: 650,
      },
    });
    assert.equal(blocked.status, 423);
    assert.equal(blocked.json.code, 'PERIOD_CLOSED_LOCKED');
  });

  it('13. Dual-Control CFO Waiver (LFWA1) enforces SoD and unlocks locked-period adjustment', async () => {
    const reqWav = await reqJson(baseUrl, '/api/waivers', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        entityId: 'ent_us_hq',
        waiverType: 'LOCKED_PERIOD_REOPEN',
        periodYm: '2026-02',
        justification: 'Auditor requested prior-period rent abatement adjustment',
      },
    });
    assert.equal(reqWav.status, 201);

    // Accountant/Controller cannot approve waiver (role check) & requester cannot self-approve
    const badRole = await reqJson(baseUrl, `/api/waivers/${reqWav.json.id}/approve`, {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
    });
    assert.equal(badRole.status, 403);

    // CFO approves -> LFWA1 cert issued
    const approved = await reqJson(baseUrl, `/api/waivers/${reqWav.json.id}/approve`, {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.status, 'APPROVED');
    assert.equal(approved.json.certificate.prefix, 'LFWA1');
  });

  it('14. Material Lease Modification (Term Extension) requires Dual-Control SoD approval & issues LFMD1', async () => {
    const created = await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        id: 'lse_ext_test',
        entityId: 'ent_us_hq',
        contractCode: 'US-EXT-001',
        name: 'Denver Sales Office',
        lessorName: 'MileHigh Towers',
        standard: 'ASC_842',
        commencementDate: '2026-01-01',
        termMonths: 24,
        monthlyPaymentCents: 1000000,
        ibrBps: 600,
      },
    });
    assert.equal(created.status, 201);

    // Extend remaining term at period 13 from 12 months to 36 months (material > $25k)
    const prop = await reqJson(baseUrl, '/api/leases/lse_ext_test/modifications', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        modificationType: 'TERM_EXTENSION',
        effectivePeriod: 13,
        newRemainingTermMonths: 36,
        newMonthlyPaymentCents: 1050000,
        newIbrBps: 675,
        reason: 'Exercised 2-year renewal option',
      },
    });
    assert.equal(prop.status, 201);
    assert.equal(prop.json.modification.status, 'PENDING_APPROVAL');

    // Self-approval blocked
    const selfApp = await reqJson(
      baseUrl,
      `/api/leases/lse_ext_test/modifications/${prop.json.modification.id}/approve`,
      { method: 'POST', apiKey: DEMO_KEYS.controller }
    );
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // CFO approves -> applies remeasurement, bumps to v2, zeroes final balance, issues LFMD1
    const cfoApp = await reqJson(
      baseUrl,
      `/api/leases/lse_ext_test/modifications/${prop.json.modification.id}/approve`,
      { method: 'POST', apiKey: DEMO_KEYS.cfo }
    );
    assert.equal(cfoApp.status, 200);
    assert.equal(cfoApp.json.modification.status, 'APPLIED');
    assert.equal(cfoApp.json.modification.certificate.prefix, 'LFMD1');
    assert.equal(cfoApp.json.lease.version, 2);
    assert.equal(cfoApp.json.lease.termMonths, 48); // 12 prior + 36 new
    assert.equal(cfoApp.json.lease.schedule[47].endingLiabilityCents, 0);
    assert.equal(cfoApp.json.lease.schedule[47].endingRouAssetCents, 0);
  });

  it('15. Partial Termination (50% scope reduction) recognizes proportionate Gain/Loss & balanced Modification JE', async () => {
    const cr = await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        id: 'lse_partial_test',
        entityId: 'ent_us_hq',
        contractCode: 'US-PRT-001',
        name: 'Seattle Two-Floor Office',
        lessorName: 'Emerald REIT',
        standard: 'ASC_842',
        commencementDate: '2026-01-01',
        termMonths: 36,
        monthlyPaymentCents: 2000000,
        rentFreeMonths: 3, // creates divergence between Liability & ROU so partial termination yields non-zero P&L gain/loss
        ibrBps: 650,
      },
    });
    assert.equal(cr.status, 201);

    const mod = await reqJson(baseUrl, '/api/leases/lse_partial_test/modifications', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        modificationType: 'PARTIAL_TERMINATION',
        effectivePeriod: 13,
        scopeReductionBps: 5000, // Give back 50% of floorspace
        newMonthlyPaymentCents: 1000000,
        newIbrBps: 700,
        reason: 'Surrendered Floor 2 space',
      },
    });
    assert.equal(mod.status, 201);
    const approved = await reqJson(
      baseUrl,
      `/api/leases/lse_partial_test/modifications/${mod.json.modification.id}/approve`,
      { method: 'POST', apiKey: DEMO_KEYS.cfo }
    );
    assert.equal(approved.status, 200);
    assert.notEqual(approved.json.modification.gainLossCents, 0);

    // Check modification JE in 2027-01 (period 13) balances to 0 drift
    const jeRes = await reqJson(baseUrl, '/api/journal-entries?entityId=ent_us_hq&periodYm=2027-01', {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(jeRes.status, 200);
    assert.equal(jeRes.json.trialBalanceZeroDrift, true);
    assert.ok(jeRes.json.entries.some((e) => e.entryType === 'MODIFICATION_PARTIAL_TERMINATION'));
  });

  it('16. Full Early Termination with penalty derecognizes ROU & Liability to 0 and marks lease TERMINATED', async () => {
    const cr = await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        id: 'lse_full_term',
        entityId: 'ent_us_hq',
        contractCode: 'US-TRM-001',
        name: 'Miami Branch Office',
        lessorName: 'Bayfront Holdings',
        standard: 'ASC_842',
        commencementDate: '2026-01-01',
        termMonths: 24,
        monthlyPaymentCents: 500000,
        ibrBps: 600,
      },
    });
    assert.equal(cr.status, 201);

    const mod = await reqJson(baseUrl, '/api/leases/lse_full_term/modifications', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        modificationType: 'FULL_TERMINATION',
        effectivePeriod: 13,
        terminationPenaltyCents: 1500000,
        reason: 'Early buyout executed',
      },
    });
    assert.equal(mod.status, 201);
    const app = await reqJson(
      baseUrl,
      `/api/leases/lse_full_term/modifications/${mod.json.modification.id}/approve`,
      { method: 'POST', apiKey: DEMO_KEYS.cfo }
    );
    assert.equal(app.status, 200);
    assert.equal(app.json.lease.status, 'TERMINATED');
    assert.equal(app.json.lease.schedule.length, 12); // Only periods 1..12 preserved

    const jeRes = await reqJson(baseUrl, '/api/journal-entries?entityId=ent_us_hq&periodYm=2027-01', {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(jeRes.json.trialBalanceZeroDrift, true);
    assert.ok(jeRes.json.entries.some((e) => e.entryType === 'MODIFICATION_FULL_TERMINATION'));
  });

  it('17. ASC 360 ROU Impairment writes down ROU asset and switches operating lease ROU amort to straight-line', async () => {
    const cr = await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        id: 'lse_impair_test',
        entityId: 'ent_us_hq',
        contractCode: 'US-IMP-001',
        name: 'Chicago Abandoned Floor',
        lessorName: 'Loop Realty',
        standard: 'ASC_842',
        commencementDate: '2026-01-01',
        termMonths: 24,
        monthlyPaymentCents: 800000,
        ibrBps: 600,
      },
    });
    assert.equal(cr.status, 201);

    const mod = await reqJson(baseUrl, '/api/leases/lse_impair_test/modifications', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        modificationType: 'IMPAIRMENT',
        effectivePeriod: 7,
        impairmentWriteDownCents: 4000000, // $40k impairment write-down
        reason: 'ASC 360 sublease market drop',
      },
    });
    assert.equal(mod.status, 201);
    const app = await reqJson(
      baseUrl,
      `/api/leases/lse_impair_test/modifications/${mod.json.modification.id}/approve`,
      { method: 'POST', apiKey: DEMO_KEYS.cfo }
    );
    assert.equal(app.status, 200);
    assert.equal(app.json.modification.impairmentLossCents, 4000000);
    assert.equal(app.json.modification.liabilityAdjustmentCents, 0);
    // Subsequent ROU amortization (period 7 vs period 15) is straight-line constant per ASC 842-20-25-7!
    const sched = app.json.lease.schedule;
    assert.equal(sched[6].rouAmortizationCents, sched[14].rouAmortizationCents);
    assert.equal(sched[23].endingRouAssetCents, 0);
  });

  it('18. Pending material modification blocks period close submission (409 PENDING_MODIFICATIONS_BLOCK_CLOSE)', async () => {
    const cr = await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        id: 'lse_pending_block',
        entityId: 'ent_eu_sub',
        contractCode: 'EU-BLK-001',
        name: 'Munich Annex',
        lessorName: 'Bavaria Immo',
        standard: 'IFRS_16',
        commencementDate: '2026-01-01',
        termMonths: 36,
        monthlyPaymentCents: 900000,
        ibrBps: 500,
      },
    });
    assert.equal(cr.status, 201);

    const mod = await reqJson(baseUrl, '/api/leases/lse_pending_block/modifications', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        modificationType: 'TERM_EXTENSION',
        effectivePeriod: 4, // 2026-04
        newRemainingTermMonths: 48,
        newMonthlyPaymentCents: 950000,
        newIbrBps: 525,
      },
    });
    assert.equal(mod.status, 201);
    assert.equal(mod.json.modification.status, 'PENDING_APPROVAL');

    const closeAttempt = await reqJson(baseUrl, '/api/period-closes', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: { entityId: 'ent_eu_sub', periodYm: '2026-04' },
    });
    assert.equal(closeAttempt.status, 409);
    assert.equal(closeAttempt.json.code, 'PENDING_MODIFICATIONS_BLOCK_CLOSE');

    // Approve pending mod to leave state clean
    const app = await reqJson(
      baseUrl,
      `/api/leases/lse_pending_block/modifications/${mod.json.modification.id}/approve`,
      { method: 'POST', apiKey: DEMO_KEYS.cfo }
    );
    assert.equal(app.status, 200);
  });

  it('19. Close Gate returns BLOCK for unlocked period and ALLOW for locked period', async () => {
    const allowRes = await reqJson(baseUrl, '/api/gate/close', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { entityId: 'ent_us_hq', periodYm: '2026-01' },
    });
    assert.equal(allowRes.status, 200);
    assert.equal(allowRes.json.decision, 'ALLOW');
    assert.equal(allowRes.json.allowed, true);

    const blockRes = await reqJson(baseUrl, '/api/gate/close', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { entityId: 'ent_us_hq', periodYm: '2026-12' },
    });
    assert.equal(blockRes.status, 200);
    assert.equal(blockRes.json.decision, 'BLOCK');
    assert.equal(blockRes.json.allowed, false);
    assert.ok(blockRes.json.blockers.some((b) => b.code === 'PERIOD_NOT_LOCKED'));
  });

  it('20. Covenant & Renewal Radar Sweep detects renewal deadline + unlocked close and respects 24h LFPS1 cooldown', async () => {
    const s1 = await reqJson(baseUrl, '/api/radar/sweep', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: { entityId: 'ent_us_hq', asOfPeriodYm: '2026-12', referenceDate: '2026-12-10' },
    });
    assert.equal(s1.status, 200);
    assert.ok(s1.json.alerts.some((a) => a.code === 'RENEWAL_NOTICE_DEADLINE'));
    assert.ok(s1.json.alerts.some((a) => a.code === 'PERIOD_CLOSE_UNLOCKED'));
    assert.equal(s1.json.certificateCooldownActive, false);
    assert.equal(s1.json.certificate.prefix, 'LFPS1');

    // Immediate second sweep activates 24h cooldown
    const s2 = await reqJson(baseUrl, '/api/radar/sweep', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: { entityId: 'ent_us_hq', asOfPeriodYm: '2026-12', referenceDate: '2026-12-10' },
    });
    assert.equal(s2.status, 200);
    assert.equal(s2.json.certificateCooldownActive, true);
    assert.equal(s2.json.certificate, null);
  });

  it('21. AES-256-GCM AAD Contract Vault encrypts, decrypts, and blocks shredding under 7-yr SOX Legal Hold (409)', async () => {
    const up = await reqJson(baseUrl, '/api/vault/artifacts', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        entityId: 'ent_us_hq',
        leaseId: 'lse_sf_hq',
        category: 'IBR_MEMO',
        filename: 'Q1-2026-IBR-Treasury-Memo.txt',
        content: 'Treasury IBR benchmark memorandum: 6.50% secured 5-year borrowing rate.',
        legalHold: true,
      },
    });
    assert.equal(up.status, 201);
    const artId = up.json.id;

    const dec = await reqJson(baseUrl, `/api/vault/artifacts/${artId}/decrypt`, {
      apiKey: DEMO_KEYS.auditor,
    });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /6\.50% secured/);

    // Shred blocked while legalHold is active
    const shredBlocked = await reqJson(baseUrl, `/api/vault/artifacts/${artId}/shred`, {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
      body: { reason: 'cleanup' },
    });
    assert.equal(shredBlocked.status, 409);
    assert.equal(shredBlocked.json.code, 'LEGAL_HOLD_ACTIVE');
  });

  it('22. Vault KEK Rotation re-wraps entity DEKs seamlessly and crypto-shredding returns 410 ARTIFACT_SHREDDED', async () => {
    const up = await reqJson(baseUrl, '/api/vault/artifacts', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        entityId: 'ent_us_hq',
        category: 'APPRAISAL',
        filename: 'temp-appraisal.txt',
        content: 'Confidential fair value appraisal draft.',
        legalHold: false,
      },
    });
    assert.equal(up.status, 201);
    const artId = up.json.id;

    const rot = await reqJson(baseUrl, '/api/vault/rotate-kek', {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek_v2');
    assert.ok(rot.json.rewrappedDeks >= 1);

    // Still decrypts cleanly after KEK rotation
    const dec = await reqJson(baseUrl, `/api/vault/artifacts/${artId}/decrypt`, {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'Confidential fair value appraisal draft.');

    // Crypto-shred succeeds when legal hold is false -> subsequent decrypt returns 410
    const sh = await reqJson(baseUrl, `/api/vault/artifacts/${artId}/shred`, {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
      body: { reason: 'Draft superseded' },
    });
    assert.equal(sh.status, 200);
    assert.equal(sh.json.shredded, true);

    const afterShred = await reqJson(baseUrl, `/api/vault/artifacts/${artId}/decrypt`, {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.json.code, 'ARTIFACT_SHREDDED');
  });

  it('23. Vault AAD/ciphertext tamper detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const up = await reqJson(baseUrl, '/api/vault/artifacts', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        entityId: 'ent_us_hq',
        category: 'AMENDMENT',
        filename: 'tamper-test.txt',
        content: 'Original tamper-sensitive lease clause.',
        legalHold: false,
      },
    });
    const artId = up.json.id;
    const rec = server.store.getState().vault.artifacts.find((a) => a.id === artId);
    const savedHex = rec.ciphertextHex;
    // Flip first hex nibble to simulate disk tampering
    rec.ciphertextHex = (savedHex[0] === 'a' ? 'b' : 'a') + savedHex.slice(1);

    const dec = await reqJson(baseUrl, `/api/vault/artifacts/${artId}/decrypt`, {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');

    // Restore so state stays healthy
    rec.ciphertextHex = savedHex;
  });

  it('24. Zero-Leakage Salted-Scrypt PIN-Gated CPA Portal (LFCP1) + PBC notes + instant JTI revocation', async () => {
    const inv = await reqJson(baseUrl, '/api/portal/invites', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: {
        entityId: 'ent_us_hq',
        auditorFirm: 'PwC Assurance LLP',
        auditorEmail: 'lead@pwc-audit.example',
        pin: '942842',
        asOfPeriodYm: '2026-12',
      },
    });
    assert.equal(inv.status, 201);

    // Wrong PIN rejected
    const badPin = await reqJson(baseUrl, '/api/portal/auth', {
      method: 'POST',
      body: { inviteCode: inv.json.inviteCode, pin: '000000' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'PORTAL_PIN_INVALID');

    // Correct PIN issues LFCP1 token
    const okAuth = await reqJson(baseUrl, '/api/portal/auth', {
      method: 'POST',
      body: { inviteCode: inv.json.inviteCode, pin: '942842' },
    });
    assert.equal(okAuth.status, 200);
    assert.ok(okAuth.json.token.startsWith('LFCP1.'));

    // Fetch zero-leakage workpaper view
    const wp = await reqJson(baseUrl, '/api/portal/workpaper', {
      apiKey: okAuth.json.token,
    });
    assert.equal(wp.status, 200);
    assert.equal(wp.json.entity.id, 'ent_us_hq');
    const serialized = JSON.stringify(wp.json);
    assert.equal(serialized.includes('ent_eu_sub'), false, 'Must not leak other entity');
    assert.equal(serialized.includes('lf_adm_'), false, 'Must not leak internal API keys');
    assert.equal(serialized.includes('whsec_'), false, 'Must not leak webhook secrets');
    assert.equal(serialized.includes('keyHex'), false, 'Must not leak vault KEKs');

    // Post PBC comment
    const pbc = await reqJson(baseUrl, '/api/portal/comments', {
      method: 'POST',
      apiKey: okAuth.json.token,
      body: { message: 'Tied 5-year maturity schedule to trial balance; zero variance.' },
    });
    assert.equal(pbc.status, 201);

    // Instant JTI revocation
    const rev = await reqJson(baseUrl, '/api/portal/revoke', {
      method: 'POST',
      apiKey: DEMO_KEYS.controller,
      body: { jti: okAuth.json.jti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, '/api/portal/workpaper', {
      apiKey: okAuth.json.token,
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  it('25. Dual-Key Ed25519 JWKS Rotation keeps older LFSC1 certificates verifiable alongside new certs', async () => {
    const oldCertToken = (await reqJson(baseUrl, '/api/leases/lse_sf_hq', { apiKey: DEMO_KEYS.admin })).json
      .scheduleCertificate.token;

    const rot = await reqJson(baseUrl, '/api/security/rotate-jwks', {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
    });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.keys.length >= 2);

    const jwks = (await reqJson(baseUrl, '/.well-known/leaseforge-keys.json')).json;
    assert.equal(verifyCertificate(oldCertToken, jwks).valid, true);
  });

  it('26. 6-Role Entity-Scoped RBAC blocks unauthorized roles and cross-entity access', async () => {
    // Unauthenticated rejected
    assert.equal((await reqJson(baseUrl, '/api/leases')).status, 401);

    // Readonly cannot create leases
    const roCreate = await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.readonly,
      body: { entityId: 'ent_us_hq', termMonths: 12, monthlyPaymentCents: 100000, ibrBps: 500, commencementDate: '2026-01-01' },
    });
    assert.equal(roCreate.status, 403);
    assert.equal(roCreate.json.code, 'FORBIDDEN_ROLE');

    // Accountant scoped to ent_us_hq cannot read ent_eu_sub lease
    const crossEnt = await reqJson(baseUrl, '/api/leases/lse_berlin_hub', {
      apiKey: DEMO_KEYS.accountant,
    });
    assert.equal(crossEnt.status, 403);
    assert.equal(crossEnt.json.code, 'ENTITY_SCOPE_FORBIDDEN');

    // Dynamic API key creation works for admin
    const newKey = await reqJson(baseUrl, '/api/keys', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { name: 'EU Readonly', role: 'readonly', entityIds: ['ent_eu_sub'] },
    });
    assert.equal(newKey.status, 201);
    assert.ok(newKey.json.apiKey.startsWith('lf_ro_'));
    const euRead = await reqJson(baseUrl, '/api/leases/lse_berlin_hub', { apiKey: newKey.json.apiKey });
    assert.equal(euRead.status, 200);
  });

  it('27. Protocol-first SSRF Guard blocks file://, gopher://, metadata, private IPs, obfuscated IPs & credentials', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/_INFO').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/computeMetadata').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://10.0.0.5/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.acme-erp.example/leaseforge').allowed, true);
  });

  it('28. Prototype pollution guard blocks __proto__ and constructor payload injection', async () => {
    const rawRes = await fetch(`${baseUrl}/api/classify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${DEMO_KEYS.admin}`,
        'Content-Type': 'application/json',
      },
      body: '{"__proto__":{"polluted":true},"termMonths":12,"monthlyPaymentCents":1000,"ibrBps":500}',
    });
    const json = await rawRes.json();
    assert.equal(rawRes.status, 400);
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  it('29. Live Dual-Secret HMAC-SHA256 Webhooks deliver, verify via SDK, rotate secret, and replay', async () => {
    webhookReceived = [];
    const reg = await reqJson(baseUrl, '/api/webhooks', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { url: webhookSinkUrl, events: ['lease.created'], entityId: 'ent_us_hq' },
    });
    assert.equal(reg.status, 201);
    const oldSecret = reg.json.secret;
    const whId = reg.json.id;

    // Trigger lease.created webhook
    const cr = await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        id: 'lse_wh_trigger',
        entityId: 'ent_us_hq',
        contractCode: 'US-WH-001',
        name: 'Webhook Trigger Lease',
        lessorName: 'Hook Lessor',
        standard: 'ASC_842',
        commencementDate: '2026-01-01',
        termMonths: 12,
        monthlyPaymentCents: 200000,
        ibrBps: 500,
        electShortTermExpedient: true,
      },
    });
    assert.equal(cr.status, 201);
    assert.equal(webhookReceived.length, 1);

    const firstDelivery = webhookReceived[0];
    const sigCheck = verifyWebhookSignature(
      firstDelivery.rawBody,
      firstDelivery.headers['x-leaseforge-signature'],
      oldSecret
    );
    assert.equal(sigCheck.valid, true);

    // Rotate secret -> replay includes both v1 (new) and v1_prev (old)
    const rot = await reqJson(baseUrl, `/api/webhooks/${whId}/rotate-secret`, {
      method: 'POST',
      apiKey: DEMO_KEYS.cfo,
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    const listWh = await reqJson(baseUrl, '/api/webhooks', { apiKey: DEMO_KEYS.admin });
    const dlvId = listWh.json.deliveries[listWh.json.deliveries.length - 1].id;
    const rep = await reqJson(baseUrl, `/api/webhooks/deliveries/${dlvId}/replay`, {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.status, 'DELIVERED');
    assert.equal(webhookReceived.length, 2);

    const replaySig = webhookReceived[1].headers['x-leaseforge-signature'];
    assert.equal(verifyWebhookSignature(webhookReceived[1].rawBody, replaySig, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(webhookReceived[1].rawBody, replaySig, oldSecret).valid, true);
  });

  it('30. Live SSE Stream (/api/stream) broadcasts real-time lease events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(DEMO_KEYS.admin)}`, {
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Read initial connected event
    const chunk1 = await reader.read();
    const text1 = decoder.decode(chunk1.value);
    assert.match(text1, /event: connected/);

    // Trigger an event while SSE connected
    await reqJson(baseUrl, '/api/radar/sweep', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: { entityId: 'ent_us_hq', asOfPeriodYm: '2026-12' },
    });

    const chunk2 = await reader.read();
    const text2 = decoder.decode(chunk2.value);
    assert.match(text2, /event: radar\.sweep/);
    controller.abort();
  });

  it('31. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) & Excel formula-injection neutralization across all 3 CSV exports', async () => {
    // Create a lease with formula-injection attempt in name
    await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        id: 'lse_csv_inj',
        entityId: 'ent_us_hq',
        contractCode: '=CMD|calc',
        name: '+SUM(1,1) Dangerous Lease',
        lessorName: '@EVIL',
        standard: 'ASC_842',
        commencementDate: '2026-01-01',
        termMonths: 6,
        monthlyPaymentCents: 100000,
        ibrBps: 500,
        electShortTermExpedient: true,
      },
    });

    for (const route of [
      '/api/exports/schedules.csv?entityId=ent_us_hq',
      '/api/exports/journal-entries.csv?entityId=ent_us_hq&periodYm=2026-01',
      '/api/exports/maturity-footnote.csv?entityId=ent_us_hq&asOfPeriodYm=2026-12',
    ]) {
      const raw = await reqRaw(baseUrl, route, { apiKey: DEMO_KEYS.admin });
      assert.equal(raw.status, 200);
      assert.equal(raw.buf[0], 0xef, `BOM byte 0 missing on ${route}`);
      assert.equal(raw.buf[1], 0xbb, `BOM byte 1 missing on ${route}`);
      assert.equal(raw.buf[2], 0xbf, `BOM byte 2 missing on ${route}`);
    }

    const schedCsv = await reqRaw(baseUrl, '/api/exports/schedules.csv?entityId=ent_us_hq', {
      apiKey: DEMO_KEYS.admin,
    });
    assert.ok(schedCsv.text.includes("'=CMD|calc"), 'Formula cell must be single-quote neutralized');
    assert.ok(schedCsv.text.includes("'+SUM(1,1) Dangerous Lease"), 'Plus formula must be neutralized');
  });

  it('32. XSS-Safe A4 HTML Footnote Pack & Single-Lease Workpaper HTML escape script tags', async () => {
    await reqJson(baseUrl, '/api/leases', {
      method: 'POST',
      apiKey: DEMO_KEYS.admin,
      body: {
        id: 'lse_xss_test',
        entityId: 'ent_us_hq',
        contractCode: 'US-XSS-1',
        name: '<script>alert("xss")</script> Office',
        lessorName: '<b>Lessor</b>',
        standard: 'ASC_842',
        commencementDate: '2026-01-01',
        termMonths: 6,
        monthlyPaymentCents: 100000,
        ibrBps: 500,
        electShortTermExpedient: true,
      },
    });

    const pack = await reqRaw(baseUrl, '/api/exports/audit-pack.html?entityId=ent_us_hq&asOfPeriodYm=2026-12', {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(pack.status, 200);
    assert.equal(pack.text.includes('<script>alert'), false);
    assert.ok(pack.text.includes('&lt;script&gt;alert'));

    const wp = await reqRaw(baseUrl, '/api/leases/lse_xss_test/workpaper.html', {
      apiKey: DEMO_KEYS.admin,
    });
    assert.equal(wp.status, 200);
    assert.equal(wp.text.includes('<script>alert'), false);
    assert.ok(wp.text.includes('&lt;script&gt;alert'));
  });

  it('33. Forensic JSON Bundle, Prometheus /metrics, Public Posture Widget API & SHA-256 Audit Chain integrity', async () => {
    const forensic = await reqJson(baseUrl, '/api/exports/forensic.json', { apiKey: DEMO_KEYS.auditor });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.json.auditChainVerification.valid, true);
    assert.ok(forensic.json.auditChainVerification.count > 10);

    const prom = await reqRaw(baseUrl, '/metrics');
    assert.equal(prom.status, 200);
    assert.match(prom.text, /leaseforge_leases_total \d+/);
    assert.match(prom.text, /leaseforge_period_closes_locked \d+/);

    const pub = await reqJson(baseUrl, '/api/public/posture?entityId=ent_us_hq&asOfPeriodYm=2026-01');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.closeGateDecision, 'ALLOW');
    assert.equal(pub.json.auditChainValid, true);
  });

  it('34. Tamper-evident SHA-256 Audit Chain detects log mutation immediately', async () => {
    const log = server.store.getState().auditLog;
    const origAction = log[0].action;
    log[0].action = 'TAMPERED_ACTION';
    const check = await reqJson(baseUrl, '/api/audit/verify', { apiKey: DEMO_KEYS.auditor });
    assert.equal(check.status, 200);
    assert.equal(check.json.valid, false);
    assert.equal(check.json.reason, 'HASH_TAMPER_DETECTED');
    // Restore
    log[0].action = origAction;
    const ok = await reqJson(baseUrl, '/api/audit/verify', { apiKey: DEMO_KEYS.auditor });
    assert.equal(ok.json.valid, true);
  });

  it('35. Official Zero-Dependency SDK Client + Express 451 Close Gate Middleware + Webhook Middleware', async () => {
    const health = await clientAdmin.health();
    assert.equal(health.status, 'ok');
    const overview = await clientAdmin.getOverview('2026-12');
    assert.ok(overview.kpis.leaseCount >= 5);

    // Express 451 middleware: BLOCK on unlocked 2026-12
    const blockMw = requirePeriodCloseGate(clientAdmin, () => ({ entityId: 'ent_us_hq', periodYm: '2026-12' }));
    let endedBody = '';
    const mockResBlock = {
      statusCode: 200,
      headers: {},
      setHeader(k, v) {
        this.headers[k] = v;
      },
      end(b) {
        endedBody = b;
      },
    };
    let nextCalled = false;
    await blockMw({}, mockResBlock, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(mockResBlock.statusCode, 451);
    assert.equal(JSON.parse(endedBody).code, 'LEASEFORGE_CLOSE_GATE_BLOCKED');

    // Express 451 middleware: ALLOW on locked 2026-01
    const allowMw = requirePeriodCloseGate(clientAdmin, { entityId: 'ent_us_hq', periodYm: '2026-01' });
    const mockReqAllow = {};
    let allowNext = false;
    await allowMw(mockReqAllow, { setHeader() {}, end() {} }, () => {
      allowNext = true;
    });
    assert.equal(allowNext, true);
    assert.equal(mockReqAllow.leaseForgeGate.decision, 'ALLOW');

    // Express webhook middleware rejects invalid signature with 401
    const whMw = leaseForgeWebhookMiddleware('whsec_test_secret');
    const whRes = { statusCode: 200, setHeader() {}, end() {} };
    whMw({ headers: { 'x-leaseforge-signature': 't=1,v1=bad' }, rawBody: '{}' }, whRes, () => {
      assert.fail('Should not call next on bad webhook sig');
    });
    assert.equal(whRes.statusCode, 401);
  });

  it('36. Official Async CLI (bin/leaseforge.js): status, classify, close-gate (exit 0 ALLOW / exit 2 BLOCK), verify-cert', async () => {
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'leaseforge.js');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl]);
    assert.equal(JSON.parse(statusOut.stdout).status, 'ok');

    const clsOut = await execFileAsync(process.execPath, [
      cliPath,
      'classify',
      '--standard',
      'ASC_842',
      '--term',
      '60',
      '--payment',
      '2500000',
      '--ibr',
      '650',
      '--fv',
      '650000000',
      '--life',
      '360',
    ]);
    assert.equal(JSON.parse(clsOut.stdout).classification, 'OPERATING');

    // close-gate ALLOW (exit 0) for locked 2026-01
    const gateAllow = await execFileAsync(process.execPath, [
      cliPath,
      'close-gate',
      '--url',
      baseUrl,
      '--key',
      DEMO_KEYS.admin,
      '--entity',
      'ent_us_hq',
      '--period',
      '2026-01',
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    // close-gate BLOCK (exit 2) for unlocked 2026-12
    let blockCode = 0;
    let blockStdout = '';
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'close-gate',
        '--url',
        baseUrl,
        '--key',
        DEMO_KEYS.admin,
        '--entity',
        'ent_us_hq',
        '--period',
        '2026-12',
      ]);
    } catch (err) {
      blockCode = err.code;
      blockStdout = err.stdout;
    }
    assert.equal(blockCode, 2);
    assert.equal(JSON.parse(blockStdout).decision, 'BLOCK');

    // verify-cert CLI (exit 0)
    const token = (await reqJson(baseUrl, '/api/leases/lse_sf_hq', { apiKey: DEMO_KEYS.admin })).json
      .scheduleCertificate.token;
    const vc = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--url',
      baseUrl,
      '--token',
      token,
    ]);
    assert.equal(JSON.parse(vc.stdout).valid, true);
  });

  it('37. Strict CSP Hygiene across all static HTML & JS files (zero inline scripts, handlers, styles, innerHTML)', () => {
    const publicFiles = ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js'];
    for (const file of publicFiles) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', file), 'utf8');
      if (file.endsWith('.html')) {
        assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), false, `Inline <script> in ${file}`);
        assert.equal(/\son[a-z]+\s*=/i.test(content), false, `Inline event handler in ${file}`);
        assert.equal(/\sstyle\s*=/i.test(content), false, `Inline style attr in ${file}`);
      }
      if (file.endsWith('.js')) {
        assert.equal(/\.innerHTML\s*=/.test(content), false, `innerHTML forbidden in ${file}`);
        assert.equal(/\beval\s*\(/.test(content), false, `eval forbidden in ${file}`);
      }
    }
  });

  it('38. 100% UI-to-API Route Parity between public/*.js and src/server.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPathPattern = /['"`](\/api\/[a-z0-9/._-]+(?:\$\{[^}]+\}[a-z0-9/._-]*)*)/gi;
    const discovered = new Set();

    for (const f of uiFiles) {
      const js = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      let m;
      while ((m = apiPathPattern.exec(js)) !== null) {
        const clean = m[1].split('?')[0].replace(/\$\{[^}]+\}/g, ':param');
        discovered.add(clean);
      }
    }
    assert.ok(discovered.size >= 15, `Expected >=15 UI API endpoints, got ${discovered.size}`);
    for (const ep of discovered) {
      if (ep.includes(':param')) {
        // Check static prefix segment exists in server.js
        const prefix = ep.split(':param')[0].replace(/\/$/, '');
        assert.ok(serverSrc.includes(prefix), `Missing server route prefix ${prefix} for UI endpoint ${ep}`);
      } else {
        assert.ok(serverSrc.includes(`'${ep}'`), `Missing exact server route ${ep} referenced by UI`);
      }
    }
  });

  it('39. Static Frontend Assets & Portal HTML serve with 200 OK and Strict CSP', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await reqRaw(baseUrl, p);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      assert.equal(r.headers.get('content-security-policy'), STRICT_CSP);
    }
  });

  it('40. AtomicStore persists full state to disk and reloads cleanly across server restart', async () => {
    // Close current server and spin up a fresh instance pointing at the same dataFile
    await server.closeAll();
    const restarted = createServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => restarted.listen(0, '127.0.0.1', resolve));
    const rUrl = `http://127.0.0.1:${restarted.address().port}`;
    try {
      const lse = await reqJson(rUrl, '/api/leases/lse_ext_test', { apiKey: DEMO_KEYS.admin });
      assert.equal(lse.status, 200);
      assert.equal(lse.json.version, 2);
      assert.equal(lse.json.termMonths, 48);

      const closes = await reqJson(rUrl, '/api/period-closes', { apiKey: DEMO_KEYS.admin });
      assert.equal(closes.status, 200);
      assert.ok(closes.json.periodCloses.some((c) => c.periodYm === '2026-01' && c.status === 'LOCKED'));

      const audit = await reqJson(rUrl, '/api/audit/verify', { apiKey: DEMO_KEYS.auditor });
      assert.equal(audit.status, 200);
      assert.equal(audit.json.valid, true);
    } finally {
      await restarted.closeAll();
      server = null;
    }
  });
});
