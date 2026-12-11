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
const { validateOutboundUrl, scanSecretsInText, deepScrubSecrets } = require('../src/security');
const { computePlanCommission, allocateSplitAcv } = require('../src/commission-engine');
const { buildAmortizationSchedule } = require('../src/accounting-engine');
const {
  CommishForgeClient,
  verifyCertificateOffline,
  requirePayrollCleared,
  commishForgeWebhookMiddleware
} = require('../sdk/index');

async function startTestServer(opts = {}) {
  const { server, store, seedInfo } = createServer(Object.assign({ allowLocalhostWebhooks: true }, opts));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    server,
    store,
    seedInfo,
    baseUrl,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

async function httpJson(url, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (options.apiKey) headers['Authorization'] = `Bearer ${options.apiKey}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(url, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined
  });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  return { status: res.status, headers: res.headers, data };
}

test('01. Health, Public Summary, JWKS & Strict CSP Security Headers', async () => {
  const ctx = await startTestServer();
  try {
    const h = await httpJson(`${ctx.baseUrl}/health`);
    assert.equal(h.status, 200);
    assert.equal(h.data.ok, true);
    assert.equal(h.data.product, 'CommishForge');
    assert.match(h.headers.get('content-security-policy'), /script-src 'self'/);
    assert.match(h.headers.get('content-security-policy'), /style-src 'self'/);
    assert.equal(h.headers.get('x-frame-options'), 'DENY');
    assert.equal(h.headers.get('x-content-type-options'), 'nosniff');

    const pub = await httpJson(`${ctx.baseUrl}/api/public/summary`);
    assert.equal(pub.status, 200);
    assert.equal(pub.data.asc606Balanced, true);
    assert.equal(pub.data.payrollGateDecision, 'PASS');

    const jwks = await httpJson(`${ctx.baseUrl}/.well-known/jwks.json`);
    assert.equal(jwks.status, 200);
    assert.equal(jwks.data.keys.length, 1);
    assert.equal(jwks.data.keys[0].crv, 'Ed25519');
  } finally {
    await ctx.close();
  }
});

test('02. RBAC Enforcement Across All 6 Roles (admin, cfo, revops, sales_mgr, rep, observer)', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const unauth = await httpJson(`${ctx.baseUrl}/api/overview`);
    assert.equal(unauth.status, 401);

    const obsOverview = await httpJson(`${ctx.baseUrl}/api/overview`, { apiKey: keys.observer });
    assert.equal(obsOverview.status, 200);

    const obsCreatePlan = await httpJson(`${ctx.baseUrl}/api/plans`, {
      method: 'POST',
      apiKey: keys.observer,
      body: { name: 'Blocked Plan', model: 'flat_rate', baseRateBps: 500 }
    });
    assert.equal(obsCreatePlan.status, 403);

    const repListAllReps = await httpJson(`${ctx.baseUrl}/api/reps`, { apiKey: keys.rep });
    assert.equal(repListAllReps.status, 200);
    assert.equal(repListAllReps.data.reps.length, 1);
    assert.equal(repListAllReps.data.reps[0].id, ctx.seedInfo.reps.maya);

    const mgrCreateKey = await httpJson(`${ctx.baseUrl}/api/keys`, {
      method: 'POST',
      apiKey: keys.sales_mgr,
      body: { name: 'No', role: 'observer' }
    });
    assert.equal(mgrCreateKey.status, 403);

    const revopsApproveFreeze = await httpJson(`${ctx.baseUrl}/api/governance/freeze`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { scope: 'global', frozen: true }
    });
    assert.equal(revopsApproveFreeze.status, 403);
  } finally {
    await ctx.close();
  }
});

test('03. Static Comp-Plan Linter Blocks Non-Contiguous Tiers, Negative Rates & Eval Expressions (HTTP 409)', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const badGap = await httpJson(`${ctx.baseUrl}/api/plans`, {
      method: 'POST',
      apiKey: keys.revops,
      body: {
        name: 'Broken Gap Plan',
        model: 'marginal_tiered',
        tiers: [
          { label: 'T1', minAttainmentBps: 0, maxAttainmentBps: 10000, rateBps: 1000 },
          { label: 'T2', minAttainmentBps: 11000, maxAttainmentBps: null, rateBps: 1500 }
        ]
      }
    });
    assert.equal(badGap.status, 409);
    assert.equal(badGap.data.code, 'PLAN_LINT_BLOCKED');

    const badEval = await httpJson(`${ctx.baseUrl}/api/plans/lint`, {
      method: 'POST',
      apiKey: keys.revops,
      body: {
        name: 'eval(process.exit())',
        model: 'flat_rate',
        baseRateBps: 1000
      }
    });
    assert.equal(badEval.status, 200);
    assert.equal(badEval.data.valid, false);
  } finally {
    await ctx.close();
  }
});

test('04. Deterministic Marginal Tiered Accelerator Math Crosses 3 Brackets Accurately', () => {
  const plan = {
    model: 'marginal_tiered',
    tiers: [
      { label: 'Base', minAttainmentBps: 0, maxAttainmentBps: 10000, rateBps: 1000 },
      { label: 'Accel', minAttainmentBps: 10000, maxAttainmentBps: 15000, rateBps: 1500 },
      { label: 'Super', minAttainmentBps: 15000, maxAttainmentBps: null, rateBps: 2000 }
    ],
    multiYearMinMonths: 24,
    multiYearKickerBps: 200,
    spiffNewLogoCents: 100000
  };
  // Quota $100k, prior $80k, new deal $100k -> $20k @ 10% ($2k) + $50k @ 15% ($7.5k) + $30k @ 20% ($6k) = $15.5k base
  // Plus 2% multi-year kicker on $100k ($2k) + $1k new-logo SPIFF = $18.5k ($1,850,000 cents)
  const calc = computePlanCommission({
    plan,
    quotaCents: 10000000,
    priorCreditedCents: 8000000,
    creditedAcvCents: 10000000,
    termMonths: 24,
    isNewLogo: true
  });
  assert.equal(calc.bracketTrace.length, 3);
  assert.equal(calc.baseCommissionCents, 1550000);
  assert.equal(calc.multiYearKickerCents, 200000);
  assert.equal(calc.spiffCents, 100000);
  assert.equal(calc.totalCommissionCents, 1850000);
  assert.equal(calc.newAttainmentBps, 18000);
});

test('05. Cliff Retroactive Accelerator Applies Top Reached Tier Rate to Full Deal', () => {
  const plan = {
    model: 'cliff_retroactive',
    tiers: [
      { label: 'Base', minAttainmentBps: 0, maxAttainmentBps: 10000, rateBps: 800 },
      { label: 'Cliff 100%+', minAttainmentBps: 10000, maxAttainmentBps: null, rateBps: 1400 }
    ],
    multiYearMinMonths: 24,
    multiYearKickerBps: 0,
    spiffNewLogoCents: 0
  };
  const calc = computePlanCommission({
    plan,
    quotaCents: 10000000,
    priorCreditedCents: 6000000,
    creditedAcvCents: 5000000,
    termMonths: 12,
    isNewLogo: false
  });
  // New attainment 110% -> entire $50k earns 14% = $7,000 (700,000 cents)
  assert.equal(calc.newAttainmentBps, 11000);
  assert.equal(calc.baseCommissionCents, 700000);
  assert.equal(calc.totalCommissionCents, 700000);
});

test('06. Exact Integer-Cent Largest-Remainder Split Allocation & Over-100% Primary Split Guard', () => {
  // $100.00 (10,000 cents) split 3333 / 3333 / 3334 bps -> sums to exact 10,000 cents (no cent loss)
  const allocs = allocateSplitAcv(10000, [
    { repId: 'r1', splitBps: 3333, role: 'primary' },
    { repId: 'r2', splitBps: 3333, role: 'primary' },
    { repId: 'r3', splitBps: 3334, role: 'primary' }
  ]);
  const sum = allocs.reduce((acc, a) => acc + a.creditedAcvCents, 0);
  assert.equal(sum, 10000);

  assert.throws(() => {
    allocateSplitAcv(10000, [
      { repId: 'r1', splitBps: 6000, role: 'primary' },
      { repId: 'r2', splitBps: 5000, role: 'primary' }
    ]);
  }, (err) => err.code === 'SPLIT_EXCEEDS_100_PERCENT');
});

test('07. Multi-Rep Deal Ingestion, Idempotency Deduplication & Automatic VP Manager Override Roll-Up', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, reps } = ctx.seedInfo;
    const payload = {
      idempotencyKey: 'deal-idemp-991',
      customerName: 'Stratos Robotics Inc',
      period: '2026-12',
      closeDate: '2026-12-06',
      acvCents: 6000000,
      termMonths: 24,
      isNewLogo: true,
      splits: [
        { repId: reps.maya, splitBps: 10000, role: 'primary' },
        { repId: reps.devon, splitBps: 10000, role: 'overlay' }
      ]
    };
    const r1 = await httpJson(`${ctx.baseUrl}/api/deals`, { method: 'POST', apiKey: keys.revops, body: payload });
    assert.equal(r1.status, 201);
    assert.equal(r1.data.deduplicated, false);
    // Maya (primary) + VP Elena (2% override) + Devon (2.5% overlay) = 3 allocations
    assert.equal(r1.data.deal.allocations.length, 3);
    assert.ok(r1.data.deal.allocations.some((a) => a.repId === reps.vp && a.role === 'manager_override'));
    assert.ok(r1.data.asc606Schedule);

    const r2 = await httpJson(`${ctx.baseUrl}/api/deals`, { method: 'POST', apiKey: keys.revops, body: payload });
    assert.equal(r2.status, 200);
    assert.equal(r2.data.deduplicated, true);
    assert.equal(r2.data.deal.id, r1.data.deal.id);
  } finally {
    await ctx.close();
  }
});

test('08. Interactive What-If Simulator Previews Accelerator Jump Without Mutating State', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, reps } = ctx.seedInfo;
    const dealsBefore = ctx.store.state.deals.length;
    const sim = await httpJson(`${ctx.baseUrl}/api/deals/simulate`, {
      method: 'POST',
      apiKey: keys.rep,
      body: { repId: reps.maya, period: '2026-12', acvCents: 10000000, termMonths: 24, isNewLogo: true }
    });
    assert.equal(sim.status, 200);
    assert.equal(ctx.store.state.deals.length, dealsBefore);
    // Maya already has $60k credited in 2026-12 (75% of $80k seed deal), so +$100k pushes her to 160% across all 3 tiers!
    assert.equal(sim.data.simulation.calculation.bracketTrace.length, 3);
    assert.equal(sim.data.simulation.calculation.newAttainmentBps, 16000);
  } finally {
    await ctx.close();
  }
});

test('09. Customer Churn Clawback Within Window Deducts Commission & Reverses Unamortized ASC 606 Asset', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const decDeal = ctx.store.state.deals.find((d) => d.period === '2026-12');
    const clw = await httpJson(`${ctx.baseUrl}/api/clawbacks`, {
      method: 'POST',
      apiKey: keys.revops,
      body: {
        dealId: decDeal.id,
        period: '2026-12',
        churnDate: '2026-12-20',
        refundRatioBps: 5000,
        reason: '50% mid-onboarding seat downsell refund'
      }
    });
    assert.equal(clw.status, 201);
    assert.ok(clw.data.clawback.totalClawbackCents > 0);
    assert.ok(clw.data.reversalJournal);
    assert.equal(clw.data.reversalJournal.type, 'asc606_clawback_reversal');

    // Out-of-window churn (>90 days) produces 0 deduction
    const lateClw = await httpJson(`${ctx.baseUrl}/api/clawbacks`, {
      method: 'POST',
      apiKey: keys.revops,
      body: {
        dealId: decDeal.id,
        period: '2027-06',
        churnDate: '2027-06-01',
        refundRatioBps: 10000,
        reason: 'Churned after 90-day clawback window'
      }
    });
    assert.equal(lateClw.status, 201);
    assert.equal(lateClw.data.clawback.totalClawbackCents, 0);
  } finally {
    await ctx.close();
  }
});

test('10. Recoverable Ramp Draw Guarantee & Automatic Surplus Netting Across Months', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, reps } = ctx.seedInfo;
    // In seeded 2026-11, Liam earned $2,100 ($20k * 8% + $500 SPIFF) vs $4,000 recoverable draw floor -> $1,900 draw advance!
    const liam = ctx.store.state.reps.find((r) => r.id === reps.liam);
    assert.equal(liam.recoverableDrawBalanceCents, 190000);

    // Book a big $80k deal for Liam in 2026-12 so earned commissions exceed $4,000 floor -> recovers $1,900 draw!
    await httpJson(`${ctx.baseUrl}/api/deals`, {
      method: 'POST',
      apiKey: keys.revops,
      body: {
        customerName: 'Vanguard Retail LLC',
        period: '2026-12',
        closeDate: '2026-12-10',
        acvCents: 8000000,
        termMonths: 12,
        isNewLogo: true,
        splits: [{ repId: reps.liam, splitBps: 10000, role: 'primary' }]
      }
    });
    const runRes = await httpJson(`${ctx.baseUrl}/api/payroll/runs`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { period: '2026-12', applyDraws: true }
    });
    assert.equal(runRes.status, 201);
    const liamStmt = runRes.data.statements.find((s) => s.repId === reps.liam);
    assert.equal(liamStmt.drawRecoveryCents, 190000);
    assert.equal(liamStmt.recoverableDrawBalanceCents, 0);
    assert.ok(liamStmt.netPayoutCents >= 400000);
  } finally {
    await ctx.close();
  }
});

test('11. ASC 606 Exact Integer-Cent Amortization Schedule Reconciliation & Zero-Drift Trial Balance', async () => {
  // Exact remainder test: $100.00 (10,000 cents) over 36 months -> sum must equal EXACTLY 10,000 cents
  const sched = buildAmortizationSchedule(10000, '2026-01', 36);
  assert.equal(sched.length, 36);
  assert.equal(sched.reduce((acc, r) => acc + r.amountCents, 0), 10000);

  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const post = await httpJson(`${ctx.baseUrl}/api/asc606/amortize`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2026-12' }
    });
    assert.equal(post.status, 200);
    assert.ok(post.data.totalAmortizedCents > 0);
    assert.equal(post.data.journalEntry.type, 'asc606_monthly_amortization');

    const asc = await httpJson(`${ctx.baseUrl}/api/asc606/schedules`, { apiKey: keys.cfo });
    assert.equal(asc.status, 200);
    assert.equal(asc.data.trialBalance.balanced, true);
    assert.equal(asc.data.trialBalance.driftCents, 0);
    assert.equal(asc.data.trialBalance.totalDebitCents, asc.data.trialBalance.totalCreditCents);
  } finally {
    await ctx.close();
  }
});

test('12. Strict SoD Dual-Control Payroll Lock (CMPL1) & Locked Period Blocks Retroactive Deals (HTTP 423)', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, reps } = ctx.seedInfo;
    const gen = await httpJson(`${ctx.baseUrl}/api/payroll/runs`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { period: '2026-12' }
    });
    assert.equal(gen.status, 201);
    const runId = gen.data.run.id;

    // Admin prepares a separate run or revops tries self-approval: test admin preparing vs admin approving
    const genJan = await httpJson(`${ctx.baseUrl}/api/payroll/runs`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2027-01' }
    });
    const selfApprove = await httpJson(`${ctx.baseUrl}/api/payroll/runs/${genJan.data.run.id}/approve`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: {}
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent CFO approves & locks RevOps-prepared 2026-12 run -> mints CMPL1
    const lock = await httpJson(`${ctx.baseUrl}/api/payroll/runs/${runId}/approve`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: {}
    });
    assert.equal(lock.status, 200);
    assert.equal(lock.data.run.status, 'locked');
    assert.ok(lock.data.run.certificateToken.startsWith('CMPL1.'));

    // Offline verify CMPL1 certificate
    const jwks = (await httpJson(`${ctx.baseUrl}/.well-known/jwks.json`)).data;
    const verified = verifyCertificateOffline(lock.data.run.certificateToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.prefix, 'CMPL1');

    // Retroactive deal into locked 2026-12 period is rejected with HTTP 423 PERIOD_LOCKED
    const retro = await httpJson(`${ctx.baseUrl}/api/deals`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { customerName: 'Late Corp', period: '2026-12', acvCents: 1000000, repId: reps.maya }
    });
    assert.equal(retro.status, 423);
    assert.equal(retro.data.code, 'PERIOD_LOCKED');
  } finally {
    await ctx.close();
  }
});

test('13. Commission Dispute Lifecycle, Strict SoD Resolution & High-Severity Gate Blocker', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, reps } = ctx.seedInfo;
    const disp = await httpJson(`${ctx.baseUrl}/api/disputes`, {
      method: 'POST',
      apiKey: keys.rep,
      body: { repId: reps.maya, period: '2026-12', severity: 'high', expectedDeltaCents: 50000, reason: 'Missing multi-year kicker' }
    });
    assert.equal(disp.status, 201);

    // Payroll gate MUST BLOCK while high-severity dispute is open
    const blockedGate = await httpJson(`${ctx.baseUrl}/api/gate/evaluate`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2026-12' }
    });
    assert.equal(blockedGate.status, 409);
    assert.equal(blockedGate.data.decision, 'BLOCK');

    // Self-resolution blocked (test revops filing and trying to self-resolve)
    const revDisp = await httpJson(`${ctx.baseUrl}/api/disputes`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { repId: reps.liam, period: '2026-12', severity: 'low', expectedDeltaCents: 10000, reason: 'Check split' }
    });
    const selfRes = await httpJson(`${ctx.baseUrl}/api/disputes/${revDisp.data.dispute.id}/resolve`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { decision: 'approve', adjustmentCents: 10000 }
    });
    assert.equal(selfRes.status, 409);
    assert.equal(selfRes.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // CFO independently resolves Maya's high-severity dispute with $500 adjustment
    const resolved = await httpJson(`${ctx.baseUrl}/api/disputes/${disp.data.dispute.id}/resolve`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { decision: 'approve', adjustmentCents: 50000, resolutionNote: 'Verified signed 24m order form' }
    });
    assert.equal(resolved.status, 200);
    assert.equal(resolved.data.dispute.adjustmentCents, 50000);

    // Gate now passes (WARN because revDisp low-severity is still open)
    const passGate = await httpJson(`${ctx.baseUrl}/api/gate/evaluate`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2026-12' }
    });
    assert.equal(passGate.status, 200);
    assert.equal(passGate.data.decision, 'WARN');
  } finally {
    await ctx.close();
  }
});

test('14. Dual-Control CFO Exception Waiver (CMWA1) Strict SoD & Clawback Waiver Effect', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const decDeal = ctx.store.state.deals.find((d) => d.period === '2026-12');
    const clw = (await httpJson(`${ctx.baseUrl}/api/clawbacks`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { dealId: decDeal.id, period: '2026-12', churnDate: '2026-12-18', refundRatioBps: 10000 }
    })).data.clawback;

    const waiv = await httpJson(`${ctx.baseUrl}/api/waivers`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { category: 'clawback_waiver', targetId: clw.id, period: '2026-12', amountCents: clw.totalClawbackCents, justification: 'Customer acquired; waive rep clawback' }
    });
    assert.equal(waiv.status, 201);

    // CFO cannot self-approve their own waiver request
    const selfDecide = await httpJson(`${ctx.baseUrl}/api/waivers/${waiv.data.waiver.id}/decide`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { decision: 'approve' }
    });
    assert.equal(selfDecide.status, 409);
    assert.equal(selfDecide.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Admin independently approves waiver -> mints CMWA1 and marks clawback waived
    const approved = await httpJson(`${ctx.baseUrl}/api/waivers/${waiv.data.waiver.id}/decide`, {
      method: 'POST',
      apiKey: keys.admin,
      body: { decision: 'approve' }
    });
    assert.equal(approved.status, 200);
    assert.ok(approved.data.waiver.certificateToken.startsWith('CMWA1.'));
    const updatedClw = ctx.store.state.clawbacks.find((c) => c.id === clw.id);
    assert.equal(updatedClw.waived, true);
  } finally {
    await ctx.close();
  }
});

test('15. Global & Period Payroll Freeze Controls Block Mutations (HTTP 423) & Gate', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, reps } = ctx.seedInfo;
    const fz = await httpJson(`${ctx.baseUrl}/api/governance/freeze`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { scope: 'global', frozen: true, reason: 'Year-end SOX audit freeze' }
    });
    assert.equal(fz.status, 200);
    assert.equal(fz.data.freeze.globalFreeze, true);

    const blockedDeal = await httpJson(`${ctx.baseUrl}/api/deals`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { customerName: 'Blocked Co', period: '2026-12', acvCents: 1000000, repId: reps.maya }
    });
    assert.equal(blockedDeal.status, 423);
    assert.equal(blockedDeal.data.code, 'WORKSPACE_FROZEN');

    const gate = await httpJson(`${ctx.baseUrl}/api/gate/evaluate`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2026-12' }
    });
    assert.equal(gate.status, 409);
    assert.equal(gate.data.decision, 'BLOCK');

    await httpJson(`${ctx.baseUrl}/api/governance/freeze`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { scope: 'global', frozen: false }
    });
    const gateAfter = await httpJson(`${ctx.baseUrl}/api/gate/evaluate`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2026-12' }
    });
    assert.equal(gateAfter.status, 200);
  } finally {
    await ctx.close();
  }
});

test('16. Unacknowledged Rep Comp Plan Blocks Payroll Gate Until Ed25519 CMPA1 Signed', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, plans } = ctx.seedInfo;
    const newRep = (await httpJson(`${ctx.baseUrl}/api/reps`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { fullName: 'Jordan Vance', email: 'jordan.vance@novacloud.io', planId: plans.entAe, periodQuotaCents: 8000000 }
    })).data.rep;

    const gateBlocked = await httpJson(`${ctx.baseUrl}/api/gate/evaluate`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2026-12' }
    });
    assert.equal(gateBlocked.status, 409);
    assert.ok(gateBlocked.data.blockers.some((b) => b.code === 'UNACKNOWLEDGED_COMP_PLANS'));

    const ack = await httpJson(`${ctx.baseUrl}/api/plans/acknowledge`, {
      method: 'POST',
      apiKey: keys.admin,
      body: { repId: newRep.id, planId: plans.entAe }
    });
    assert.equal(ack.status, 201);
    assert.ok(ack.data.acknowledgment.certificateToken.startsWith('CMPA1.'));

    const gateCleared = await httpJson(`${ctx.baseUrl}/api/gate/evaluate`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { period: '2026-12' }
    });
    assert.equal(gateCleared.status, 200);
    assert.equal(gateCleared.data.decision, 'PASS');
  } finally {
    await ctx.close();
  }
});

test('17. AES-256-GCM AAD Encrypted Vault: Encrypt, Decrypt, KEK Rotation & Tamper Detection (HTTP 422)', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const stored = await httpJson(`${ctx.baseUrl}/api/vault/documents`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { title: 'Signed Q4 SPIFF Memo', docType: 'spiff_memo', content: 'CONFIDENTIAL_SPIFF_TERMS_2026' }
    });
    assert.equal(stored.status, 201);
    const docId = stored.data.document.id;
    assert.equal(stored.data.document.kekId, 'kek-v1');

    // Rotate KEK -> kek-v2
    const rot = await httpJson(`${ctx.baseUrl}/api/vault/rotate-kek`, { method: 'POST', apiKey: keys.admin, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.activeKekId, 'kek-v2');

    // Decrypt succeeds after KEK rotation
    const dec = await httpJson(`${ctx.baseUrl}/api/vault/documents/${docId}/decrypt`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { reason: 'Annual audit inspection' }
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.data.content, 'CONFIDENTIAL_SPIFF_TERMS_2026');

    // Tamper ciphertext in store -> HTTP 422 VAULT_TAMPER_DETECTED
    const rawDoc = ctx.store.state.vaultDocuments.find((d) => d.id === docId);
    const buf = Buffer.from(rawDoc.ciphertext, 'base64');
    buf[0] ^= 0xff;
    rawDoc.ciphertext = buf.toString('base64');

    const tampered = await httpJson(`${ctx.baseUrl}/api/vault/documents/${docId}/decrypt`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { reason: 'Check integrity' }
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.data.code, 'VAULT_TAMPER_DETECTED');
  } finally {
    await ctx.close();
  }
});

test('18. Vault Legal Hold Anti-Shredding (HTTP 409) & Crypto-Shredding Permanent Erasure (HTTP 410)', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const stored = (await httpJson(`${ctx.baseUrl}/api/vault/documents`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { title: 'Retention Test Plan', docType: 'comp_plan_pdf', legalHold: true, content: 'Sensitive compensation data' }
    })).data.document;

    const blockedShred = await httpJson(`${ctx.baseUrl}/api/vault/documents/${stored.id}/shred`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { reason: 'Early deletion attempt' }
    });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.data.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold then shred
    await httpJson(`${ctx.baseUrl}/api/vault/documents/${stored.id}/legal-hold`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { enabled: false }
    });
    const shredded = await httpJson(`${ctx.baseUrl}/api/vault/documents/${stored.id}/shred`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { reason: 'Retention window expired' }
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.data.document.shredded, true);

    const readShredded = await httpJson(`${ctx.baseUrl}/api/vault/documents/${stored.id}/decrypt`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { reason: 'Try reading shredded' }
    });
    assert.equal(readShredded.status, 410);
    assert.equal(readShredded.data.code, 'VAULT_DOC_SHREDDED');
  } finally {
    await ctx.close();
  }
});

test('19. Zero-Leakage Salted-Scrypt PIN-Gated Rep Portal (CMSP1) & Instant JTI Revocation', async () => {
  const ctx = await startTestServer();
  try {
    const badPin = await httpJson(`${ctx.baseUrl}/api/portal/maya-chen-comp/auth`, {
      method: 'POST',
      body: { pin: '000000' }
    });
    assert.equal(badPin.status, 401);

    const auth = await httpJson(`${ctx.baseUrl}/api/portal/maya-chen-comp/auth`, {
      method: 'POST',
      body: { pin: '620606' }
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.data.token.startsWith('CMSP1.'));

    const overview = await httpJson(`${ctx.baseUrl}/api/portal/maya-chen-comp/overview`, {
      headers: { Authorization: `Bearer ${auth.data.token}` }
    });
    assert.equal(overview.status, 200);
    assert.equal(overview.data.rep.email, 'maya.chen@novacloud.io');
    // Strict zero-leakage: Liam's and Elena's emails/statements MUST NEVER appear in Maya's portal response
    const serialized = JSON.stringify(overview.data);
    assert.equal(serialized.includes('liam.oconnor@novacloud.io'), false);
    assert.equal(serialized.includes('elena.rostova@novacloud.io'), false);

    // Interactive What-If simulation in portal
    const sim = await httpJson(`${ctx.baseUrl}/api/portal/maya-chen-comp/simulate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${auth.data.token}` },
      body: { period: '2026-12', acvCents: 5000000, termMonths: 24, isNewLogo: true }
    });
    assert.equal(sim.status, 200);
    assert.ok(sim.data.simulation.calculation.totalCommissionCents > 0);

    // Instant JTI revocation -> subsequent call returns HTTP 401 TOKEN_REVOKED
    const rev = await httpJson(`${ctx.baseUrl}/api/portal/maya-chen-comp/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${auth.data.token}` },
      body: {}
    });
    assert.equal(rev.status, 200);

    const afterRevoke = await httpJson(`${ctx.baseUrl}/api/portal/maya-chen-comp/overview`, {
      headers: { Authorization: `Bearer ${auth.data.token}` }
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.data.code, 'TOKEN_REVOKED');
  } finally {
    await ctx.close();
  }
});

test('20. Dual-Key Zero-Downtime Ed25519 JWKS Rotation Preserves Offline Verification of Old & New Certs', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const oldCert = ctx.store.state.certificates[0].token;
    const rot = await httpJson(`${ctx.baseUrl}/api/crypto/rotate-signing-key`, {
      method: 'POST',
      apiKey: keys.admin,
      body: {}
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.totalKeys, 2);

    const sweep = await httpJson(`${ctx.baseUrl}/api/radar/sweep`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { period: '2026-12' }
    });
    const newCert = sweep.data.postureCert.token;

    const jwks = (await httpJson(`${ctx.baseUrl}/.well-known/jwks.json`)).data;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyCertificateOffline(oldCert, jwks).valid, true);
    assert.equal(verifyCertificateOffline(newCert, jwks).valid, true);
  } finally {
    await ctx.close();
  }
});

test('21. Compliance Radar Detects Unacked Plan, High Draw & Open Dispute + 24h Cooldown Deduplication + CMPS1', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, plans, reps } = ctx.seedInfo;
    await httpJson(`${ctx.baseUrl}/api/reps`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { fullName: 'Unacked Rep', email: 'unacked@novacloud.io', planId: plans.entAe, periodQuotaCents: 5000000, recoverableDrawBalanceCents: 600000 }
    });
    await httpJson(`${ctx.baseUrl}/api/disputes`, {
      method: 'POST',
      apiKey: keys.rep,
      body: { repId: reps.maya, period: '2026-12', severity: 'high', expectedDeltaCents: 25000, reason: 'Split dispute' }
    });

    const s1 = await httpJson(`${ctx.baseUrl}/api/radar/sweep`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { period: '2026-12' }
    });
    assert.equal(s1.status, 200);
    assert.ok(s1.data.findingsCount >= 3);
    assert.equal(s1.data.newAlertsCount, s1.data.findingsCount);
    assert.ok(s1.data.postureCert.token.startsWith('CMPS1.'));

    // Immediate second sweep deduplicates alerts cleanly (newAlertsCount === 0)
    const s2 = await httpJson(`${ctx.baseUrl}/api/radar/sweep`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { period: '2026-12' }
    });
    assert.equal(s2.status, 200);
    assert.equal(s2.data.newAlertsCount, 0);
  } finally {
    await ctx.close();
  }
});

test('22. Hardened SSRF Guard Blocks Loopback, Private IPs, Metadata, IPv4-Mapped IPv6, Decimal/Hex/Octal & Creds', () => {
  const vectors = [
    ['http://127.0.0.1/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ['http://localhost:8080/hook', 'SSRF_LOCAL_HOST_BLOCKED'],
    ['http://10.0.0.1/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ['http://192.168.1.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::1]/hook', 'SSRF_PRIVATE_IPV6_BLOCKED'],
    ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ['http://[::ffff:169.254.169.254]/latest/meta-data', 'SSRF_METADATA_BLOCKED'],
    ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0177.0.0.1/hook', 'SSRF_OCTAL_HOST_BLOCKED'],
    ['https://user:pass@hooks.example.com/wh', 'SSRF_CREDENTIALS_BLOCKED'],
    ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED']
  ];
  for (const [url, expectedCode] of vectors) {
    const res = validateOutboundUrl(url, { allowLocalhost: false });
    assert.equal(res.ok, false, `Expected ${url} to be blocked`);
    assert.equal(res.code, expectedCode, `Wrong code for ${url}: got ${res.code}`);
  }
  const ok = validateOutboundUrl('https://webhooks.novacloud.io/commissions', { allowLocalhost: false });
  assert.equal(ok.ok, true);
});

test('23. Real Local Webhook Delivery, Dual-Secret HMAC Rotation & Delivery Replay', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkPort = sink.address().port;

  const ctx = await startTestServer({ allowLocalhostWebhooks: true });
  try {
    const client = new CommishForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.seedInfo.keys.revops });
    const reg = await client.registerWebhook({
      name: 'ERP Sync Sink',
      url: `http://127.0.0.1:${sinkPort}/hook`,
      events: ['*']
    });
    const oldSecret = reg.webhook.secret;
    const rot = await client.rotateWebhookSecret(reg.webhook.id);
    const newSecret = rot.secret;

    const testRes = await client.testWebhook('payroll.locked');
    assert.equal(testRes.deliveries.length, 1);
    assert.equal(testRes.deliveries[0].status, 'delivered');
    assert.equal(received.length, 1);

    // Both oldSecret (grace window) and newSecret validate the dual-signature header!
    const sigHeader = received[0].headers['x-commishforge-signature'];
    const ts = received[0].headers['x-commishforge-timestamp'];
    assert.equal(sigHeader.split(',').length, 2);

    const mwOld = commishForgeWebhookMiddleware({ secret: oldSecret });
    const mwNew = commishForgeWebhookMiddleware({ secret: newSecret });
    let oldPassed = false;
    let newPassed = false;
    mwOld({ headers: { 'x-commishforge-timestamp': ts, 'x-commishforge-signature': sigHeader }, rawBody: received[0].body }, {}, () => { oldPassed = true; });
    mwNew({ headers: { 'x-commishforge-timestamp': ts, 'x-commishforge-signature': sigHeader }, rawBody: received[0].body }, {}, () => { newPassed = true; });
    assert.equal(oldPassed, true);
    assert.equal(newPassed, true);

    // Replay delivery
    const replayed = await client.replayDelivery(testRes.deliveries[0].id);
    assert.equal(replayed.delivery.status, 'delivered');
    assert.equal(received.length, 2);
  } finally {
    await ctx.close();
    await new Promise((r) => sink.close(r));
  }
});

test('24. Live SSE Stream Delivers Real-Time Commission Events', async () => {
  const ctx = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${ctx.baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${ctx.seedInfo.keys.admin}` },
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    const firstChunk = await reader.read();
    const text1 = decoder.decode(firstChunk.value);
    assert.match(text1, /event: connected/);

    // Trigger deal event
    await httpJson(`${ctx.baseUrl}/api/deals`, {
      method: 'POST',
      apiKey: ctx.seedInfo.keys.revops,
      body: { customerName: 'SSE Live Corp', period: '2026-12', acvCents: 2500000, repId: ctx.seedInfo.reps.maya }
    });

    const secondChunk = await reader.read();
    const text2 = decoder.decode(secondChunk.value);
    assert.match(text2, /event: deal\.ingested/);
    controller.abort();
  } finally {
    await ctx.close();
  }
});

test('25. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) CSV Exports & Formula-Injection Escaping', async () => {
  const ctx = await startTestServer();
  try {
    const { keys, reps } = ctx.seedInfo;
    await httpJson(`${ctx.baseUrl}/api/deals`, {
      method: 'POST',
      apiKey: keys.revops,
      body: { customerName: '=HYPERLINK("http://evil.example","Click")', period: '2026-12', acvCents: 1000000, repId: reps.maya }
    });

    const rawRes = await fetch(`${ctx.baseUrl}/api/exports/deals.csv`, {
      headers: { Authorization: `Bearer ${keys.cfo}` }
    });
    assert.equal(rawRes.status, 200);
    const buf = Buffer.from(await rawRes.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const csvText = buf.toString('utf8');
    assert.match(csvText, /'=HYPERLINK/);

    // SDK CSV export also preserves UTF-8 BOM
    const client = new CommishForgeClient({ baseUrl: ctx.baseUrl, apiKey: keys.cfo });
    const payCsv = await client.exportPayrollCsv();
    assert.equal(payCsv.buffer[0], 0xef);
    assert.equal(payCsv.buffer[1], 0xbb);
    assert.equal(payCsv.buffer[2], 0xbf);
  } finally {
    await ctx.close();
  }
});

test('26. Executive A4 Audit Pack HTML XSS Safety & Strict CSP Hygiene', async () => {
  const ctx = await startTestServer();
  try {
    ctx.store.state.workspace.companyName = 'Acme <script>alert(1)</script> Inc';
    const res = await httpJson(`${ctx.baseUrl}/api/exports/audit-pack.html`, { apiKey: ctx.seedInfo.keys.cfo });
    assert.equal(res.status, 200);
    assert.equal(res.data.includes('<script>'), false);
    assert.equal(res.data.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), true);
    assert.equal(res.data.includes('style="'), false);
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  } finally {
    await ctx.close();
  }
});

test('27. Tamper-Evident SHA-256 Audit Chain Detects Post-Facto Mutation', async () => {
  const ctx = await startTestServer();
  try {
    const a1 = await httpJson(`${ctx.baseUrl}/api/audit`, { apiKey: ctx.seedInfo.keys.admin });
    assert.equal(a1.status, 200);
    assert.equal(a1.data.verification.valid, true);

    // Mutate a historical audit entry
    ctx.store.state.auditLog[0].details.tampered = true;
    const a2 = await httpJson(`${ctx.baseUrl}/api/audit`, { apiKey: ctx.seedInfo.keys.admin });
    assert.equal(a2.status, 200);
    assert.equal(a2.data.verification.valid, false);
    assert.equal(a2.data.verification.reason, 'ENTRY_HASH_MISMATCH');
  } finally {
    await ctx.close();
  }
});

test('28. Express Middlewares: requirePayrollCleared (HTTP 200 & 451) & commishForgeWebhookMiddleware', async () => {
  const ctx = await startTestServer();
  try {
    const { keys } = ctx.seedInfo;
    const mwPass = requirePayrollCleared({ baseUrl: ctx.baseUrl, apiKey: keys.cfo, period: '2026-12' });
    let nextCalled = false;
    const mockReq = { query: {} };
    await mwPass(mockReq, { status: () => ({ json: () => {} }) }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(mockReq.commishForgeGate.decision, 'PASS');

    // Freeze workspace -> middleware returns HTTP 451
    await httpJson(`${ctx.baseUrl}/api/governance/freeze`, {
      method: 'POST',
      apiKey: keys.cfo,
      body: { scope: 'global', frozen: true, reason: 'Compliance hold' }
    });
    let statusSent = 0;
    let bodySent = null;
    await mwPass({ query: {} }, {
      status(code) {
        statusSent = code;
        return { json(b) { bodySent = b; } };
      }
    }, () => {});
    assert.equal(statusSent, 451);
    assert.equal(bodySent.code, 'PAYROLL_GATE_BLOCKED');
  } finally {
    await ctx.close();
  }
});

test('29. Official Async CLI: lint-plan, payroll-gate (exit 0/2), simulate-deal, verify-cert & status', async () => {
  const ctx = await startTestServer();
  const cliPath = path.join(__dirname, '..', 'bin', 'commishforge.js');
  const tmpPlan = path.join(os.tmpdir(), `cf-plan-${Date.now()}.json`);
  try {
    fs.writeFileSync(tmpPlan, JSON.stringify({
      name: 'CLI Valid Plan',
      model: 'flat_rate',
      baseRateBps: 1000
    }), 'utf8');

    const lintOk = await execFileAsync(process.execPath, [cliPath, 'lint-plan', tmpPlan]);
    assert.equal(JSON.parse(lintOk.stdout).valid, true);

    const gatePass = await execFileAsync(process.execPath, [
      cliPath, 'payroll-gate', '--url', ctx.baseUrl, '--key', ctx.seedInfo.keys.cfo, '--period', '2026-12'
    ]);
    assert.equal(JSON.parse(gatePass.stdout).decision, 'PASS');

    // Freeze -> payroll-gate exits with code 2
    await httpJson(`${ctx.baseUrl}/api/governance/freeze`, {
      method: 'POST',
      apiKey: ctx.seedInfo.keys.cfo,
      body: { scope: 'global', frozen: true, reason: 'CLI block test' }
    });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath, 'payroll-gate', '--url', ctx.baseUrl, '--key', ctx.seedInfo.keys.cfo, '--period', '2026-12'
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);

    // Verify certificate via CLI
    const certTok = ctx.store.state.certificates[0].token;
    const verOut = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', '--token', certTok, '--url', ctx.baseUrl
    ]);
    assert.equal(JSON.parse(verOut.stdout).valid, true);

    // Status via CLI
    const statOut = await execFileAsync(process.execPath, [
      cliPath, 'status', '--url', ctx.baseUrl, '--key', ctx.seedInfo.keys.admin, '--period', '2026-12'
    ]);
    assert.equal(JSON.parse(statOut.stdout).period, '2026-12');
  } finally {
    if (fs.existsSync(tmpPlan)) fs.unlinkSync(tmpPlan);
    await ctx.close();
  }
});

test('30. Atomic Disk Persistence Across Server Restart Preserves Deals, ASC 606, Vault & Audit Chain', async () => {
  const tmpFile = path.join(os.tmpdir(), `commishforge-state-${Date.now()}.json`);
  try {
    const ctx1 = await startTestServer({ dataFile: tmpFile });
    const adminKey = ctx1.seedInfo.keys.admin;
    const revopsKey = ctx1.seedInfo.keys.revops;
    const mayaId = ctx1.seedInfo.reps.maya;

    await httpJson(`${ctx1.baseUrl}/api/deals`, {
      method: 'POST',
      apiKey: revopsKey,
      body: { customerName: 'Persistent Enterprise Co', period: '2026-12', acvCents: 3000000, repId: mayaId }
    });
    const dealCountBefore = ctx1.store.state.deals.length;
    await ctx1.close();

    // Restart server from the same JSON file
    const ctx2 = await startTestServer({ dataFile: tmpFile });
    try {
      const dealsRes = await httpJson(`${ctx2.baseUrl}/api/deals`, { apiKey: adminKey });
      assert.equal(dealsRes.status, 200);
      assert.equal(dealsRes.data.deals.length, dealCountBefore);
      assert.ok(dealsRes.data.deals.some((d) => d.customerName === 'Persistent Enterprise Co'));

      const auditRes = await httpJson(`${ctx2.baseUrl}/api/audit`, { apiKey: adminKey });
      assert.equal(auditRes.data.verification.valid, true);
    } finally {
      await ctx2.close();
    }
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('31. Bounded Zero-ReDoS Secret & PII Scanner / Deep Scrubber Detects SSN, AWS Keys & Private Keys', () => {
  const sample = 'SSN: 123-45-6789 AWS: AKIAIOSFODNN7EXAMPLE Stripe: sk_live_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz -----BEGIN RSA PRIVATE KEY-----';
  const findings = scanSecretsInText(sample);
  assert.ok(findings.some((f) => f.type === 'US_SSN'));
  assert.ok(findings.some((f) => f.type === 'AWS_ACCESS_KEY'));
  assert.ok(findings.some((f) => f.type === 'STRIPE_KEY'));
  assert.ok(findings.some((f) => f.type === 'PRIVATE_KEY_PEM'));

  const scrubbed = deepScrubSecrets({ note: sample });
  assert.equal(scrubbed.note.includes('123-45-6789'), false);
  assert.equal(scrubbed.note.includes('AKIAIOSFODNN7EXAMPLE'), false);
  assert.match(scrubbed.note, /\[REDACTED:US_SSN\]/);
});

test('32. Static Asset Serving (Studio HTML, CSS, JS, Portal HTML/JS & CORS Shadow-DOM Widget)', async () => {
  const ctx = await startTestServer();
  try {
    for (const asset of ['/', '/styles.css', '/app.js', '/portal/maya-chen-comp', '/portal.js', '/widget.js']) {
      const r = await fetch(`${ctx.baseUrl}${asset}`);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }
    const w = await fetch(`${ctx.baseUrl}/widget.js`);
    assert.equal(w.headers.get('access-control-allow-origin'), '*');
    const metrics = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(metrics.status, 200);
    assert.match(await metrics.text(), /commishforge_asc606_balanced 1/);
  } finally {
    await ctx.close();
  }
});

test('33. Strict CSP Hygiene Audit Across All Public HTML & JS Files (Zero Inline Handlers/Styles/innerHTML)', () => {
  const pubDir = path.join(__dirname, '..', 'public');
  const htmlFiles = ['index.html', 'portal.html'];
  for (const f of htmlFiles) {
    const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
    assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `Inline <script> in ${f}`);
    assert.equal(/\bon[a-z]+\s*=/i.test(content), false, `Inline event handler in ${f}`);
    assert.equal(/\bstyle\s*=/i.test(content), false, `Inline style attribute in ${f}`);
  }
  const jsFiles = ['app.js', 'portal.js', 'widget.js'];
  for (const f of jsFiles) {
    const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
    assert.equal(/\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML\b/.test(content), false, `Unsafe HTML sink in ${f}`);
  }
});

test('34. 100% UI-to-API Route Parity Check', () => {
  const pubDir = path.join(__dirname, '..', 'public');
  const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
  const uiCombined = [
    fs.readFileSync(path.join(pubDir, 'app.js'), 'utf8'),
    fs.readFileSync(path.join(pubDir, 'portal.js'), 'utf8'),
    fs.readFileSync(path.join(pubDir, 'widget.js'), 'utf8')
  ].join('\n');

  const staticApiMatches = [...uiCombined.matchAll(/['"`](\/api\/[a-zA-Z0-9/_.-]+)['"`]/g)].map((m) => m[1]);
  const uniqueEndpoints = [...new Set(staticApiMatches)].filter((ep) => !ep.endsWith('/'));
  assert.ok(uniqueEndpoints.length >= 10, 'Expected UI to reference >= 10 API endpoints');
  for (const ep of uniqueEndpoints) {
    assert.equal(serverSrc.includes(ep), true, `UI endpoint ${ep} not found in src/server.js`);
  }
});

test('35. API Key Provisioning, Forensic Bundle & Secret Scanner Endpoint', async () => {
  const ctx = await startTestServer();
  try {
    const client = new CommishForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.seedInfo.keys.admin });
    const created = await client.createApiKey({ name: 'CI Pipeline Gate Key', role: 'observer', actorEmail: 'ci@novacloud.io' });
    assert.ok(created.key.rawKey.startsWith('cm_obs_'));

    const scan = await httpJson(`${ctx.baseUrl}/api/security/scan`, {
      method: 'POST',
      apiKey: ctx.seedInfo.keys.cfo,
      body: { text: 'Leaked SSN 999-88-7777' }
    });
    assert.equal(scan.status, 200);
    assert.equal(scan.data.clean, false);

    const forensic = await httpJson(`${ctx.baseUrl}/api/exports/forensic.json`, { apiKey: created.key.rawKey });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.data.auditVerification.valid, true);
    assert.equal(forensic.data.asc606TrialBalance.balanced, true);
  } finally {
    await ctx.close();
  }
});

test('36. Prototype Pollution Protection & Malformed JSON Rejection', async () => {
  const ctx = await startTestServer();
  try {
    const pp = await fetch(`${ctx.baseUrl}/api/plans/lint`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${ctx.seedInfo.keys.revops}`,
        'Content-Type': 'application/json'
      },
      body: '{"name":"Evil","__proto__":{"polluted":true}}'
    });
    assert.equal(pp.status, 400);
    const ppData = await pp.json();
    assert.equal(ppData.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    const badJson = await fetch(`${ctx.baseUrl}/api/plans/lint`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${ctx.seedInfo.keys.revops}`,
        'Content-Type': 'application/json'
      },
      body: '{invalid json'
    });
    assert.equal(badJson.status, 400);
    const badData = await badJson.json();
    assert.equal(badData.code, 'MALFORMED_JSON');
  } finally {
    await ctx.close();
  }
});
