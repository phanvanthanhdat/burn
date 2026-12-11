'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

function runCliAsync(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('close', (status) => {
      resolve({
        status,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

const { createCapForgeServer } = require('../src/server');
const {
  CapForgeClient,
  verifyGrantCertificate,
  verifyWaterfallCertificate,
  verifyBoardConsentCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireEquityGate,
  capForgeWebhookMiddleware,
} = require('../sdk');
const { validateOutboundUrl, scanSecretsInText, scrubSecretsDeep } = require('../src/security');
const { calculateVestingStatus, buildVestingSchedule } = require('../src/equity-engine');
const { computeAccruedAmountCents } = require('../src/modeling-engine');

const ROOT = path.join(__dirname, '..');

async function startTestInstance(extraOpts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'capforge-test-'));
  const storePath = path.join(tmpDir, 'state.json');
  const inst = createCapForgeServer({ storePath, allowLocalhostWebhooks: true, seed: true, ...extraOpts });
  await new Promise((resolve) => inst.server.listen(0, '127.0.0.1', resolve));
  const { port } = inst.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const adminKey = inst.demoInfo.credentials.admin;
  const client = new CapForgeClient({ baseUrl, apiKey: adminKey, actorId: 'admin:tester' });
  return {
    ...inst,
    tmpDir,
    storePath,
    baseUrl,
    adminKey,
    creds: inst.demoInfo.credentials,
    demoPortal: inst.demoInfo.demoPortal,
    client,
    async close() {
      await new Promise((resolve) => inst.server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

test('01. Health, Public Summary, JWKS & Security Headers / Strict CSP', async () => {
  const ctx = await startTestInstance();
  try {
    const health = await ctx.client.health();
    assert.equal(health.status, 200);
    assert.equal(health.data.service, 'capforge');
    assert.equal(health.data.auditChainValid, true);
    assert.ok(health.headers['content-security-policy'].includes("script-src 'self'"));
    assert.ok(health.headers['content-security-policy'].includes("style-src 'self'"));
    assert.equal(health.headers['x-content-type-options'], 'nosniff');
    assert.equal(health.headers['x-frame-options'], 'DENY');

    const pub = await ctx.client.publicSummary();
    assert.equal(pub.status, 200);
    assert.equal(pub.data.active409aSafeHarbor, true);
    assert.equal(pub.data.auditChainVerified, true);

    const jwks = await ctx.client.getJwks();
    assert.equal(jwks.status, 200);
    assert.equal(jwks.data.keys.length, 1);
    assert.equal(jwks.data.keys[0].alg, 'EdDSA');
  } finally {
    await ctx.close();
  }
});

test('02. RBAC Enforcement across 6 roles (admin, founder, cfo, legal, board_member, observer)', async () => {
  const ctx = await startTestInstance();
  try {
    const anon = new CapForgeClient({ baseUrl: ctx.baseUrl });
    const unauth = await anon.getSummary();
    assert.equal(unauth.status, 401);

    const obs = new CapForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.observer });
    assert.equal((await obs.getSummary()).status, 200);
    assert.equal((await obs.createStakeholder({ name: 'Blocked', email: 'b@x.io', stakeholderType: 'employee' })).status, 403);
    assert.equal((await obs.rotateSigningKey()).status, 403);

    const cfo = new CapForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.cfo });
    assert.equal((await cfo.rotateSigningKey()).status, 403);
    const valRes = await cfo.record409aValuation({ provider: 'CFO 409A', fmvPerShareCents: 45, enterpriseValueCents: 1600000000 });
    assert.equal(valRes.status, 201);
  } finally {
    await ctx.close();
  }
});

test('03. Exact Fully-Diluted Cap Table Basis Points Sum Exactly to 10,000 bps (100.00%)', async () => {
  const ctx = await startTestInstance();
  try {
    const res = await ctx.client.getSummary();
    assert.equal(res.status, 200);
    const cap = res.data.capTable;
    assert.equal(cap.totalFullyDilutedShares, 12000000);
    const bpsSum = cap.stakeholderRows.reduce((a, r) => a + r.ownershipBps, 0);
    assert.equal(bpsSum, 10000);
    const shareSum = cap.stakeholderRows.reduce((a, r) => a + r.totalFullyDilutedShares, 0);
    assert.equal(shareSum, cap.totalFullyDilutedShares);
  } finally {
    await ctx.close();
  }
});

test('04. Authorized Share Limit & Option Pool Exhaustion Guards', async () => {
  const ctx = await startTestInstance();
  try {
    // Common has 15,000,000 authorized, 8,000,000 issued, 2,000,000 pool -> 5,000,000 left
    const overIssue = await ctx.client.issueStock({
      stakeholderId: 'sh_founder_ceo',
      shareClassId: 'cls_common',
      shares: 6000000,
      pricePerShareCents: 42,
    });
    assert.equal(overIssue.status, 409);
    assert.equal(overIssue.data.code, 'AUTHORIZED_SHARES_EXCEEDED');

    // Option pool has 1,600,000 available (2M - 400k granted)
    const overPool = await ctx.client.grantOptions({
      stakeholderId: 'sh_emp_eng',
      grantType: 'iso',
      totalShares: 1700000,
      strikePriceCents: 42,
    });
    assert.equal(overPool.status, 409);
    assert.equal(overPool.data.code, 'OPTION_POOL_EXHAUSTED');
  } finally {
    await ctx.close();
  }
});

test('05. IRC §409A Strike-Price Guard Blocks Below-FMV ISO/NSO Option Grants', async () => {
  const ctx = await startTestInstance();
  try {
    // Active 409A FMV is 42 cents
    const badStrike = await ctx.client.grantOptions({
      stakeholderId: 'sh_emp_eng',
      grantType: 'iso',
      totalShares: 50000,
      strikePriceCents: 35,
    });
    assert.equal(badStrike.status, 409);
    assert.equal(badStrike.data.code, 'BELOW_409A_FMV');

    const okStrike = await ctx.client.grantOptions({
      stakeholderId: 'sh_emp_eng',
      grantType: 'nso',
      totalShares: 50000,
      strikePriceCents: 42,
    });
    assert.equal(okStrike.status, 201);
    assert.ok(okStrike.data.grant.certificate);
    const jwks = (await ctx.client.getJwks()).data;
    assert.equal(verifyGrantCertificate(okStrike.data.grant.certificate, jwks).valid, true);
  } finally {
    await ctx.close();
  }
});

test('06. 409A Material-Event Invalidation Blocks New Option Grants & Closing Gate', async () => {
  const ctx = await startTestInstance();
  try {
    const vals = (await ctx.client.listValuations409a()).data;
    const activeId = vals.active.valuation.id;
    const inv = await ctx.client.invalidate409aValuation(activeId, 'Signed Series A Term Sheet');
    assert.equal(inv.status, 200);

    const blockedGrant = await ctx.client.grantOptions({
      stakeholderId: 'sh_emp_eng',
      grantType: 'iso',
      totalShares: 10000,
      strikePriceCents: 42,
    });
    assert.equal(blockedGrant.status, 409);
    assert.equal(blockedGrant.data.code, 'VALUATION_NO_ACTIVE_409A');

    const gate = await ctx.client.evaluateGate({});
    assert.equal(gate.status, 200);
    assert.equal(gate.data.allowed, false);
    assert.equal(gate.data.verdict, 'BLOCK');
  } finally {
    await ctx.close();
  }
});

test('07. Deterministic Cliff & Periodic Vesting Engine Math + Exact Schedule Sum', async () => {
  const grant = {
    totalShares: 100001, // Odd integer to verify exact remainder reconciliation
    vestingStartDate: '2025-01-15T00:00:00.000Z',
    cliffMonths: 12,
    totalMonths: 48,
    vestingFrequency: 'monthly',
    exercisedShares: 0,
    cancelledShares: 0,
    terminatedAt: null,
    ptepExpiresAt: null,
    earlyExerciseAllowed: false,
  };
  // Before cliff (11 months) => 0 vested
  assert.equal(calculateVestingStatus(grant, '2025-12-20T00:00:00.000Z').vestedShares, 0);
  // At exact 12-month cliff => floor(100001 * 12 / 48) = 25000
  assert.equal(calculateVestingStatus(grant, '2026-01-15T00:00:00.000Z').vestedShares, 25000);
  // At full 48 months => exact 100001
  assert.equal(calculateVestingStatus(grant, '2029-01-15T00:00:00.000Z').vestedShares, 100001);

  const schedule = buildVestingSchedule(grant);
  const sum = schedule.reduce((a, t) => a + t.sharesVesting, 0);
  assert.equal(sum, 100001);
  assert.equal(schedule[schedule.length - 1].cumulativeVested, 100001);
});

test('08. Option Exercise Mints Common Stock CFGR1 Certificate & Updates Pool/Grant Accurately', async () => {
  const ctx = await startTestInstance();
  try {
    const opts = (await ctx.client.listOptions()).data;
    const priyaGrant = opts.grants[0];
    assert.ok(priyaGrant.vestingStatus.exercisableShares >= 100000);

    const ex = await ctx.client.exerciseOptions(priyaGrant.id, { shares: 50000 });
    assert.equal(ex.status, 200);
    assert.equal(ex.data.exerciseCostCents, 50000 * 42);
    assert.equal(ex.data.holding.shares, 50000);
    assert.equal(ex.data.grant.exercisedShares, 50000);

    const jwks = (await ctx.client.getJwks()).data;
    assert.equal(verifyGrantCertificate(ex.data.holding.certificate, jwks).valid, true);

    // Over-exercising beyond remaining exercisable shares fails with 409
    const overEx = await ctx.client.exerciseOptions(priyaGrant.id, { shares: 390000 });
    assert.equal(overEx.status, 409);
    assert.equal(overEx.data.code, 'INSUFFICIENT_EXERCISABLE_SHARES');
  } finally {
    await ctx.close();
  }
});

test('09. Option Termination Freezes Vesting, Returns Unvested Shares to Pool & Enforces PTEP Expiry', async () => {
  const ctx = await startTestInstance();
  try {
    const beforePool = (await ctx.client.listOptions()).data.optionPool;
    const grantId = (await ctx.client.listOptions()).data.grants[0].id;
    const termDate = new Date().toISOString();
    const term = await ctx.client.terminateOptionGrant(grantId, {
      terminationDate: termDate,
      reason: 'Voluntary resignation',
    });
    assert.equal(term.status, 200);
    assert.ok(term.data.cancelledReturnedToPool > 0);

    const afterPool = (await ctx.client.listOptions()).data.optionPool;
    assert.equal(afterPool.availableShares, beforePool.availableShares + term.data.cancelledReturnedToPool);

    // Attempt to exercise 120 days after termination (past 90-day PTEP) must fail with PTEP_EXPIRED
    const pastPtep = new Date(Date.now() + 120 * 24 * 3600 * 1000).toISOString();
    const lateEx = await ctx.client.exerciseOptions(grantId, { shares: 1000, exerciseDate: pastPtep });
    assert.equal(lateEx.status, 409);
    assert.equal(lateEx.data.code, 'PTEP_EXPIRED');
  } finally {
    await ctx.close();
  }
});

test('10. Convertible Note Simple Interest Accrual & Static Round Linter', async () => {
  const ctx = await startTestInstance();
  try {
    const noteRes = await ctx.client.registerConvertible({
      name: '2026 Bridge Note 6%',
      stakeholderId: 'sh_inv_seed',
      instrumentType: 'convertible_note',
      principalCents: 50000000, // $500k
      valuationCapCents: 1800000000,
      discountBps: 2000,
      interestRateBps: 600, // 6%
      issueDate: '2026-01-01T00:00:00.000Z',
      maturityDate: '2028-01-01T00:00:00.000Z',
    });
    assert.equal(noteRes.status, 201);
    const accrued = computeAccruedAmountCents(noteRes.data.convertible, '2027-01-01T00:00:00.000Z');
    assert.equal(accrued.daysAccrued, 365);
    assert.equal(accrued.accruedInterestCents, 3000000); // Exact $30,000.00

    const lintBad = await ctx.client.lintRound({ roundName: 'A', preMoneyValuationCents: -10, newMoneyCents: 0 });
    assert.equal(lintBad.data.valid, false);
    assert.ok(lintBad.data.errors.length >= 3);

    const lintOk = await ctx.client.lintRound({
      roundName: 'Series A',
      preMoneyValuationCents: 2500000000,
      newMoneyCents: 600000000,
      targetPostMoneyOptionPoolBps: 1000,
    });
    assert.equal(lintOk.data.valid, true);
  } finally {
    await ctx.close();
  }
});

test('11. Priced Round Dilution Modeler (YC Post-Money SAFE + Pool Shuffle + CFWR1 Cert + Exact 10,000 bps)', async () => {
  const ctx = await startTestInstance();
  try {
    const res = await ctx.client.modelDilution({
      roundName: 'Series A',
      preMoneyValuationCents: 2500000000, // $25M
      newMoneyCents: 600000000, // $6M
      targetPostMoneyOptionPoolBps: 1000, // 10% post-money unallocated pool
    });
    assert.equal(res.status, 200);
    const m = res.data.model;
    assert.equal(m.postMoneyValuationCents, 3100000000);
    assert.ok(m.convertibleSharesIssued > 0);
    assert.ok(m.newInvestorShares > 0);
    assert.equal(m.convertibleBreakdown[0].conversionMethod, 'valuation_cap');

    const totalPostBps = m.ownershipTable.reduce((a, r) => a + r.postOwnershipBps, 0);
    assert.equal(totalPostBps, 10000);
    const totalPostShares = m.ownershipTable.reduce((a, r) => a + r.postShares, 0);
    assert.equal(totalPostShares, m.postMoneyTotalShares);

    // Post-money unallocated pool is >= 10% target
    const poolRow = m.ownershipTable.find((r) => r.stakeholderId === '__UNALLOCATED_OPTION_POOL__');
    assert.ok(poolRow.postOwnershipBps >= 999);

    const jwks = (await ctx.client.getJwks()).data;
    assert.equal(verifyWaterfallCertificate(m.certificate, jwks).valid, true);
  } finally {
    await ctx.close();
  }
});

test('12. Exit Liquidation Waterfall: Low Exit Takes Liquidation Pref vs High Exit Auto-Converts Preferred', async () => {
  const ctx = await startTestInstance();
  try {
    // Low Exit ($3,000,000): Series Seed ($2.4M liq pref, 1x non-participating) takes preference rather than converting (~16.6% of $3M = $500k)
    const low = await ctx.client.modelWaterfall({ exitProceedsCents: 300000000, carveOutCents: 0 });
    assert.equal(low.status, 200);
    assert.equal(low.data.waterfall.reconciledExact, true);
    assert.equal(low.data.waterfall.convertedPreferredClassIds.length, 0);
    const seedLow = low.data.waterfall.payouts.find((p) => p.stakeholderId === 'sh_inv_seed');
    assert.equal(seedLow.liquidationPreferenceCents, 240000000);

    // High Exit ($100,000,000): Series Seed rationally auto-converts to Common (gets ~$19.6M > $2.4M pref)
    const high = await ctx.client.modelWaterfall({ exitProceedsCents: 10000000000, carveOutCents: 100000000 });
    assert.equal(high.status, 200);
    assert.equal(high.data.waterfall.reconciledExact, true);
    assert.ok(high.data.waterfall.convertedPreferredClassIds.includes('cls_seed_pref'));
    assert.equal(high.data.waterfall.totalDistributedCents + 100000000, 10000000000);

    // In-the-money employee options receive net proceeds (after strike price)
    const priyaHigh = high.data.waterfall.payouts.find((p) => p.stakeholderId === 'sh_emp_eng');
    assert.ok(priyaHigh && priyaHigh.optionNetProceedsCents > 0);

    const jwks = (await ctx.client.getJwks()).data;
    assert.equal(verifyWaterfallCertificate(high.data.waterfall.certificate, jwks).valid, true);
  } finally {
    await ctx.close();
  }
});

test('13. Exit Waterfall Participating Preferred + Multi-Tier Seniority Rank Precedence', async () => {
  const ctx = await startTestInstance();
  try {
    const serA = await ctx.client.createShareClass({
      name: 'Series A Senior Preferred',
      symbol: 'SERA',
      type: 'preferred',
      authorizedShares: 2000000,
      originalIssuePriceCents: 500, // $5.00
      liquidationMultipleBps: 15000, // 1.5x
      participating: true,
      seniorityRank: 2,
    });
    assert.equal(serA.status, 201);
    const invA = await ctx.client.createStakeholder({
      name: 'Apex Growth Partners',
      email: 'ops@apexgrowth.vc',
      stakeholderType: 'investor',
    });
    const issued = await ctx.client.issueStock({
      stakeholderId: invA.data.stakeholder.id,
      shareClassId: serA.data.shareClass.id,
      shares: 1000000, // $5M invested -> $7.5M (1.5x) senior preference
      pricePerShareCents: 500,
    });
    assert.equal(issued.status, 201);

    // Exit at $6M -> Senior Rank 2 (Series A) takes all $6M before Rank 1 (Series Seed) gets $0
    const wf = await ctx.client.modelWaterfall({ exitProceedsCents: 600000000 });
    assert.equal(wf.status, 200);
    assert.equal(wf.data.waterfall.reconciledExact, true);
    const apexPayout = wf.data.waterfall.payouts.find((p) => p.stakeholderId === invA.data.stakeholder.id);
    assert.equal(apexPayout.totalPayoutCents, 600000000);
    assert.equal(wf.data.waterfall.payouts.find((p) => p.stakeholderId === 'sh_inv_seed'), undefined);

    // Exit at $40M -> Series A gets $7.5M pref PLUS participates pro-rata in residual
    const wf40 = await ctx.client.modelWaterfall({ exitProceedsCents: 4000000000 });
    assert.equal(wf40.data.waterfall.reconciledExact, true);
    const apex40 = wf40.data.waterfall.payouts.find((p) => p.stakeholderId === invA.data.stakeholder.id);
    assert.equal(apex40.liquidationPreferenceCents, 750000000);
    assert.ok(apex40.commonAndConversionCents > 0);
  } finally {
    await ctx.close();
  }
});

test('14. Board Consent Unanimous Quorum, Duplicate Vote Guard, Strict SoD & CFBC1 Ed25519 Certificate', async () => {
  const ctx = await startTestInstance();
  try {
    const founderClient = new CapForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.founder, actorId: 'dir_elena' });
    const brdClient = new CapForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.board_member, actorId: 'dir_marcus' });

    const prop = await founderClient.proposeBoardConsent({
      title: 'Approve Q4 Option Pool Expansion',
      category: 'option_pool_expansion',
      directors: ['dir_elena', 'dir_marcus'],
      quorumRule: 'unanimous',
    });
    assert.equal(prop.status, 201);
    const cid = prop.data.boardConsent.id;

    // Duplicate vote rejected
    assert.equal((await founderClient.voteBoardConsent(cid, { directorId: 'dir_elena', vote: 'approve' })).status, 200);
    const dup = await founderClient.voteBoardConsent(cid, { directorId: 'dir_elena', vote: 'approve' });
    assert.equal(dup.status, 409);
    assert.equal(dup.data.code, 'DUPLICATE_DIRECTOR_VOTE');

    // Proposer trying to cast second director's vote under proposer's actorId MUST be blocked by Strict SoD (409)
    const sodFail = await founderClient.voteBoardConsent(cid, { directorId: 'dir_marcus', vote: 'approve' });
    assert.equal(sodFail.status, 409);
    assert.equal(sodFail.data.code, 'SOD_VIOLATION');

    // Independent board member casts vote to adopt unanimously and mint CFBC1 certificate
    const adopt = await brdClient.voteBoardConsent(cid, { directorId: 'dir_marcus', vote: 'approve' });
    assert.equal(adopt.status, 200);
    assert.equal(adopt.data.boardConsent.status, 'adopted');
    const jwks = (await ctx.client.getJwks()).data;
    assert.equal(verifyBoardConsentCertificate(adopt.data.boardConsent.certificate, jwks).valid, true);
  } finally {
    await ctx.close();
  }
});

test('15. Dual-Control Governance Waivers Strict Segregation of Duties (SoD)', async () => {
  const ctx = await startTestInstance();
  try {
    const cfoClient = new CapForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.cfo, actorId: 'cfo:alice' });
    const legalClient = new CapForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.legal, actorId: 'legal:bob' });

    const reqW = await cfoClient.requestWaiver({
      waiverType: '409a_refresh_grace',
      justification: 'Independent 409A draft delivered, board signature scheduled Friday',
    });
    assert.equal(reqW.status, 201);
    const wid = reqW.data.waiver.id;

    // Self-approval MUST fail with 409 SOD_VIOLATION
    const selfDecide = await cfoClient.decideWaiver(wid, 'approved', 'Self approved');
    assert.equal(selfDecide.status, 409);
    assert.equal(selfDecide.data.code, 'SOD_VIOLATION');

    // Independent legal approver succeeds
    const okDecide = await legalClient.decideWaiver(wid, 'approved', 'Verified draft report');
    assert.equal(okDecide.status, 200);
    assert.equal(okDecide.data.waiver.status, 'approved');
  } finally {
    await ctx.close();
  }
});

test('16. Workspace & Share-Class Freeze Controls Block Equity Mutations (HTTP 423) & Closing Gate', async () => {
  const ctx = await startTestInstance();
  try {
    assert.equal((await ctx.client.setWorkspaceFreeze(true, 'Series A Closing Lock')).status, 200);
    const blocked = await ctx.client.issueStock({
      stakeholderId: 'sh_founder_ceo',
      shareClassId: 'cls_common',
      shares: 1000,
      pricePerShareCents: 42,
    });
    assert.equal(blocked.status, 423);
    assert.equal(blocked.data.code, 'WORKSPACE_FROZEN');

    const gate = await ctx.client.evaluateGate({});
    assert.equal(gate.data.allowed, false);
    assert.ok(gate.data.blockers.some((b) => b.code === 'WORKSPACE_FROZEN'));

    assert.equal((await ctx.client.setWorkspaceFreeze(false)).status, 200);
    assert.equal((await ctx.client.setClassFreeze('cls_seed_pref', true, 'Preferred audit lock')).status, 200);
    const clsBlocked = await ctx.client.issueStock({
      stakeholderId: 'sh_inv_seed',
      shareClassId: 'cls_seed_pref',
      shares: 1000,
      pricePerShareCents: 120,
    });
    assert.equal(clsBlocked.status, 423);
    assert.equal(clsBlocked.data.code, 'SHARE_CLASS_FROZEN');
  } finally {
    await ctx.close();
  }
});

test('17. AES-256-GCM AAD Encrypted Vault: Encrypt, Decrypt, KEK Rotation & Tamper Detection', async () => {
  const ctx = await startTestInstance();
  try {
    const stored = await ctx.client.storeVaultArtifact({
      title: 'Signed IRS 83(b) Election — Elena Vance',
      docType: 'election_83b',
      stakeholderId: 'sh_founder_ceo',
      content: 'CONFIDENTIAL_IRS_83B_CERTIFIED_MAIL_RECEIPT_9400111899',
    });
    assert.equal(stored.status, 201);
    const aid = stored.data.artifact.id;

    // Rotate KEK v1 -> v2
    const rot = await ctx.client.rotateVaultKey();
    assert.equal(rot.status, 200);
    assert.equal(rot.data.activeVersion, 'kek-v2');
    assert.ok(rot.data.rewrappedCount >= 2);

    // Decrypt after KEK rotation succeeds and matches SHA-256
    const dec = await ctx.client.decryptVaultArtifact(aid, 'Series A legal diligence review');
    assert.equal(dec.status, 200);
    assert.equal(dec.data.plaintext, 'CONFIDENTIAL_IRS_83B_CERTIFIED_MAIL_RECEIPT_9400111899');
    assert.equal(dec.data.verifiedSha256, true);

    // Simulate ciphertext tampering -> AES-256-GCM auth tag rejects with 409 VAULT_TAMPER_DETECTED
    const rawArt = ctx.store.state.vaultArtifacts.find((a) => a.id === aid);
    const ctBuf = Buffer.from(rawArt.ciphertext, 'base64');
    ctBuf[0] ^= 0xff;
    rawArt.ciphertext = ctBuf.toString('base64');

    const tampered = await ctx.client.decryptVaultArtifact(aid, 'Check tamper');
    assert.equal(tampered.status, 409);
    assert.equal(tampered.data.code, 'VAULT_TAMPER_DETECTED');
  } finally {
    await ctx.close();
  }
});

test('18. Vault Legal Hold Anti-Shredding & Crypto-Shredding Permanent Erasure (HTTP 410)', async () => {
  const ctx = await startTestInstance();
  try {
    const art = await ctx.client.storeVaultArtifact({
      title: 'Disputed Stock Purchase Agreement',
      docType: 'stock_purchase_agreement',
      stakeholderId: 'sh_emp_eng',
      content: 'SPA_BODY_DATA',
    });
    const aid = art.data.artifact.id;

    // Enable legal hold on stakeholder -> shred MUST fail with 409 LEGAL_HOLD_ACTIVE
    await ctx.client.setStakeholderLegalHold('sh_emp_eng', true, 'IP arbitration');
    const holdFail = await ctx.client.shredVaultArtifact(aid, 'Attempt premature shred');
    assert.equal(holdFail.status, 409);
    assert.equal(holdFail.data.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold -> shred succeeds, subsequent decrypt returns 410 GONE
    await ctx.client.setStakeholderLegalHold('sh_emp_eng', false);
    const shredded = await ctx.client.shredVaultArtifact(aid, 'Retention period complete');
    assert.equal(shredded.status, 200);
    assert.equal(shredded.data.artifact.shredded, true);

    const gone = await ctx.client.decryptVaultArtifact(aid, 'Try decrypt after shred');
    assert.equal(gone.status, 410);
    assert.equal(gone.data.code, 'VAULT_ARTIFACT_SHREDDED');
  } finally {
    await ctx.close();
  }
});

test('19. Zero-Leakage PIN-Gated Stakeholder Equity Portal (CFSP1) & Instant JTI Revocation', async () => {
  const ctx = await startTestInstance();
  try {
    // Wrong PIN -> 401
    const badPin = await ctx.client.unlockPortal(ctx.demoPortal.slug, '000000');
    assert.equal(badPin.status, 401);

    // Correct PIN -> CFSP1 token
    const ok = await ctx.client.unlockPortal(ctx.demoPortal.slug, ctx.demoPortal.pin);
    assert.equal(ok.status, 200);
    assert.ok(ok.data.token.startsWith('CFSP1.'));

    // Fetch bundle -> ZERO leakage of other stakeholders (Elena, Marcus, Northstar, Horizon)
    const bundleRes = await ctx.client.getPortalBundle(ctx.demoPortal.slug, ok.data.token);
    assert.equal(bundleRes.status, 200);
    const jsonStr = JSON.stringify(bundleRes.data);
    assert.equal(bundleRes.data.stakeholder.id, 'sh_emp_eng');
    assert.equal(bundleRes.data.optionGrants.length, 1);
    assert.ok(!jsonStr.includes('Elena Vance'), 'Zero-leakage violated: founder name leaked');
    assert.ok(!jsonStr.includes('Marcus Chen'), 'Zero-leakage violated: co-founder name leaked');
    assert.ok(!jsonStr.includes('Northstar Seed'), 'Zero-leakage violated: investor name leaked');
    assert.ok(!jsonStr.includes('Horizon Frontier'), 'Zero-leakage violated: SAFE holder leaked');

    // Instant JTI revocation invalidates token immediately
    const rev = await ctx.client.revokePortalToken(ok.data.jti);
    assert.equal(rev.status, 200);
    const afterRev = await ctx.client.getPortalBundle(ctx.demoPortal.slug, ok.data.token);
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.data.code, 'TOKEN_REVOKED');
  } finally {
    await ctx.close();
  }
});

test('20. Dual-Key Ed25519 JWKS Rotation Preserves Offline Verification of Previous Certificates', async () => {
  const ctx = await startTestInstance();
  try {
    const sweep1 = await ctx.client.runRadarSweep();
    const certBefore = sweep1.data.postureCertificate;

    const rot = await ctx.client.rotateSigningKey();
    assert.equal(rot.status, 200);
    assert.notEqual(rot.data.activeKid, rot.data.previousKid);

    const sweep2 = await ctx.client.runRadarSweep();
    const certAfter = sweep2.data.postureCertificate;
    assert.equal(certAfter.kid, rot.data.activeKid);

    const jwks = (await ctx.client.getJwks()).data;
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyPostureCertificate(certBefore, jwks).valid, true);
    assert.equal(verifyPostureCertificate(certAfter, jwks).valid, true);

    // Tampered cert fails verification
    const badCert = { ...certAfter, payload: { ...certAfter.payload, healthScore: 999 } };
    assert.equal(verifyPostureCertificate(badCert, jwks).valid, false);
  } finally {
    await ctx.close();
  }
});

test('21. Compliance Radar Detects Expiring 409A, Missed 83(b), Matured Note & Mints CFPS1', async () => {
  const ctx = await startTestInstance();
  try {
    // Issue restricted stock without 83(b) filed
    await ctx.client.issueStock({
      stakeholderId: 'sh_emp_eng',
      shareClassId: 'cls_common',
      shares: 10000,
      pricePerShareCents: 42,
      issueDate: '2025-01-01T00:00:00.000Z',
      restrictedVesting: true,
      section83bFiled: false,
    });
    // Sweep 400 days in future so 409A is expired AND 83(b) is missed
    const futureIso = new Date(Date.now() + 400 * 24 * 3600 * 1000).toISOString();
    const sweep = await ctx.client.runRadarSweep(futureIso);
    assert.equal(sweep.status, 200);
    const codes = sweep.data.alerts.map((a) => a.code);
    assert.ok(codes.includes('VALUATION_EXPIRED_409A'));
    assert.ok(codes.includes('SECTION_83B_MISSED'));
    assert.ok(sweep.data.healthScore < 100);
    assert.equal(sweep.data.postureCertificate.certType, 'CFPS1');
  } finally {
    await ctx.close();
  }
});

test('22. Hardened SSRF Guard Blocks Loopback, Private IPs, Metadata, IPv4-Mapped IPv6, Octal/Decimal & Creds', async () => {
  const blockedUrls = [
    'http://127.0.0.1:8080/hook',
    'http://localhost/hook',
    'http://[::1]/hook',
    'http://[::ffff:127.0.0.1]/hook',
    'http://[::ffff:169.254.169.254]/latest/meta-data/',
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://10.0.0.5/internal',
    'http://172.16.5.4/internal',
    'http://192.168.1.10/internal',
    'http://2130706433/decimal-loopback',
    'http://0177.0.0.1/octal-loopback',
    'http://0x7f000001/hex-loopback',
    'https://user:pass@hooks.example.com/cap',
    'file:///etc/passwd',
    'http://service.internal/api',
  ];
  for (const url of blockedUrls) {
    const res = validateOutboundUrl(url, { allowLocalhost: false });
    assert.equal(res.valid, false, `Expected SSRF guard to block ${url}`);
  }
  assert.equal(validateOutboundUrl('https://hooks.example.com/capforge').valid, true);
});

test('23. Real Local Webhook Delivery, Dual-Secret HMAC Rotation & Delivery Replay', async () => {
  const ctx = await startTestInstance();
  const received = [];
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
  const hookPort = hookServer.address().port;

  try {
    const reg = await ctx.client.registerWebhook({
      name: 'Local Equity Receiver',
      url: `http://127.0.0.1:${hookPort}/events`,
      events: ['*'],
      allowLocalhost: true,
    });
    assert.equal(reg.status, 201);
    const hook = reg.data.webhook;

    // Trigger event
    await ctx.client.createStakeholder({ name: 'Webhook Test Holder', email: 'wh@test.io', stakeholderType: 'advisor' });
    assert.equal(received.length, 1);
    assert.equal(
      verifyWebhookSignature(received[0].body, received[0].headers['x-capforge-signature'], hook.secret).valid,
      true
    );

    // Rotate secret & trigger replay -> verifiable by BOTH new and previous secret!
    const rot = await ctx.client.rotateWebhookSecret(hook.id);
    assert.equal(rot.status, 200);
    const list = (await ctx.client.listWebhooks()).data;
    const deliveryId = list.deliveries[0].id;

    const replay = await ctx.client.replayWebhookDelivery(deliveryId);
    assert.equal(replay.status, 200);
    assert.equal(replay.data.delivery.isReplay, true);
    assert.equal(received.length, 2);

    const sig2 = received[1].headers['x-capforge-signature'];
    assert.equal(verifyWebhookSignature(received[1].body, sig2, rot.data.secret).valid, true);
    assert.equal(verifyWebhookSignature(received[1].body, sig2, rot.data.previousSecret).valid, true);
  } finally {
    await new Promise((resolve) => hookServer.close(resolve));
    await ctx.close();
  }
});

test('24. Live SSE Stream Delivers Real-Time Equity Events', async () => {
  const ctx = await startTestInstance();
  try {
    const events = [];
    await new Promise((resolve, reject) => {
      const req = http.get(
        `${ctx.baseUrl}/api/events`,
        { headers: { Authorization: `Bearer ${ctx.adminKey}` } },
        (res) => {
          assert.equal(res.statusCode, 200);
          res.on('data', (chunk) => {
            const text = chunk.toString('utf8');
            events.push(text);
            if (text.includes('event: connected')) {
              ctx.client.createStakeholder({ name: 'SSE Holder', email: 'sse@test.io', stakeholderType: 'employee' }).catch(reject);
            }
            if (text.includes('event: stakeholder.created')) {
              req.destroy();
              resolve();
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
    });
    assert.ok(events.join('').includes('stakeholder.created'));
  } finally {
    await ctx.close();
  }
});

test('25. Raw Wire-Byte UTF-8 BOM CSV Exports & Formula-Injection Escaping', async () => {
  const ctx = await startTestInstance();
  try {
    // Inject formula-like stakeholder name to verify CSV formula neutralization
    await ctx.client.createStakeholder({
      name: '=HYPERLINK("http://evil.test","Click")',
      email: 'formula@test.io',
      stakeholderType: 'advisor',
    });
    const shs = (await ctx.client.listStakeholders()).data.stakeholders;
    const evilSh = shs.find((s) => s.email === 'formula@test.io');
    await ctx.client.issueStock({
      stakeholderId: evilSh.id,
      shareClassId: 'cls_common',
      shares: 5000,
      pricePerShareCents: 42,
    });

    for (const fetcher of [
      () => ctx.client.exportCapTableCsv(),
      () => ctx.client.exportVestingLedgerCsv(),
      () => ctx.client.exportConvertiblesCsv(),
      () => ctx.client.exportAuditCsv(),
    ]) {
      const res = await fetcher();
      assert.equal(res.status, 200);
      assert.equal(res.buffer[0], 0xef);
      assert.equal(res.buffer[1], 0xbb);
      assert.equal(res.buffer[2], 0xbf);
    }

    const capCsv = (await ctx.client.exportCapTableCsv()).buffer.toString('utf8');
    assert.ok(capCsv.includes("'=HYPERLINK("));
  } finally {
    await ctx.close();
  }
});

test('26. A4 Due Diligence HTML Pack XSS Safety & Strict CSP Hygiene', async () => {
  const ctx = await startTestInstance();
  try {
    await ctx.client.createStakeholder({
      name: '<script>alert("xss")</script>Investor',
      email: 'xss@test.io',
      stakeholderType: 'investor',
    });
    const sh = (await ctx.client.listStakeholders()).data.stakeholders.find((s) => s.email === 'xss@test.io');
    await ctx.client.issueStock({
      stakeholderId: sh.id,
      shareClassId: 'cls_common',
      shares: 1000,
      pricePerShareCents: 42,
    });
    const pack = await ctx.client.exportDueDiligencePackHtml();
    assert.equal(pack.status, 200);
    assert.ok(!pack.raw.includes('<script>alert("xss")</script>'));
    assert.ok(pack.raw.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  } finally {
    await ctx.close();
  }
});

test('27. Tamper-Evident SHA-256 Audit Chain Detects Post-Facto Mutation', async () => {
  const ctx = await startTestInstance();
  try {
    const ok = await ctx.client.verifyAuditChain();
    assert.equal(ok.status, 200);
    assert.equal(ok.data.valid, true);
    assert.ok(ok.data.totalEntries >= 10);

    // Tamper middle audit entry
    ctx.store.state.auditLog[2].actor = 'forged:actor';
    const broken = await ctx.client.verifyAuditChain();
    assert.equal(broken.data.valid, false);
    assert.equal(broken.data.reason, 'ENTRY_HASH_TAMPERED');

    // Closing gate immediately blocks on broken audit chain
    const gate = await ctx.client.evaluateGate({});
    assert.equal(gate.data.allowed, false);
    assert.ok(gate.data.blockers.some((b) => b.code === 'AUDIT_CHAIN_BROKEN'));
  } finally {
    await ctx.close();
  }
});

test('28. Express Middlewares: requireEquityGate (HTTP 200 & 451) & capForgeWebhookMiddleware', async () => {
  const ctx = await startTestInstance();
  try {
    const gateMw = requireEquityGate({ baseUrl: ctx.baseUrl, apiKey: ctx.adminKey });
    let nextCalled = false;
    const req1 = {};
    const res1 = { statusCode: 200, setHeader() {}, end() {} };
    await gateMw(req1, res1, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(req1.capForgeGate.allowed, true);

    // Freeze workspace -> middleware MUST block with HTTP 451
    await ctx.client.setWorkspaceFreeze(true, 'Closing block');
    let nextCalled2 = false;
    let body2 = '';
    const res2 = { statusCode: 200, setHeader() {}, end(b) { body2 = b; } };
    await gateMw({}, res2, () => { nextCalled2 = true; });
    assert.equal(nextCalled2, false);
    assert.equal(res2.statusCode, 451);
    assert.equal(JSON.parse(body2).code, 'EQUITY_GATE_BLOCKED');

    // Webhook middleware verification
    const secret = 'whsec_test_capforge_secret_12345';
    const mw = capForgeWebhookMiddleware({ secret });
    const raw = JSON.stringify({ event: 'stock.issued' });
    const ts = Math.floor(Date.now() / 1000);
    const crypto = require('crypto');
    const sig = `t=${ts},v1=${crypto.createHmac('sha256', secret).update(`${ts}.${raw}`).digest('hex')}`;
    let whNext = false;
    const whReq = { rawBody: raw, headers: { 'x-capforge-signature': sig, 'x-capforge-event': 'stock.issued' } };
    mw(whReq, { setHeader() {}, end() {} }, () => { whNext = true; });
    assert.equal(whNext, true);
    assert.equal(whReq.capForgeWebhook.verified, true);
  } finally {
    await ctx.close();
  }
});

test('29. Official Async CLI: lint-round, closing-gate (exit 0/2), verify-cert & status', async () => {
  const ctx = await startTestInstance();
  const cliPath = path.join(ROOT, 'bin', 'capforge.js');
  try {
    const roundFile = path.join(ctx.tmpDir, 'round.json');
    fs.writeFileSync(roundFile, JSON.stringify({
      roundName: 'Series A',
      preMoneyValuationCents: 2500000000,
      newMoneyCents: 600000000,
      targetPostMoneyOptionPoolBps: 1000,
    }));
    const lintOk = await runCliAsync([cliPath, 'lint-round', roundFile]);
    assert.equal(lintOk.status, 0);

    const badRoundFile = path.join(ctx.tmpDir, 'bad-round.json');
    fs.writeFileSync(badRoundFile, JSON.stringify({ roundName: 'X', preMoneyValuationCents: -1, newMoneyCents: 0 }));
    const lintFail = await runCliAsync([cliPath, 'lint-round', badRoundFile]);
    assert.equal(lintFail.status, 2);

    const gatePass = await runCliAsync([cliPath, 'closing-gate', '--server', ctx.baseUrl, '--api-key', ctx.adminKey]);
    assert.equal(gatePass.status, 0);

    // Freeze workspace -> closing-gate exits 2
    await ctx.client.setWorkspaceFreeze(true, 'CLI gate block');
    const gateBlock = await runCliAsync([cliPath, 'closing-gate', '--server', ctx.baseUrl, '--api-key', ctx.adminKey]);
    assert.equal(gateBlock.status, 2);
    await ctx.client.setWorkspaceFreeze(false);

    // verify-cert against live JWKS endpoint
    const sweep = await ctx.client.runRadarSweep();
    const certFile = path.join(ctx.tmpDir, 'posture.json');
    fs.writeFileSync(certFile, JSON.stringify(sweep.data.postureCertificate));
    const certOk = await runCliAsync([cliPath, 'verify-cert', certFile, '--jwks', `${ctx.baseUrl}/.well-known/jwks.json`]);
    assert.equal(certOk.status, 0);

    const st = await runCliAsync([cliPath, 'status', '--server', ctx.baseUrl]);
    assert.equal(st.status, 0);
  } finally {
    await ctx.close();
  }
});

test('30. Disk Persistence Across Server Restart Preserves Cap Table, Vault & Audit Chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'capforge-persist-'));
  const storePath = path.join(tmpDir, 'state.json');
  try {
    const inst1 = createCapForgeServer({ storePath, seed: true });
    const adminKey = inst1.demoInfo.credentials.admin;
    await new Promise((r) => inst1.server.listen(0, '127.0.0.1', r));
    const c1 = new CapForgeClient({ baseUrl: `http://127.0.0.1:${inst1.server.address().port}`, apiKey: adminKey });
    await c1.createStakeholder({ name: 'Persistent Advisor', email: 'persist@capforge.io', stakeholderType: 'advisor' });
    await new Promise((r) => inst1.server.close(r));

    const inst2 = createCapForgeServer({ storePath, seed: true });
    await new Promise((r) => inst2.server.listen(0, '127.0.0.1', r));
    const c2 = new CapForgeClient({ baseUrl: `http://127.0.0.1:${inst2.server.address().port}`, apiKey: adminKey });
    const shs = (await c2.listStakeholders()).data.stakeholders;
    assert.ok(shs.some((s) => s.email === 'persist@capforge.io'));
    assert.equal((await c2.verifyAuditChain()).data.valid, true);
    await new Promise((r) => inst2.server.close(r));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('31. Bounded Secret & PII Scanner / Deep Scrubber Detects SSN, AWS Keys & Private Keys', async () => {
  const sample = 'SSN: 123-45-6789 and AWS AKIA1234567890ABCDEF';
  const findings = scanSecretsInText(sample);
  assert.equal(findings.length, 2);
  const scrubbed = scrubSecretsDeep({ note: sample });
  assert.equal(scrubbed.redactedCount, 2);
  assert.ok(scrubbed.sanitized.note.includes('[REDACTED_US_SSN]'));
  assert.ok(scrubbed.sanitized.note.includes('[REDACTED_AWS_ACCESS_KEY]'));
});

test('32. Static Asset Serving (Studio HTML, CSS, JS, Portal HTML/JS & CORS Shadow-DOM Widget)', async () => {
  const ctx = await startTestInstance();
  try {
    for (const p of ['/', '/styles.css', '/app.js', '/portal/priya-nair-equity', '/portal.js', '/widget.js']) {
      const res = await ctx.client._request('GET', p);
      assert.equal(res.status, 200, `Expected 200 for static path ${p}`);
    }
    const widget = await ctx.client._request('GET', '/widget.js');
    assert.equal(widget.headers['access-control-allow-origin'], '*');
    assert.ok(widget.raw.includes('attachShadow'));
  } finally {
    await ctx.close();
  }
});

test('33. Strict CSP Hygiene Audit Across All Public HTML & JS Files (Zero Inline Handlers/Styles/innerHTML)', async () => {
  const htmlFiles = ['index.html', 'portal.html'];
  for (const f of htmlFiles) {
    const content = fs.readFileSync(path.join(ROOT, 'public', f), 'utf8');
    assert.ok(!/\son[a-z]+\s*=/i.test(content), `Inline event handler found in ${f}`);
    assert.ok(!/\sstyle\s*=/i.test(content), `Inline style attribute found in ${f}`);
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), `Inline <script> block found in ${f}`);
  }
  const jsFiles = ['app.js', 'portal.js', 'widget.js'];
  for (const f of jsFiles) {
    const content = fs.readFileSync(path.join(ROOT, 'public', f), 'utf8');
    assert.ok(!/\.innerHTML\s*=/.test(content), `Unsafe innerHTML assignment found in ${f}`);
  }
});

test('34. 100% UI-to-API Route Parity Check', async () => {
  const serverCode = fs.readFileSync(path.join(ROOT, 'src', 'server.js'), 'utf8');
  const uiCode = [
    fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8'),
    fs.readFileSync(path.join(ROOT, 'public', 'portal.js'), 'utf8'),
    fs.readFileSync(path.join(ROOT, 'public', 'widget.js'), 'utf8'),
  ].join('\n');

  const routeRegex = /['"`](\/api\/[a-z0-9\-/._]+)['"`]/gi;
  const matches = new Set();
  let m;
  while ((m = routeRegex.exec(uiCode)) !== null) {
    matches.add(m[1]);
  }
  assert.ok(matches.size >= 15, `Expected >= 15 UI API routes, got ${matches.size}`);
  for (const route of matches) {
    assert.ok(serverCode.includes(route), `UI route '${route}' missing in src/server.js`);
  }
});

test('35. API Key Provisioning & Secret Scanner Endpoint', async () => {
  const ctx = await startTestInstance();
  try {
    const minted = await ctx.client._request('POST', '/api/api-keys', { body: { role: 'cfo', name: 'Fractional CFO Key' } });
    assert.equal(minted.status, 201);
    assert.ok(minted.data.apiKey.startsWith('cf_cfo_'));

    const cfo2 = new CapForgeClient({ baseUrl: ctx.baseUrl, apiKey: minted.data.apiKey });
    assert.equal((await cfo2.getSummary()).status, 200);

    const scan = await ctx.client._request('POST', '/api/security/scan-secrets', { body: { text: 'SSN 123-45-6789' } });
    assert.equal(scan.status, 200);
    assert.equal(scan.data.clean, false);
    assert.equal(scan.data.findingsCount, 1);
  } finally {
    await ctx.close();
  }
});

test('36. Prototype Pollution Protection & Malformed JSON Rejection', async () => {
  const ctx = await startTestInstance();
  try {
    const res = await ctx.client.createStakeholder({
      name: 'Safe Holder',
      email: 'safe@test.io',
      stakeholderType: 'employee',
      __proto__: { polluted: true },
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);

    const badJson = await new Promise((resolve) => {
      const req = http.request(
        `${ctx.baseUrl}/api/stakeholders`,
        {
          method: 'POST',
          headers: { Authorization: `Bearer ${ctx.adminKey}`, 'Content-Type': 'application/json' },
        },
        (r) => resolve(r.statusCode)
      );
      req.write('{broken-json');
      req.end();
    });
    assert.equal(badJson, 400);
  } finally {
    await ctx.close();
  }
});
