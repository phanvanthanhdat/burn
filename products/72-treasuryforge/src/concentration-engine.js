'use strict';

const crypto = require('node:crypto');
const { convertToUsdCents, postLedgerTransaction } = require('./cash-ledger-engine');
const { signCertificate, appendAudit, actorLabel } = require('./security');

const FDIC_STANDARD_CAP_CENTS = 25_000_000; // $250,000.00 per depositor per FDIC charter
const SIPC_TOTAL_CAP_CENTS = 50_000_000; // $500,000.00 securities
const SIPC_CASH_CAP_CENTS = 25_000_000; // $250,000.00 cash sublimit
const DEFAULT_ICS_CAP_CENTS = 2_500_000_000; // $25,000,000.00 reciprocal network

function computeSchemeInsuredCapUsdCents(scheme, accounts, state) {
  if (scheme === 'US_TREASURY_DIRECT') {
    return accounts.reduce((s, a) => s + a.usdCents, 0); // 100% sovereign backing
  }
  if (scheme === 'FDIC_ICS_INSURED') {
    const override = accounts.reduce((m, a) => Math.max(m, Number(a.insuredCapOverrideCents || 0)), 0);
    return override > 0 ? override : DEFAULT_ICS_CAP_CENTS;
  }
  if (scheme === 'FDIC_250K') {
    return FDIC_STANDARD_CAP_CENTS;
  }
  if (scheme === 'SIPC_500K') {
    const hasSecurities = accounts.some((a) => a.accountType === 'MMF_TREASURY' || a.accountType === 'TBILL_LADDER');
    return hasSecurities ? SIPC_TOTAL_CAP_CENTS : SIPC_CASH_CAP_CENTS;
  }
  if (scheme === 'EU_DGS_100K') {
    return convertToUsdCents(10_000_000, 'EUR', state); // €100,000 in USD cents
  }
  if (scheme === 'UK_FSCS_85K') {
    return convertToUsdCents(8_500_000, 'GBP', state); // £85,000 in USD cents
  }
  return 0;
}

/**
 * Evaluates FDIC / SIPC / ICS counterparty concentration risk across entities and bank charters.
 * Enforces the statutory shared-charter rule: multiple accounts for the same legal entity at the
 * same FDIC charter share a single $250,000 coverage cap.
 */
function analyzeConcentration(state, entityId = null) {
  const policy = state.policy || {};
  const maxSingleBankShareBps = Number(policy.maxSingleBankShareBps ?? 3500); // 35.00%
  const maxUninsuredPerBankCents = Number(policy.maxUninsuredPerBankCents ?? 100_000_000); // $1M
  const operatingBufferCents = Number(policy.operatingBufferCents ?? 50_000_000); // $500k min checking buffer

  const accounts = (state.accounts || [])
    .filter((a) => !entityId || a.entityId === entityId)
    .map((a) => ({
      ...a,
      usdCents: convertToUsdCents(a.balanceCents, a.currency, state),
    }));

  const totalPortfolioUsdCents = accounts.reduce((s, a) => s + a.usdCents, 0);

  // Group by (entityId, charterId) because FDIC insures per legal entity per bank charter
  const charterGroups = new Map();
  for (const acct of accounts) {
    const groupKey = `${acct.entityId}::${acct.charterId}`;
    if (!charterGroups.has(groupKey)) {
      charterGroups.set(groupKey, {
        entityId: acct.entityId,
        charterId: acct.charterId,
        institutionName: acct.institutionName,
        fdicCertNumber: acct.fdicCertNumber,
        creditRating: acct.creditRating,
        accounts: [],
      });
    }
    charterGroups.get(groupKey).accounts.push(acct);
  }

  let totalInsuredUsdCents = 0;
  let totalUninsuredUsdCents = 0;
  const exposures = [];
  const alerts = [];

  for (const grp of charterGroups.values()) {
    const totalUsdCents = grp.accounts.reduce((s, a) => s + a.usdCents, 0);

    // Split accounts inside the same charter by insurance scheme (FDIC standard accounts pool under 1 $250k cap)
    const schemeBuckets = new Map();
    for (const a of grp.accounts) {
      if (!schemeBuckets.has(a.insuranceScheme)) schemeBuckets.set(a.insuranceScheme, []);
      schemeBuckets.get(a.insuranceScheme).push(a);
    }

    let insuredUsdCents = 0;
    for (const [scheme, bucketAccounts] of schemeBuckets.entries()) {
      const bucketBalance = bucketAccounts.reduce((s, a) => s + a.usdCents, 0);
      const cap = computeSchemeInsuredCapUsdCents(scheme, bucketAccounts, state);
      insuredUsdCents += Math.min(bucketBalance, cap);
    }

    const uninsuredUsdCents = Math.max(0, totalUsdCents - insuredUsdCents);
    totalInsuredUsdCents += insuredUsdCents;
    totalUninsuredUsdCents += uninsuredUsdCents;

    const portfolioShareBps =
      totalPortfolioUsdCents > 0
        ? Math.round((totalUsdCents * 10_000) / totalPortfolioUsdCents)
        : 0;

    // Check active waiver for this charter/entity
    const activeWaiver = (state.waivers || []).find(
      (w) =>
        w.status === 'APPROVED' &&
        w.entityId === grp.entityId &&
        (w.category === 'CONCENTRATION_LIMIT' || w.category === 'FDIC_UNINSURED_CAP') &&
        (!w.targetCharterId || w.targetCharterId === grp.charterId) &&
        new Date(w.expiresAt).getTime() > Date.now()
    );

    const shareBreach =
      portfolioShareBps > maxSingleBankShareBps &&
      !grp.accounts.every((a) => a.insuranceScheme === 'US_TREASURY_DIRECT' || a.insuranceScheme === 'FDIC_ICS_INSURED');
    const uninsuredBreach = uninsuredUsdCents > maxUninsuredPerBankCents;

    let status = 'COMPLIANT';
    if (shareBreach || uninsuredBreach) {
      status = activeWaiver ? 'WAIVED' : 'BREACH';
    } else if (uninsuredUsdCents > 0 && portfolioShareBps >= Math.floor(maxSingleBankShareBps * 0.85)) {
      status = 'WATCH';
    }

    const exposureRecord = {
      entityId: grp.entityId,
      charterId: grp.charterId,
      institutionName: grp.institutionName,
      fdicCertNumber: grp.fdicCertNumber,
      creditRating: grp.creditRating,
      accountCount: grp.accounts.length,
      accountIds: grp.accounts.map((a) => a.id),
      totalUsdCents,
      insuredUsdCents,
      uninsuredUsdCents,
      portfolioShareBps,
      maxSingleBankShareBps,
      maxUninsuredPerBankCents,
      shareBreach,
      uninsuredBreach,
      waiverId: activeWaiver ? activeWaiver.id : null,
      status,
    };
    exposures.push(exposureRecord);

    if (status === 'BREACH') {
      alerts.push({
        severity: 'CRITICAL',
        entityId: grp.entityId,
        charterId: grp.charterId,
        institutionName: grp.institutionName,
        reason: uninsuredBreach
          ? `Uninsured balance ($${(uninsuredUsdCents / 100).toLocaleString('en-US')}) exceeds policy cap ($${(maxUninsuredPerBankCents / 100).toLocaleString('en-US')})`
          : `Single-bank concentration (${(portfolioShareBps / 100).toFixed(2)}%) exceeds ${(maxSingleBankShareBps / 100).toFixed(2)}% cap`,
        uninsuredUsdCents,
        portfolioShareBps,
      });
    }
  }

  exposures.sort((a, b) => b.uninsuredUsdCents - a.uninsuredUsdCents || b.totalUsdCents - a.totalUsdCents);

  // Build optimal sweep recommendations from over-exposed checking accounts to Treasury MMF / ICS accounts
  const recommendations = [];
  const safeTargets = accounts
    .filter(
      (a) =>
        !a.frozen &&
        !a.restricted &&
        a.currency === 'USD' &&
        (a.insuranceScheme === 'US_TREASURY_DIRECT' || a.insuranceScheme === 'FDIC_ICS_INSURED')
    )
    .sort((a, b) => b.yieldBps - a.yieldBps);

  if (safeTargets.length > 0) {
    const primaryTarget = safeTargets[0];
    for (const exp of exposures) {
      if (exp.uninsuredUsdCents <= 0) continue;
      const sourceAccts = accounts
        .filter(
          (a) =>
            a.entityId === exp.entityId &&
            a.charterId === exp.charterId &&
            a.currency === 'USD' &&
            !a.frozen &&
            !a.restricted &&
            a.accountType === 'CHECKING'
        )
        .sort((a, b) => b.balanceCents - a.balanceCents);

      for (const src of sourceAccts) {
        const excessAboveBuffer = Math.max(0, src.balanceCents - operatingBufferCents);
        const recommendedSweepCents = Math.min(excessAboveBuffer, exp.uninsuredUsdCents);
        if (recommendedSweepCents >= 5_000_000) {
          // >= $50k minimum meaningful sweep
          const yieldDeltaBps = Math.max(0, primaryTarget.yieldBps - src.yieldBps);
          const annualYieldGainCents = Number(
            (BigInt(recommendedSweepCents) * BigInt(yieldDeltaBps) + 5000n) / 10_000n
          );
          recommendations.push({
            id: `rec_${src.id}_to_${primaryTarget.id}`,
            entityId: src.entityId,
            fromAccountId: src.id,
            fromAccountName: src.name,
            fromInstitution: src.institutionName,
            toAccountId: primaryTarget.id,
            toAccountName: primaryTarget.name,
            toInstitution: primaryTarget.institutionName,
            recommendedAmountCents: recommendedSweepCents,
            uninsuredReductionCents: recommendedSweepCents,
            yieldDeltaBps,
            annualYieldGainCents,
            rationale: `Sweep excess uninsured ${src.institutionName} checking funds into ${primaryTarget.name} (${(primaryTarget.yieldBps / 100).toFixed(2)}% yield)`,
          });
        }
      }
    }
  }

  const insuredRatioBps =
    totalPortfolioUsdCents > 0
      ? Math.round((totalInsuredUsdCents * 10_000) / totalPortfolioUsdCents)
      : 10_000;
  const maxBankShareBps = exposures.reduce((m, e) => Math.max(m, e.portfolioShareBps), 0);

  return {
    entityId: entityId || 'ALL',
    asOf: new Date().toISOString(),
    totalPortfolioUsdCents,
    totalInsuredUsdCents,
    totalUninsuredUsdCents,
    insuredRatioBps,
    maxBankShareBps,
    breachCount: exposures.filter((e) => e.status === 'BREACH').length,
    waivedCount: exposures.filter((e) => e.status === 'WAIVED').length,
    exposures,
    alerts,
    recommendations,
  };
}

function proposeCashSweep(state, input, actor = 'system') {
  const fromAcct = (state.accounts || []).find((a) => a.id === input.fromAccountId);
  const toAcct = (state.accounts || []).find((a) => a.id === input.toAccountId);
  if (!fromAcct || !toAcct) {
    const err = new Error('Both fromAccountId and toAccountId must exist');
    err.status = 404;
    err.code = 'ACCOUNT_NOT_FOUND';
    throw err;
  }
  if (fromAcct.id === toAcct.id) {
    const err = new Error('Source and destination accounts cannot be identical');
    err.status = 400;
    err.code = 'SAME_ACCOUNT_SWEEP';
    throw err;
  }
  if (fromAcct.frozen || toAcct.frozen) {
    const err = new Error('Cannot propose sweep with a frozen account');
    err.status = 423;
    err.code = 'ACCOUNT_FROZEN';
    throw err;
  }
  const amountCents = Number(input.amountCents);
  if (!Number.isSafeInteger(amountCents) || amountCents <= 0) {
    const err = new Error('amountCents must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_AMOUNT_CENTS';
    throw err;
  }
  if (fromAcct.balanceCents < amountCents) {
    const err = new Error('Insufficient balance in source account for proposed sweep');
    err.status = 422;
    err.code = 'INSUFFICIENT_FUNDS';
    throw err;
  }

  const yieldDeltaBps = toAcct.yieldBps - fromAcct.yieldBps;
  const usdEquivalentCents = convertToUsdCents(amountCents, fromAcct.currency, state);
  const annualYieldGainCents = Number(
    (BigInt(usdEquivalentCents) * BigInt(Math.max(0, yieldDeltaBps)) + 5000n) / 10_000n
  );

  const sweep = {
    id: `swp_${crypto.randomBytes(5).toString('hex')}`,
    entityId: fromAcct.entityId,
    fromAccountId: fromAcct.id,
    fromAccountName: fromAcct.name,
    toAccountId: toAcct.id,
    toAccountName: toAcct.name,
    currency: fromAcct.currency,
    amountCents,
    usdEquivalentCents,
    yieldDeltaBps,
    annualYieldGainCents,
    rationale: String(input.rationale || 'FDIC concentration & yield optimization sweep').trim(),
    status: 'PENDING_APPROVAL',
    proposedBy: actorLabel(actor),
    proposedById: typeof actor === 'object' && actor.id ? actor.id : actorLabel(actor),
    proposedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    transactionId: null,
    certificate: null,
  };

  if (!Array.isArray(state.sweeps)) state.sweeps = [];
  state.sweeps.push(sweep);

  appendAudit(state, {
    action: 'sweep.proposed',
    actor,
    entityId: sweep.entityId,
    targetId: sweep.id,
    details: {
      fromAccountId: sweep.fromAccountId,
      toAccountId: sweep.toAccountId,
      amountCents: sweep.amountCents,
      usdEquivalentCents: sweep.usdEquivalentCents,
    },
  });

  return sweep;
}

/**
 * Approves and atomically executes a cash sweep with Strict Separation of Duties (SoD)
 * and issues a native Ed25519 TFSW1 Cash Sweep Execution Certificate.
 */
function approveCashSweep(state, sweepId, actor = 'system') {
  const sweep = (state.sweeps || []).find((s) => s.id === sweepId);
  if (!sweep) {
    const err = new Error(`Sweep not found: ${sweepId}`);
    err.status = 404;
    err.code = 'SWEEP_NOT_FOUND';
    throw err;
  }
  if (sweep.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Sweep is already in status ${sweep.status}`);
    err.status = 409;
    err.code = 'SWEEP_NOT_PENDING';
    throw err;
  }

  const approverId = typeof actor === 'object' && actor.id ? actor.id : actorLabel(actor);
  const approverName = actorLabel(actor);
  if (approverId === sweep.proposedById || approverName === sweep.proposedBy) {
    const err = new Error('Dual-control Separation of Duties (SoD) violation: proposer cannot approve own sweep');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const beforeConc = analyzeConcentration(state, sweep.entityId);

  const tx = postLedgerTransaction(
    state,
    {
      type: 'SWEEP_TRANSFER',
      fromAccountId: sweep.fromAccountId,
      toAccountId: sweep.toAccountId,
      amountCents: sweep.amountCents,
      category: 'TREASURY_SWEEP',
      description: `Dual-control sweep ${sweep.id}: ${sweep.rationale}`,
      reference: sweep.id,
    },
    actor
  );

  const afterConc = analyzeConcentration(state, sweep.entityId);

  const cert = signCertificate(state, 'TFSW1', {
    sweepId: sweep.id,
    entityId: sweep.entityId,
    transactionId: tx.id,
    fromAccountId: sweep.fromAccountId,
    toAccountId: sweep.toAccountId,
    currency: sweep.currency,
    amountCents: sweep.amountCents,
    usdEquivalentCents: sweep.usdEquivalentCents,
    yieldDeltaBps: sweep.yieldDeltaBps,
    annualYieldGainCents: sweep.annualYieldGainCents,
    uninsuredBeforeUsdCents: beforeConc.totalUninsuredUsdCents,
    uninsuredAfterUsdCents: afterConc.totalUninsuredUsdCents,
    proposedBy: sweep.proposedBy,
    approvedBy: approverName,
  });

  sweep.status = 'EXECUTED';
  sweep.approvedBy = approverName;
  sweep.approvedAt = new Date().toISOString();
  sweep.transactionId = tx.id;
  sweep.uninsuredBeforeUsdCents = beforeConc.totalUninsuredUsdCents;
  sweep.uninsuredAfterUsdCents = afterConc.totalUninsuredUsdCents;
  sweep.certificate = cert;

  appendAudit(state, {
    action: 'sweep.executed',
    actor,
    entityId: sweep.entityId,
    targetId: sweep.id,
    details: {
      transactionId: tx.id,
      amountCents: sweep.amountCents,
      certificateKid: cert.kid,
      uninsuredBeforeUsdCents: beforeConc.totalUninsuredUsdCents,
      uninsuredAfterUsdCents: afterConc.totalUninsuredUsdCents,
    },
  });

  return { sweep, transaction: tx, concentrationAfter: afterConc };
}

module.exports = {
  FDIC_STANDARD_CAP_CENTS,
  SIPC_TOTAL_CAP_CENTS,
  analyzeConcentration,
  proposeCashSweep,
  approveCashSweep,
};
