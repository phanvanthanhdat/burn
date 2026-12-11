'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');
const {
  convertToUsdCents,
  getTreatyWhtBps,
  roundDivBigInt,
  JURISDICTION_STATUTORY_RULES,
} = require('./entity-engine');
const { OECD_METHODS, evaluatePliAgainstBenchmark, isBenchmarkStale } = require('./benchmark-engine');

const TX_TYPES = new Set([
  'CONTRACT_RD',
  'IP_ROYALTY',
  'MANAGEMENT_FEE',
  'LRD_DISTRIBUTION',
  'INTERCOMPANY_LOAN',
]);

function isPeriodLocked(state, period) {
  return (state.localFiles || []).some((lf) => lf.period === period && lf.status === 'CERTIFIED_LOCKED');
}

function assertNotFrozenOrLocked(state, period) {
  if (state.governance && state.governance.globalAuditFreeze) {
    const err = new Error('Global Tax Audit Freeze is active; intercompany mutations are blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  if (period && isPeriodLocked(state, period)) {
    const err = new Error(`Fiscal period ${period} is certified and locked; mutations are prohibited`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
}

// Zero-eval static agreement linter
function lintAgreement(state, input) {
  const issues = [];
  const entities = state.entities || [];
  const benchmarks = state.benchmarks || [];
  const provider = entities.find((e) => e.id === input.providerEntityId);
  const recipient = entities.find((e) => e.id === input.recipientEntityId);
  const benchmark = benchmarks.find((b) => b.id === input.benchmarkId);

  if (!provider) issues.push({ code: 'UNKNOWN_PROVIDER_ENTITY', severity: 'HIGH', message: 'Provider entity not registered' });
  if (!recipient) issues.push({ code: 'UNKNOWN_RECIPIENT_ENTITY', severity: 'HIGH', message: 'Recipient entity not registered' });
  if (provider && recipient && provider.id === recipient.id) {
    issues.push({ code: 'SELF_DEALING_FORBIDDEN', severity: 'CRITICAL', message: 'Provider and recipient entity must be distinct legal entities' });
  }
  const txType = String(input.txType || '').toUpperCase();
  if (!TX_TYPES.has(txType)) {
    issues.push({ code: 'INVALID_TX_TYPE', severity: 'HIGH', message: `Unsupported transaction type: ${txType}` });
  }
  const method = String(input.method || '').toUpperCase();
  if (!OECD_METHODS.has(method)) {
    issues.push({ code: 'INVALID_OECD_METHOD', severity: 'HIGH', message: `Unsupported OECD method: ${method}` });
  }
  const rateBps = Math.trunc(Number(input.contractedRateBps));
  if (!Number.isInteger(rateBps) || rateBps < 0 || rateBps > 10000) {
    issues.push({ code: 'INVALID_RATE_BPS', severity: 'HIGH', message: 'contractedRateBps must be an integer between 0 and 10000' });
  }
  if (!benchmark) {
    issues.push({ code: 'MISSING_BENCHMARK_STUDY', severity: 'HIGH', message: 'Intercompany agreement must reference a benchmark study' });
  } else {
    if (benchmark.method !== method) {
      issues.push({
        code: 'BENCHMARK_METHOD_MISMATCH',
        severity: 'HIGH',
        message: `Agreement method ${method} does not match benchmark method ${benchmark.method}`,
      });
    }
    if (rateBps < benchmark.stats.q1Bps || rateBps > benchmark.stats.q3Bps) {
      issues.push({
        code: 'CONTRACT_RATE_OUTSIDE_IQR',
        severity: 'HIGH',
        message: `Contracted rate ${rateBps} bps falls outside benchmark IQR [${benchmark.stats.q1Bps}, ${benchmark.stats.q3Bps}] bps`,
      });
    }
    if (isBenchmarkStale(benchmark)) {
      issues.push({ code: 'BENCHMARK_STALE', severity: 'MEDIUM', message: `Benchmark study ${benchmark.id} exceeded 3-year OECD freshness window` });
    }
  }
  if (txType === 'IP_ROYALTY' && provider && provider.functionalProfile !== 'ENTREPRENEUR_IP_OWNER') {
    issues.push({
      code: 'DEMPE_IP_OWNER_MISMATCH',
      severity: 'HIGH',
      message: `IP Royalty licensor (${provider.name}) lacks ENTREPRENEUR_IP_OWNER DEMPE characterization`,
    });
  }
  if (input.effectiveFrom && input.effectiveTo && input.effectiveFrom >= input.effectiveTo) {
    issues.push({ code: 'INVALID_EFFECTIVE_DATES', severity: 'HIGH', message: 'effectiveTo must be after effectiveFrom' });
  }

  return {
    valid: !issues.some((i) => i.severity === 'CRITICAL' || i.severity === 'HIGH'),
    issueCount: issues.length,
    issues,
  };
}

function createAgreement(state, input, actor = 'system') {
  assertNotFrozenOrLocked(state, null);
  if (!Array.isArray(state.agreements)) state.agreements = [];
  const lint = lintAgreement(state, input);
  // Allow out-of-IQR agreement only if explicitly flagged allowOutOfRangeForTesting; reject structural/critical errors
  const blockingIssues = lint.issues.filter((i) => {
    if (input.allowOutOfRange && (i.code === 'CONTRACT_RATE_OUTSIDE_IQR' || i.code === 'BENCHMARK_STALE')) {
      return false;
    }
    return i.severity === 'CRITICAL' || i.severity === 'HIGH';
  });
  if (blockingIssues.length > 0) {
    const err = new Error(`Agreement lint failed: ${blockingIssues.map((i) => i.code).join(', ')}`);
    err.status = 409;
    err.code = 'AGREEMENT_LINT_FAILED';
    err.details = { issues: blockingIssues };
    throw err;
  }

  const provider = state.entities.find((e) => e.id === input.providerEntityId);
  const recipient = state.entities.find((e) => e.id === input.recipientEntityId);
  const txType = String(input.txType).toUpperCase();
  const method = String(input.method).toUpperCase();
  const whtRateBps = Number.isInteger(input.whtRateBps)
    ? input.whtRateBps
    : getTreatyWhtBps(recipient.country, provider.country, txType);

  const agreement = {
    id: input.id || `agr_${crypto.randomBytes(5).toString('hex')}`,
    title: String(input.title || `${provider.country}->${recipient.country} ${txType}`).trim(),
    providerEntityId: provider.id,
    recipientEntityId: recipient.id,
    txType,
    method,
    currency: String(input.currency || provider.currency || 'USD').toUpperCase(),
    contractedRateBps: Math.trunc(Number(input.contractedRateBps)),
    whtRateBps,
    benchmarkId: input.benchmarkId,
    effectiveFrom: String(input.effectiveFrom || '2026-01-01'),
    effectiveTo: String(input.effectiveTo || '2028-12-31'),
    status: 'ACTIVE',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.agreements.push(agreement);
  appendAudit(state, {
    action: 'agreement.created',
    actor,
    entityId: provider.id,
    targetId: agreement.id,
    details: {
      providerEntityId: provider.id,
      recipientEntityId: recipient.id,
      method: agreement.method,
      contractedRateBps: agreement.contractedRateBps,
      whtRateBps: agreement.whtRateBps,
    },
  });
  return agreement;
}

function recordIntercompanyTransaction(state, input, actor = 'system') {
  const period = String(input.period || '').trim();
  if (!/^\d{4}-(Q[1-4]|FY)$/.test(period)) {
    const err = new Error('period must follow YYYY-Q1..Q4 or YYYY-FY format (e.g. 2026-Q3)');
    err.status = 400;
    err.code = 'INVALID_PERIOD_FORMAT';
    throw err;
  }
  assertNotFrozenOrLocked(state, period);

  const agreement = (state.agreements || []).find((a) => a.id === input.agreementId);
  if (!agreement) {
    const err = new Error(`Agreement not found: ${input.agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  const benchmark = (state.benchmarks || []).find((b) => b.id === agreement.benchmarkId);
  if (!benchmark) {
    const err = new Error(`Linked benchmark not found: ${agreement.benchmarkId}`);
    err.status = 404;
    err.code = 'BENCHMARK_NOT_FOUND';
    throw err;
  }

  const currency = String(input.currency || agreement.currency || 'USD').toUpperCase();
  const baseCents = Math.trunc(Number(input.baseCents || 0));
  if (baseCents <= 0) {
    const err = new Error('baseCents must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_BASE_AMOUNT';
    throw err;
  }

  let expectedChargeCents = 0;
  let billedCents = 0;
  let actualPliBps = 0;
  let routineLossAnomaly = false;

  if (agreement.method === 'COST_PLUS') {
    expectedChargeCents = baseCents + roundDivBigInt(BigInt(baseCents) * BigInt(agreement.contractedRateBps), 10000n);
    billedCents = input.billedCents !== undefined ? Math.trunc(Number(input.billedCents)) : expectedChargeCents;
    actualPliBps = roundDivBigInt(BigInt(billedCents - baseCents) * 10000n, BigInt(baseCents));
    if (actualPliBps < 0) routineLossAnomaly = true;
  } else if (agreement.method === 'CUP_ROYALTY' || agreement.method === 'RESALE_PRICE') {
    expectedChargeCents = roundDivBigInt(BigInt(baseCents) * BigInt(agreement.contractedRateBps), 10000n);
    billedCents = input.billedCents !== undefined ? Math.trunc(Number(input.billedCents)) : expectedChargeCents;
    actualPliBps = roundDivBigInt(BigInt(billedCents) * 10000n, BigInt(baseCents));
  } else if (agreement.method === 'TNMM_OM') {
    // baseCents = LRD net revenue; operatingProfitCents = reported EBIT before TP true-up
    const reportedOpProfitCents = Math.trunc(Number(input.operatingProfitCents ?? roundDivBigInt(BigInt(baseCents) * BigInt(agreement.contractedRateBps), 10000n)));
    const targetOpProfitCents = roundDivBigInt(BigInt(baseCents) * BigInt(agreement.contractedRateBps), 10000n);
    expectedChargeCents = targetOpProfitCents;
    billedCents = input.billedCents !== undefined ? Math.trunc(Number(input.billedCents)) : Math.max(0, baseCents - reportedOpProfitCents);
    actualPliBps = roundDivBigInt(BigInt(reportedOpProfitCents) * 10000n, BigInt(baseCents));
    if (reportedOpProfitCents < 0) routineLossAnomaly = true;
  } else if (agreement.method === 'PROFIT_SPLIT') {
    const splitWeightBps = Number.isInteger(input.splitWeightBps) ? input.splitWeightBps : agreement.contractedRateBps;
    expectedChargeCents = roundDivBigInt(BigInt(baseCents) * BigInt(splitWeightBps), 10000n);
    billedCents = input.billedCents !== undefined ? Math.trunc(Number(input.billedCents)) : expectedChargeCents;
    actualPliBps = roundDivBigInt(BigInt(billedCents) * 10000n, BigInt(baseCents));
  }

  // Recipient counterpart recorded amount (if omitted, matches billedCents cleanly; if mismatched, creates elimination drift!)
  const recipientBookedCents =
    input.recipientBookedCents !== undefined ? Math.trunc(Number(input.recipientBookedCents)) : billedCents;

  const baseUsdCents = convertToUsdCents(baseCents, currency, state);
  const billedUsdCents = convertToUsdCents(billedCents, currency, state);
  const recipientBookedUsdCents = convertToUsdCents(recipientBookedCents, currency, state);
  const eliminationDriftUsdCents = billedUsdCents - recipientBookedUsdCents;

  const evalResult = evaluatePliAgainstBenchmark(actualPliBps, benchmark, baseUsdCents);

  // Treaty Withholding Tax on billed charge
  const whtCents = roundDivBigInt(BigInt(billedCents) * BigInt(agreement.whtRateBps), 10000n);
  const whtUsdCents = convertToUsdCents(whtCents, currency, state);
  const netCashPayableUsdCents = billedUsdCents - whtUsdCents;

  // Estimate potential Tax Authority Primary Adjustment & Statutory Penalty Exposure if out of range
  const provider = state.entities.find((e) => e.id === agreement.providerEntityId);
  const recipient = state.entities.find((e) => e.id === agreement.recipientEntityId);
  const highestCitBps = Math.max(provider ? provider.citRateBps : 2100, recipient ? recipient.citRateBps : 2100);
  const recipientRule = JURISDICTION_STATUTORY_RULES[recipient ? recipient.country : 'US'] || { penaltySubstantialBps: 2000 };
  const absAdjustmentUsdCents = Math.abs(evalResult.medianAdjustmentUsdCents);
  const primaryTaxExposureUsdCents = evalResult.inIqr
    ? 0
    : roundDivBigInt(BigInt(absAdjustmentUsdCents) * BigInt(highestCitBps), 10000n);
  const penaltyExposureUsdCents = evalResult.inIqr
    ? 0
    : roundDivBigInt(BigInt(primaryTaxExposureUsdCents) * BigInt(recipientRule.penaltySubstantialBps), 10000n);

  if (!Array.isArray(state.transactions)) state.transactions = [];
  const tx = {
    id: input.id || `tx_${crypto.randomBytes(5).toString('hex')}`,
    period,
    agreementId: agreement.id,
    providerEntityId: agreement.providerEntityId,
    recipientEntityId: agreement.recipientEntityId,
    txType: agreement.txType,
    method: agreement.method,
    currency,
    baseCents,
    baseUsdCents,
    expectedChargeCents,
    billedCents,
    billedUsdCents,
    recipientBookedCents,
    recipientBookedUsdCents,
    eliminationDriftUsdCents,
    actualPliBps,
    whtRateBps: agreement.whtRateBps,
    whtCents,
    whtUsdCents,
    netCashPayableUsdCents,
    routineLossAnomaly,
    benchmarkEval: evalResult,
    primaryTaxExposureUsdCents,
    penaltyExposureUsdCents,
    trueUpApplied: false,
    trueUpUsdCents: 0,
    trueUpNotes: null,
    description: String(input.description || `${agreement.title} (${period})`).trim(),
    recordedBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.transactions.push(tx);
  appendAudit(state, {
    action: 'transaction.recorded',
    actor,
    entityId: tx.providerEntityId,
    targetId: tx.id,
    details: {
      period: tx.period,
      agreementId: tx.agreementId,
      billedUsdCents: tx.billedUsdCents,
      actualPliBps: tx.actualPliBps,
      verdict: evalResult.verdict,
      eliminationDriftUsdCents: tx.eliminationDriftUsdCents,
    },
  });
  return tx;
}

function applyTrueUpAdjustment(state, txId, actor = 'system', reason = '') {
  const tx = (state.transactions || []).find((t) => t.id === txId);
  if (!tx) {
    const err = new Error(`Transaction not found: ${txId}`);
    err.status = 404;
    err.code = 'TRANSACTION_NOT_FOUND';
    throw err;
  }
  assertNotFrozenOrLocked(state, tx.period);

  const agreement = (state.agreements || []).find((a) => a.id === tx.agreementId);
  const benchmark = (state.benchmarks || []).find((b) => b.id === agreement.benchmarkId);

  const adjUsdCents = tx.benchmarkEval.medianAdjustmentUsdCents;
  if (adjUsdCents === 0 && tx.eliminationDriftUsdCents === 0) {
    return { transaction: tx, applied: false, message: 'Transaction is already arm\'s-length and balanced' };
  }

  // Bring actual PLI directly to medianBps and align recipient booked amount to eliminate drift
  const targetPliBps = benchmark.stats.medianBps;
  let newBilledCents = tx.billedCents;
  if (tx.method === 'COST_PLUS') {
    newBilledCents = tx.baseCents + roundDivBigInt(BigInt(tx.baseCents) * BigInt(targetPliBps), 10000n);
  } else if (tx.method === 'CUP_ROYALTY' || tx.method === 'RESALE_PRICE' || tx.method === 'PROFIT_SPLIT') {
    newBilledCents = roundDivBigInt(BigInt(tx.baseCents) * BigInt(targetPliBps), 10000n);
  } else if (tx.method === 'TNMM_OM') {
    newBilledCents = Math.max(0, tx.baseCents - roundDivBigInt(BigInt(tx.baseCents) * BigInt(targetPliBps), 10000n));
  }

  const prevUsd = tx.billedUsdCents;
  tx.billedCents = newBilledCents;
  tx.recipientBookedCents = newBilledCents;
  tx.billedUsdCents = convertToUsdCents(newBilledCents, tx.currency, state);
  tx.recipientBookedUsdCents = tx.billedUsdCents;
  tx.eliminationDriftUsdCents = 0;
  tx.actualPliBps = targetPliBps;
  tx.routineLossAnomaly = targetPliBps < 0;
  tx.whtCents = roundDivBigInt(BigInt(newBilledCents) * BigInt(tx.whtRateBps), 10000n);
  tx.whtUsdCents = convertToUsdCents(tx.whtCents, tx.currency, state);
  tx.netCashPayableUsdCents = tx.billedUsdCents - tx.whtUsdCents;
  tx.benchmarkEval = evaluatePliAgainstBenchmark(targetPliBps, benchmark, tx.baseUsdCents);
  tx.primaryTaxExposureUsdCents = 0;
  tx.penaltyExposureUsdCents = 0;
  tx.trueUpApplied = true;
  tx.trueUpUsdCents = tx.billedUsdCents - prevUsd;
  tx.trueUpNotes = String(reason || `OECD median true-up to ${targetPliBps} bps`);
  tx.trueUpAt = new Date().toISOString();

  appendAudit(state, {
    action: 'transaction.true_up_applied',
    actor,
    entityId: tx.providerEntityId,
    targetId: tx.id,
    details: {
      period: tx.period,
      targetPliBps,
      trueUpUsdCents: tx.trueUpUsdCents,
      reason: tx.trueUpNotes,
    },
  });
  return { transaction: tx, applied: true };
}

function getActiveWaiversForPeriod(state, period) {
  const nowMs = Date.now();
  return (state.waivers || []).filter(
    (w) =>
      w.status === 'ACTIVE' &&
      (!w.period || w.period === period) &&
      Date.parse(w.expiresAt || '') > nowMs
  );
}

function computeEliminationAndNetting(state, period, entityScope = null) {
  const allPeriodTxs = (state.transactions || []).filter((t) => t.period === period);
  const txs = entityScope
    ? allPeriodTxs.filter((t) => entityScope.includes(t.providerEntityId) || entityScope.includes(t.recipientEntityId))
    : allPeriodTxs;
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  const activeWaivers = getActiveWaiversForPeriod(state, period);

  const journalEntries = [];
  let totalDebitsUsdCents = 0;
  let totalCreditsUsdCents = 0;
  let totalGrossVolumeUsdCents = 0;
  let totalWhtUsdCents = 0;
  let totalEliminationDriftUsdCents = 0;
  let totalTaxExposureUsdCents = 0;
  let totalPenaltyExposureUsdCents = 0;

  // Bilateral netting matrix: pairKey = sorted(A, B) -> net USD cents owed by B to A
  const pairLedger = new Map();
  const deficiencies = [];

  for (const tx of txs) {
    const prov = entityMap.get(tx.providerEntityId);
    const rec = entityMap.get(tx.recipientEntityId);
    const provName = prov ? prov.name : tx.providerEntityId;
    const recName = rec ? rec.name : tx.recipientEntityId;

    totalGrossVolumeUsdCents += tx.billedUsdCents;
    totalWhtUsdCents += tx.whtUsdCents;
    totalEliminationDriftUsdCents += Math.abs(tx.eliminationDriftUsdCents);

    const isWaived = activeWaivers.some(
      (w) => w.targetTxId === tx.id || w.agreementId === tx.agreementId
    );

    if (!tx.benchmarkEval.inIqr) {
      totalTaxExposureUsdCents += tx.primaryTaxExposureUsdCents;
      totalPenaltyExposureUsdCents += tx.penaltyExposureUsdCents;
      deficiencies.push({
        code: tx.benchmarkEval.position === 'BELOW_Q1' ? 'PLI_BELOW_IQR' : 'PLI_ABOVE_IQR',
        severity: 'HIGH',
        waived: isWaived,
        txId: tx.id,
        agreementId: tx.agreementId,
        detail: `${tx.description}: Actual PLI ${tx.actualPliBps} bps outside IQR [${tx.benchmarkEval.q1Bps}, ${tx.benchmarkEval.q3Bps}] bps (Median true-up: ${tx.benchmarkEval.medianAdjustmentUsdCents} cents)`,
      });
    }
    if (tx.routineLossAnomaly) {
      deficiencies.push({
        code: 'ROUTINE_ENTITY_LOSS_ANOMALY',
        severity: 'CRITICAL',
        waived: isWaived,
        txId: tx.id,
        agreementId: tx.agreementId,
        detail: `${provName} reported negative routine PLI (${tx.actualPliBps} bps)`,
      });
    }
    if (tx.benchmarkEval.stale) {
      deficiencies.push({
        code: 'STALE_BENCHMARK_STUDY',
        severity: 'MEDIUM',
        waived: isWaived,
        txId: tx.id,
        agreementId: tx.agreementId,
        detail: `Benchmark ${tx.benchmarkEval.benchmarkId} exceeded 3-year OECD freshness window`,
      });
    }
    if (!tx.benchmarkEval.sealed) {
      deficiencies.push({
        code: 'UNSEALED_BENCHMARK_STUDY',
        severity: 'HIGH',
        waived: isWaived,
        txId: tx.id,
        agreementId: tx.agreementId,
        detail: `Benchmark ${tx.benchmarkEval.benchmarkId} requires independent Dual-Control TPBM1 seal`,
      });
    }
    if (tx.eliminationDriftUsdCents !== 0) {
      deficiencies.push({
        code: 'INTERCOMPANY_ELIMINATION_DRIFT',
        severity: 'CRITICAL',
        waived: false, // accounting imbalance cannot be waived
        txId: tx.id,
        agreementId: tx.agreementId,
        detail: `Provider billed ${tx.billedUsdCents} USD cents vs Recipient booked ${tx.recipientBookedUsdCents} USD cents (drift ${tx.eliminationDriftUsdCents})`,
      });
    }

    // 1. P&L Intercompany Elimination JE (Zero-Drift)
    journalEntries.push({
      jeId: `JE_PL_${tx.id}`,
      txId: tx.id,
      category: 'IC_PNL_ELIMINATION',
      entityId: tx.providerEntityId,
      counterpartyId: tx.recipientEntityId,
      debitAccount: `4900 Intercompany Revenue Elimination (${provName})`,
      creditAccount: `5900 Intercompany Expense Elimination (${recName})`,
      debitUsdCents: tx.billedUsdCents,
      creditUsdCents: tx.recipientBookedUsdCents,
      balanced: tx.billedUsdCents === tx.recipientBookedUsdCents,
    });
    totalDebitsUsdCents += tx.billedUsdCents;
    totalCreditsUsdCents += tx.recipientBookedUsdCents;

    // 2. Balance Sheet AR/AP Elimination JE (Zero-Drift)
    journalEntries.push({
      jeId: `JE_BS_${tx.id}`,
      txId: tx.id,
      category: 'IC_BS_ELIMINATION',
      entityId: tx.recipientEntityId,
      counterpartyId: tx.providerEntityId,
      debitAccount: `2150 Intercompany Payable (${recName})`,
      creditAccount: `1250 Intercompany Receivable (${provName})`,
      debitUsdCents: tx.netCashPayableUsdCents,
      creditUsdCents: tx.netCashPayableUsdCents,
      balanced: true,
    });
    totalDebitsUsdCents += tx.netCashPayableUsdCents;
    totalCreditsUsdCents += tx.netCashPayableUsdCents;

    // 3. Treaty WHT Accrual JE if WHT > 0
    if (tx.whtUsdCents > 0) {
      journalEntries.push({
        jeId: `JE_WHT_${tx.id}`,
        txId: tx.id,
        category: 'TREATY_WHT_ACCRUAL',
        entityId: tx.recipientEntityId,
        counterpartyId: tx.providerEntityId,
        debitAccount: `2150 Intercompany Payable — WHT Deduction (${recName})`,
        creditAccount: `2310 Statutory Cross-Border WHT Payable (${rec ? rec.country : 'TAX'})`,
        debitUsdCents: tx.whtUsdCents,
        creditUsdCents: tx.whtUsdCents,
        balanced: true,
      });
      totalDebitsUsdCents += tx.whtUsdCents;
      totalCreditsUsdCents += tx.whtUsdCents;
    }

    // Multilateral Netting Accumulation (recipient owes provider netCashPayableUsdCents)
    const [e1, e2] = [tx.providerEntityId, tx.recipientEntityId].sort();
    const pairKey = `${e1}|${e2}`;
    if (!pairLedger.has(pairKey)) {
      pairLedger.set(pairKey, { entityA: e1, entityB: e2, grossVolumeUsdCents: 0, netOwedByBtoAUsdCents: 0 });
    }
    const bucket = pairLedger.get(pairKey);
    bucket.grossVolumeUsdCents += tx.netCashPayableUsdCents;
    if (tx.providerEntityId === e1) {
      bucket.netOwedByBtoAUsdCents += tx.netCashPayableUsdCents;
    } else {
      bucket.netOwedByBtoAUsdCents -= tx.netCashPayableUsdCents;
    }
  }

  const nettingSettlements = [];
  let totalNetSettlementUsdCents = 0;
  for (const bucket of pairLedger.values()) {
    const payerId = bucket.netOwedByBtoAUsdCents >= 0 ? bucket.entityB : bucket.entityA;
    const payeeId = bucket.netOwedByBtoAUsdCents >= 0 ? bucket.entityA : bucket.entityB;
    const netAmountUsdCents = Math.abs(bucket.netOwedByBtoAUsdCents);
    totalNetSettlementUsdCents += netAmountUsdCents;
    nettingSettlements.push({
      payerEntityId: payerId,
      payerName: entityMap.get(payerId)?.name || payerId,
      payeeEntityId: payeeId,
      payeeName: entityMap.get(payeeId)?.name || payeeId,
      grossPairCashUsdCents: bucket.grossVolumeUsdCents,
      netWireTransferUsdCents: netAmountUsdCents,
      nettingSavingsUsdCents: bucket.grossVolumeUsdCents - netAmountUsdCents,
    });
  }

  const unwaivedBlockingCount = deficiencies.filter((d) => !d.waived && (d.severity === 'CRITICAL' || d.severity === 'HIGH')).length;
  const zeroDrift = totalDebitsUsdCents === totalCreditsUsdCents && totalEliminationDriftUsdCents === 0;

  return {
    period,
    locked: isPeriodLocked(state, period),
    transactionCount: txs.length,
    totalGrossVolumeUsdCents,
    totalWhtUsdCents,
    totalNetSettlementUsdCents,
    totalNettingSavingsUsdCents: Math.max(0, totalGrossVolumeUsdCents - totalWhtUsdCents - totalNetSettlementUsdCents),
    totalDebitsUsdCents,
    totalCreditsUsdCents,
    totalEliminationDriftUsdCents,
    zeroDrift,
    totalTaxExposureUsdCents,
    totalPenaltyExposureUsdCents,
    deficiencies,
    unwaivedBlockingCount,
    compliant: unwaivedBlockingCount === 0 && zeroDrift && txs.length > 0,
    journalEntries,
    nettingSettlements,
  };
}

function computePortfolioSummary(state, entityScope = null) {
  const entities = (state.entities || []).filter((e) => !entityScope || entityScope.includes(e.id));
  const agreements = (state.agreements || []).filter(
    (a) => !entityScope || entityScope.includes(a.providerEntityId) || entityScope.includes(a.recipientEntityId)
  );
  const txs = (state.transactions || []).filter(
    (t) => !entityScope || entityScope.includes(t.providerEntityId) || entityScope.includes(t.recipientEntityId)
  );
  const periods = [...new Set(txs.map((t) => t.period))].sort();
  const periodSummaries = periods.map((p) => {
    const elim = computeEliminationAndNetting(state, p, entityScope);
    return {
      period: p,
      locked: elim.locked,
      transactionCount: elim.transactionCount,
      totalGrossVolumeUsdCents: elim.totalGrossVolumeUsdCents,
      totalNetSettlementUsdCents: elim.totalNetSettlementUsdCents,
      totalNettingSavingsUsdCents: elim.totalNettingSavingsUsdCents,
      totalWhtUsdCents: elim.totalWhtUsdCents,
      zeroDrift: elim.zeroDrift,
      unwaivedBlockingCount: elim.unwaivedBlockingCount,
      totalTaxExposureUsdCents: elim.totalTaxExposureUsdCents,
      totalPenaltyExposureUsdCents: elim.totalPenaltyExposureUsdCents,
      compliant: elim.compliant,
    };
  });

  const armsLengthCount = txs.filter((t) => t.benchmarkEval && t.benchmarkEval.inIqr).length;
  const outOfRangeCount = txs.filter((t) => t.benchmarkEval && !t.benchmarkEval.inIqr).length;
  const sealedBenchmarksCount = (state.benchmarks || []).filter((b) => b.status === 'SEALED').length;
  const staleBenchmarksCount = (state.benchmarks || []).filter((b) => isBenchmarkStale(b)).length;
  const totalGrossVolumeUsdCents = txs.reduce((s, t) => s + t.billedUsdCents, 0);
  const totalTaxExposureUsdCents = periodSummaries.reduce((s, p) => s + p.totalTaxExposureUsdCents, 0);
  const totalPenaltyExposureUsdCents = periodSummaries.reduce((s, p) => s + p.totalPenaltyExposureUsdCents, 0);
  const complianceScoreBps = txs.length > 0 ? roundDivBigInt(BigInt(armsLengthCount) * 10000n, BigInt(txs.length)) : 10000;

  return {
    entityCount: entities.length,
    agreementCount: agreements.length,
    benchmarkCount: (state.benchmarks || []).length,
    sealedBenchmarksCount,
    staleBenchmarksCount,
    transactionCount: txs.length,
    armsLengthCount,
    outOfRangeCount,
    totalGrossVolumeUsdCents,
    totalTaxExposureUsdCents,
    totalPenaltyExposureUsdCents,
    complianceScoreBps,
    globalAuditFreeze: Boolean(state.governance && state.governance.globalAuditFreeze),
    activeWaiversCount: (state.waivers || []).filter((w) => w.status === 'ACTIVE').length,
    certifiedPeriodsCount: (state.localFiles || []).filter((lf) => lf.status === 'CERTIFIED_LOCKED').length,
    periods: periodSummaries,
  };
}

module.exports = {
  TX_TYPES,
  isPeriodLocked,
  assertNotFrozenOrLocked,
  lintAgreement,
  createAgreement,
  recordIntercompanyTransaction,
  applyTrueUpAdjustment,
  computeEliminationAndNetting,
  computePortfolioSummary,
};
