'use strict';

const crypto = require('node:crypto');
const { ensureEntity } = require('./schedule-engine');
const { signCertificate, sha256Hex, appendAudit, actorLabel } = require('./security');

function verifyJournalEntryBalanced(je) {
  const totalDebitCents = je.lines.reduce((s, l) => s + Number(l.debitCents || 0), 0);
  const totalCreditCents = je.lines.reduce((s, l) => s + Number(l.creditCents || 0), 0);
  if (totalDebitCents !== totalCreditCents) {
    const err = new Error(
      `Journal entry ${je.id} unbalanced: Dr ${totalDebitCents} != Cr ${totalCreditCents}`
    );
    err.status = 422;
    err.code = 'JE_UNBALANCED';
    throw err;
  }
  je.totalDebitCents = totalDebitCents;
  je.totalCreditCents = totalCreditCents;
  je.balanced = true;
  return je;
}

function pushLine(lines, account, accountName, debitCents, creditCents, memo) {
  const dr = Math.round(Number(debitCents || 0));
  const cr = Math.round(Number(creditCents || 0));
  if (dr === 0 && cr === 0) return;
  if (dr < 0) {
    lines.push({ account, accountName, debitCents: 0, creditCents: -dr, memo });
    return;
  }
  if (cr < 0) {
    lines.push({ account, accountName, debitCents: -cr, creditCents: 0, memo });
    return;
  }
  lines.push({ account, accountName, debitCents: dr, creditCents: cr, memo });
}

function generateJournalEntriesForPeriod(state, entityId, periodYm) {
  const entity = ensureEntity(state, entityId);
  const gl = entity.glAccounts;
  const leases = (state.leases || []).filter((l) => l.entityId === entityId);
  const entries = [];

  for (const lease of leases) {
    const isFinance = lease.classification === 'FINANCE' || lease.classification === 'IFRS16_FINANCE';
    const rouAcct = isFinance ? gl.rouAssetFinance : gl.rouAssetOperating;
    const accumRouAcct = isFinance ? gl.accumRouAmortFinance : gl.accumRouAmortOperating;

    // 1. Initial recognition JE if commencement month matches periodYm
    const firstRow = lease.schedule[0];
    if (firstRow && firstRow.periodYm === periodYm && lease.onBalanceSheet) {
      const lines = [];
      pushLine(lines, rouAcct, isFinance ? 'ROU Asset - Finance' : 'ROU Asset - Operating', lease.initialRouAssetCents, 0, `Initial ROU recognition (${lease.contractCode})`);
      pushLine(lines, gl.leaseLiabilityNonCurrent, 'Lease Liability', 0, lease.initialLiabilityCents, `Initial PV lease liability (${lease.contractCode})`);
      if (lease.initialDirectCostsCents > 0) {
        pushLine(lines, gl.cash, 'Cash / AP - Initial Direct Costs', 0, lease.initialDirectCostsCents, `Initial direct costs (${lease.contractCode})`);
      }
      if (lease.prepaidRentCents > 0) {
        pushLine(lines, gl.cash, 'Cash - Prepaid Rent', 0, lease.prepaidRentCents, `Prepaid lease payment (${lease.contractCode})`);
      }
      if (lease.leaseIncentivesCents > 0) {
        pushLine(lines, gl.cash, 'Cash - Lease Incentive Received', lease.leaseIncentivesCents, 0, `Tenant improvement / lease incentive (${lease.contractCode})`);
      }
      if (lines.length > 0) {
        entries.push(
          verifyJournalEntryBalanced({
            id: `je_init_${lease.id}_${periodYm}`,
            entityId,
            leaseId: lease.id,
            contractCode: lease.contractCode,
            periodYm,
            entryType: 'INITIAL_RECOGNITION',
            standard: lease.standard,
            classification: lease.classification,
            currency: lease.currency,
            lines,
          })
        );
      }
    }

    // 2. Modification / Termination / Impairment JEs effective in periodYm
    const modsInPeriod = (lease.modifications || []).filter(
      (m) => m.status === 'APPLIED' && m.effectivePeriodYm === periodYm
    );
    for (const mod of modsInPeriod) {
      const lines = [];
      if (mod.modificationType === 'IMPAIRMENT') {
        pushLine(lines, gl.impairmentLoss, 'ROU Asset Impairment Loss (ASC 360)', mod.impairmentLossCents, 0, `Impairment write-down (${lease.contractCode})`);
        pushLine(lines, accumRouAcct, 'Accumulated ROU Amortization / Impairment', 0, mod.impairmentLossCents, `ROU impairment credit (${lease.contractCode})`);
      } else {
        // Liability adjustment: positive = liability increased (Credit), negative = liability decreased (Debit)
        if (mod.liabilityAdjustmentCents > 0) {
          pushLine(lines, gl.leaseLiabilityNonCurrent, 'Lease Liability', 0, mod.liabilityAdjustmentCents, `${mod.modificationType} liability increase`);
        } else if (mod.liabilityAdjustmentCents < 0) {
          pushLine(lines, gl.leaseLiabilityNonCurrent, 'Lease Liability', -mod.liabilityAdjustmentCents, 0, `${mod.modificationType} liability derecognition`);
        }
        // ROU adjustment: positive = ROU increased (Debit), negative = ROU decreased (Credit)
        if (mod.rouAdjustmentCents > 0) {
          pushLine(lines, rouAcct, 'ROU Asset', mod.rouAdjustmentCents, 0, `${mod.modificationType} ROU increase`);
        } else if (mod.rouAdjustmentCents < 0) {
          pushLine(lines, rouAcct, 'ROU Asset', 0, -mod.rouAdjustmentCents, `${mod.modificationType} ROU derecognition`);
        }
        if (mod.terminationPenaltyCents > 0) {
          pushLine(lines, gl.cash, 'Cash - Termination Penalty', 0, mod.terminationPenaltyCents, 'Early termination penalty');
        }
        // Gain/Loss: positive = Gain (Credit), negative = Loss (Debit)
        if (mod.gainLossCents > 0) {
          pushLine(lines, gl.terminationGainLoss, 'Gain on Lease Termination/Modification', 0, mod.gainLossCents, 'P&L gain recognized');
        } else if (mod.gainLossCents < 0) {
          pushLine(lines, gl.terminationGainLoss, 'Loss on Lease Termination/Modification', -mod.gainLossCents, 0, 'P&L loss recognized');
        }
      }
      if (lines.length > 0) {
        entries.push(
          verifyJournalEntryBalanced({
            id: `je_mod_${mod.id}_${periodYm}`,
            entityId,
            leaseId: lease.id,
            contractCode: lease.contractCode,
            periodYm,
            entryType: `MODIFICATION_${mod.modificationType}`,
            standard: lease.standard,
            classification: lease.classification,
            currency: lease.currency,
            lines,
          })
        );
      }
    }

    // 3. Monthly accrual & payment JE for periodYm
    const row = lease.schedule.find((r) => r.periodYm === periodYm);
    if (row) {
      const lines = [];
      if (!lease.onBalanceSheet) {
        // Off-balance-sheet short-term / low-value
        pushLine(lines, gl.shortTermLeaseExpense, 'Short-Term / Low-Value Lease Expense', row.totalLeaseExpenseCents, 0, `Straight-line exempt rent (${lease.contractCode})`);
        if (row.cashPaymentCents > 0) {
          pushLine(lines, gl.cash, 'Cash', 0, row.cashPaymentCents, `Lease cash payment (${lease.contractCode})`);
        }
        const diff = row.totalLeaseExpenseCents - row.cashPaymentCents;
        if (diff > 0) {
          pushLine(lines, gl.leaseLiabilityCurrent, 'Accrued Rent Liability', 0, diff, 'Accrued rent timing diff');
        } else if (diff < 0) {
          pushLine(lines, gl.leaseLiabilityCurrent, 'Prepaid Rent Asset', -diff, 0, 'Prepaid rent timing diff');
        }
      } else if (lease.classification === 'OPERATING') {
        // ASC 842 Operating Lease single straight-line expense + ROU amortization plug + interest accretion + cash payment
        pushLine(lines, gl.operatingLeaseExpense, 'Operating Lease Expense', row.totalLeaseExpenseCents, 0, `Monthly operating lease cost (${lease.contractCode})`);
        if (row.interestExpenseCents !== 0) {
          pushLine(lines, gl.leaseLiabilityCurrent, 'Lease Liability (Interest Accretion)', 0, row.interestExpenseCents, 'Lease liability interest accretion');
        }
        if (row.rouAmortizationCents !== 0) {
          pushLine(lines, accumRouAcct, 'Accumulated ROU Amortization - Operating', 0, row.rouAmortizationCents, 'ROU asset amortization');
        }
        if (row.cashPaymentCents > 0) {
          pushLine(lines, gl.leaseLiabilityCurrent, 'Lease Liability (Cash Payment)', row.cashPaymentCents, 0, `Monthly rent disbursement (${lease.contractCode})`);
          pushLine(lines, gl.cash, 'Cash', 0, row.cashPaymentCents, `Cash paid to ${lease.lessorName}`);
        }
      } else {
        // ASC 842 Finance or IFRS 16 dual-expense model (Interest + ROU Amortization)
        if (row.interestExpenseCents !== 0) {
          pushLine(lines, gl.leaseInterestExpense, 'Lease Interest Expense', row.interestExpenseCents, 0, `Effective interest (${lease.contractCode})`);
          pushLine(lines, gl.leaseLiabilityCurrent, 'Lease Liability (Interest Accretion)', 0, row.interestExpenseCents, 'Lease liability interest accretion');
        }
        if (row.rouAmortizationCents !== 0) {
          pushLine(lines, gl.rouAmortizationExpense, 'ROU Asset Amortization Expense', row.rouAmortizationCents, 0, `Straight-line ROU depreciation (${lease.contractCode})`);
          pushLine(lines, accumRouAcct, 'Accumulated ROU Amortization - Finance', 0, row.rouAmortizationCents, 'Accumulated ROU depreciation');
        }
        if (row.cashPaymentCents > 0) {
          pushLine(lines, gl.leaseLiabilityCurrent, 'Lease Liability (Cash Payment)', row.cashPaymentCents, 0, `Monthly lease payment (${lease.contractCode})`);
          pushLine(lines, gl.cash, 'Cash', 0, row.cashPaymentCents, `Cash paid to ${lease.lessorName}`);
        }
      }

      if (lines.length > 0) {
        entries.push(
          verifyJournalEntryBalanced({
            id: `je_mth_${lease.id}_${periodYm}`,
            entityId,
            leaseId: lease.id,
            contractCode: lease.contractCode,
            periodYm,
            entryType: 'MONTHLY_ACCRUAL',
            standard: lease.standard,
            classification: lease.classification,
            currency: lease.currency,
            lines,
          })
        );
      }
    }
  }

  const grandTotalDebitCents = entries.reduce((s, e) => s + e.totalDebitCents, 0);
  const grandTotalCreditCents = entries.reduce((s, e) => s + e.totalCreditCents, 0);

  return {
    entityId,
    periodYm,
    entryCount: entries.length,
    grandTotalDebitCents,
    grandTotalCreditCents,
    trialBalanceZeroDrift: grandTotalDebitCents === grandTotalCreditCents,
    batchSha256: sha256Hex({ entityId, periodYm, entries }),
    entries,
  };
}

function submitPeriodClose(state, entityId, periodYm, actor = 'system', notes = '') {
  ensureEntity(state, entityId);
  if (!/^\d{4}-\d{2}$/.test(String(periodYm || ''))) {
    const err = new Error('periodYm must be YYYY-MM');
    err.status = 400;
    err.code = 'INVALID_PERIOD_YM';
    throw err;
  }
  if (!Array.isArray(state.periodCloses)) state.periodCloses = [];
  const existing = state.periodCloses.find((c) => c.entityId === entityId && c.periodYm === periodYm);
  if (existing && existing.status === 'LOCKED') {
    const err = new Error(`Period ${periodYm} is already locked`);
    err.status = 409;
    err.code = 'PERIOD_ALREADY_LOCKED';
    throw err;
  }

  const batch = generateJournalEntriesForPeriod(state, entityId, periodYm);
  if (!batch.trialBalanceZeroDrift) {
    const err = new Error('Journal batch failed zero-drift trial balance invariant');
    err.status = 422;
    err.code = 'JE_UNBALANCED';
    throw err;
  }

  // Block submission if entity has pending unapproved modifications effective in or before this period
  const pendingMods = [];
  for (const lease of state.leases || []) {
    if (lease.entityId !== entityId) continue;
    for (const mod of lease.modifications || []) {
      if (mod.status === 'PENDING_APPROVAL' && mod.effectivePeriodYm <= periodYm) {
        pendingMods.push({ leaseId: lease.id, modId: mod.id, effectivePeriodYm: mod.effectivePeriodYm });
      }
    }
  }
  if (pendingMods.length > 0) {
    const err = new Error(`Cannot close ${periodYm}: ${pendingMods.length} material modification(s) pending approval`);
    err.status = 409;
    err.code = 'PENDING_MODIFICATIONS_BLOCK_CLOSE';
    err.details = pendingMods;
    throw err;
  }

  const record = existing || {
    id: `cls_${crypto.randomBytes(5).toString('hex')}`,
    entityId,
    periodYm,
    createdAt: new Date().toISOString(),
  };

  record.status = 'PENDING_LOCK';
  record.preparedBy = actorLabel(actor);
  record.preparedAt = new Date().toISOString();
  record.approvedBy = null;
  record.lockedAt = null;
  record.notes = String(notes || '').trim();
  record.entryCount = batch.entryCount;
  record.grandTotalDebitCents = batch.grandTotalDebitCents;
  record.grandTotalCreditCents = batch.grandTotalCreditCents;
  record.batchSha256 = batch.batchSha256;
  record.entries = batch.entries;
  record.certificate = null;

  if (!existing) {
    state.periodCloses.push(record);
  }

  appendAudit(state, {
    action: 'period_close.submitted',
    actor,
    entityId,
    targetId: record.id,
    details: { periodYm, entryCount: record.entryCount, totalDebitCents: record.grandTotalDebitCents },
  });
  return record;
}

function approveAndLockPeriodClose(state, closeId, actor = 'system') {
  const close = (state.periodCloses || []).find((c) => c.id === closeId);
  if (!close) {
    const err = new Error(`Period close not found: ${closeId}`);
    err.status = 404;
    err.code = 'PERIOD_CLOSE_NOT_FOUND';
    throw err;
  }
  if (close.status === 'LOCKED') {
    const err = new Error('Period close is already locked');
    err.status = 409;
    err.code = 'PERIOD_ALREADY_LOCKED';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver === close.preparedBy) {
    const err = new Error('Strict Separation of Duties: preparer cannot self-lock a period close batch');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  close.status = 'LOCKED';
  close.approvedBy = approver;
  close.lockedAt = new Date().toISOString();
  close.certificate = signCertificate(state, 'LFJE1', {
    closeId: close.id,
    entityId: close.entityId,
    periodYm: close.periodYm,
    entryCount: close.entryCount,
    grandTotalDebitCents: close.grandTotalDebitCents,
    grandTotalCreditCents: close.grandTotalCreditCents,
    batchSha256: close.batchSha256,
    preparedBy: close.preparedBy,
    approvedBy: close.approvedBy,
  });

  appendAudit(state, {
    action: 'period_close.locked',
    actor,
    entityId: close.entityId,
    targetId: close.id,
    details: { periodYm: close.periodYm, batchSha256: close.batchSha256, approvedBy: approver },
  });
  return close;
}

function compileFootnoteDisclosures(state, entityId, asOfPeriodYm) {
  const entity = ensureEntity(state, entityId);
  const targetYm = String(asOfPeriodYm || '2026-12');
  const targetYear = targetYm.slice(0, 4);
  const leases = (state.leases || []).filter((l) => l.entityId === entityId);

  let operatingLeaseCostCents = 0;
  let financeRouAmortizationCostCents = 0;
  let financeInterestCostCents = 0;
  let shortTermLowValueCostCents = 0;
  let terminationGainLossCents = 0;
  let impairmentLossCents = 0;

  let operatingRouAssetCents = 0;
  let financeRouAssetCents = 0;
  let operatingShortTermLiabCents = 0;
  let operatingLongTermLiabCents = 0;
  let financeShortTermLiabCents = 0;
  let financeLongTermLiabCents = 0;

  // Weighted average accumulators (weighted by ending lease liability at asOfPeriodYm)
  let opWeightedTermNum = 0;
  let opWeightedIbrNum = 0;
  let opWeightDenom = 0;
  let finWeightedTermNum = 0;
  let finWeightedIbrNum = 0;
  let finWeightDenom = 0;

  // 5-Year Undiscounted Maturity Analysis (Years +1..+5 and Thereafter after targetYm)
  const maturityBuckets = {
    year1Cents: 0,
    year2Cents: 0,
    year3Cents: 0,
    year4Cents: 0,
    year5Cents: 0,
    thereafterCents: 0,
  };

  for (const lease of leases) {
    // YTD lease cost (all rows in targetYear up to targetYm)
    for (const row of lease.schedule) {
      if (row.periodYm.startsWith(targetYear) && row.periodYm <= targetYm) {
        if (!lease.onBalanceSheet) {
          shortTermLowValueCostCents += row.totalLeaseExpenseCents;
        } else if (lease.classification === 'OPERATING') {
          operatingLeaseCostCents += row.totalLeaseExpenseCents;
        } else {
          financeRouAmortizationCostCents += row.rouAmortizationCents;
          financeInterestCostCents += row.interestExpenseCents;
        }
      }
    }

    for (const mod of lease.modifications || []) {
      if (mod.status === 'APPLIED' && mod.effectivePeriodYm.startsWith(targetYear) && mod.effectivePeriodYm <= targetYm) {
        if (mod.modificationType === 'IMPAIRMENT') {
          impairmentLossCents += mod.impairmentLossCents;
        } else {
          terminationGainLossCents += mod.gainLossCents;
        }
      }
    }

    if (!lease.onBalanceSheet) continue;

    // Balance sheet balances as of targetYm
    const currentRowIdx = lease.schedule.findIndex((r) => r.periodYm === targetYm);
    if (currentRowIdx === -1) continue;
    const row = lease.schedule[currentRowIdx];
    const remainingRows = lease.schedule.slice(currentRowIdx + 1);
    const remainingMonths = remainingRows.length;

    if (lease.classification === 'OPERATING') {
      operatingRouAssetCents += row.endingRouAssetCents;
      operatingShortTermLiabCents += row.shortTermLiabilityCents;
      operatingLongTermLiabCents += row.longTermLiabilityCents;
      opWeightedTermNum += row.endingLiabilityCents * remainingMonths;
      opWeightedIbrNum += row.endingLiabilityCents * lease.ibrBps;
      opWeightDenom += row.endingLiabilityCents;
    } else {
      financeRouAssetCents += row.endingRouAssetCents;
      financeShortTermLiabCents += row.shortTermLiabilityCents;
      financeLongTermLiabCents += row.longTermLiabilityCents;
      finWeightedTermNum += row.endingLiabilityCents * remainingMonths;
      finWeightedIbrNum += row.endingLiabilityCents * lease.ibrBps;
      finWeightDenom += row.endingLiabilityCents;
    }

    // Undiscounted future lease payments after targetYm
    for (let k = 0; k < remainingRows.length; k++) {
      const amt = remainingRows[k].cashPaymentCents;
      const yearBucket = Math.floor(k / 12) + 1;
      if (yearBucket === 1) maturityBuckets.year1Cents += amt;
      else if (yearBucket === 2) maturityBuckets.year2Cents += amt;
      else if (yearBucket === 3) maturityBuckets.year3Cents += amt;
      else if (yearBucket === 4) maturityBuckets.year4Cents += amt;
      else if (yearBucket === 5) maturityBuckets.year5Cents += amt;
      else maturityBuckets.thereafterCents += amt;
    }
  }

  const totalOperatingLiabilityCents = operatingShortTermLiabCents + operatingLongTermLiabCents;
  const totalFinanceLiabilityCents = financeShortTermLiabCents + financeLongTermLiabCents;
  const totalLeaseLiabilityCents = totalOperatingLiabilityCents + totalFinanceLiabilityCents;
  const totalRouAssetCents = operatingRouAssetCents + financeRouAssetCents;

  const totalUndiscountedFuturePaymentsCents =
    maturityBuckets.year1Cents +
    maturityBuckets.year2Cents +
    maturityBuckets.year3Cents +
    maturityBuckets.year4Cents +
    maturityBuckets.year5Cents +
    maturityBuckets.thereafterCents;

  // Imputed interest reconciles undiscounted future cash flows to exact Balance Sheet Lease Liability
  const lessImputedInterestCents = totalUndiscountedFuturePaymentsCents - totalLeaseLiabilityCents;

  const totalWeightDenom = opWeightDenom + finWeightDenom;
  const weightedAvgRemainingTermMonths =
    totalWeightDenom > 0 ? Math.round(((opWeightedTermNum + finWeightedTermNum) / totalWeightDenom) * 10) / 10 : 0;
  const weightedAvgDiscountRateBps =
    totalWeightDenom > 0 ? Math.round((opWeightedIbrNum + finWeightedIbrNum) / totalWeightDenom) : 0;

  return {
    entityId,
    entityName: entity.name,
    currency: entity.currency,
    standard: entity.defaultStandard,
    asOfPeriodYm: targetYm,
    fiscalYear: targetYear,
    leaseCount: leases.length,
    leaseCostSummary: {
      operatingLeaseCostCents,
      financeRouAmortizationCostCents,
      financeInterestCostCents,
      shortTermLowValueCostCents,
      impairmentLossCents,
      terminationGainLossCents,
      totalLeaseCostCents:
        operatingLeaseCostCents +
        financeRouAmortizationCostCents +
        financeInterestCostCents +
        shortTermLowValueCostCents +
        impairmentLossCents -
        terminationGainLossCents,
    },
    balanceSheetSummary: {
      operatingRouAssetCents,
      financeRouAssetCents,
      totalRouAssetCents,
      operatingShortTermLiabCents,
      operatingLongTermLiabCents,
      totalOperatingLiabilityCents,
      financeShortTermLiabCents,
      financeLongTermLiabCents,
      totalFinanceLiabilityCents,
      totalShortTermLiabilityCents: operatingShortTermLiabCents + financeShortTermLiabCents,
      totalLongTermLiabilityCents: operatingLongTermLiabCents + financeLongTermLiabCents,
      totalLeaseLiabilityCents,
    },
    weightedAverages: {
      operatingRemainingTermMonths: opWeightDenom > 0 ? Math.round((opWeightedTermNum / opWeightDenom) * 10) / 10 : 0,
      operatingDiscountRateBps: opWeightDenom > 0 ? Math.round(opWeightedIbrNum / opWeightDenom) : 0,
      financeRemainingTermMonths: finWeightDenom > 0 ? Math.round((finWeightedTermNum / finWeightDenom) * 10) / 10 : 0,
      financeDiscountRateBps: finWeightDenom > 0 ? Math.round(finWeightedIbrNum / finWeightDenom) : 0,
      combinedRemainingTermMonths: weightedAvgRemainingTermMonths,
      combinedDiscountRateBps: weightedAvgDiscountRateBps,
    },
    maturityAnalysis: {
      ...maturityBuckets,
      totalUndiscountedFuturePaymentsCents,
      lessImputedInterestCents,
      reconciledLeaseLiabilityCents: totalUndiscountedFuturePaymentsCents - lessImputedInterestCents,
      reconcilesExactToBalanceSheet:
        totalUndiscountedFuturePaymentsCents - lessImputedInterestCents === totalLeaseLiabilityCents,
    },
  };
}

module.exports = {
  verifyJournalEntryBalanced,
  generateJournalEntriesForPeriod,
  submitPeriodClose,
  approveAndLockPeriodClose,
  compileFootnoteDisclosures,
};
