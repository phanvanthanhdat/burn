'use strict';

const crypto = require('node:crypto');
const { buildCashFlowArray, computePresentValueCents, classifyLease } = require('./classification-engine');
const { signCertificate, sha256Hex, appendAudit, actorLabel } = require('./security');

function addMonthsToYm(startDateIso, offsetMonths) {
  const match = String(startDateIso || '').match(/^(\d{4})-(\d{2})/);
  if (!match) {
    const err = new Error('commencementDate must be YYYY-MM-DD');
    err.status = 400;
    err.code = 'INVALID_COMMENCEMENT_DATE';
    throw err;
  }
  const baseYear = Number(match[1]);
  const baseMonth = Number(match[2]) - 1;
  const total = baseYear * 12 + baseMonth + offsetMonths;
  const year = Math.floor(total / 12);
  const month = (total % 12) + 1;
  return `${year}-${String(month).padStart(2, '0')}`;
}

function generateAmortizationSchedule(params) {
  const {
    commencementDate,
    cashFlows,
    ibrBps,
    paymentTiming = 'ADVANCE',
    classification,
    onBalanceSheet = true,
    initialDirectCostsCents = 0,
    prepaidRentCents = 0,
    leaseIncentivesCents = 0,
    overrideInitialLiabilityCents = null,
    overrideInitialRouCents = null,
    startPeriodNumber = 1,
    startDateOffset = 0,
    impairedStraightLineRou = false,
  } = params;

  const n = cashFlows.length;
  const monthlyRate = Number(ibrBps) / 10000 / 12;
  const timing = String(paymentTiming || 'ADVANCE').toUpperCase();

  if (!onBalanceSheet) {
    // Practical expedient: off-balance-sheet straight-line rent recognition
    const totalRent = cashFlows.reduce((a, b) => a + b, 0) + initialDirectCostsCents + prepaidRentCents - leaseIncentivesCents;
    const baseExpense = Math.round(totalRent / n);
    let accExpense = 0;
    const rows = [];
    for (let i = 0; i < n; i++) {
      const period = startPeriodNumber + i;
      const isLast = i === n - 1;
      const expense = isLast ? totalRent - accExpense : baseExpense;
      accExpense += expense;
      rows.push({
        period,
        periodYm: addMonthsToYm(commencementDate, startDateOffset + i),
        cashPaymentCents: cashFlows[i],
        beginningLiabilityCents: 0,
        interestExpenseCents: 0,
        liabilityReductionCents: 0,
        endingLiabilityCents: 0,
        shortTermLiabilityCents: 0,
        longTermLiabilityCents: 0,
        beginningRouAssetCents: 0,
        rouAmortizationCents: 0,
        endingRouAssetCents: 0,
        totalLeaseExpenseCents: expense,
      });
    }
    return {
      initialLiabilityCents: 0,
      initialRouAssetCents: 0,
      totalCashPaymentsCents: cashFlows.reduce((a, b) => a + b, 0),
      totalInterestExpenseCents: 0,
      totalRouAmortizationCents: 0,
      totalLeaseExpenseCents: totalRent,
      rows,
    };
  }

  const computedPv = computePresentValueCents(cashFlows, ibrBps, timing);
  const initialLiabilityCents =
    overrideInitialLiabilityCents !== null && overrideInitialLiabilityCents !== undefined
      ? Number(overrideInitialLiabilityCents)
      : computedPv;

  const initialRouAssetCents =
    overrideInitialRouCents !== null && overrideInitialRouCents !== undefined
      ? Math.max(0, Number(overrideInitialRouCents))
      : Math.max(0, initialLiabilityCents + Number(initialDirectCostsCents) + Number(prepaidRentCents) - Number(leaseIncentivesCents));

  const totalCashPaymentsCents = cashFlows.reduce((a, b) => a + b, 0);

  // For ASC 842 Operating Lease (unimpaired): single straight-line lease cost across remaining term
  // Total Operating Cost = Remaining Undiscounted Cash + (Initial ROU - Initial Liability)
  // Notice: Initial ROU - Initial Liability = IDC + Prepaid - Incentives (or carrying basis diff on modification)
  const totalOperatingCostCents = totalCashPaymentsCents + (initialRouAssetCents - initialLiabilityCents);
  const operatingBaseExpense = Math.round(totalOperatingCostCents / n);

  // For Finance / IFRS 16 / Impaired Operating: straight-line ROU amortization
  const financeBaseRouAmort = Math.round(initialRouAssetCents / n);

  const rows = [];
  let liab = initialLiabilityCents;
  let rou = initialRouAssetCents;
  let cumulativeOperatingExpense = 0;

  for (let i = 0; i < n; i++) {
    const period = startPeriodNumber + i;
    const isLast = i === n - 1;
    const payment = cashFlows[i];
    const begLiab = liab;
    const begRou = rou;

    let interest;
    if (isLast) {
      // Exact plug so ending liability hits 0 with zero drift
      interest = payment - begLiab;
      if (interest < 0 && begLiab === 0 && payment === 0) {
        interest = 0;
      }
    } else if (timing === 'ADVANCE') {
      // Payment occurs at start of period -> interest accrues on (begLiab - payment)
      const principalAfterPayment = Math.max(0, begLiab - payment);
      interest = Math.round(principalAfterPayment * monthlyRate);
    } else {
      // ARREARS: interest accrues on full beginning liability before end-of-period payment
      interest = Math.round(begLiab * monthlyRate);
    }

    let endLiab = begLiab + interest - payment;
    if (isLast) {
      endLiab = 0;
    } else if (endLiab < 0) {
      interest = payment - begLiab;
      endLiab = 0;
    }
    const liabReduction = begLiab - endLiab;

    let rouAmort;
    let totalExpense;

    if (classification === 'OPERATING' && !impairedStraightLineRou) {
      totalExpense = isLast ? totalOperatingCostCents - cumulativeOperatingExpense : operatingBaseExpense;
      cumulativeOperatingExpense += totalExpense;
      rouAmort = isLast ? begRou : totalExpense - interest;
      // Keep ROU non-negative
      if (!isLast && begRou - rouAmort < 0) {
        rouAmort = begRou;
      }
      if (isLast) {
        totalExpense = interest + rouAmort;
      }
    } else {
      // Finance (ASC 842), IFRS 16, or Impaired Operating Lease (ASC 842-20-25-7)
      rouAmort = isLast ? begRou : Math.min(begRou, financeBaseRouAmort);
      totalExpense = interest + rouAmort;
    }

    const endRou = isLast ? 0 : begRou - rouAmort;

    rows.push({
      period,
      periodYm: addMonthsToYm(commencementDate, startDateOffset + i),
      cashPaymentCents: payment,
      beginningLiabilityCents: begLiab,
      interestExpenseCents: interest,
      liabilityReductionCents: liabReduction,
      endingLiabilityCents: endLiab,
      shortTermLiabilityCents: 0,
      longTermLiabilityCents: 0,
      beginningRouAssetCents: begRou,
      rouAmortizationCents: rouAmort,
      endingRouAssetCents: endRou,
      totalLeaseExpenseCents: totalExpense,
    });

    liab = endLiab;
    rou = endRou;
  }

  // Compute Current (Short-Term = next 12 months principal reduction) vs Non-Current (Long-Term) liability split
  for (let i = 0; i < rows.length; i++) {
    const endLiab = rows[i].endingLiabilityCents;
    let next12Principal = 0;
    const endIdx = Math.min(rows.length - 1, i + 12);
    for (let j = i + 1; j <= endIdx; j++) {
      next12Principal += rows[j].liabilityReductionCents;
    }
    const shortTerm = Math.min(endLiab, Math.max(0, next12Principal));
    rows[i].shortTermLiabilityCents = shortTerm;
    rows[i].longTermLiabilityCents = endLiab - shortTerm;
  }

  const totalInterestExpenseCents = rows.reduce((s, r) => s + r.interestExpenseCents, 0);
  const totalRouAmortizationCents = rows.reduce((s, r) => s + r.rouAmortizationCents, 0);
  const totalLeaseExpenseCents = rows.reduce((s, r) => s + r.totalLeaseExpenseCents, 0);

  return {
    initialLiabilityCents,
    initialRouAssetCents,
    totalCashPaymentsCents,
    totalInterestExpenseCents,
    totalRouAmortizationCents,
    totalLeaseExpenseCents,
    rows,
  };
}

function ensureEntity(state, entityId) {
  if (!Array.isArray(state.entities)) state.entities = [];
  const found = state.entities.find((e) => e.id === entityId);
  if (!found) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  return found;
}

function registerEntity(state, input, actor = 'system') {
  if (!Array.isArray(state.entities)) state.entities = [];
  const id = input.id || `ent_${crypto.randomBytes(4).toString('hex')}`;
  if (state.entities.some((e) => e.id === id)) {
    const err = new Error(`Entity already exists: ${id}`);
    err.status = 409;
    err.code = 'ENTITY_EXISTS';
    throw err;
  }
  const standard = String(input.defaultStandard || 'ASC_842').toUpperCase();
  if (standard !== 'ASC_842' && standard !== 'IFRS_16') {
    const err = new Error('defaultStandard must be ASC_842 or IFRS_16');
    err.status = 400;
    err.code = 'INVALID_ACCOUNTING_STANDARD';
    throw err;
  }
  const entity = {
    id,
    name: String(input.name || 'Unnamed Entity').trim(),
    currency: String(input.currency || 'USD').toUpperCase(),
    defaultStandard: standard,
    fiscalYearEndMonth: Number(input.fiscalYearEndMonth || 12),
    leaseLiabilityCovenantCapCents: Number(input.leaseLiabilityCovenantCapCents || 500000000), // $5M default cap
    materialModificationThresholdCents: Number(input.materialModificationThresholdCents || 2500000), // $25k SoD gate
    glAccounts: {
      rouAssetOperating: (input.glAccounts && input.glAccounts.rouAssetOperating) || '1610',
      rouAssetFinance: (input.glAccounts && input.glAccounts.rouAssetFinance) || '1620',
      accumRouAmortOperating: (input.glAccounts && input.glAccounts.accumRouAmortOperating) || '1615',
      accumRouAmortFinance: (input.glAccounts && input.glAccounts.accumRouAmortFinance) || '1625',
      leaseLiabilityCurrent: (input.glAccounts && input.glAccounts.leaseLiabilityCurrent) || '2150',
      leaseLiabilityNonCurrent: (input.glAccounts && input.glAccounts.leaseLiabilityNonCurrent) || '2550',
      operatingLeaseExpense: (input.glAccounts && input.glAccounts.operatingLeaseExpense) || '6100',
      shortTermLeaseExpense: (input.glAccounts && input.glAccounts.shortTermLeaseExpense) || '6110',
      rouAmortizationExpense: (input.glAccounts && input.glAccounts.rouAmortizationExpense) || '6200',
      leaseInterestExpense: (input.glAccounts && input.glAccounts.leaseInterestExpense) || '7100',
      impairmentLoss: (input.glAccounts && input.glAccounts.impairmentLoss) || '7850',
      terminationGainLoss: (input.glAccounts && input.glAccounts.terminationGainLoss) || '7900',
      cash: (input.glAccounts && input.glAccounts.cash) || '1010',
    },
    createdAt: new Date().toISOString(),
  };
  state.entities.push(entity);
  appendAudit(state, {
    action: 'entity.registered',
    actor,
    entityId: entity.id,
    targetId: entity.id,
    details: { name: entity.name, standard: entity.defaultStandard, currency: entity.currency },
  });
  return entity;
}

function createLease(state, input, actor = 'system') {
  const entity = ensureEntity(state, input.entityId);
  if (!Array.isArray(state.leases)) state.leases = [];

  const standard = String(input.standard || entity.defaultStandard || 'ASC_842').toUpperCase();
  const paymentTiming = String(input.paymentTiming || 'ADVANCE').toUpperCase();
  const cashFlows = buildCashFlowArray(input);
  const classResult = classifyLease({
    ...input,
    standard,
    paymentTiming,
    cashFlows,
  });

  const initialDirectCostsCents = Number(input.initialDirectCostsCents || 0);
  const prepaidRentCents = Number(input.prepaidRentCents || 0);
  const leaseIncentivesCents = Number(input.leaseIncentivesCents || 0);

  const schedule = generateAmortizationSchedule({
    commencementDate: input.commencementDate,
    cashFlows,
    ibrBps: Number(input.ibrBps),
    paymentTiming,
    classification: classResult.classification,
    onBalanceSheet: classResult.onBalanceSheet,
    initialDirectCostsCents,
    prepaidRentCents,
    leaseIncentivesCents,
  });

  const id = input.id || `lse_${crypto.randomBytes(5).toString('hex')}`;
  if (state.leases.some((l) => l.id === id)) {
    const err = new Error(`Lease ID already exists: ${id}`);
    err.status = 409;
    err.code = 'LEASE_EXISTS';
    throw err;
  }

  const lease = {
    id,
    entityId: entity.id,
    contractCode: String(input.contractCode || id.toUpperCase()).trim(),
    name: String(input.name || 'Commercial Lease').trim(),
    lessorName: String(input.lessorName || 'Landlord Corp').trim(),
    assetClass: String(input.assetClass || 'REAL_ESTATE').toUpperCase(),
    currency: String(input.currency || entity.currency || 'USD').toUpperCase(),
    standard,
    classification: classResult.classification,
    onBalanceSheet: classResult.onBalanceSheet,
    status: 'ACTIVE',
    version: 1,
    commencementDate: input.commencementDate,
    endYm: schedule.rows[schedule.rows.length - 1].periodYm,
    termMonths: Number(input.termMonths),
    monthlyPaymentCents: Number(input.monthlyPaymentCents),
    rentFreeMonths: Number(input.rentFreeMonths || 0),
    annualEscalationBps: Number(input.annualEscalationBps || 0),
    steppedPayments: Array.isArray(input.steppedPayments) ? input.steppedPayments : [],
    residualValueGuaranteeCents: Number(input.residualValueGuaranteeCents || 0),
    ibrBps: Number(input.ibrBps),
    paymentTiming,
    initialDirectCostsCents,
    prepaidRentCents,
    leaseIncentivesCents,
    fairValueCents: Number(input.fairValueCents || 0),
    remainingEconomicLifeMonths: Number(input.remainingEconomicLifeMonths || 0),
    transfersOwnership: Boolean(input.transfersOwnership),
    purchaseOptionReasonablyCertain: Boolean(input.purchaseOptionReasonablyCertain),
    specializedAssetNoAltUse: Boolean(input.specializedAssetNoAltUse),
    electShortTermExpedient: Boolean(input.electShortTermExpedient),
    electLowValueExpedient: Boolean(input.electLowValueExpedient),
    renewalNoticeDate: input.renewalNoticeDate || null,
    classificationSummary: classResult,
    initialLiabilityCents: schedule.initialLiabilityCents,
    initialRouAssetCents: schedule.initialRouAssetCents,
    totalCashPaymentsCents: schedule.totalCashPaymentsCents,
    totalInterestExpenseCents: schedule.totalInterestExpenseCents,
    totalRouAmortizationCents: schedule.totalRouAmortizationCents,
    totalLeaseExpenseCents: schedule.totalLeaseExpenseCents,
    schedule: schedule.rows,
    modifications: [],
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  const scheduleSha256 = sha256Hex({
    leaseId: lease.id,
    version: lease.version,
    standard: lease.standard,
    classification: lease.classification,
    initialLiabilityCents: lease.initialLiabilityCents,
    initialRouAssetCents: lease.initialRouAssetCents,
    rows: lease.schedule,
  });

  const cert = signCertificate(state, 'LFSC1', {
    leaseId: lease.id,
    entityId: lease.entityId,
    contractCode: lease.contractCode,
    version: lease.version,
    standard: lease.standard,
    classification: lease.classification,
    initialLiabilityCents: lease.initialLiabilityCents,
    initialRouAssetCents: lease.initialRouAssetCents,
    termMonths: lease.termMonths,
    ibrBps: lease.ibrBps,
    scheduleSha256,
  });
  lease.scheduleSha256 = scheduleSha256;
  lease.scheduleCertificate = cert;

  state.leases.push(lease);
  appendAudit(state, {
    action: 'lease.created',
    actor,
    entityId: lease.entityId,
    targetId: lease.id,
    details: {
      contractCode: lease.contractCode,
      standard: lease.standard,
      classification: lease.classification,
      initialLiabilityCents: lease.initialLiabilityCents,
      initialRouAssetCents: lease.initialRouAssetCents,
      scheduleSha256,
    },
  });

  return lease;
}

module.exports = {
  addMonthsToYm,
  generateAmortizationSchedule,
  ensureEntity,
  registerEntity,
  createLease,
};
