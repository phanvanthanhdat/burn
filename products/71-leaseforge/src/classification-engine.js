'use strict';

/**
 * LeaseForge Classification & Present Value Engine
 * Implements ASC 842-10-25-2 (5-Test Classification) & IFRS 16 (Single Lessee Model)
 * with exact integer-cent & integer-basis-point calculations.
 */

const DEFAULT_THRESHOLDS = {
  economicLifeBps: 7500, // 75.00% major part of remaining economic life
  fairValueBps: 9000, // 90.00% substantially all of fair value
  shortTermMaxMonths: 12,
  ifrsLowValueCapCents: 500000, // $5,000 USD when new (IFRS 16.B3-B8)
};

function buildCashFlowArray(leaseInput) {
  const termMonths = Number(leaseInput.termMonths);
  if (!Number.isInteger(termMonths) || termMonths < 1 || termMonths > 600) {
    const err = new Error('termMonths must be an integer between 1 and 600');
    err.status = 400;
    err.code = 'INVALID_LEASE_TERM';
    throw err;
  }

  const baseMonthlyRentCents = Number(leaseInput.monthlyPaymentCents);
  if (!Number.isInteger(baseMonthlyRentCents) || baseMonthlyRentCents < 0) {
    const err = new Error('monthlyPaymentCents must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_PAYMENT_AMOUNT';
    throw err;
  }

  const rentFreeMonths = Number(leaseInput.rentFreeMonths || 0);
  if (!Number.isInteger(rentFreeMonths) || rentFreeMonths < 0 || rentFreeMonths >= termMonths) {
    const err = new Error('rentFreeMonths must be an integer >= 0 and < termMonths');
    err.status = 400;
    err.code = 'INVALID_RENT_FREE_MONTHS';
    throw err;
  }

  const annualEscalationBps = Number(leaseInput.annualEscalationBps || 0);
  if (!Number.isInteger(annualEscalationBps) || annualEscalationBps < -5000 || annualEscalationBps > 5000) {
    const err = new Error('annualEscalationBps must be an integer between -5000 and 5000');
    err.status = 400;
    err.code = 'INVALID_ESCALATION_BPS';
    throw err;
  }

  // Optional custom payment overrides: [{ startPeriod, endPeriod, monthlyPaymentCents }]
  const steppedPayments = Array.isArray(leaseInput.steppedPayments) ? leaseInput.steppedPayments : [];
  const residualValueGuaranteeCents = Number(leaseInput.residualValueGuaranteeCents || 0);
  if (!Number.isInteger(residualValueGuaranteeCents) || residualValueGuaranteeCents < 0) {
    const err = new Error('residualValueGuaranteeCents must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_RESIDUAL_VALUE';
    throw err;
  }

  const flows = [];
  for (let period = 1; period <= termMonths; period++) {
    let amount = baseMonthlyRentCents;

    if (period <= rentFreeMonths) {
      amount = 0;
    } else if (steppedPayments.length > 0) {
      const step = steppedPayments.find((s) => period >= Number(s.startPeriod) && period <= Number(s.endPeriod));
      if (step && Number.isInteger(Number(step.monthlyPaymentCents))) {
        amount = Number(step.monthlyPaymentCents);
      }
    } else if (annualEscalationBps !== 0) {
      const yearIndex = Math.floor((period - 1) / 12);
      if (yearIndex > 0) {
        const factor = Math.pow(1 + annualEscalationBps / 10000, yearIndex);
        amount = Math.round(baseMonthlyRentCents * factor);
      }
    }

    if (period === termMonths && residualValueGuaranteeCents > 0) {
      amount += residualValueGuaranteeCents;
    }

    flows.push(amount);
  }
  return flows;
}

function computePresentValueCents(cashFlows, ibrBps, paymentTiming = 'ADVANCE') {
  const rateBps = Number(ibrBps);
  if (!Number.isInteger(rateBps) || rateBps < 0 || rateBps > 5000) {
    const err = new Error('ibrBps must be an integer between 0 and 5000 (0% - 50%)');
    err.status = 400;
    err.code = 'INVALID_IBR_BPS';
    throw err;
  }
  const timing = String(paymentTiming || 'ADVANCE').toUpperCase();
  if (timing !== 'ADVANCE' && timing !== 'ARREARS') {
    const err = new Error('paymentTiming must be ADVANCE or ARREARS');
    err.status = 400;
    err.code = 'INVALID_PAYMENT_TIMING';
    throw err;
  }
  const monthlyRate = rateBps / 10000 / 12;
  let pvFloat = 0;
  for (let i = 0; i < cashFlows.length; i++) {
    const payment = cashFlows[i];
    if (payment === 0) continue;
    // ADVANCE: payment at beginning of period (exponent = i); ARREARS: end of period (exponent = i + 1)
    const exponent = timing === 'ADVANCE' ? i : i + 1;
    pvFloat += payment / Math.pow(1 + monthlyRate, exponent);
  }
  return Math.round(pvFloat);
}

function classifyLease(leaseInput) {
  const standard = String(leaseInput.standard || 'ASC_842').toUpperCase();
  if (standard !== 'ASC_842' && standard !== 'IFRS_16') {
    const err = new Error('standard must be ASC_842 or IFRS_16');
    err.status = 400;
    err.code = 'INVALID_ACCOUNTING_STANDARD';
    throw err;
  }

  const cashFlows = Array.isArray(leaseInput.cashFlows) ? leaseInput.cashFlows : buildCashFlowArray(leaseInput);
  const ibrBps = Number(leaseInput.ibrBps);
  const paymentTiming = String(leaseInput.paymentTiming || 'ADVANCE').toUpperCase();
  const pvCents = computePresentValueCents(cashFlows, ibrBps, paymentTiming);
  const totalUndiscountedCents = cashFlows.reduce((a, b) => a + b, 0);

  const termMonths = cashFlows.length;
  const remainingEconomicLifeMonths = Number(leaseInput.remainingEconomicLifeMonths || 0);
  const fairValueCents = Number(leaseInput.fairValueCents || 0);

  const transfersOwnership = Boolean(leaseInput.transfersOwnership);
  const purchaseOptionReasonablyCertain = Boolean(leaseInput.purchaseOptionReasonablyCertain);
  const specializedAssetNoAltUse = Boolean(leaseInput.specializedAssetNoAltUse);
  const electShortTermExpedient = Boolean(leaseInput.electShortTermExpedient);
  const electLowValueExpedient = Boolean(leaseInput.electLowValueExpedient);

  const economicLifeRatioBps =
    remainingEconomicLifeMonths > 0 ? Math.round((termMonths / remainingEconomicLifeMonths) * 10000) : 0;
  const fairValueRatioBps =
    fairValueCents > 0 ? Math.round((pvCents / fairValueCents) * 10000) : 0;

  const tests = {
    ownershipTransfer: transfersOwnership,
    purchaseOption: purchaseOptionReasonablyCertain,
    economicLifeMajorPart:
      remainingEconomicLifeMonths > 0 && economicLifeRatioBps >= DEFAULT_THRESHOLDS.economicLifeBps,
    fairValueSubstantiallyAll:
      fairValueCents > 0 && fairValueRatioBps >= DEFAULT_THRESHOLDS.fairValueBps,
    specializedAsset: specializedAssetNoAltUse,
  };

  let classification;
  let rationale = [];
  let onBalanceSheet = true;

  // Practical expedients
  if (
    electShortTermExpedient &&
    termMonths <= DEFAULT_THRESHOLDS.shortTermMaxMonths &&
    !purchaseOptionReasonablyCertain
  ) {
    classification = 'EXEMPT_SHORT_TERM';
    onBalanceSheet = false;
    rationale.push(
      standard === 'ASC_842'
        ? 'ASC 842-20-25-2 short-term practical expedient (<=12 months, no purchase option)'
        : 'IFRS 16.5(a) short-term lease exemption (<=12 months, no purchase option)'
    );
  } else if (
    standard === 'IFRS_16' &&
    electLowValueExpedient &&
    fairValueCents > 0 &&
    fairValueCents <= DEFAULT_THRESHOLDS.ifrsLowValueCapCents
  ) {
    classification = 'EXEMPT_LOW_VALUE';
    onBalanceSheet = false;
    rationale.push('IFRS 16.5(b) low-value underlying asset exemption (<= $5,000 when new)');
  } else if (standard === 'IFRS_16') {
    classification = 'IFRS16_FINANCE';
    rationale.push('IFRS 16.22 single lessee balance-sheet model (ROU asset + lease liability)');
    if (electLowValueExpedient && fairValueCents > DEFAULT_THRESHOLDS.ifrsLowValueCapCents) {
      rationale.push('Low-value exemption ineligible: fair value exceeds $5,000 threshold');
    }
  } else {
    // ASC 842 5-test evaluation
    const triggered = [];
    if (tests.ownershipTransfer) triggered.push('Criterion 1: Transfers ownership by end of lease term');
    if (tests.purchaseOption) triggered.push('Criterion 2: Purchase option reasonably certain to exercise');
    if (tests.economicLifeMajorPart) {
      triggered.push(`Criterion 3: Lease term (${economicLifeRatioBps / 100}%) >= 75% of remaining economic life`);
    }
    if (tests.fairValueSubstantiallyAll) {
      triggered.push(`Criterion 4: PV (${fairValueRatioBps / 100}%) >= 90% of underlying asset fair value`);
    }
    if (tests.specializedAsset) triggered.push('Criterion 5: Specialized asset with no alternative use to lessor');

    if (triggered.length > 0) {
      classification = 'FINANCE';
      rationale = triggered;
    } else {
      classification = 'OPERATING';
      rationale.push('None of the 5 ASC 842-10-25-2 finance lease criteria triggered; classified as Operating Lease');
    }
    if (electLowValueExpedient) {
      rationale.push('Note: ASC 842 does not permit IFRS 16 low-value exemption; full recognition applied');
    }
  }

  // IBR sensitivity analysis (+/- 50 bps and +/- 100 bps)
  const sensitivity = [-100, -50, 0, 50, 100].map((deltaBps) => {
    const testIbr = Math.max(0, ibrBps + deltaBps);
    const pv = computePresentValueCents(cashFlows, testIbr, paymentTiming);
    return {
      deltaBps,
      ibrBps: testIbr,
      presentValueCents: pv,
      varianceCents: pv - pvCents,
    };
  });

  return {
    standard,
    classification,
    onBalanceSheet,
    initialPresentValueCents: pvCents,
    totalUndiscountedCashFlowsCents: totalUndiscountedCents,
    totalImputedInterestCents: totalUndiscountedCents - pvCents,
    economicLifeRatioBps,
    fairValueRatioBps,
    tests,
    rationale,
    ibrSensitivity: sensitivity,
  };
}

module.exports = {
  DEFAULT_THRESHOLDS,
  buildCashFlowArray,
  computePresentValueCents,
  classifyLease,
};
