'use strict';

const { toBigIntInt, divRoundHalfUp, divCeilBigInt } = require('./security');

const PREVAILING_WAGE_REGIMES = {
  FED_DBA: {
    code: 'FED_DBA',
    name: 'Federal Davis-Bacon Act & CWHSSA (40 U.S.C. §3141 / 29 CFR Part 5)',
    authority: 'U.S. Department of Labor (WHD)',
    weeklyOtThresholdH: 4000,
    dailyOtThresholdH: null,
    dailyDtThresholdH: null,
    allowExcessBaseToOffsetFringe: true,
    iraApprenticeshipRequired: false,
    defaultTargetApprenticeBps: 0,
    retentionYears: 3,
    statutoryForm: 'WH-347',
  },
  IRA_PWA: {
    code: 'IRA_PWA',
    name: 'IRS Inflation Reduction Act PWA 5x Bonus Credit (IRC §45(b)(7)-(8))',
    authority: 'IRS / U.S. Treasury & DOL',
    weeklyOtThresholdH: 4000,
    dailyOtThresholdH: null,
    dailyDtThresholdH: null,
    allowExcessBaseToOffsetFringe: true,
    iraApprenticeshipRequired: true,
    defaultTargetApprenticeBps: 1500,
    retentionYears: 7,
    statutoryForm: 'WH-347 + IRS Form 8835/3468',
  },
  CA_DIR: {
    code: 'CA_DIR',
    name: 'California Public Works Prevailing Wage (CA Labor Code §1720 / DIR eCPR)',
    authority: 'California DIR (DLSE / DAS)',
    weeklyOtThresholdH: 4000,
    dailyOtThresholdH: 800,
    dailyDtThresholdH: 1200,
    allowExcessBaseToOffsetFringe: true,
    iraApprenticeshipRequired: false,
    defaultTargetApprenticeBps: 2000,
    retentionYears: 7,
    statutoryForm: 'DIR A-1-131 / eCPR',
  },
  NY_NYSDOL: {
    code: 'NY_NYSDOL',
    name: 'New York Public Work Article 8 (NY Labor Law §220)',
    authority: 'NYSDOL Bureau of Public Work',
    weeklyOtThresholdH: 4000,
    dailyOtThresholdH: 800,
    dailyDtThresholdH: null,
    allowExcessBaseToOffsetFringe: true,
    iraApprenticeshipRequired: false,
    defaultTargetApprenticeBps: 0,
    retentionYears: 6,
    statutoryForm: 'NYSDOL Certified Payroll',
  },
  WA_LNI: {
    code: 'WA_LNI',
    name: 'Washington Prevailing Wage & 15% Apprentice Utilization (RCW 39.12)',
    authority: 'Washington L&I',
    weeklyOtThresholdH: 4000,
    dailyOtThresholdH: null,
    dailyDtThresholdH: null,
    allowExcessBaseToOffsetFringe: true,
    iraApprenticeshipRequired: false,
    defaultTargetApprenticeBps: 1500,
    retentionYears: 6,
    statutoryForm: 'WA L&I Intent/Affidavit + Certified Payroll',
  },
  MA_DLS: {
    code: 'MA_DLS',
    name: 'Massachusetts Prevailing Wage (M.G.L. c. 149 §26-27)',
    authority: 'Massachusetts DLS',
    weeklyOtThresholdH: 4000,
    dailyOtThresholdH: null,
    dailyDtThresholdH: null,
    allowExcessBaseToOffsetFringe: false,
    iraApprenticeshipRequired: false,
    defaultTargetApprenticeBps: 0,
    retentionYears: 6,
    statutoryForm: 'MA Weekly Payroll Report',
  },
};

const BONA_FIDE_FRINGE_PLANS = {
  HEALTH_WELFARE: { code: 'HEALTH_WELFARE', name: 'ERISA Health & Welfare Trust', bonaFide: true, requiresAnnualization: true },
  PENSION_DEFINED_BENEFIT: { code: 'PENSION_DEFINED_BENEFIT', name: 'Defined Benefit Pension Plan', bonaFide: true, requiresAnnualization: true },
  DEFINED_CONTRIBUTION_IMMEDIATE: {
    code: 'DEFINED_CONTRIBUTION_IMMEDIATE',
    name: '401(k)/Profit-Sharing (Immediate Vesting — 29 CFR §5.25(c)(3) Exception)',
    bonaFide: true,
    requiresAnnualization: false,
  },
  VACATION_HOLIDAY_TRUST: { code: 'VACATION_HOLIDAY_TRUST', name: 'Funded Vacation & Holiday Trust', bonaFide: true, requiresAnnualization: true },
  APPRENTICE_TRAINING_FUND: { code: 'APPRENTICE_TRAINING_FUND', name: 'DOL/SAA Apprenticeship Training Fund', bonaFide: true, requiresAnnualization: true },
  LIFE_DISABILITY_INSURANCE: { code: 'LIFE_DISABILITY_INSURANCE', name: 'Group Life & Disability Insurance', bonaFide: true, requiresAnnualization: true },
  LEGALLY_REQUIRED_FICA: { code: 'LEGALLY_REQUIRED_FICA', name: 'Employer FICA / Medicare (Statutory — Disallowed)', bonaFide: false, requiresAnnualization: false },
  WORKERS_COMP: { code: 'WORKERS_COMP', name: 'Workers Compensation Premium (Statutory — Disallowed)', bonaFide: false, requiresAnnualization: false },
  UNEMPLOYMENT_TAX: { code: 'UNEMPLOYMENT_TAX', name: 'FUTA/SUTA Unemployment Tax (Statutory — Disallowed)', bonaFide: false, requiresAnnualization: false },
  COMPANY_TRUCK_TOOL_ALLOWANCE: { code: 'COMPANY_TRUCK_TOOL_ALLOWANCE', name: 'Company Vehicle / Tool Reimbursement (Disallowed)', bonaFide: false, requiresAnnualization: false },
};

function getRegime(code) {
  const key = String(code || '').trim().toUpperCase();
  const regime = PREVAILING_WAGE_REGIMES[key];
  if (!regime) {
    const err = new Error(`Unsupported prevailing wage regime: ${code}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_WAGE_REGIME';
    throw err;
  }
  return regime;
}

function getIraTargetApprenticeBps(constructionStartYear) {
  const yr = Number(constructionStartYear || 2024);
  if (!Number.isInteger(yr) || yr < 2000 || yr > 2100) {
    const err = new Error('constructionStartYear must be an integer between 2000 and 2100');
    err.status = 400;
    err.code = 'INVALID_CONSTRUCTION_YEAR';
    throw err;
  }
  if (yr >= 2024) return 1500;
  if (yr === 2023) return 1250;
  return 1000;
}

function calculateAnnualizedFringe(input) {
  const planCode = String(input.planType || 'HEALTH_WELFARE').trim().toUpperCase();
  const plan = BONA_FIDE_FRINGE_PLANS[planCode];
  if (!plan) {
    const err = new Error(`Unsupported fringe plan type: ${input.planType}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_FRINGE_PLAN';
    throw err;
  }

  const annualEmployerContributionCents = toBigIntInt(
    input.annualEmployerContributionCents ?? 0,
    'annualEmployerContributionCents'
  );
  const totalAnnualHoursH = toBigIntInt(input.totalAnnualHoursH ?? 208000, 'totalAnnualHoursH');
  const publicWorksHoursH =
    input.publicWorksHoursH !== undefined && input.publicWorksHoursH !== null
      ? toBigIntInt(input.publicWorksHoursH, 'publicWorksHoursH')
      : totalAnnualHoursH;

  if (totalAnnualHoursH <= 0n) {
    const err = new Error('totalAnnualHoursH must be greater than zero');
    err.status = 400;
    err.code = 'INVALID_ANNUAL_HOURS';
    throw err;
  }
  if (publicWorksHoursH > totalAnnualHoursH) {
    const err = new Error('publicWorksHoursH cannot exceed totalAnnualHoursH');
    err.status = 400;
    err.code = 'PUBLIC_WORKS_HOURS_EXCEED_TOTAL';
    throw err;
  }

  if (!plan.bonaFide) {
    return {
      planType: planCode,
      planName: plan.name,
      bonaFide: false,
      exceptionApplied: false,
      annualEmployerContributionCents: annualEmployerContributionCents.toString(),
      totalAnnualHoursH: totalAnnualHoursH.toString(),
      publicWorksHoursH: publicWorksHoursH.toString(),
      annualizedCreditCentsPerHour: '0',
      unannualizedClaimedCentsPerHour: '0',
      overstatementCentsPerHour: '0',
      reason: 'NON_BONA_FIDE_FRINGE_DISALLOWED_29_CFR_5_29',
    };
  }

  let annualizedCreditCentsPerHour;
  let exceptionApplied = false;
  if (!plan.requiresAnnualization && input.contributionPerCoveredHourCents !== undefined && input.contributionPerCoveredHourCents !== null) {
    annualizedCreditCentsPerHour = toBigIntInt(input.contributionPerCoveredHourCents, 'contributionPerCoveredHourCents');
    exceptionApplied = true;
  } else {
    annualizedCreditCentsPerHour = divRoundHalfUp(annualEmployerContributionCents * 100n, totalAnnualHoursH);
  }

  const unannualizedClaimedCentsPerHour =
    publicWorksHoursH > 0n
      ? divRoundHalfUp(annualEmployerContributionCents * 100n, publicWorksHoursH)
      : 0n;
  const overstatementCentsPerHour =
    !exceptionApplied && unannualizedClaimedCentsPerHour > annualizedCreditCentsPerHour
      ? unannualizedClaimedCentsPerHour - annualizedCreditCentsPerHour
      : 0n;

  return {
    planType: planCode,
    planName: plan.name,
    bonaFide: true,
    exceptionApplied,
    annualEmployerContributionCents: annualEmployerContributionCents.toString(),
    totalAnnualHoursH: totalAnnualHoursH.toString(),
    publicWorksHoursH: publicWorksHoursH.toString(),
    annualizedCreditCentsPerHour: annualizedCreditCentsPerHour.toString(),
    unannualizedClaimedCentsPerHour: unannualizedClaimedCentsPerHour.toString(),
    overstatementCentsPerHour: overstatementCentsPerHour.toString(),
    reason: exceptionApplied ? 'DEFINED_CONTRIBUTION_IMMEDIATE_VESTING_EXCEPTION' : 'ANNUALIZED_OVER_ALL_HOURS_29_CFR_5_25',
  };
}

function evaluateWorkerLine(line, rateSpec, regimeCode, options = {}) {
  const regime = getRegime(regimeCode);
  const straightHoursH = toBigIntInt(line.straightHoursH ?? 0, 'straightHoursH');
  const otHoursH = toBigIntInt(line.otHoursH ?? 0, 'otHoursH');
  const dtHoursH = toBigIntInt(line.dtHoursH ?? 0, 'dtHoursH');
  const totalHoursH = straightHoursH + otHoursH + dtHoursH;

  const jwBaseCents = toBigIntInt(rateSpec.baseRateCents, 'baseRateCents');
  const jwFringeCents = toBigIntInt(rateSpec.fringeRateCents, 'fringeRateCents');
  const paidBaseRateCents = toBigIntInt(line.paidBaseRateCents ?? 0, 'paidBaseRateCents');
  const paidBonaFideFringeCents = toBigIntInt(line.paidBonaFideFringeCents ?? 0, 'paidBonaFideFringeCents');
  const paidCashInLieuCents = toBigIntInt(line.paidCashInLieuCents ?? 0, 'paidCashInLieuCents');
  const otherDeductionsCents = toBigIntInt(line.otherDeductionsCents ?? 0, 'otherDeductionsCents');
  const otherDeductionsAuthorized = Boolean(line.otherDeductionsAuthorized);

  const isApprentice = Boolean(line.isApprentice);
  const apprenticeRegId = line.apprenticeRegId ? String(line.apprenticeRegId).trim() : null;
  const apprenticeStepBps = isApprentice
    ? toBigIntInt(line.apprenticeStepBps ?? rateSpec.defaultApprenticeStepBps ?? 6000, 'apprenticeStepBps')
    : 10000n;
  if (apprenticeStepBps < 3000n || apprenticeStepBps > 10000n) {
    const err = new Error('apprenticeStepBps must be between 3000 and 10000');
    err.status = 400;
    err.code = 'INVALID_APPRENTICE_STEP_BPS';
    throw err;
  }

  const ratioUpgradedToJw = Boolean(options.ratioUpgradedToJw || line.ratioUpgradedToJw);
  const unregisteredApprentice = isApprentice && !apprenticeRegId;
  const qualifyApprenticeRate = isApprentice && !unregisteredApprentice && !ratioUpgradedToJw;

  const requiredBaseRateCents = qualifyApprenticeRate
    ? divRoundHalfUp(jwBaseCents * apprenticeStepBps, 10000n)
    : jwBaseCents;
  const requiredFringeRateCents =
    qualifyApprenticeRate && rateSpec.apprenticeFringeCents !== undefined && rateSpec.apprenticeFringeCents !== null
      ? toBigIntInt(rateSpec.apprenticeFringeCents, 'apprenticeFringeCents')
      : jwFringeCents;

  // Authentic Davis-Bacon 29 CFR §5.31 / §5.32 rules:
  // 1) Excess bona fide fringe CANNOT offset a cash base wage shortfall.
  // 2) Excess cash base above required base CAN satisfy fringe obligation unless regime forbids (MA_DLS).
  const baseShortfallPerHr = paidBaseRateCents < requiredBaseRateCents ? requiredBaseRateCents - paidBaseRateCents : 0n;
  const excessCashBasePerHr = paidBaseRateCents > requiredBaseRateCents ? paidBaseRateCents - requiredBaseRateCents : 0n;
  const offsetFromExcessBase = regime.allowExcessBaseToOffsetFringe ? excessCashBasePerHr : 0n;
  const effectiveFringePerHr = paidBonaFideFringeCents + paidCashInLieuCents + offsetFromExcessBase;
  const fringeShortfallPerHr = effectiveFringePerHr < requiredFringeRateCents ? requiredFringeRateCents - effectiveFringePerHr : 0n;

  // Authentic CWHSSA 29 CFR §5.32 Overtime Math:
  // 1.5x applies ONLY to base rate; fringe is owed at 1.0x on ALL hours (ST + OT + DT).
  const requiredStraightCents = divRoundHalfUp(straightHoursH * (requiredBaseRateCents + requiredFringeRateCents), 100n);
  const requiredOtCents = divRoundHalfUp(otHoursH * (requiredBaseRateCents * 3n + requiredFringeRateCents * 2n), 200n);
  const requiredDtCents = divRoundHalfUp(dtHoursH * (requiredBaseRateCents * 2n + requiredFringeRateCents), 100n);
  const requiredTotalCompCents = requiredStraightCents + requiredOtCents + requiredDtCents;

  const paidStraightCashCents = divRoundHalfUp(straightHoursH * (paidBaseRateCents + paidCashInLieuCents), 100n);
  const paidOtCashCents = divRoundHalfUp(otHoursH * (paidBaseRateCents * 3n + paidCashInLieuCents * 2n), 200n);
  const paidDtCashCents = divRoundHalfUp(dtHoursH * (paidBaseRateCents * 2n + paidCashInLieuCents), 100n);
  const paidGrossCashCents = paidStraightCashCents + paidOtCashCents + paidDtCashCents;
  const paidTotalFringeTrustCents = divRoundHalfUp(totalHoursH * paidBonaFideFringeCents, 100n);

  const baseShortfallCents =
    divRoundHalfUp(straightHoursH * baseShortfallPerHr, 100n) +
    divRoundHalfUp(otHoursH * baseShortfallPerHr * 3n, 200n) +
    divRoundHalfUp(dtHoursH * baseShortfallPerHr * 2n, 100n);
  const fringeShortfallCents = divRoundHalfUp(totalHoursH * fringeShortfallPerHr, 100n);
  const unauthorizedDeductionCents = otherDeductionsCents > 0n && !otherDeductionsAuthorized ? otherDeductionsCents : 0n;
  const totalUnderpaymentCents = baseShortfallCents + fringeShortfallCents + unauthorizedDeductionCents;

  return {
    workerId: String(line.workerId || '').trim(),
    workerName: String(line.workerName || '').trim(),
    craftCode: String(line.craftCode || rateSpec.craftCode || '').trim().toUpperCase(),
    isApprentice,
    apprenticeRegId,
    qualifiedApprentice: qualifyApprenticeRate,
    unregisteredApprentice,
    ratioUpgradedToJw,
    straightHoursH: straightHoursH.toString(),
    otHoursH: otHoursH.toString(),
    dtHoursH: dtHoursH.toString(),
    totalHoursH: totalHoursH.toString(),
    requiredBaseRateCents: requiredBaseRateCents.toString(),
    requiredFringeRateCents: requiredFringeRateCents.toString(),
    paidBaseRateCents: paidBaseRateCents.toString(),
    paidBonaFideFringeCents: paidBonaFideFringeCents.toString(),
    paidCashInLieuCents: paidCashInLieuCents.toString(),
    effectiveFringePerHr: effectiveFringePerHr.toString(),
    requiredTotalCompCents: requiredTotalCompCents.toString(),
    paidGrossCashCents: paidGrossCashCents.toString(),
    paidTotalFringeTrustCents: paidTotalFringeTrustCents.toString(),
    baseShortfallCents: baseShortfallCents.toString(),
    fringeShortfallCents: fringeShortfallCents.toString(),
    unauthorizedDeductionCents: unauthorizedDeductionCents.toString(),
    totalUnderpaymentCents: totalUnderpaymentCents.toString(),
    compliant: totalUnderpaymentCents === 0n && !unregisteredApprentice,
  };
}

function calculateIraWageCure(input) {
  const underpaymentCents = toBigIntInt(input.underpaymentCents ?? 0, 'underpaymentCents');
  const daysLate = toBigIntInt(input.daysLate ?? 0, 'daysLate');
  const affectedWorkers = toBigIntInt(input.affectedWorkers ?? (underpaymentCents > 0n ? 1 : 0), 'affectedWorkers');
  const federalShortTermRateBps = toBigIntInt(input.federalShortTermRateBps ?? 450, 'federalShortTermRateBps');
  const intentionalDisregard = Boolean(input.intentionalDisregard);

  if (underpaymentCents === 0n) {
    return {
      underpaymentCents: '0',
      daysLate: daysLate.toString(),
      affectedWorkers: '0',
      intentionalDisregard,
      statutoryInterestRateBps: (federalShortTermRateBps + 600n).toString(),
      backPayCureCents: '0',
      interestCents: '0',
      irsPenaltyCents: '0',
      totalCureAndPenaltyCents: '0',
    };
  }

  // IRC §45(b)(7)(B):
  // Standard cure: 1x back-pay + interest (Fed Short-Term + 6%) + $5,000/worker IRS penalty
  // Intentional disregard: 3x back-pay + interest + $10,000/worker IRS penalty
  const statutoryInterestRateBps = federalShortTermRateBps + 600n;
  const backPayMultiplier = intentionalDisregard ? 3n : 1n;
  const backPayCureCents = underpaymentCents * backPayMultiplier;
  const interestCents = divRoundHalfUp(underpaymentCents * statutoryInterestRateBps * daysLate, 3650000n);
  const penaltyPerWorker = intentionalDisregard ? 1000000n : 500000n;
  const irsPenaltyCents = affectedWorkers * penaltyPerWorker;
  const totalCureAndPenaltyCents = backPayCureCents + interestCents + irsPenaltyCents;

  return {
    underpaymentCents: underpaymentCents.toString(),
    daysLate: daysLate.toString(),
    affectedWorkers: affectedWorkers.toString(),
    intentionalDisregard,
    statutoryInterestRateBps: statutoryInterestRateBps.toString(),
    backPayCureCents: backPayCureCents.toString(),
    interestCents: interestCents.toString(),
    irsPenaltyCents: irsPenaltyCents.toString(),
    totalCureAndPenaltyCents: totalCureAndPenaltyCents.toString(),
  };
}

function calculateIraApprenticeshipPenalty(input) {
  const totalHoursH = toBigIntInt(input.totalHoursH ?? 0, 'totalHoursH');
  const apprenticeHoursH = toBigIntInt(input.apprenticeHoursH ?? 0, 'apprenticeHoursH');
  const targetBps = BigInt(getIraTargetApprenticeBps(input.constructionStartYear ?? 2024));
  const gfeApproved = Boolean(input.gfeApproved);
  const intentionalDisregard = Boolean(input.intentionalDisregard);

  if (apprenticeHoursH > totalHoursH) {
    const err = new Error('apprenticeHoursH cannot exceed totalHoursH');
    err.status = 400;
    err.code = 'APPRENTICE_HOURS_EXCEED_TOTAL';
    throw err;
  }

  const requiredApprenticeHoursH = divCeilBigInt(totalHoursH * targetBps, 10000n);
  const actualRatioBps = totalHoursH > 0n ? (apprenticeHoursH * 10000n) / totalHoursH : 0n;
  const shortfallHoursH = requiredApprenticeHoursH > apprenticeHoursH ? requiredApprenticeHoursH - apprenticeHoursH : 0n;
  const ratePerHourCents = intentionalDisregard ? 50000n : 5000n;
  const rawPenaltyCents = divRoundHalfUp(shortfallHoursH * ratePerHourCents, 100n);
  const effectivePenaltyCents = gfeApproved ? 0n : rawPenaltyCents;

  return {
    constructionStartYear: Number(input.constructionStartYear ?? 2024),
    targetRatioBps: Number(targetBps),
    actualRatioBps: Number(actualRatioBps),
    totalHoursH: totalHoursH.toString(),
    apprenticeHoursH: apprenticeHoursH.toString(),
    requiredApprenticeHoursH: requiredApprenticeHoursH.toString(),
    shortfallHoursH: shortfallHoursH.toString(),
    gfeApproved,
    intentionalDisregard,
    compliant: shortfallHoursH === 0n || gfeApproved,
    rawPenaltyCents: rawPenaltyCents.toString(),
    effectivePenaltyCents: effectivePenaltyCents.toString(),
  };
}

function lintCertifiedPayroll(payrollInput, wageDetermination, regimeCode) {
  const regime = getRegime(regimeCode);
  const findings = [];
  const noWorkPerformed = Boolean(payrollInput.noWorkPerformed);

  if (!payrollInput.statementOfComplianceSigned) {
    findings.push({
      code: 'MISSING_STATEMENT_OF_COMPLIANCE',
      severity: 'CRITICAL',
      message: 'Copeland Act 29 CFR §3.3 weekly Statement of Compliance signature is required on WH-347.',
    });
  }

  if (noWorkPerformed) {
    return {
      passed: findings.filter((f) => f.severity === 'CRITICAL').length === 0,
      criticalCount: findings.filter((f) => f.severity === 'CRITICAL').length,
      highCount: findings.filter((f) => f.severity === 'HIGH').length,
      findings,
    };
  }

  const lines = Array.isArray(payrollInput.lines) ? payrollInput.lines : [];
  if (lines.length === 0) {
    findings.push({
      code: 'EMPTY_PAYROLL_LINES',
      severity: 'CRITICAL',
      message: 'Active payroll must contain at least one worker line or be flagged noWorkPerformed=true.',
    });
  }

  // Group craft headcount to validate daily journeyworker-to-apprentice ratio
  const craftCounts = {};
  for (const l of lines) {
    const c = String(l.craftCode || '').trim().toUpperCase();
    if (!craftCounts[c]) craftCounts[c] = { jw: 0, app: 0 };
    if (l.isApprentice) craftCounts[c].app += 1;
    else craftCounts[c].jw += 1;
  }

  const rateMap = new Map();
  for (const r of wageDetermination?.rates || []) {
    rateMap.set(String(r.craftCode).trim().toUpperCase(), r);
  }

  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    const craftCode = String(l.craftCode || '').trim().toUpperCase();
    const rateSpec = rateMap.get(craftCode);
    if (!rateSpec) {
      findings.push({
        code: 'UNKNOWN_CRAFT_CLASSIFICATION',
        severity: 'CRITICAL',
        workerId: l.workerId || `line_${i + 1}`,
        message: `Craft classification ${craftCode} is missing from Wage Determination ${wageDetermination?.wdNumber || 'N/A'} (DOL SF-1444 Conformance Required).`,
      });
      continue;
    }

    // Check fringe plan types for non-bona-fide credits
    for (const fp of Array.isArray(l.fringePlans) ? l.fringePlans : []) {
      const code = String(fp.planType || '').trim().toUpperCase();
      const meta = BONA_FIDE_FRINGE_PLANS[code];
      if (!meta || !meta.bonaFide) {
        findings.push({
          code: 'NON_BONA_FIDE_FRINGE_CREDIT',
          severity: 'CRITICAL',
          workerId: l.workerId,
          message: `Worker ${l.workerName || l.workerId} claimed disallowed non-bona-fide fringe credit (${code}) violating 29 CFR §5.29.`,
        });
      }
    }

    if (l.isApprentice && !String(l.apprenticeRegId || '').trim()) {
      findings.push({
        code: 'UNREGISTERED_APPRENTICE_DISCOUNT',
        severity: 'CRITICAL',
        workerId: l.workerId,
        message: `Worker ${l.workerName || l.workerId} logged as apprentice without a valid DOL/SAA registration ID (must receive 100% journeyworker wage).`,
      });
    }

    const maxAppPerJw = Number(rateSpec.maxApprenticesPerJw ?? 1);
    const counts = craftCounts[craftCode] || { jw: 0, app: 0 };
    if (l.isApprentice && counts.app > counts.jw * maxAppPerJw) {
      findings.push({
        code: 'APPRENTICE_RATIO_EXCEEDED',
        severity: 'HIGH',
        workerId: l.workerId,
        message: `Craft ${craftCode} exceeds registered apprentice-to-journeyworker ratio (${counts.app} apprentices vs ${counts.jw} JW, max ${maxAppPerJw}:1). Excess apprentice hours require 100% JW rate.`,
      });
    }

    const otherDed = toBigIntInt(l.otherDeductionsCents ?? 0, 'otherDeductionsCents');
    if (otherDed > 0n && !l.otherDeductionsAuthorized) {
      findings.push({
        code: 'KICKBACK_DEDUCTION_VIOLATION',
        severity: 'CRITICAL',
        workerId: l.workerId,
        message: `Unauthorized "Other" deduction (${otherDed.toString()} cents) violates Copeland Anti-Kickback Act (29 CFR §3.5).`,
      });
    }

    // Check California / NY daily OT > 8h misclassification
    if (regime.dailyOtThresholdH && Array.isArray(l.dailyHoursH)) {
      let expectedDailyOt = 0n;
      for (const dh of l.dailyHoursH) {
        const d = toBigIntInt(dh, 'dailyHoursH');
        if (d > BigInt(regime.dailyOtThresholdH)) {
          expectedDailyOt += d - BigInt(regime.dailyOtThresholdH);
        }
      }
      const loggedOtPlusDt = toBigIntInt(l.otHoursH ?? 0, 'otHoursH') + toBigIntInt(l.dtHoursH ?? 0, 'dtHoursH');
      if (expectedDailyOt > loggedOtPlusDt) {
        findings.push({
          code: 'DAILY_OT_MISCLASSIFIED',
          severity: 'CRITICAL',
          workerId: l.workerId,
          message: `Regime ${regime.code} mandates daily OT above ${regime.dailyOtThresholdH / 100}h/day; ${expectedDailyOt.toString()}h/100 required vs ${loggedOtPlusDt.toString()}h/100 logged.`,
        });
      }
    }

    const evaluated = evaluateWorkerLine(l, rateSpec, regimeCode);
    if (BigInt(evaluated.baseShortfallCents) > 0n) {
      findings.push({
        code: 'BASE_WAGE_SHORTFALL',
        severity: 'CRITICAL',
        workerId: l.workerId,
        message: `Worker ${l.workerName || l.workerId} paid below prevailing base wage (${evaluated.baseShortfallCents} cents shortfall; excess fringe cannot offset base).`,
      });
    }
    if (BigInt(evaluated.fringeShortfallCents) > 0n) {
      findings.push({
        code: 'FRINGE_SHORTFALL',
        severity: 'CRITICAL',
        workerId: l.workerId,
        message: `Worker ${l.workerName || l.workerId} has prevailing fringe benefit shortfall (${evaluated.fringeShortfallCents} cents).`,
      });
    }
  }

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  return {
    passed: criticalCount === 0,
    criticalCount,
    highCount,
    findings,
  };
}

module.exports = {
  PREVAILING_WAGE_REGIMES,
  BONA_FIDE_FRINGE_PLANS,
  getRegime,
  getIraTargetApprenticeBps,
  calculateAnnualizedFringe,
  evaluateWorkerLine,
  calculateIraWageCure,
  calculateIraApprenticeshipPenalty,
  lintCertifiedPayroll,
};
