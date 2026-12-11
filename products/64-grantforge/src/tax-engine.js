'use strict';

const JURISDICTIONS = Object.freeze({
  US_IRC_41: {
    code: 'US_IRC_41',
    name: 'US Federal R&D Tax Credit (IRC §41 / Form 6765)',
    contractorCapBps: 6500,
    consortiumCapBps: 7500,
    substantiallyAllBps: 8000,
    ascRateBps: 1400,
    ascStartupRateBps: 600,
    regularRateBps: 2000,
    section280cNetFactorBps: 7900,
    qsbGrossReceiptsCapCents: 500000000,
    qsbMaxAnnualOffsetCents: 50000000,
    qsbOasdiCapCents: 25000000,
    qsbMedicareCapCents: 25000000,
    domesticAmortYears: 5,
    foreignAmortYears: 15
  },
  CA_SRED: {
    code: 'CA_SRED',
    name: 'Canada SR&ED Tax Incentive (Form T661)',
    contractorCapBps: 8000,
    consortiumCapBps: 8000,
    substantiallyAllBps: 9000,
    ccpcEnhancedRateBps: 3500,
    ccpcExpenditureLimitCents: 300000000,
    generalRateBps: 1500,
    proxyOverheadBps: 5500
  },
  UK_RDEC: {
    code: 'UK_RDEC',
    name: 'UK Merged R&D Expenditure Credit (RDEC)',
    contractorCapBps: 6500,
    consortiumCapBps: 6500,
    substantiallyAllBps: 10000,
    grossCreditRateBps: 2000,
    corpTaxRateBps: 2500
  }
});

const EXCLUDED_ACTIVITY_FLAGS = new Set([
  'funded_research_no_risk',
  'foreign_research_outside_us',
  'post_commercial_production',
  'routine_qa_data_collection',
  'aesthetic_style_only',
  'internal_use_software_no_high_threshold',
  'duplication_existing_component'
]);

function mulBps(amountCents, bps) {
  return Math.round((Number(amountCents || 0) * Number(bps || 0)) / 10000);
}

function clampInt(n, min, max) {
  const v = Math.round(Number(n || 0));
  if (!Number.isFinite(v)) return min;
  return Math.max(min, Math.min(max, v));
}

function evaluateFourPartTest(project) {
  const fp = project && project.fourPartTest ? project.fourPartTest : {};
  const excludedFlags = Array.isArray(project && project.excludedActivityFlags)
    ? project.excludedActivityFlags.filter((f) => EXCLUDED_ACTIVITY_FLAGS.has(f))
    : [];

  const criteria = [
    {
      key: 'permittedPurpose',
      label: 'Permitted Purpose (IRC §41(d)(3)(A))',
      passed: Boolean(fp.permittedPurpose && String(fp.permittedPurposeNarrative || '').trim().length >= 20),
      narrativeLength: String(fp.permittedPurposeNarrative || '').trim().length
    },
    {
      key: 'eliminationOfUncertainty',
      label: 'Elimination of Uncertainty (IRC §41(d)(1)(A))',
      passed: Boolean(fp.eliminationOfUncertainty && String(fp.uncertaintyNarrative || '').trim().length >= 20),
      narrativeLength: String(fp.uncertaintyNarrative || '').trim().length
    },
    {
      key: 'processOfExperimentation',
      label: 'Process of Experimentation (IRC §41(d)(1)(C))',
      passed: Boolean(fp.processOfExperimentation && String(fp.experimentationNarrative || '').trim().length >= 20),
      narrativeLength: String(fp.experimentationNarrative || '').trim().length
    },
    {
      key: 'technologicalInNature',
      label: 'Technological in Nature (IRC §41(d)(1)(B))',
      passed: Boolean(fp.technologicalInNature && String(fp.technologicalNarrative || '').trim().length >= 20),
      narrativeLength: String(fp.technologicalNarrative || '').trim().length
    }
  ];

  const passedCount = criteria.filter((c) => c.passed).length;
  const rawScore = passedCount * 25;

  if (excludedFlags.length > 0) {
    return {
      qualifiedStatus: 'DISQUALIFIED',
      fourPartScore: 0,
      passedCount,
      criteria,
      excludedFlags,
      disqualificationReasons: excludedFlags.map((flag) => `Excluded under IRC §41(d)(4): ${flag}`)
    };
  }

  if (passedCount === 4) {
    return {
      qualifiedStatus: 'QUALIFIED',
      fourPartScore: 100,
      passedCount,
      criteria,
      excludedFlags: [],
      disqualificationReasons: []
    };
  }

  return {
    qualifiedStatus: 'NEEDS_SUBSTANTIATION',
    fourPartScore: rawScore,
    passedCount,
    criteria,
    excludedFlags: [],
    disqualificationReasons: criteria.filter((c) => !c.passed).map((c) => `Missing/incomplete ${c.label}`)
  };
}

function computeSection174Amortization(domesticRdeCents, foreignRdeCents) {
  const dom = Math.max(0, Math.round(Number(domesticRdeCents || 0)));
  const fgn = Math.max(0, Math.round(Number(foreignRdeCents || 0)));
  // IRS IRC §174 mid-point (half-year) convention:
  // Domestic (5 years): Year 1 = 10%, Years 2-5 = 20% each, Year 6 = 10%
  const domSchedule = [];
  let domRemaining = dom;
  const domRates = [1000, 2000, 2000, 2000, 2000, 1000];
  for (let i = 0; i < domRates.length; i++) {
    const amt = i === domRates.length - 1 ? domRemaining : mulBps(dom, domRates[i]);
    domRemaining -= amt;
    domSchedule.push({ yearIndex: i + 1, deductionCents: amt, rateBps: domRates[i] });
  }

  // Foreign (15 years): Year 1 = 1/30 (3.333%), Years 2-15 = 1/15 (6.667%), Year 16 = 1/30
  const fgnSchedule = [];
  let fgnRemaining = fgn;
  for (let i = 0; i < 16; i++) {
    let amt;
    if (i === 15) {
      amt = fgnRemaining;
    } else if (i === 0) {
      amt = Math.round(fgn / 30);
    } else {
      amt = Math.round(fgn / 15);
    }
    fgnRemaining -= amt;
    fgnSchedule.push({ yearIndex: i + 1, deductionCents: amt });
  }

  return {
    domesticTotalCents: dom,
    foreignTotalCents: fgn,
    totalSection174Cents: dom + fgn,
    year1DomesticDeductionCents: domSchedule[0].deductionCents,
    year1ForeignDeductionCents: fgnSchedule[0].deductionCents,
    year1TotalDeductionCents: domSchedule[0].deductionCents + fgnSchedule[0].deductionCents,
    year1DeferredAddBackCents: (dom + fgn) - (domSchedule[0].deductionCents + fgnSchedule[0].deductionCents),
    domesticSchedule: domSchedule,
    foreignSchedule: fgnSchedule
  };
}

function evaluateSbirGrant(grant, state) {
  const awardAmountCents = Math.max(0, Math.round(Number(grant.awardAmountCents || 0)));
  const subawardCapBps = grant.phase === 'PHASE_I' ? 3300 : grant.phase === 'PHASE_II' ? 5000 : 3300;
  const linkedExpenses = (state.expenses || []).filter((e) => e.fundedByGrantId === grant.id);
  const linkedTime = (state.timeAllocations || []).filter((t) => t.fundedByGrantId === grant.id);

  let directLaborSpentCents = 0;
  for (const t of linkedTime) {
    directLaborSpentCents += mulBps(t.w2WagesCents, t.allocationBps);
  }
  let contractorSpentCents = 0;
  let otherDirectSpentCents = 0;
  for (const e of linkedExpenses) {
    if (e.category === 'CONTRACTOR') contractorSpentCents += Math.round(Number(e.amountCents || 0));
    else otherDirectSpentCents += Math.round(Number(e.amountCents || 0));
  }

  const indirectRateBps = clampInt(grant.indirectRateBps || 0, 0, 10000);
  const indirectCostCents = mulBps(directLaborSpentCents, indirectRateBps);
  const totalExpendedCents = directLaborSpentCents + contractorSpentCents + otherDirectSpentCents + indirectCostCents;
  const remainingBudgetCents = awardAmountCents - totalExpendedCents;
  const subawardMaxCents = mulBps(awardAmountCents, subawardCapBps);
  const subawardActualBps = awardAmountCents > 0 ? Math.round((contractorSpentCents * 10000) / awardAmountCents) : 0;
  const subawardCapBreached = contractorSpentCents > subawardMaxCents;
  const overBudget = totalExpendedCents > awardAmountCents;

  return {
    grantId: grant.id,
    grantNumber: grant.grantNumber,
    agency: grant.agency,
    phase: grant.phase,
    awardAmountCents,
    directLaborSpentCents,
    contractorSpentCents,
    otherDirectSpentCents,
    indirectRateBps,
    indirectCostCents,
    totalExpendedCents,
    remainingBudgetCents,
    subawardCapBps,
    subawardMaxCents,
    subawardActualBps,
    subawardCapBreached,
    overBudget,
    status: subawardCapBreached || overBudget ? 'COMPLIANCE_BREACH' : 'COMPLIANT'
  };
}

function computeTaxYearCalculation(state, taxYearId) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === taxYearId);
  if (!taxYear) {
    throw Object.assign(new Error(`Tax year ${taxYearId} not found`), { statusCode: 404, code: 'TAX_YEAR_NOT_FOUND' });
  }

  const jurisdictionKey = JURISDICTIONS[taxYear.jurisdiction] ? taxYear.jurisdiction : 'US_IRC_41';
  const cfg = JURISDICTIONS[jurisdictionKey];

  const projects = (state.projects || []).filter((p) => p.taxYearId === taxYearId);
  const projectMap = new Map();
  const projectSummaries = [];

  for (const p of projects) {
    const evalRes = evaluateFourPartTest(p);
    const evCount = (state.evidenceItems || []).filter((e) => e.projectId === p.id).length;
    const summary = {
      projectId: p.id,
      code: p.code,
      name: p.name,
      businessComponentType: p.businessComponentType || 'SOFTWARE',
      qualifiedStatus: evalRes.qualifiedStatus,
      fourPartScore: evalRes.fourPartScore,
      passedCount: evalRes.passedCount,
      excludedFlags: evalRes.excludedFlags,
      disqualificationReasons: evalRes.disqualificationReasons,
      evidenceCount: evCount,
      fundedByGrantId: p.fundedByGrantId || null,
      wageQreCents: 0,
      contractorQreCents: 0,
      supplyQreCents: 0,
      cloudQreCents: 0,
      totalQreCents: 0,
      excludedCents: 0
    };
    projectMap.set(p.id, summary);
    projectSummaries.push(summary);
  }

  const timeLogs = (state.timeAllocations || []).filter((t) => t.taxYearId === taxYearId);
  const expenses = (state.expenses || []).filter((e) => e.taxYearId === taxYearId);

  let qualifiedWageCents = 0;
  let qualifiedContractorCents = 0;
  let qualifiedSupplyCents = 0;
  let qualifiedCloudCents = 0;
  let disqualifiedCents = 0;
  let domesticSection174Cents = 0;
  let foreignSection174Cents = 0;
  let substantiallyAllBonusCents = 0;
  let doubleDipBlockedCents = 0;
  let foreignBlockedCents = 0;
  let rightsRiskBlockedCents = 0;

  const wageBreakdown = [];
  const expenseBreakdown = [];
  const complianceViolations = [];

  // 1. Evaluate W-2 Wage Allocations
  // Group employee total qualified allocation across qualified non-grant projects to apply IRC §41(b)(2)(B) 80% rule cleanly
  const empQualifiedTotals = new Map();
  for (const t of timeLogs) {
    const proj = projectMap.get(t.projectId);
    const isGrantFunded = Boolean(t.fundedByGrantId || (proj && proj.fundedByGrantId));
    const isQualifiedProj = proj && proj.qualifiedStatus === 'QUALIFIED';
    if (!isGrantFunded && !t.isForeignPerformed && isQualifiedProj) {
      const key = t.employeeId || t.employeeName;
      empQualifiedTotals.set(key, (empQualifiedTotals.get(key) || 0) + clampInt(t.allocationBps, 0, 10000));
    }
  }

  for (const t of timeLogs) {
    const proj = projectMap.get(t.projectId);
    const w2Cents = Math.max(0, Math.round(Number(t.w2WagesCents || 0)));
    const allocBps = clampInt(t.allocationBps, 0, 10000);
    const rawProportionalCents = mulBps(w2Cents, allocBps);
    const isGrantFunded = Boolean(t.fundedByGrantId || (proj && proj.fundedByGrantId));
    const isForeign = Boolean(t.isForeignPerformed);
    const empKey = t.employeeId || t.employeeName;

    if (isForeign) {
      foreignSection174Cents += rawProportionalCents;
    } else {
      domesticSection174Cents += rawProportionalCents;
    }

    let effectiveBps = 0;
    let qreCents = 0;
    let reason = 'QUALIFIED';
    let substantiallyAllApplied = false;

    if (isGrantFunded) {
      reason = 'EXCLUDED_FUNDED_BY_GRANT_DOUBLE_DIP';
      disqualifiedCents += rawProportionalCents;
      doubleDipBlockedCents += rawProportionalCents;
      if (t.claimedAsQreIntent) {
        complianceViolations.push({
          code: 'DOUBLE_DIP_BLOCKED',
          severity: 'HIGH',
          resourceId: t.id,
          message: `W-2 allocation for ${t.employeeName} is funded by grant ${t.fundedByGrantId || proj.fundedByGrantId} and excluded from IRC §41 QRE.`
        });
      }
    } else if (isForeign && jurisdictionKey === 'US_IRC_41') {
      reason = 'EXCLUDED_FOREIGN_RESEARCH_IRC_41_D_4_F';
      disqualifiedCents += rawProportionalCents;
      foreignBlockedCents += rawProportionalCents;
    } else if (!proj || proj.qualifiedStatus !== 'QUALIFIED') {
      reason = proj && proj.qualifiedStatus === 'DISQUALIFIED' ? 'EXCLUDED_DISQUALIFIED_PROJECT' : 'PENDING_PROJECT_SUBSTANTIATION';
      disqualifiedCents += rawProportionalCents;
    } else {
      const totalEmpBps = empQualifiedTotals.get(empKey) || allocBps;
      if (jurisdictionKey === 'US_IRC_41' && totalEmpBps >= cfg.substantiallyAllBps && allocBps > 0) {
        // Proportionally boost to 100% total W-2 across employee's qualified projects
        effectiveBps = Math.round((allocBps * 10000) / totalEmpBps);
        qreCents = mulBps(w2Cents, effectiveBps);
        substantiallyAllApplied = true;
        substantiallyAllBonusCents += Math.max(0, qreCents - rawProportionalCents);
        reason = 'QUALIFIED_80PCT_SUBSTANTIALLY_ALL';
      } else {
        effectiveBps = allocBps;
        qreCents = rawProportionalCents;
      }
      qualifiedWageCents += qreCents;
      proj.wageQreCents += qreCents;
      proj.totalQreCents += qreCents;
    }

    if (qreCents === 0 && proj) {
      proj.excludedCents += rawProportionalCents;
    }

    wageBreakdown.push({
      id: t.id,
      employeeName: t.employeeName,
      roleTitle: t.roleTitle,
      projectId: t.projectId,
      w2WagesCents: w2Cents,
      allocationBps: allocBps,
      effectiveBps,
      substantiallyAllApplied,
      qreCents,
      excludedCents: qreCents > 0 ? 0 : rawProportionalCents,
      reason
    });
  }

  // 2. Evaluate Non-Wage QRE Expenses (Contractor 65%/75%, Supplies, Cloud Computing)
  for (const e of expenses) {
    const proj = projectMap.get(e.projectId);
    const amtCents = Math.max(0, Math.round(Number(e.amountCents || 0)));
    const isGrantFunded = Boolean(e.fundedByGrantId || (proj && proj.fundedByGrantId));
    const isForeign = Boolean(e.isForeignPerformed);

    if (isForeign) {
      foreignSection174Cents += amtCents;
    } else {
      domesticSection174Cents += amtCents;
    }

    let capBps = 10000;
    let qreCents = 0;
    let reason = 'QUALIFIED';

    if (isGrantFunded) {
      reason = 'EXCLUDED_FUNDED_BY_GRANT_DOUBLE_DIP';
      disqualifiedCents += amtCents;
      doubleDipBlockedCents += amtCents;
      if (e.claimedAsQreIntent) {
        complianceViolations.push({
          code: 'DOUBLE_DIP_BLOCKED',
          severity: 'HIGH',
          resourceId: e.id,
          message: `Expense ${e.vendorName} (${amtCents}c) is grant-funded and blocked from IRC §41 double-dipping.`
        });
      }
    } else if (isForeign && jurisdictionKey === 'US_IRC_41') {
      reason = 'EXCLUDED_FOREIGN_RESEARCH_IRC_41_D_4_F';
      disqualifiedCents += amtCents;
      foreignBlockedCents += amtCents;
    } else if (!proj || proj.qualifiedStatus !== 'QUALIFIED') {
      reason = proj && proj.qualifiedStatus === 'DISQUALIFIED' ? 'EXCLUDED_DISQUALIFIED_PROJECT' : 'PENDING_PROJECT_SUBSTANTIATION';
      disqualifiedCents += amtCents;
    } else if (e.category === 'CONTRACTOR') {
      if (!e.bearsEconomicRisk || !e.retainsSubstantialRights) {
        reason = 'EXCLUDED_RIGHTS_AND_RISK_FAILED_IRC_41_D_4_H';
        disqualifiedCents += amtCents;
        rightsRiskBlockedCents += amtCents;
        complianceViolations.push({
          code: 'CONTRACTOR_RIGHTS_RISK_FAILED',
          severity: 'HIGH',
          resourceId: e.id,
          message: `Contractor ${e.vendorName} fails IRC §41 Rights & Risk test (bearsEconomicRisk=${Boolean(e.bearsEconomicRisk)}, retainsSubstantialRights=${Boolean(e.retainsSubstantialRights)}).`
        });
      } else {
        capBps = e.isQualifiedConsortium ? cfg.consortiumCapBps : cfg.contractorCapBps;
        qreCents = mulBps(amtCents, capBps);
        const statutoryHaircut = amtCents - qreCents;
        disqualifiedCents += statutoryHaircut;
        qualifiedContractorCents += qreCents;
        proj.contractorQreCents += qreCents;
        proj.totalQreCents += qreCents;
        reason = e.isQualifiedConsortium ? 'QUALIFIED_CONSORTIUM_75PCT_CAP' : `QUALIFIED_CONTRACTOR_${capBps / 100}PCT_CAP`;
      }
    } else if (e.category === 'SUPPLY') {
      if (e.isDepreciableCapital) {
        reason = 'EXCLUDED_DEPRECIABLE_CAPITAL_IRC_41_B_2_C';
        disqualifiedCents += amtCents;
      } else {
        qreCents = amtCents;
        qualifiedSupplyCents += qreCents;
        proj.supplyQreCents += qreCents;
        proj.totalQreCents += qreCents;
      }
    } else if (e.category === 'CLOUD_COMPUTING') {
      if (e.isProductionHosting) {
        reason = 'EXCLUDED_PRODUCTION_HOSTING';
        disqualifiedCents += amtCents;
      } else {
        qreCents = amtCents;
        qualifiedCloudCents += qreCents;
        proj.cloudQreCents += qreCents;
        proj.totalQreCents += qreCents;
      }
    } else {
      reason = 'EXCLUDED_UNSUPPORTED_CATEGORY';
      disqualifiedCents += amtCents;
    }

    if (proj && qreCents < amtCents) {
      proj.excludedCents += (amtCents - qreCents);
    }

    expenseBreakdown.push({
      id: e.id,
      vendorName: e.vendorName,
      category: e.category,
      projectId: e.projectId,
      amountCents: amtCents,
      capBps,
      qreCents,
      excludedCents: amtCents - qreCents,
      reason
    });
  }

  const totalQreCents = qualifiedWageCents + qualifiedContractorCents + qualifiedSupplyCents + qualifiedCloudCents;

  // 3. Calculate Jurisdiction-Specific Credits
  let creditResult;
  if (jurisdictionKey === 'CA_SRED') {
    const proxyOverheadCents = mulBps(qualifiedWageCents, cfg.proxyOverheadBps);
    const totalSredPoolCents = totalQreCents + proxyOverheadCents;
    const isCcpc = taxYear.isCcpc !== false;
    let enhancedCents = 0;
    let generalCents = 0;
    if (isCcpc) {
      const enhancedBase = Math.min(totalSredPoolCents, cfg.ccpcExpenditureLimitCents);
      const generalBase = Math.max(0, totalSredPoolCents - enhancedBase);
      enhancedCents = mulBps(enhancedBase, cfg.ccpcEnhancedRateBps);
      generalCents = mulBps(generalBase, cfg.generalRateBps);
    } else {
      generalCents = mulBps(totalSredPoolCents, cfg.generalRateBps);
    }
    creditResult = {
      jurisdiction: 'CA_SRED',
      selectedMethod: isCcpc ? 'CA_SRED_CCPC_35' : 'CA_SRED_GENERAL_15',
      proxyOverheadCents,
      totalQualifiedPoolCents: totalSredPoolCents,
      grossCreditCents: enhancedCents + generalCents,
      netCreditCents: enhancedCents + generalCents,
      payrollTaxOffsetCents: 0,
      section280cElectionApplied: false
    };
  } else if (jurisdictionKey === 'UK_RDEC') {
    const grossCreditCents = mulBps(totalQreCents, cfg.grossCreditRateBps);
    const taxOnCreditCents = mulBps(grossCreditCents, cfg.corpTaxRateBps);
    creditResult = {
      jurisdiction: 'UK_RDEC',
      selectedMethod: 'UK_MERGED_RDEC_20',
      grossCreditCents,
      netCreditCents: grossCreditCents - taxOnCreditCents,
      payrollTaxOffsetCents: 0,
      section280cElectionApplied: false
    };
  } else {
    // US IRC §41 Dual Calculation: ASC vs Regular
    const prior3 = Array.isArray(taxYear.prior3YearQreCents) ? taxYear.prior3YearQreCents.map((n) => Math.max(0, Math.round(Number(n || 0)))) : [0, 0, 0];
    while (prior3.length < 3) prior3.push(0);
    const hasAll3PriorYears = prior3[0] > 0 && prior3[1] > 0 && prior3[2] > 0;
    let ascBaseCents = 0;
    let ascExcessCents = totalQreCents;
    let ascGrossCreditCents = 0;
    let ascRule = 'ASC_6PCT_STARTUP';
    if (hasAll3PriorYears) {
      const avg3 = Math.round((prior3[0] + prior3[1] + prior3[2]) / 3);
      ascBaseCents = mulBps(avg3, 5000);
      ascExcessCents = Math.max(0, totalQreCents - ascBaseCents);
      ascGrossCreditCents = mulBps(ascExcessCents, cfg.ascRateBps);
      ascRule = 'ASC_14PCT_STANDARD';
    } else {
      ascGrossCreditCents = mulBps(totalQreCents, cfg.ascStartupRateBps);
    }

    // Regular Method (IRC §41(a)(1))
    const avg4YrReceiptsCents = Math.max(0, Math.round(Number(taxYear.avg4YrGrossReceiptsCents || 0)));
    const fixedBaseBps = clampInt(taxYear.fixedBasePercentageBps || 300, 0, 1600);
    const computedBase = mulBps(avg4YrReceiptsCents, fixedBaseBps);
    const minBaseFloor = mulBps(totalQreCents, 5000);
    const regularBaseCents = Math.max(computedBase, minBaseFloor);
    const regularExcessCents = Math.max(0, totalQreCents - regularBaseCents);
    const regularGrossCreditCents = mulBps(regularExcessCents, cfg.regularRateBps);

    const requestedMethod = taxYear.preferredMethod || 'AUTO_OPTIMAL';
    let selectedMethod;
    let grossCreditCents;
    if (requestedMethod === 'REGULAR') {
      selectedMethod = 'REGULAR';
      grossCreditCents = regularGrossCreditCents;
    } else if (requestedMethod === 'ASC') {
      selectedMethod = 'ASC';
      grossCreditCents = ascGrossCreditCents;
    } else {
      if (regularGrossCreditCents > ascGrossCreditCents) {
        selectedMethod = 'REGULAR';
        grossCreditCents = regularGrossCreditCents;
      } else {
        selectedMethod = 'ASC';
        grossCreditCents = ascGrossCreditCents;
      }
    }

    const section280cElectionApplied = Boolean(taxYear.electSection280cReduced);
    const netCreditCents = section280cElectionApplied
      ? mulBps(grossCreditCents, cfg.section280cNetFactorBps)
      : grossCreditCents;

    // Qualified Small Business (QSB) Payroll Tax Offset (IRC §41(h))
    const currentReceiptsCents = Math.max(0, Math.round(Number(taxYear.currentYearGrossReceiptsCents || 0)));
    const yearsWithGrossReceipts = clampInt(taxYear.yearsWithGrossReceipts ?? 1, 0, 50);
    const qsbEligible = currentReceiptsCents < cfg.qsbGrossReceiptsCapCents && yearsWithGrossReceipts <= 5;
    const payrollOffsetCandidate = qsbEligible && taxYear.electPayrollTaxOffset !== false
      ? Math.min(netCreditCents, cfg.qsbMaxAnnualOffsetCents)
      : 0;
    const oasdiOffsetCents = Math.min(payrollOffsetCandidate, cfg.qsbOasdiCapCents);
    const medicareOffsetCents = Math.max(0, payrollOffsetCandidate - oasdiOffsetCents);
    const incomeTaxCarryforwardCents = Math.max(0, netCreditCents - payrollOffsetCandidate);

    creditResult = {
      jurisdiction: 'US_IRC_41',
      selectedMethod,
      asc: {
        rule: ascRule,
        prior3YearQreCents: prior3.slice(0, 3),
        baseAmountCents: ascBaseCents,
        excessQreCents: ascExcessCents,
        grossCreditCents: ascGrossCreditCents
      },
      regular: {
        avg4YrGrossReceiptsCents: avg4YrReceiptsCents,
        fixedBasePercentageBps: fixedBaseBps,
        minBaseFloorCents: minBaseFloor,
        baseAmountCents: regularBaseCents,
        excessQreCents: regularExcessCents,
        grossCreditCents: regularGrossCreditCents
      },
      grossCreditCents,
      section280cElectionApplied,
      netCreditCents,
      qsbPayrollOffset: {
        eligible: qsbEligible,
        currentYearGrossReceiptsCents: currentReceiptsCents,
        yearsWithGrossReceipts,
        totalPayrollOffsetCents: payrollOffsetCandidate,
        oasdiOffsetCents,
        medicareOffsetCents,
        incomeTaxCarryforwardCents
      }
    };
  }

  // 4. Form 6765 Section G Business Component Coverage (top components covering >= 80% of total QRE)
  const qualifiedProjectsSorted = projectSummaries
    .filter((p) => p.totalQreCents > 0)
    .sort((a, b) => b.totalQreCents - a.totalQreCents);
  let cumulativeQre = 0;
  const sectionGComponents = [];
  for (const p of qualifiedProjectsSorted) {
    cumulativeQre += p.totalQreCents;
    const pctBps = totalQreCents > 0 ? Math.round((p.totalQreCents * 10000) / totalQreCents) : 0;
    sectionGComponents.push({
      projectId: p.projectId,
      code: p.code,
      name: p.name,
      businessComponentType: p.businessComponentType,
      totalQreCents: p.totalQreCents,
      shareOfTotalQreBps: pctBps,
      evidenceCount: p.evidenceCount,
      sectionGSubstantiated: p.fourPartScore === 100 && p.evidenceCount > 0
    });
  }
  const sectionGCoverageBps = totalQreCents > 0
    ? Math.round((sectionGComponents.filter((c) => c.sectionGSubstantiated).reduce((s, c) => s + c.totalQreCents, 0) * 10000) / totalQreCents)
    : 0;

  // 5. Evaluate linked SBIR grants for this tax year
  const grants = (state.grants || []).filter((g) => g.taxYearId === taxYearId).map((g) => evaluateSbirGrant(g, state));

  return {
    taxYearId: taxYear.id,
    fiscalYear: taxYear.fiscalYear,
    jurisdiction: jurisdictionKey,
    jurisdictionName: cfg.name,
    status: taxYear.status,
    qre: {
      qualifiedWageCents,
      qualifiedContractorCents,
      qualifiedSupplyCents,
      qualifiedCloudCents,
      totalQreCents,
      disqualifiedCents,
      substantiallyAllBonusCents,
      doubleDipBlockedCents,
      foreignBlockedCents,
      rightsRiskBlockedCents
    },
    credit: creditResult,
    section174: computeSection174Amortization(domesticSection174Cents, foreignSection174Cents),
    sectionG: {
      requiredCoverageBps: 8000,
      substantiatedCoverageBps: sectionGCoverageBps,
      compliant: totalQreCents === 0 || sectionGCoverageBps >= 8000,
      components: sectionGComponents
    },
    projects: projectSummaries,
    wageBreakdown,
    expenseBreakdown,
    grants,
    complianceViolations
  };
}

module.exports = {
  JURISDICTIONS,
  EXCLUDED_ACTIVITY_FLAGS,
  mulBps,
  clampInt,
  evaluateFourPartTest,
  computeSection174Amortization,
  evaluateSbirGrant,
  computeTaxYearCalculation
};
