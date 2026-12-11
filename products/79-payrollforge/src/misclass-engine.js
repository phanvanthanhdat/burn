'use strict';

const {
  randomId,
  toBigIntCents,
  mulBpsBigInt,
  signCertificate,
  appendAudit,
} = require('./security');

const SUPPORTED_FRAMEWORKS = new Set(['US_IRS_DOL', 'UK_IR35', 'EU_SCHEIN', 'GLOBAL_OECD']);

function pickFrameworkForCountry(country) {
  const c = String(country || 'US').toUpperCase();
  if (c === 'US') return 'US_IRS_DOL';
  if (c === 'GB' || c === 'UK') return 'UK_IR35';
  if (['DE', 'FR', 'NL', 'ES', 'IT', 'IE', 'SE', 'PL', 'BE', 'AT'].includes(c)) return 'EU_SCHEIN';
  return 'GLOBAL_OECD';
}

/**
 * Deterministic multi-jurisdiction worker misclassification scorer.
 * Returns exact integer risk score (0-100), pillar breakdown, statutory determination,
 * Permanent Establishment (PE) / Co-Employment flags, and exact BigInt integer-cent penalty exposure.
 */
function scoreMisclassification(input = {}) {
  const country = String(input.country || 'US').toUpperCase();
  const framework = SUPPORTED_FRAMEWORKS.has(input.framework) ? input.framework : pickFrameworkForCountry(country);

  const f = input.factors || input;
  const fixedSchedule = Boolean(f.fixedSchedule);
  const directSupervision = Boolean(f.directSupervision);
  const companyToolsProvided = Boolean(f.companyToolsProvided);
  const noRightOfSubstitution = Boolean(f.noRightOfSubstitution);
  const integratedIntoCoreTeam = Boolean(f.integratedIntoCoreTeam);

  const singleClientShareBps = Math.max(0, Math.min(10000, Number(f.singleClientShareBps ?? 5000)));
  const paidByTimeNotDeliverable = Boolean(f.paidByTimeNotDeliverable);
  const reimbursedExpenses = Boolean(f.reimbursedExpenses);
  const noOpportunityForProfitLoss = Boolean(f.noOpportunityForProfitLoss);

  const tenureMonths = Math.max(0, Math.round(Number(f.tenureMonths ?? 6)));
  const indefiniteTerm = Boolean(f.indefiniteTerm);
  const receivesEmployeeBenefits = Boolean(f.receivesEmployeeBenefits);
  const hasSalesContractAuthority = Boolean(f.hasSalesContractAuthority);
  const exclusiveNonCompete = Boolean(f.exclusiveNonCompete);

  // Pillar 1: Behavioral Control (0-40)
  let behavioralScore = 0;
  if (fixedSchedule) behavioralScore += 10;
  if (directSupervision) behavioralScore += 10;
  if (companyToolsProvided) behavioralScore += 6;
  if (noRightOfSubstitution) behavioralScore += 8;
  if (integratedIntoCoreTeam) behavioralScore += 6;
  behavioralScore = Math.min(40, behavioralScore);

  // Pillar 2: Financial Control / Economic Reality (0-35)
  let financialScore = 0;
  if (singleClientShareBps >= 8000) financialScore += 14;
  else if (singleClientShareBps >= 6000) financialScore += 7;
  if (paidByTimeNotDeliverable) financialScore += 8;
  if (reimbursedExpenses) financialScore += 5;
  if (noOpportunityForProfitLoss) financialScore += 8;
  financialScore = Math.min(35, financialScore);

  // Pillar 3: Relationship & Permanency (0-25)
  let relationshipScore = 0;
  if (tenureMonths >= 24) relationshipScore += 9;
  else if (tenureMonths >= 12) relationshipScore += 4;
  if (indefiniteTerm) relationshipScore += 6;
  if (receivesEmployeeBenefits) relationshipScore += 6;
  if (exclusiveNonCompete) relationshipScore += 4;
  relationshipScore = Math.min(25, relationshipScore);

  const totalScore = Math.min(100, behavioralScore + financialScore + relationshipScore);

  const riskFlags = [];
  if (noRightOfSubstitution && framework === 'UK_IR35') {
    riskFlags.push({ code: 'IR35_NO_SUBSTITUTION', severity: 'HIGH', message: 'Absence of genuine Right of Substitution (RoS) strongly indicates Inside IR35 under HMRC CEST.' });
  }
  if (singleClientShareBps >= 8000) {
    riskFlags.push({ code: 'ECONOMIC_DEPENDENCY_80PCT', severity: 'HIGH', message: `Contractor derives ${(singleClientShareBps / 100).toFixed(0)}% of income from a single client (Scheinselbständigkeit / DOL Economic Reality trigger).` });
  }
  if (tenureMonths >= 24) {
    riskFlags.push({ code: 'CO_EMPLOYMENT_TENURE_24M', severity: 'MEDIUM', message: `Continuous engagement (${tenureMonths} months) triggers statutory co-employment review.` });
  }
  if (hasSalesContractAuthority && country !== 'US') {
    riskFlags.push({ code: 'PERMANENT_ESTABLISHMENT_PE_RISK', severity: 'CRITICAL', message: `Foreign contractor in ${country} holding contract-signing authority creates OECD Art. 5 Dependent Agent Permanent Establishment (PE) tax risk.` });
  }
  if (receivesEmployeeBenefits) {
    riskFlags.push({ code: 'EMPLOYEE_BENEFITS_PARITY', severity: 'HIGH', message: 'Providing PTO, health stipends, or equity identical to W-2 employees undermines independent status.' });
  }
  if (fixedSchedule && directSupervision) {
    riskFlags.push({ code: 'BEHAVIORAL_CONTROL_DIRECTED', severity: 'HIGH', message: 'Fixed working hours combined with daily managerial direction fails IRS Behavioral Control test.' });
  }

  let riskTier = 'LOW';
  let determination = 'SAFE_CONTRACTOR';
  let recommendedAction = 'MAINTAIN_CONTRACTOR';
  let ir35Status = null;

  if (
    totalScore >= 70 ||
    (framework === 'UK_IR35' && noRightOfSubstitution && directSupervision && totalScore >= 55) ||
    (framework === 'EU_SCHEIN' && singleClientShareBps >= 8000 && directSupervision && totalScore >= 55)
  ) {
    riskTier = 'CRITICAL';
    determination = framework === 'UK_IR35'
      ? 'INSIDE_IR35'
      : (framework === 'EU_SCHEIN' ? 'SCHEINSELBST_CRITICAL' : 'MISCLASS_CRITICAL');
    recommendedAction = 'CONVERT_TO_EOR';
    if (framework === 'UK_IR35') ir35Status = 'INSIDE_IR35';
  } else if (totalScore >= 45) {
    riskTier = 'HIGH';
    determination = framework === 'UK_IR35' ? 'BORDERLINE_IR35' : 'MISCLASS_HIGH';
    recommendedAction = 'REMEDIATE_CONTRACT_OR_EOR';
    if (framework === 'UK_IR35') ir35Status = 'BORDERLINE_IR35';
  } else if (totalScore >= 25) {
    riskTier = 'MEDIUM';
    determination = 'MODERATE_MONITOR';
    recommendedAction = 'TIGHTEN_SOW_GUARDRAILS';
    if (framework === 'UK_IR35') ir35Status = 'OUTSIDE_IR35_WITH_CONDITIONS';
  } else {
    riskTier = 'LOW';
    determination = framework === 'UK_IR35' ? 'OUTSIDE_IR35' : 'SAFE_CONTRACTOR';
    recommendedAction = 'MAINTAIN_CONTRACTOR';
    if (framework === 'UK_IR35') ir35Status = 'OUTSIDE_IR35';
  }

  // Exact BigInt Statutory Penalty Exposure Estimator (annualized compensation basis)
  const annualSpendCents = toBigIntCents(input.annualSpendCents ?? 12000000, 'annualSpendCents'); // default $120k
  let penaltyBps = 0n;
  if (riskTier === 'CRITICAL') {
    penaltyBps = framework === 'UK_IR35' ? 4200n : framework === 'EU_SCHEIN' ? 4500n : 3800n; // IRS §3509 + FICA + 40% penalties / HMRC PAYE+NIC+interest
  } else if (riskTier === 'HIGH') {
    penaltyBps = framework === 'UK_IR35' ? 2800n : framework === 'EU_SCHEIN' ? 3000n : 2400n;
  } else if (riskTier === 'MEDIUM') {
    penaltyBps = 800n;
  }
  const estimatedPenaltyExposureCents = Number(mulBpsBigInt(annualSpendCents, penaltyBps));

  return {
    framework,
    country,
    totalScore,
    pillars: {
      behavioralControl: behavioralScore,
      financialControl: financialScore,
      relationshipPermanency: relationshipScore,
    },
    riskTier,
    determination,
    ir35Status,
    recommendedAction,
    peRiskDetected: riskFlags.some((x) => x.code === 'PERMANENT_ESTABLISHMENT_PE_RISK'),
    riskFlags,
    annualSpendCents: Number(annualSpendCents),
    penaltyRateBps: Number(penaltyBps),
    estimatedPenaltyExposureCents,
    factorsEvaluated: {
      fixedSchedule,
      directSupervision,
      companyToolsProvided,
      noRightOfSubstitution,
      integratedIntoCoreTeam,
      singleClientShareBps,
      paidByTimeNotDeliverable,
      reimbursedExpenses,
      noOpportunityForProfitLoss,
      tenureMonths,
      indefiniteTerm,
      receivesEmployeeBenefits,
      hasSalesContractAuthority,
      exclusiveNonCompete,
    },
  };
}

/**
 * Zero-eval static contract / SOW compliance linter.
 * Blocks defective contractor agreements before activation.
 */
function lintContractorAgreement(agreement = {}) {
  const errors = [];
  const warnings = [];
  const country = String(agreement.country || 'US').toUpperCase();
  const text = String(agreement.contractText || '').toLowerCase();

  if (!agreement.hasIpAssignment && !text.includes('intellectual property') && !text.includes('work made for hire')) {
    errors.push({ code: 'MISSING_IP_PIIA_CLAUSE', message: 'Contractor MSA must include explicit IP / Invention Assignment (PIIA) clause.' });
  }
  if (!agreement.hasIndependentStatusClause && !text.includes('independent contractor')) {
    errors.push({ code: 'MISSING_INDEPENDENT_STATUS', message: 'Agreement lacks explicit Independent Contractor Relationship & Tax Responsibility clause.' });
  }
  if (agreement.fixedWorkingHoursClause || /must work 9[:\s-]*to[:\s-]*5|mandatory 40 hours|fixed core hours/.test(text)) {
    errors.push({ code: 'FIXED_HOURS_EMPLOYMENT_LANGUAGE', message: 'Contract contains fixed working-hours language that triggers behavioral-control misclassification.' });
  }
  if (agreement.exclusiveNonCompeteClause || /full-time exclusivity|prohibited from serving other clients/.test(text)) {
    errors.push({ code: 'EXCLUSIVITY_RESTRICTION', message: 'Exclusivity / non-compete bar prevents multi-client independence (fails DOL & EU economic reality).' });
  }
  if ((country === 'GB' || country === 'UK') && !agreement.hasRightOfSubstitution && !text.includes('right of substitution') && !text.includes('substitute')) {
    errors.push({ code: 'UK_IR35_MISSING_SUBSTITUTION', message: 'UK contractor SOW requires an unfettered Right of Substitution clause for Outside-IR35 defensibility.' });
  }
  if (!agreement.deliverableBasedMilestones) {
    warnings.push({ code: 'NON_DELIVERABLE_BILLING', message: 'Milestone/deliverable-based billing strengthens independent contractor posture vs pure time-based billing.' });
  }
  if (agreement.noticePeriodDays && Number(agreement.noticePeriodDays) > 30) {
    warnings.push({ code: 'LONG_NOTICE_PERIOD', message: 'Notice periods >30 days resemble statutory employment contracts.' });
  }

  return {
    passed: errors.length === 0,
    country,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors,
    warnings,
  };
}

function createMisclassAssessment(state, actor, input) {
  const contractor = (state.contractors || []).find((c) => c.id === input.contractorId);
  if (!contractor) {
    const err = new Error('Contractor not found');
    err.status = 404;
    err.code = 'CONTRACTOR_NOT_FOUND';
    throw err;
  }

  const scored = scoreMisclassification({
    country: contractor.country,
    framework: input.framework || pickFrameworkForCountry(contractor.country),
    annualSpendCents: input.annualSpendCents ?? contractor.annualContractValueCents ?? 12000000,
    factors: input.factors || input,
  });

  const assessment = {
    id: input.id || randomId('mca'),
    contractorId: contractor.id,
    contractorName: contractor.legalName,
    country: contractor.country,
    ...scored,
    status: 'DRAFT',
    preparedBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    notes: String(input.notes || '').trim(),
  };

  if (!Array.isArray(state.assessments)) state.assessments = [];
  state.assessments.unshift(assessment);
  contractor.latestAssessmentId = assessment.id;
  contractor.misclassRiskTier = assessment.riskTier;
  contractor.misclassScore = assessment.totalScore;
  contractor.misclassDetermination = assessment.determination;
  contractor.misclassCertified = false;

  appendAudit(state, actor, 'misclass.assessment_created', assessment.id, {
    contractorId: contractor.id,
    framework: assessment.framework,
    totalScore: assessment.totalScore,
    riskTier: assessment.riskTier,
    determination: assessment.determination,
  });

  return assessment;
}

function certifyMisclassAssessment(state, actor, assessmentId, decisionNote = '') {
  const assessment = (state.assessments || []).find((a) => a.id === assessmentId);
  if (!assessment) {
    const err = new Error('Misclassification assessment not found');
    err.status = 404;
    err.code = 'ASSESSMENT_NOT_FOUND';
    throw err;
  }
  const actorId = typeof actor === 'object' ? actor.id : String(actor || 'system');
  if (assessment.preparedBy === actorId) {
    const err = new Error('Strict Dual-Control SoD: preparer cannot self-certify misclassification determination');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (assessment.status === 'CERTIFIED') {
    const err = new Error('Assessment is already certified');
    err.status = 409;
    err.code = 'ALREADY_CERTIFIED';
    throw err;
  }

  const cert = signCertificate(state, 'PFMC1', {
    assessmentId: assessment.id,
    contractorId: assessment.contractorId,
    country: assessment.country,
    framework: assessment.framework,
    totalScore: assessment.totalScore,
    riskTier: assessment.riskTier,
    determination: assessment.determination,
    ir35Status: assessment.ir35Status,
    recommendedAction: assessment.recommendedAction,
    estimatedPenaltyExposureCents: assessment.estimatedPenaltyExposureCents,
    preparedBy: assessment.preparedBy,
    certifiedBy: actorId,
  });

  assessment.status = 'CERTIFIED';
  assessment.certifiedBy = actorId;
  assessment.certifiedAt = cert.issuedAt;
  assessment.decisionNote = String(decisionNote || '').trim();
  assessment.certificate = cert;

  const contractor = (state.contractors || []).find((c) => c.id === assessment.contractorId);
  if (contractor) {
    contractor.latestAssessmentId = assessment.id;
    contractor.misclassRiskTier = assessment.riskTier;
    contractor.misclassScore = assessment.totalScore;
    contractor.misclassDetermination = assessment.determination;
    contractor.misclassCertified = true;
    contractor.misclassCertId = cert.certId;
  }

  appendAudit(state, actor, 'misclass.assessment_certified', assessment.id, {
    contractorId: assessment.contractorId,
    certId: cert.certId,
    determination: assessment.determination,
    riskTier: assessment.riskTier,
  });

  return assessment;
}

module.exports = {
  pickFrameworkForCountry,
  scoreMisclassification,
  lintContractorAgreement,
  createMisclassAssessment,
  certifyMisclassAssessment,
};
