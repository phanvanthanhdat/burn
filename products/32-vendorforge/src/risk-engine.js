'use strict';

const DATA_CLASS_WEIGHTS = {
  none: 0,
  internal: 10,
  pii: 24,
  financial: 28,
  phi: 34,
  credentials_keys: 36
};

const ACCESS_WEIGHTS = {
  no_access: 0,
  read_only: 8,
  read_write: 16,
  production_code: 24,
  admin_infra: 28
};

const CRITICALITY_WEIGHTS = {
  low: 4,
  moderate: 10,
  high: 18,
  mission_critical: 24
};

const EVIDENCE_MITIGATION_CREDITS = {
  soc2_type2: 18,
  iso27001: 15,
  hipaa_baa: 10,
  gdpr_dpa: 8,
  pentest: 9,
  cyber_insurance: 5,
  sso_mfa_enforced: 5,
  soc2_type1: 8
};

const FINDING_SEVERITY_PENALTY = {
  critical: 18,
  high: 10,
  medium: 5,
  low: 2
};

const REVIEW_CADENCE_DAYS = {
  critical: 180,
  high: 365,
  medium: 365,
  low: 730
};

function clampScore(value) {
  return Math.max(0, Math.min(100, Math.round(Number(value) || 0)));
}

function tierFromScore(score) {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

function computeInherentRisk(vendor) {
  const dataClass = vendor.dataClassification || 'internal';
  const access = vendor.accessPrivilege || 'read_only';
  const criticality = vendor.operationalCriticality || 'moderate';

  let score = 0;
  const factors = [];

  const dataPts = DATA_CLASS_WEIGHTS[dataClass] ?? 10;
  score += dataPts;
  factors.push({ factor: `data:${dataClass}`, points: dataPts });

  const accessPts = ACCESS_WEIGHTS[access] ?? 8;
  score += accessPts;
  factors.push({ factor: `access:${access}`, points: accessPts });

  const critPts = CRITICALITY_WEIGHTS[criticality] ?? 10;
  score += critPts;
  factors.push({ factor: `criticality:${criticality}`, points: critPts });

  if (vendor.isSubprocessor) {
    score += 8;
    factors.push({ factor: 'subprocessor_gdpr_art28', points: 8 });
  }
  if (vendor.aiTrainingExposure) {
    score += 10;
    factors.push({ factor: 'ai_llm_data_exposure', points: 10 });
  }
  if (vendor.customerFacing) {
    score += 5;
    factors.push({ factor: 'customer_facing', points: 5 });
  }
  if (vendor.crossBorderTransfer) {
    score += 5;
    factors.push({ factor: 'cross_border_transfer', points: 5 });
  }

  const inherentScore = clampScore(score);
  const inherentTier = tierFromScore(inherentScore);
  const reviewCadenceDays = REVIEW_CADENCE_DAYS[inherentTier] || 365;

  return {
    inherentScore,
    inherentTier,
    reviewCadenceDays,
    factors
  };
}

function isDateExpired(isoOrYmd, nowMs = Date.now()) {
  if (!isoOrYmd) return false;
  const parsed = Date.parse(isoOrYmd);
  if (!Number.isFinite(parsed)) return false;
  return parsed < nowMs;
}

function computeVendorRiskProfile(state, vendor, nowMs = Date.now()) {
  const inherent = computeInherentRisk(vendor);
  const evidence = (state.evidence || []).filter((e) => e.vendorId === vendor.id && !e.archived);
  const findings = (state.findings || []).filter((f) => f.vendorId === vendor.id);
  const assessments = (state.assessments || []).filter((a) => a.vendorId === vendor.id);

  let mitigationCredit = 0;
  let expiredEvidenceCount = 0;
  const verifiedEvidenceTypes = new Set();

  for (const ev of evidence) {
    const expired = isDateExpired(ev.expiresAt, nowMs);
    if (expired) {
      expiredEvidenceCount += 1;
      continue;
    }
    if (ev.verified) {
      verifiedEvidenceTypes.add(ev.evidenceType);
    }
  }

  for (const type of verifiedEvidenceTypes) {
    mitigationCredit += EVIDENCE_MITIGATION_CREDITS[type] || 3;
  }

  // Latest submitted or reviewed questionnaire score adds up to 12 pts mitigation
  const completedAssessments = assessments
    .filter((a) => (a.status === 'submitted' || a.status === 'reviewed') && typeof a.scorePercent === 'number')
    .sort((a, b) => Date.parse(b.submittedAt || b.updatedAt || 0) - Date.parse(a.submittedAt || a.updatedAt || 0));

  const latestAssessment = completedAssessments[0] || null;
  let questionnaireCredit = 0;
  if (latestAssessment) {
    if (latestAssessment.scorePercent >= 85) questionnaireCredit = 12;
    else if (latestAssessment.scorePercent >= 70) questionnaireCredit = 6;
    else if (latestAssessment.scorePercent < 50) questionnaireCredit = -8;
  }

  // Cap total positive mitigation at 48% of inherent score so residual risk never unrealistically drops to 0 for critical infra
  const cappedPositiveCredit = Math.min(mitigationCredit + Math.max(0, questionnaireCredit), Math.round(inherent.inherentScore * 0.55) + 8);
  const netMitigation = questionnaireCredit < 0 ? Math.max(0, mitigationCredit) + questionnaireCredit : cappedPositiveCredit;

  let findingPenalty = 0;
  let openFindingsCount = 0;
  let overdueFindingsCount = 0;
  let criticalOpenFindings = 0;

  for (const f of findings) {
    if (f.status === 'open' || f.status === 'in_remediation') {
      openFindingsCount += 1;
      findingPenalty += FINDING_SEVERITY_PENALTY[f.severity] || 4;
      if (f.severity === 'critical') criticalOpenFindings += 1;
      if (f.dueDate && isDateExpired(f.dueDate, nowMs)) {
        overdueFindingsCount += 1;
        findingPenalty += 5;
      }
    }
  }

  const expiredPenalty = expiredEvidenceCount * 8;
  const residualScore = clampScore(inherent.inherentScore - netMitigation + findingPenalty + expiredPenalty);
  const residualTier = tierFromScore(residualScore);

  // Compliance Gate checks for formal SOC2 CC9.2 approval
  const complianceBlockers = [];
  if (inherent.inherentTier === 'critical' || inherent.inherentTier === 'high') {
    const hasCoreAssurance = verifiedEvidenceTypes.has('soc2_type2') || verifiedEvidenceTypes.has('iso27001');
    if (!hasCoreAssurance) {
      complianceBlockers.push('MISSING_VERIFIED_SOC2_OR_ISO27001');
    }
  }
  if (vendor.isSubprocessor && !verifiedEvidenceTypes.has('gdpr_dpa')) {
    complianceBlockers.push('MISSING_VERIFIED_GDPR_DPA');
  }
  if (vendor.dataClassification === 'phi' && !verifiedEvidenceTypes.has('hipaa_baa')) {
    complianceBlockers.push('MISSING_VERIFIED_HIPAA_BAA');
  }
  if (criticalOpenFindings > 0) {
    complianceBlockers.push('OPEN_CRITICAL_FINDINGS');
  }

  const nextReviewDueAt = vendor.nextReviewAt || null;
  const reviewOverdue = nextReviewDueAt ? isDateExpired(nextReviewDueAt, nowMs) : false;

  return {
    inherentScore: inherent.inherentScore,
    inherentTier: inherent.inherentTier,
    residualScore,
    residualTier,
    reviewCadenceDays: inherent.reviewCadenceDays,
    factors: inherent.factors,
    mitigationCredit: netMitigation,
    verifiedEvidenceTypes: Array.from(verifiedEvidenceTypes),
    expiredEvidenceCount,
    openFindingsCount,
    overdueFindingsCount,
    criticalOpenFindings,
    latestAssessmentScore: latestAssessment ? latestAssessment.scorePercent : null,
    complianceBlockers,
    gateReady: complianceBlockers.length === 0,
    reviewOverdue
  };
}

function recalculateVendorRisk(state, vendor, nowMs = Date.now()) {
  const profile = computeVendorRiskProfile(state, vendor, nowMs);
  vendor.inherentScore = profile.inherentScore;
  vendor.inherentTier = profile.inherentTier;
  vendor.residualScore = profile.residualScore;
  vendor.residualTier = profile.residualTier;
  vendor.reviewCadenceDays = profile.reviewCadenceDays;
  vendor.riskSummary = {
    mitigationCredit: profile.mitigationCredit,
    verifiedEvidenceTypes: profile.verifiedEvidenceTypes,
    expiredEvidenceCount: profile.expiredEvidenceCount,
    openFindingsCount: profile.openFindingsCount,
    overdueFindingsCount: profile.overdueFindingsCount,
    criticalOpenFindings: profile.criticalOpenFindings,
    latestAssessmentScore: profile.latestAssessmentScore,
    complianceBlockers: profile.complianceBlockers,
    gateReady: profile.gateReady,
    reviewOverdue: profile.reviewOverdue
  };
  return profile;
}

function computePortfolioRiskPosture(state, nowMs = Date.now()) {
  const activeVendors = (state.vendors || []).filter((v) => v.status !== 'offboarded' && v.status !== 'terminated');
  const tierCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const statusCounts = { pending_review: 0, approved: 0, conditionally_approved: 0, rejected: 0, under_remediation: 0 };

  let totalResidual = 0;
  let gateReadyCount = 0;
  let overdueReviewCount = 0;
  let subprocessorCount = 0;
  let aiVendorCount = 0;

  for (const v of activeVendors) {
    const profile = recalculateVendorRisk(state, v, nowMs);
    tierCounts[profile.inherentTier] = (tierCounts[profile.inherentTier] || 0) + 1;
    statusCounts[v.status] = (statusCounts[v.status] || 0) + 1;
    totalResidual += profile.residualScore;
    if (profile.gateReady) gateReadyCount += 1;
    if (profile.reviewOverdue) overdueReviewCount += 1;
    if (v.isSubprocessor) subprocessorCount += 1;
    if (v.aiTrainingExposure) aiVendorCount += 1;
  }

  const avgResidualRisk = activeVendors.length > 0 ? Math.round(totalResidual / activeVendors.length) : 0;
  const openFindings = (state.findings || []).filter((f) => f.status === 'open' || f.status === 'in_remediation');
  const criticalFindings = openFindings.filter((f) => f.severity === 'critical').length;
  const expiredEvidence = (state.evidence || []).filter((e) => !e.archived && isDateExpired(e.expiresAt, nowMs)).length;

  // Portfolio TPRM Posture Score (0-100, higher is healthier)
  let posture = 100;
  posture -= Math.round(avgResidualRisk * 0.45);
  posture -= criticalFindings * 8;
  posture -= overdueReviewCount * 5;
  posture -= expiredEvidence * 4;
  if (activeVendors.length > 0) {
    const nonApprovedRatio = activeVendors.filter((v) => v.status === 'pending_review' || v.status === 'rejected').length / activeVendors.length;
    posture -= Math.round(nonApprovedRatio * 15);
  }
  const postureScore = clampScore(posture);

  return {
    postureScore,
    activeVendorCount: activeVendors.length,
    totalVendorCount: (state.vendors || []).length,
    subprocessorCount,
    aiVendorCount,
    avgResidualRisk,
    gateReadyCount,
    overdueReviewCount,
    openFindingsCount: openFindings.length,
    criticalFindingsCount: criticalFindings,
    expiredEvidenceCount: expiredEvidence,
    tierCounts,
    statusCounts
  };
}

module.exports = {
  DATA_CLASS_WEIGHTS,
  ACCESS_WEIGHTS,
  CRITICALITY_WEIGHTS,
  EVIDENCE_MITIGATION_CREDITS,
  REVIEW_CADENCE_DAYS,
  clampScore,
  tierFromScore,
  computeInherentRisk,
  computeVendorRiskProfile,
  recalculateVendorRisk,
  computePortfolioRiskPosture
};
