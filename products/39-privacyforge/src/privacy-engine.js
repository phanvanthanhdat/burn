'use strict';

const LAWFUL_BASES = new Set([
  'consent',
  'contract',
  'legal_obligation',
  'vital_interests',
  'public_task',
  'legitimate_interests'
]);

const SPECIAL_CATEGORY_CONDITIONS = new Set([
  'explicit_consent',
  'employment_social_security',
  'vital_interests',
  'non_profit_body',
  'manifestly_public',
  'legal_claims',
  'substantial_public_interest',
  'preventive_occupational_medicine',
  'public_health',
  'archiving_research_statistics'
]);

const TRANSFER_MECHANISMS = new Set([
  'ADEQUACY',
  'EU_SCC_2021',
  'UK_IDTA',
  'BCR',
  'EU_US_DPF',
  'VN_PDPD_DOSSIER',
  'DEROGATION_ART49',
  'NONE'
]);

const ADEQUATE_COUNTRIES = new Set([
  // EEA / EU
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU',
  'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES',
  'SE', 'IS', 'LI', 'NO',
  // EU Adequacy Decisions
  'AD', 'AR', 'CA', 'FO', 'GG', 'IL', 'IM', 'JP', 'JE', 'KR', 'NZ', 'CH', 'GB', 'UY'
]);

const SUPPLEMENTARY_WEIGHTS = {
  e2e_encryption_customer_keys: 25,
  pseudonymization: 18,
  split_processing: 15,
  tls_in_transit: 8,
  access_transparency_log: 10,
  contractual_gov_challenge: 12,
  data_minimization_filter: 10
};

const DPIA_CRITERIA_LABELS = {
  systematic_profiling: 'Systematic profiling or automated decision-making with legal/similar effect (Art. 35(3)(a))',
  special_category_data: 'Special category (Art. 9) or criminal conviction (Art. 10) personal data',
  large_scale_monitoring: 'Systematic monitoring of publicly accessible area or behavioral tracking at scale (Art. 35(3)(c))',
  vulnerable_subjects: 'Data concerning vulnerable data subjects (minors, employees, patients)',
  dataset_combining: 'Matching or combining datasets across distinct processing operations',
  innovative_tech: 'Innovative technological or AI/ML / biometric processing solutions',
  cross_border_non_adequate: 'Cross-border transfer to non-adequate third country',
  denial_of_service_right: 'Processing prevents data subjects from exercising a right or using a service/contract',
  high_volume_subjects: 'Large-scale processing (>= 50,000 estimated data subjects)'
};

const THREAT_VECTORS = [
  'unauthorized_access',
  'unwanted_modification',
  'data_loss_unavailability',
  'excessive_collection_reidentification',
  'unlawful_cross_border_disclosure'
];

const MS_PER_DAY = 86400 * 1000;

function clamp(val, min, max) {
  const num = Number(val);
  if (!Number.isFinite(num)) return min;
  return Math.max(min, Math.min(max, num));
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function daysBetweenUtc(fromIso, toIso) {
  const fromMs = Date.parse(fromIso);
  const toMs = Date.parse(toIso);
  if (!Number.isFinite(fromMs) || !Number.isFinite(toMs)) return 0;
  return Math.floor((toMs - fromMs) / MS_PER_DAY);
}

function addDaysIso(fromIso, days) {
  const baseMs = Number.isFinite(Date.parse(fromIso)) ? Date.parse(fromIso) : Date.now();
  return new Date(baseMs + Number(days || 0) * MS_PER_DAY).toISOString();
}

function evaluateDpiaTriggers(activity) {
  const c = activity && activity.dpiaCriteria ? activity.dpiaCriteria : {};
  const triggered = [];
  if (c.systematic_profiling) triggered.push('systematic_profiling');
  if (activity.specialCategoryData || c.special_category_data) triggered.push('special_category_data');
  if (c.large_scale_monitoring) triggered.push('large_scale_monitoring');
  if (c.vulnerable_subjects) triggered.push('vulnerable_subjects');
  if (c.dataset_combining) triggered.push('dataset_combining');
  if (c.innovative_tech) triggered.push('innovative_tech');
  if (c.cross_border_non_adequate) triggered.push('cross_border_non_adequate');
  if (c.denial_of_service_right) triggered.push('denial_of_service_right');
  if (Number(activity.estimatedSubjects || 0) >= 50000 || c.high_volume_subjects) {
    triggered.push('high_volume_subjects');
  }

  const automatedLegalEffect = Boolean(c.systematic_profiling && c.automated_legal_effect);
  const specialLargeScale = triggered.includes('special_category_data')
    && (triggered.includes('large_scale_monitoring') || triggered.includes('high_volume_subjects'));
  const dpiaMandatory = triggered.length >= 2 || automatedLegalEffect || specialLargeScale;

  return {
    dpiaMandatory,
    triggerCount: triggered.length,
    triggers: triggered,
    triggerDescriptions: triggered.map((k) => DPIA_CRITERIA_LABELS[k] || k),
    rationale: dpiaMandatory
      ? (automatedLegalEffect
        ? 'Mandatory under GDPR Art. 35(3)(a) automated profiling with legal/similar effect'
        : specialLargeScale
          ? 'Mandatory under GDPR Art. 35(3)(b) large-scale special category processing'
          : `Mandatory under EDPB WP248 criteria (${triggered.length} risk criteria triggered)`)
      : 'Below mandatory Art. 35 threshold (< 2 EDPB criteria); voluntary DPIA optional'
  };
}

function scoreToRiskLevel(score) {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 25) return 'MEDIUM';
  return 'LOW';
}

function scoreDpiaRisk(riskVectors = {}, mitigations = []) {
  const breakdown = {};
  let totalInherent = 0;
  let maxPossible = 0;

  for (const vector of THREAT_VECTORS) {
    const entry = riskVectors[vector] || {};
    const likelihood = clamp(entry.likelihood ?? 2, 1, 5);
    const impact = clamp(entry.impact ?? 2, 1, 5);
    const raw = likelihood * impact; // 1..25
    const normalized = round2((raw / 25) * 100);
    breakdown[vector] = {
      likelihood,
      impact,
      rawScore: raw,
      inherentScore: normalized
    };
    totalInherent += normalized;
    maxPossible += 100;
  }

  const inherentScore = round2((totalInherent / Math.max(1, maxPossible)) * 100);

  let rawReduction = 0;
  const appliedMitigations = [];
  for (const m of Array.isArray(mitigations) ? mitigations : []) {
    if (!m || !m.title) continue;
    const status = String(m.status || 'PLANNED').toUpperCase();
    const eff = clamp(m.effectiveness ?? 0.12, 0.02, 0.30);
    const effectiveContribution = status === 'IMPLEMENTED' ? eff : status === 'IN_PROGRESS' ? eff * 0.4 : 0;
    rawReduction += effectiveContribution;
    appliedMitigations.push({
      id: m.id || null,
      title: String(m.title),
      category: String(m.category || 'technical'),
      status,
      effectiveness: round2(eff),
      appliedReduction: round2(effectiveContribution)
    });
  }

  // Cap mitigation factor at 0.68 so residual privacy risk is never falsely zeroed out
  const mitigationFactor = round2(Math.min(0.68, rawReduction));
  const residualScore = round2(inherentScore * (1 - mitigationFactor));
  const inherentLevel = scoreToRiskLevel(inherentScore);
  const residualLevel = scoreToRiskLevel(residualScore);
  const priorConsultationRequired = residualScore >= 75 || residualLevel === 'CRITICAL';

  return {
    inherentScore,
    inherentLevel,
    mitigationFactor,
    residualScore,
    residualLevel,
    priorConsultationRequired,
    breakdown,
    appliedMitigations
  };
}

function evaluateTransferRisk(transfer, activity = null) {
  const country = String(transfer.destinationCountry || '').trim().toUpperCase();
  const mechanism = String(transfer.transferMechanism || 'NONE').trim().toUpperCase();
  const dpfCertified = Boolean(transfer.dpfCertified);
  const isAdequate = ADEQUATE_COUNTRIES.has(country) || (country === 'US' && dpfCertified && mechanism === 'EU_US_DPF');
  const measures = Array.isArray(transfer.supplementaryMeasures) ? transfer.supplementaryMeasures : [];

  let safeguardScore = 0;
  for (const m of measures) {
    safeguardScore += SUPPLEMENTARY_WEIGHTS[m] || 6;
  }
  safeguardScore = Math.min(100, safeguardScore);

  const specialData = Boolean(transfer.includesSpecialCategory || (activity && activity.specialCategoryData));
  const blockers = [];
  const warnings = [];

  if (!isAdequate) {
    if (mechanism === 'NONE' || !TRANSFER_MECHANISMS.has(mechanism)) {
      blockers.push(`Non-adequate destination ${country || 'UNKNOWN'} requires a valid Chapter V transfer mechanism (EU_SCC_2021, UK_IDTA, BCR, or EU_US_DPF)`);
    }
    if ((mechanism === 'EU_SCC_2021' || mechanism === 'UK_IDTA') && safeguardScore < 20) {
      blockers.push('Schrems II requires supplementary technical/contractual safeguards (safeguard score >= 20)');
    }
    if (specialData && !measures.includes('e2e_encryption_customer_keys') && !measures.includes('pseudonymization')) {
      warnings.push('Special category cross-border transfer should include customer-held E2E encryption or strong pseudonymization');
    }
  }

  const nowIso = new Date().toISOString();
  const expiresAt = transfer.expiresAt || null;
  let expired = false;
  let expiringSoon = false;
  if (expiresAt) {
    const daysLeft = daysBetweenUtc(nowIso, expiresAt);
    if (daysLeft < 0) {
      expired = true;
      blockers.push(`Transfer Impact Assessment expired ${Math.abs(daysLeft)} day(s) ago`);
    } else if (daysLeft <= 30) {
      expiringSoon = true;
      warnings.push(`Transfer Impact Assessment expires in ${daysLeft} day(s)`);
    }
  }

  const jurisdictions = (activity && Array.isArray(activity.jurisdictions)) ? activity.jurisdictions : (transfer.jurisdictions || []);
  let vnPdpdStatus = 'NOT_APPLICABLE';
  if (jurisdictions.includes('VN_PDPD') && country !== 'VN') {
    if (transfer.vnPdpdFiledAt) {
      vnPdpdStatus = 'FILED_MPS';
    } else {
      const startIso = transfer.transferStartAt || transfer.createdAt || nowIso;
      const deadlineIso = addDaysIso(startIso, 60);
      const remainingDays = daysBetweenUtc(nowIso, deadlineIso);
      if (remainingDays < 0) {
        vnPdpdStatus = 'OVERDUE_MPS_FILING';
        blockers.push(`Vietnam PDPD Decree 13 Art. 25 60-day cross-border dossier filing overdue by ${Math.abs(remainingDays)} day(s)`);
      } else {
        vnPdpdStatus = 'PENDING_60D_DOSSIER';
        warnings.push(`Vietnam PDPD Decree 13 Art. 25 dossier must be filed with MPS within ${remainingDays} day(s)`);
      }
    }
  }

  let baseRisk = isAdequate ? 15 : 72;
  if (specialData) baseRisk += 15;
  if (mechanism === 'NONE') baseRisk += 20;
  const riskScore = round2(clamp(baseRisk - (isAdequate ? 0 : safeguardScore * 0.55), 5, 100));
  const riskLevel = scoreToRiskLevel(riskScore);

  return {
    destinationCountry: country,
    isAdequate,
    transferMechanism: mechanism,
    safeguardScore,
    riskScore,
    riskLevel,
    compliant: blockers.length === 0,
    expired,
    expiringSoon,
    vnPdpdStatus,
    blockers,
    warnings
  };
}

function evaluateRetentionStatus(schedule, activeHolds = [], nowIso = new Date().toISOString()) {
  const matchingHolds = (activeHolds || []).filter((h) => h.status === 'ACTIVE' && (
    h.scheduleId === schedule.id
    || (schedule.activityId && h.activityId === schedule.activityId)
  ));
  const hasLegalHold = matchingHolds.length > 0;
  const dueIso = schedule.nextPurgeDueAt || addDaysIso(schedule.lastPurgeAt || schedule.createdAt || nowIso, schedule.purgeCadenceDays || 90);
  const daysUntilDue = daysBetweenUtc(nowIso, dueIso);
  const overdueDays = daysUntilDue < 0 ? Math.abs(daysUntilDue) : 0;

  let status = 'COMPLIANT';
  if (hasLegalHold) {
    status = 'LEGAL_HOLD_PAUSED';
  } else if (overdueDays > 0) {
    status = 'OVERDUE';
  } else if (daysUntilDue <= 14) {
    status = 'DUE_SOON';
  }

  let minimizationScore = 100;
  const retDays = Number(schedule.retentionDays || 0);
  if (retDays <= 0) {
    minimizationScore = 25;
  } else if (retDays > 2555 && !schedule.statutoryRequirement) {
    minimizationScore = 55;
  } else if (retDays > 1095 && !schedule.statutoryRequirement) {
    minimizationScore = 78;
  }
  if (overdueDays > 0 && !hasLegalHold) {
    minimizationScore = Math.max(10, minimizationScore - Math.min(50, overdueDays * 2));
  }

  return {
    status,
    nextPurgeDueAt: dueIso,
    daysUntilDue,
    overdueDays,
    hasLegalHold,
    activeHoldCount: matchingHolds.length,
    activeHoldIds: matchingHolds.map((h) => h.id),
    minimizationScore
  };
}

module.exports = {
  LAWFUL_BASES,
  SPECIAL_CATEGORY_CONDITIONS,
  TRANSFER_MECHANISMS,
  ADEQUATE_COUNTRIES,
  DPIA_CRITERIA_LABELS,
  THREAT_VECTORS,
  daysBetweenUtc,
  addDaysIso,
  evaluateDpiaTriggers,
  scoreDpiaRisk,
  scoreToRiskLevel,
  evaluateTransferRisk,
  evaluateRetentionStatus
};
