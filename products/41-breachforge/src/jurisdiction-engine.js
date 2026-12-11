'use strict';

/**
 * BreachForge Multi-Jurisdiction Statutory Breach Clock & ENISA Harm-Threshold Engine
 * Supports: GDPR_EU, VN_PDPD, SEC_8K, NIS2_EU, HIPAA_US, UK_GDPR, CCPA_CA, PDPA_SG
 */

const US_FEDERAL_HOLIDAYS_UTC = new Set([
  // Fixed & observed US Federal Holidays across 2025-2028 (YYYY-MM-DD)
  '2025-01-01', '2025-01-20', '2025-02-17', '2025-05-26', '2025-06-19',
  '2025-07-04', '2025-09-01', '2025-10-13', '2025-11-11', '2025-11-27', '2025-12-25',
  '2026-01-01', '2026-01-19', '2026-02-16', '2026-05-25', '2026-06-19',
  '2026-07-03', '2026-09-07', '2026-10-12', '2026-11-11', '2026-11-26', '2026-12-25',
  '2027-01-01', '2027-01-18', '2027-02-15', '2027-05-31', '2027-06-18',
  '2027-07-05', '2027-09-06', '2027-10-11', '2027-11-11', '2027-11-25', '2027-12-24',
  '2028-01-01', '2028-01-17', '2028-02-21', '2028-05-29', '2028-06-19',
  '2028-07-04', '2028-09-04', '2028-10-09', '2028-11-10', '2028-11-23', '2028-12-25'
]);

const JURISDICTIONS = {
  GDPR_EU: {
    code: 'GDPR_EU',
    name: 'EU GDPR (Art. 33 & Art. 34)',
    authority: 'Lead EU Supervisory Authority (CNIL / Irish DPC / BfDI)',
    statute: 'Regulation (EU) 2016/679 Art. 33(1), 33(5), Art. 34',
    clockMode: 'HOURS',
    triggerLabel: 'Awareness of Personal Data Breach',
    primaryDeadlineHours: 72,
    earlyWarningHours: null,
    finalReportDays: null,
    subjectNoticeThreshold: 'HIGH',
    encryptionSafeHarbor: true,
    internalRegisterMandatory: true,
    formTemplate: 'GDPR_ART33_DOSSIER'
  },
  VN_PDPD: {
    code: 'VN_PDPD',
    name: 'Vietnam PDPD Decree 13/2023/ND-CP (Art. 23)',
    authority: 'Ministry of Public Security — Dept. of Cybersecurity & High-Tech Crime Prevention (A05)',
    statute: 'Decree 13/2023/ND-CP Article 23 & Form 03-VPCP',
    clockMode: 'HOURS',
    triggerLabel: 'Detection of Personal Data Protection Violation',
    primaryDeadlineHours: 72,
    earlyWarningHours: null,
    finalReportDays: null,
    subjectNoticeThreshold: 'MODERATE',
    encryptionSafeHarbor: false,
    internalRegisterMandatory: true,
    formTemplate: 'VN_PDPD_FORM_03_VPCP'
  },
  SEC_8K: {
    code: 'SEC_8K',
    name: 'US SEC Form 8-K Item 1.05 (Material Cybersecurity Incident)',
    authority: 'U.S. Securities and Exchange Commission (EDGAR)',
    statute: '17 CFR Parts 229 & 249 — Form 8-K Item 1.05',
    clockMode: 'BUSINESS_DAYS',
    triggerLabel: 'Materiality Determination',
    primaryDeadlineBusinessDays: 4,
    earlyWarningHours: null,
    finalReportDays: null,
    subjectNoticeThreshold: 'NONE',
    encryptionSafeHarbor: false,
    internalRegisterMandatory: true,
    supportsDojDelay: true,
    formTemplate: 'SEC_FORM_8K_ITEM_105'
  },
  NIS2_EU: {
    code: 'NIS2_EU',
    name: 'EU NIS2 Directive (Art. 23 Multi-Stage Reporting)',
    authority: 'National CSIRT / Competent Authority',
    statute: 'Directive (EU) 2022/2555 Article 23(4)',
    clockMode: 'MULTI_STAGE_HOURS',
    triggerLabel: 'Awareness of Significant Incident',
    earlyWarningHours: 24,
    primaryDeadlineHours: 72,
    finalReportDays: 30,
    subjectNoticeThreshold: 'HIGH',
    encryptionSafeHarbor: false,
    internalRegisterMandatory: true,
    formTemplate: 'NIS2_ART23_STAGED'
  },
  HIPAA_US: {
    code: 'HIPAA_US',
    name: 'US HIPAA Breach Notification Rule (45 CFR § 164.404-408)',
    authority: 'U.S. HHS Office for Civil Rights (OCR)',
    statute: '45 CFR §§ 164.404, 164.406, 164.408',
    clockMode: 'CALENDAR_DAYS',
    triggerLabel: 'Discovery of Unsecured PHI Breach',
    primaryDeadlineDays: 60,
    mediaNoticeMinSubjects: 500,
    earlyWarningHours: null,
    finalReportDays: null,
    subjectNoticeThreshold: 'MODERATE',
    encryptionSafeHarbor: true,
    internalRegisterMandatory: true,
    formTemplate: 'HIPAA_OCR_BREACH'
  },
  UK_GDPR: {
    code: 'UK_GDPR',
    name: 'UK GDPR & Data Protection Act 2018 (ICO)',
    authority: 'UK Information Commissioner’s Office (ICO)',
    statute: 'UK GDPR Art. 33 & Art. 34',
    clockMode: 'HOURS',
    triggerLabel: 'Awareness of Personal Data Breach',
    primaryDeadlineHours: 72,
    earlyWarningHours: null,
    finalReportDays: null,
    subjectNoticeThreshold: 'HIGH',
    encryptionSafeHarbor: true,
    internalRegisterMandatory: true,
    formTemplate: 'UK_ICO_ART33'
  },
  CCPA_CA: {
    code: 'CCPA_CA',
    name: 'California Civil Code § 1798.82 / CPPA',
    authority: 'California Attorney General & CPPA',
    statute: 'Cal. Civ. Code § 1798.82(a), (f)',
    clockMode: 'CALENDAR_DAYS',
    triggerLabel: 'Discovery of Unencrypted Personal Information Breach',
    primaryDeadlineDays: 45,
    regulatorMinSubjects: 500,
    earlyWarningHours: null,
    finalReportDays: null,
    subjectNoticeThreshold: 'MODERATE',
    encryptionSafeHarbor: true,
    internalRegisterMandatory: true,
    formTemplate: 'CA_AG_SAMPLE_NOTICE'
  },
  PDPA_SG: {
    code: 'PDPA_SG',
    name: 'Singapore PDPA (Data Breach Notification Obligation)',
    authority: 'Personal Data Protection Commission (PDPC)',
    statute: 'PDPA 2012 Part 6A (Section 26D)',
    clockMode: 'CALENDAR_DAYS',
    triggerLabel: 'Assessment of Notifiable Data Breach',
    primaryDeadlineDays: 3,
    significantScaleMinSubjects: 500,
    earlyWarningHours: null,
    finalReportDays: null,
    subjectNoticeThreshold: 'HIGH',
    encryptionSafeHarbor: true,
    internalRegisterMandatory: true,
    formTemplate: 'SG_PDPC_DBN'
  }
};

const DATA_CATEGORY_WEIGHTS = {
  public: 2,
  internal_ops: 8,
  standard_pii: 18,
  contact_list: 12,
  credentials: 28,
  oauth_tokens: 30,
  financial: 32,
  government_id: 34,
  health_phi: 38,
  biometric: 38,
  children_data: 40,
  special_category_art9: 36,
  source_code: 20,
  payment_card: 35
};

function formatUtcDateKey(date) {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, '0');
  const d = String(date.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function isUsBusinessDayUtc(date) {
  const day = date.getUTCDay();
  if (day === 0 || day === 6) return false;
  return !US_FEDERAL_HOLIDAYS_UTC.has(formatUtcDateKey(date));
}

/**
 * Adds exact business days in UTC while preserving time-of-day (SEC 8-K Item 1.05).
 */
function addBusinessDaysUtc(startIso, businessDays) {
  const start = new Date(startIso);
  if (Number.isNaN(start.getTime())) {
    throw new Error(`Invalid timestamp for business-day calculation: ${startIso}`);
  }
  const cursor = new Date(start.getTime());
  let remaining = Math.max(0, Math.floor(Number(businessDays) || 0));
  while (remaining > 0) {
    cursor.setUTCDate(cursor.getUTCDate() + 1);
    if (isUsBusinessDayUtc(cursor)) {
      remaining -= 1;
    }
  }
  return cursor.toISOString();
}

function addHoursIso(startIso, hours) {
  const startMs = Date.parse(startIso);
  if (Number.isNaN(startMs)) {
    throw new Error(`Invalid timestamp: ${startIso}`);
  }
  return new Date(startMs + Number(hours) * 3600 * 1000).toISOString();
}

function addDaysIso(startIso, days) {
  const startMs = Date.parse(startIso);
  if (Number.isNaN(startMs)) {
    throw new Error(`Invalid timestamp: ${startIso}`);
  }
  return new Date(startMs + Number(days) * 86400 * 1000).toISOString();
}

function listJurisdictions() {
  return Object.values(JURISDICTIONS);
}

function getJurisdictionRule(code) {
  const normalized = String(code || '').toUpperCase().trim();
  return JURISDICTIONS[normalized] || null;
}

/**
 * Computes statutory deadlines for a single jurisdiction given incident trigger timestamps.
 */
function computeStatutoryClock(jurisdictionCode, timestamps = {}, options = {}) {
  const rule = getJurisdictionRule(jurisdictionCode);
  if (!rule) {
    throw new Error(`UNSUPPORTED_JURISDICTION: ${jurisdictionCode}`);
  }
  const triggerAt =
    jurisdictionCode === 'SEC_8K'
      ? (timestamps.materialityDeterminedAt || timestamps.awareAt || timestamps.detectedAt)
      : (timestamps.awareAt || timestamps.detectedAt);

  if (!triggerAt || Number.isNaN(Date.parse(triggerAt))) {
    throw new Error(`Invalid trigger timestamp for jurisdiction ${jurisdictionCode}`);
  }

  let earlyWarningDueAt = null;
  let primaryDueAt = null;
  let finalReportDueAt = null;
  let statutoryWindowLabel = '';

  if (rule.clockMode === 'HOURS') {
    primaryDueAt = addHoursIso(triggerAt, rule.primaryDeadlineHours);
    statutoryWindowLabel = `${rule.primaryDeadlineHours}h from awareness`;
  } else if (rule.clockMode === 'BUSINESS_DAYS') {
    const baseDays = rule.primaryDeadlineBusinessDays || 4;
    const extensionDays = options.dojDelayDays ? Math.min(60, Math.max(0, Number(options.dojDelayDays))) : 0;
    primaryDueAt = extensionDays > 0
      ? addDaysIso(addBusinessDaysUtc(triggerAt, baseDays), extensionDays)
      : addBusinessDaysUtc(triggerAt, baseDays);
    statutoryWindowLabel = extensionDays > 0
      ? `${baseDays} business days + ${extensionDays}d DOJ National Security Delay`
      : `${baseDays} business days from materiality`;
  } else if (rule.clockMode === 'MULTI_STAGE_HOURS') {
    earlyWarningDueAt = addHoursIso(triggerAt, rule.earlyWarningHours || 24);
    primaryDueAt = addHoursIso(triggerAt, rule.primaryDeadlineHours || 72);
    finalReportDueAt = addDaysIso(primaryDueAt, rule.finalReportDays || 30);
    statutoryWindowLabel = `${rule.earlyWarningHours}h early / ${rule.primaryDeadlineHours}h notice / ${rule.finalReportDays}d final`;
  } else if (rule.clockMode === 'CALENDAR_DAYS') {
    primaryDueAt = addDaysIso(triggerAt, rule.primaryDeadlineDays || 30);
    statutoryWindowLabel = `${rule.primaryDeadlineDays} calendar days`;
  }

  return {
    jurisdiction: rule.code,
    name: rule.name,
    authority: rule.authority,
    statute: rule.statute,
    triggerLabel: rule.triggerLabel,
    triggerAt,
    earlyWarningDueAt,
    primaryDueAt,
    finalReportDueAt,
    statutoryWindowLabel,
    dojDelayDays: Number(options.dojDelayDays || 0),
    formTemplate: rule.formTemplate
  };
}

/**
 * Evaluates live countdown & SLA status for a statutory clock record.
 */
function evaluateClockStatus(clock, filings = [], incidentStatus = 'ASSESSING', nowMs = Date.now()) {
  const relFilings = (filings || []).filter((f) => f.jurisdiction === clock.jurisdiction);
  const earlyFiling = relFilings.find((f) => f.stage === 'EARLY_WARNING');
  const primaryFiling = relFilings.find((f) => f.stage === 'INITIAL_72H' || f.stage === 'INITIAL' || f.stage === 'FINAL_REPORT');
  const finalFiling = relFilings.find((f) => f.stage === 'FINAL_REPORT');

  if (incidentStatus === 'CLOSED_NON_REPORTABLE' || clock.exempted) {
    return {
      ...clock,
      status: 'NOT_REPORTABLE',
      remainingHours: null,
      remainingMinutes: null,
      overdue: false,
      urgent: false,
      earlyWarningStatus: clock.earlyWarningDueAt ? 'EXEMPT' : null,
      primaryFiledAt: null,
      finalFiledAt: null
    };
  }

  let earlyWarningStatus = null;
  if (clock.earlyWarningDueAt) {
    const ewDueMs = Date.parse(clock.earlyWarningDueAt);
    if (earlyFiling) {
      earlyWarningStatus = Date.parse(earlyFiling.filedAt) <= ewDueMs ? 'FILED_ON_TIME' : 'FILED_LATE';
    } else if (nowMs > ewDueMs) {
      earlyWarningStatus = 'OVERDUE';
    } else if (ewDueMs - nowMs <= 6 * 3600 * 1000) {
      earlyWarningStatus = 'URGENT';
    } else {
      earlyWarningStatus = 'PENDING';
    }
  }

  const primaryDueMs = Date.parse(clock.primaryDueAt);
  let status = 'ON_TRACK';
  let remainingMs = primaryDueMs - nowMs;
  let overdue = false;
  let urgent = false;

  if (primaryFiling) {
    const filedMs = Date.parse(primaryFiling.filedAt);
    status = filedMs <= primaryDueMs ? 'FILED_ON_TIME' : 'FILED_LATE';
    remainingMs = primaryDueMs - filedMs;
    overdue = status === 'FILED_LATE';
  } else {
    if (remainingMs < 0) {
      status = 'OVERDUE';
      overdue = true;
      urgent = true;
    } else if (remainingMs <= 12 * 3600 * 1000) {
      status = 'URGENT';
      urgent = true;
    } else if (remainingMs <= 24 * 3600 * 1000) {
      status = 'WARNING';
    } else {
      status = 'ON_TRACK';
    }
    if (earlyWarningStatus === 'OVERDUE' && !overdue) {
      status = 'OVERDUE';
      overdue = true;
      urgent = true;
    } else if (earlyWarningStatus === 'URGENT' && status === 'ON_TRACK') {
      status = 'URGENT';
      urgent = true;
    }
  }

  return {
    ...clock,
    status,
    remainingHours: Number((remainingMs / 3600000).toFixed(2)),
    remainingMinutes: Math.round(remainingMs / 60000),
    overdue,
    urgent,
    earlyWarningStatus,
    primaryFiledAt: primaryFiling ? primaryFiling.filedAt : null,
    primaryFilingId: primaryFiling ? primaryFiling.id : null,
    finalFiledAt: finalFiling ? finalFiling.filedAt : null,
    filingsCount: relFilings.length
  };
}

/**
 * Deterministic ENISA-aligned Harm & Statutory Reportability Risk Scorer.
 */
function scoreBreachRisk(input = {}) {
  const categories = Array.isArray(input.dataCategories) ? input.dataCategories : ['standard_pii'];
  const affectedSubjects = Math.max(0, Number(input.affectedSubjects || 0));
  const jurisdictions = Array.isArray(input.jurisdictions) && input.jurisdictions.length > 0
    ? input.jurisdictions
    : ['GDPR_EU'];

  // 1. Data sensitivity base score (max 42)
  let maxCatWeight = 0;
  let secondaryBonus = 0;
  const recognizedCategories = [];
  for (const rawCat of categories) {
    const key = String(rawCat || '').toLowerCase().trim();
    const w = DATA_CATEGORY_WEIGHTS[key] ?? 16;
    recognizedCategories.push({ category: key, weight: w });
    if (w > maxCatWeight) {
      if (maxCatWeight > 0) secondaryBonus += Math.round(maxCatWeight * 0.15);
      maxCatWeight = w;
    } else {
      secondaryBonus += Math.round(w * 0.15);
    }
  }
  const dataSensitivityScore = Math.min(42, maxCatWeight + Math.min(10, secondaryBonus));

  // 2. Volume / Scale score (max 22)
  let volumeScore = 2;
  if (affectedSubjects >= 100000) volumeScore = 22;
  else if (affectedSubjects >= 10000) volumeScore = 18;
  else if (affectedSubjects >= 1000) volumeScore = 14;
  else if (affectedSubjects >= 500) volumeScore = 11;
  else if (affectedSubjects >= 50) volumeScore = 7;
  else if (affectedSubjects >= 1) volumeScore = 4;

  // 3. Threat & CIA impact score (max 26)
  let ciaScore = 0;
  if (input.confidentialityLoss !== false) ciaScore += 10;
  if (input.integrityLoss) ciaScore += 6;
  if (input.availabilityLoss) ciaScore += 5;
  const vector = String(input.attackVector || 'unknown').toLowerCase();
  if (['ransomware', 'malicious_exfiltration', 'credential_stuffing', 'insider_threat', 'supply_chain'].includes(vector)) {
    ciaScore += 8;
  } else if (['misconfiguration', 'phishing', 'lost_device'].includes(vector)) {
    ciaScore += 4;
  }
  if (input.exfiltrationConfirmed) ciaScore += 6;
  if (input.financiallyMaterial) ciaScore += 6;
  const threatImpactScore = Math.min(26, ciaScore);

  // 4. Context / Containment modifier (max 10)
  let contextScore = 0;
  if (!input.contained) contextScore += 6;
  if (input.vulnerableSubjects) contextScore += 4;
  contextScore = Math.min(10, contextScore);

  const rawScore = Math.min(100, dataSensitivityScore + volumeScore + threatImpactScore + contextScore);

  // 5. Encryption & Pseudonymization Safe Harbor Mitigation
  const encryptionSafeHarborApplied = Boolean(
    input.dataEncryptedAtRest && input.encryptionKeysUncompromised
  );
  const safeHarborReduction = encryptionSafeHarborApplied ? 45 : (input.dataPseudonymized ? 15 : 0);
  const residualScore = Math.max(0, Math.min(100, rawScore - safeHarborReduction));

  let riskTier = 'LOW';
  if (residualScore >= 75) riskTier = 'CRITICAL';
  else if (residualScore >= 52) riskTier = 'HIGH';
  else if (residualScore >= 28) riskTier = 'MODERATE';

  const requiresRegulatorNotice = residualScore >= 28 || Boolean(input.financiallyMaterial);
  const requiresSubjectNotice =
    !encryptionSafeHarborApplied &&
    (residualScore >= 52 || (affectedSubjects >= 500 && residualScore >= 35));

  let reportabilityRecommendation = 'NON_REPORTABLE_LOG_ONLY';
  if (requiresRegulatorNotice && requiresSubjectNotice) {
    reportabilityRecommendation = 'REPORTABLE_REGULATOR_AND_SUBJECTS';
  } else if (requiresRegulatorNotice) {
    reportabilityRecommendation = 'REPORTABLE_REGULATOR_ONLY';
  }

  const perJurisdiction = jurisdictions.map((code) => {
    const rule = getJurisdictionRule(code);
    if (!rule) {
      return { jurisdiction: code, regulatorReportable: requiresRegulatorNotice, subjectNoticeRequired: requiresSubjectNotice, rationale: 'Custom jurisdiction' };
    }
    let regReq = requiresRegulatorNotice;
    let subReq = requiresSubjectNotice;
    const reasons = [];

    if (rule.encryptionSafeHarbor && encryptionSafeHarborApplied) {
      regReq = false;
      subReq = false;
      reasons.push('Encryption Safe Harbor applies (keys uncompromised)');
    }
    if (code === 'SEC_8K') {
      regReq = Boolean(input.financiallyMaterial) || residualScore >= 75;
      subReq = false;
      reasons.push(regReq ? 'Material cybersecurity incident requires Form 8-K Item 1.05 within 4 business days' : 'Below SEC materiality threshold');
    } else if (code === 'VN_PDPD') {
      // VN Decree 13 Art. 23 requires reporting personal data violations unless zero personal data impacted
      regReq = affectedSubjects > 0 && residualScore >= 18;
      reasons.push(regReq ? 'VN Decree 13 Art. 23 mandates Form 03-VPCP filing to MPS A05 within 72h' : 'No personal data violation confirmed');
    } else if (code === 'HIPAA_US') {
      const hasPhi = categories.some((c) => String(c).toLowerCase() === 'health_phi');
      regReq = hasPhi && !encryptionSafeHarborApplied && residualScore >= 25;
      subReq = regReq;
      if (regReq && affectedSubjects >= 500) {
        reasons.push('>=500 individuals: Immediate HHS OCR + prominent media notice required');
      }
    } else if (code === 'CCPA_CA') {
      regReq = !encryptionSafeHarborApplied && affectedSubjects > 500;
      subReq = !encryptionSafeHarborApplied && affectedSubjects > 0 && residualScore >= 25;
      if (regReq) reasons.push('>500 CA residents: CA Attorney General sample notice mandatory');
    } else if (code === 'NIS2_EU') {
      regReq = residualScore >= 40 || Boolean(input.availabilityLoss && !input.contained);
      reasons.push(regReq ? 'Significant incident: 24h Early Warning -> 72h Notification -> 30d Final Report' : 'Below NIS2 significance threshold');
    } else {
      if (regReq) reasons.push(`Residual score ${residualScore}/100 (${riskTier}) meets statutory threshold`);
      if (subReq) reasons.push('High risk to rights and freedoms triggers data subject notification');
    }

    return {
      jurisdiction: rule.code,
      name: rule.name,
      regulatorReportable: regReq,
      subjectNoticeRequired: subReq,
      rationale: reasons.join('; ') || 'Record in Art. 33(5) internal breach register'
    };
  });

  const anyRegulatorReportable = perJurisdiction.some((j) => j.regulatorReportable);
  const anySubjectNotice = perJurisdiction.some((j) => j.subjectNoticeRequired);
  if (anyRegulatorReportable && anySubjectNotice) {
    reportabilityRecommendation = 'REPORTABLE_REGULATOR_AND_SUBJECTS';
  } else if (anyRegulatorReportable) {
    reportabilityRecommendation = 'REPORTABLE_REGULATOR_ONLY';
  } else {
    reportabilityRecommendation = 'NON_REPORTABLE_LOG_ONLY';
  }

  return {
    rawScore,
    safeHarborReduction,
    residualScore,
    riskTier,
    encryptionSafeHarborApplied,
    reportabilityRecommendation,
    requiresRegulatorNotice: anyRegulatorReportable,
    requiresSubjectNotice: anySubjectNotice,
    breakdown: {
      dataSensitivityScore,
      volumeScore,
      threatImpactScore,
      contextScore,
      recognizedCategories
    },
    perJurisdiction,
    assessedAt: new Date().toISOString()
  };
}

module.exports = {
  JURISDICTIONS,
  DATA_CATEGORY_WEIGHTS,
  US_FEDERAL_HOLIDAYS_UTC,
  listJurisdictions,
  getJurisdictionRule,
  isUsBusinessDayUtc,
  addBusinessDaysUtc,
  addHoursIso,
  addDaysIso,
  computeStatutoryClock,
  evaluateClockStatus,
  scoreBreachRisk
};
