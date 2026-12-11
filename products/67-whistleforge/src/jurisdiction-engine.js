'use strict';

const JURISDICTIONS = {
  EU_2019_1937: {
    code: 'EU_2019_1937',
    name: 'EU Whistleblowing Directive (EU) 2019/1937',
    ackDays: 7,
    feedbackDays: 90,
    maxExtensionDays: 90,
    retentionYears: 3,
    employeeThreshold: 50,
    requiresBoardAuditForSox: false,
    anonymousRequired: true,
    statutoryRef: 'Art. 9(1)(b) 7-day ack; Art. 9(1)(d) 3-month feedback; Art. 16 confidentiality',
  },
  DE_HINSCHG: {
    code: 'DE_HINSCHG',
    name: 'Germany Hinweisgeberschutzgesetz (HinSchG)',
    ackDays: 7,
    feedbackDays: 90,
    maxExtensionDays: 90,
    retentionYears: 3,
    employeeThreshold: 50,
    requiresBoardAuditForSox: false,
    anonymousRequired: true,
    statutoryRef: '§17 Abs. 1 HinSchG 7d ack / 3m feedback; §11 Abs. 5 3-year post-closure retention',
  },
  FR_SAPIN2: {
    code: 'FR_SAPIN2',
    name: 'France Loi Sapin II / Loi Waserman (2022-401)',
    ackDays: 7,
    feedbackDays: 90,
    maxExtensionDays: 90,
    retentionYears: 2,
    employeeThreshold: 50,
    requiresBoardAuditForSox: false,
    anonymousRequired: true,
    statutoryRef: 'Décret 2022-1284: 7 working days ack, 3 months feedback, strict anonymity',
  },
  ES_LEY_2_2023: {
    code: 'ES_LEY_2_2023',
    name: 'Spain Ley 2/2023 (Sistema Interno de Información)',
    ackDays: 7,
    feedbackDays: 90,
    maxExtensionDays: 90,
    retentionYears: 3,
    employeeThreshold: 50,
    requiresBoardAuditForSox: false,
    anonymousRequired: true,
    statutoryRef: 'Art. 9 Ley 2/2023: 7d ack, 3m feedback (+3m complex extension), max 10y archive',
  },
  US_SOX_301: {
    code: 'US_SOX_301',
    name: 'US Sarbanes-Oxley Act §301 & §806 (Audit Committee)',
    ackDays: 7,
    feedbackDays: 60,
    maxExtensionDays: 60,
    retentionYears: 7,
    employeeThreshold: 1,
    requiresBoardAuditForSox: true,
    anonymousRequired: true,
    statutoryRef: 'SOX §301(m)(4) Audit Committee confidential channel; §806 anti-retaliation; 7y retention',
  },
  UK_PIDA: {
    code: 'UK_PIDA',
    name: 'UK Public Interest Disclosure Act (PIDA 1998)',
    ackDays: 7,
    feedbackDays: 60,
    maxExtensionDays: 60,
    retentionYears: 6,
    employeeThreshold: 1,
    requiresBoardAuditForSox: false,
    anonymousRequired: true,
    statutoryRef: 'ERA 1996 s.43A–43L qualifying disclosures & FCA/ISO 37002 best-practice SLAs',
  },
};

const CATEGORIES = {
  financial_fraud_sox: {
    code: 'financial_fraud_sox',
    label: 'Accounting, Internal Controls & Financial Fraud (SOX §301)',
    defaultSeverity: 'critical',
    boardAuditCommitteeRequired: true,
    dualControlClosureRequired: true,
  },
  bribery_corruption: {
    code: 'bribery_corruption',
    label: 'Bribery, Kickbacks & Anti-Corruption (FCPA / UKBA)',
    defaultSeverity: 'critical',
    boardAuditCommitteeRequired: true,
    dualControlClosureRequired: true,
  },
  sanctions_aml: {
    code: 'sanctions_aml',
    label: 'Sanctions Evasion, Export Control & AML',
    defaultSeverity: 'critical',
    boardAuditCommitteeRequired: true,
    dualControlClosureRequired: true,
  },
  data_privacy_gdpr: {
    code: 'data_privacy_gdpr',
    label: 'Data Protection, GDPR & Unauthorized PII Disclosure',
    defaultSeverity: 'high',
    boardAuditCommitteeRequired: false,
    dualControlClosureRequired: true,
  },
  cybersecurity_breach: {
    code: 'cybersecurity_breach',
    label: 'Information Security, NIS2 & Concealed Breach',
    defaultSeverity: 'high',
    boardAuditCommitteeRequired: false,
    dualControlClosureRequired: true,
  },
  harassment_discrimination: {
    code: 'harassment_discrimination',
    label: 'Workplace Harassment, Discrimination & Safety',
    defaultSeverity: 'high',
    boardAuditCommitteeRequired: false,
    dualControlClosureRequired: false,
  },
  product_safety: {
    code: 'product_safety',
    label: 'Product Safety, Quality & Regulatory Non-Compliance',
    defaultSeverity: 'high',
    boardAuditCommitteeRequired: false,
    dualControlClosureRequired: true,
  },
  retaliation_complaint: {
    code: 'retaliation_complaint',
    label: 'Suspected Retaliation Against a Reporting Person',
    defaultSeverity: 'critical',
    boardAuditCommitteeRequired: true,
    dualControlClosureRequired: true,
  },
  environmental: {
    code: 'environmental',
    label: 'Environmental Protection & ESG Misreporting',
    defaultSeverity: 'medium',
    boardAuditCommitteeRequired: false,
    dualControlClosureRequired: false,
  },
  other_compliance: {
    code: 'other_compliance',
    label: 'Other Ethics / Code of Conduct Violation',
    defaultSeverity: 'medium',
    boardAuditCommitteeRequired: false,
    dualControlClosureRequired: false,
  },
};

function getJurisdictionRule(code) {
  const key = String(code || 'EU_2019_1937').toUpperCase();
  return JURISDICTIONS[key] || JURISDICTIONS.EU_2019_1937;
}

function getCategoryRule(code) {
  const key = String(code || 'other_compliance').toLowerCase();
  return CATEGORIES[key] || CATEGORIES.other_compliance;
}

function computeSlaDates(submittedAtIso, jurisdictionCode) {
  const rule = getJurisdictionRule(jurisdictionCode);
  const startMs = new Date(submittedAtIso).getTime();
  const ackDueMs = startMs + rule.ackDays * 86400 * 1000;
  const feedbackDueMs = startMs + rule.feedbackDays * 86400 * 1000;
  return {
    ackDueAt: new Date(ackDueMs).toISOString(),
    feedbackDueAt: new Date(feedbackDueMs).toISOString(),
    retentionYears: rule.retentionYears,
    maxExtensionDays: rule.maxExtensionDays,
  };
}

function evaluateCaseSla(caseObj, nowMs = Date.now()) {
  const ackDueMs = new Date(caseObj.ackDueAt).getTime();
  const feedbackDueMs = new Date(caseObj.feedbackDueAt).getTime();
  const isClosed = caseObj.status === 'closed';

  let ackStatus = 'MET';
  let ackHoursRemaining = 0;
  if (caseObj.acknowledgedAt) {
    const ackedMs = new Date(caseObj.acknowledgedAt).getTime();
    ackStatus = ackedMs <= ackDueMs ? 'MET' : 'MET_LATE';
    ackHoursRemaining = Math.round((ackDueMs - ackedMs) / 3600000);
  } else {
    ackHoursRemaining = Math.round((ackDueMs - nowMs) / 3600000);
    if (ackHoursRemaining < 0) ackStatus = 'BREACHED';
    else if (ackHoursRemaining <= 48) ackStatus = 'WARNING';
    else ackStatus = 'ON_TRACK';
  }

  let feedbackStatus = 'MET';
  let feedbackDaysRemaining = 0;
  if (isClosed && caseObj.closedAt) {
    const closedMs = new Date(caseObj.closedAt).getTime();
    feedbackStatus = closedMs <= feedbackDueMs ? 'MET' : 'MET_LATE';
    feedbackDaysRemaining = Math.round((feedbackDueMs - closedMs) / 86400000);
  } else {
    feedbackDaysRemaining = Math.round((feedbackDueMs - nowMs) / 86400000);
    if (feedbackDaysRemaining < 0) feedbackStatus = 'BREACHED';
    else if (feedbackDaysRemaining <= 14) feedbackStatus = 'WARNING';
    else feedbackStatus = 'ON_TRACK';
  }

  return {
    ackStatus,
    ackHoursRemaining,
    ackOverdue: !caseObj.acknowledgedAt && nowMs > ackDueMs,
    feedbackStatus,
    feedbackDaysRemaining,
    feedbackOverdue: !isClosed && nowMs > feedbackDueMs,
  };
}

function listJurisdictions() {
  return Object.values(JURISDICTIONS);
}

function listCategories() {
  return Object.values(CATEGORIES);
}

module.exports = {
  JURISDICTIONS,
  CATEGORIES,
  getJurisdictionRule,
  getCategoryRule,
  computeSlaDates,
  evaluateCaseSla,
  listJurisdictions,
  listCategories,
};
