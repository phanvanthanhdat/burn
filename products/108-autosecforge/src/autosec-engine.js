'use strict';

// ISO/SAE 21434 & UNECE R155 (CSMS) / UNECE R156 (SUMS / RXSWIN) Deterministic Engine

const VIN_TRANSLITERATION = {
  A: 1, B: 2, C: 3, D: 4, E: 5, F: 6, G: 7, H: 8,
  J: 1, K: 2, L: 3, M: 4, N: 5, P: 7, R: 9,
  S: 2, T: 3, U: 4, V: 5, W: 6, X: 7, Y: 8, Z: 9,
  0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9,
};
const VIN_WEIGHTS = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];

function validateVin(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  if (!/^[A-HJ-NPR-Z0-9]{17}$/.test(normalized)) {
    return {
      valid: false,
      normalized,
      reason: 'ISO 3779 VIN must be 17 alphanumeric characters excluding I, O, and Q',
    };
  }
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    const val = VIN_TRANSLITERATION[normalized[i]];
    if (val === undefined) {
      return { valid: false, normalized, reason: `Illegal VIN character "${normalized[i]}"` };
    }
    sum += val * VIN_WEIGHTS[i];
  }
  const rem = sum % 11;
  const expected = rem === 10 ? 'X' : String(rem);
  const actual = normalized[8];
  if (actual !== expected) {
    return {
      valid: false,
      normalized,
      expectedCheckDigit: expected,
      actualCheckDigit: actual,
      reason: `ISO 3779 VIN check-digit mismatch at position 9 (expected ${expected}, got ${actual})`,
    };
  }
  return {
    valid: true,
    normalized,
    wmi: normalized.slice(0, 3),
    vds: normalized.slice(3, 9),
    vis: normalized.slice(9, 17),
    checkDigit: actual,
  };
}

function validateRxswin(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  // UNECE R156 §2.12 / §7.2: e.g., R155-00-2026-V04.12 or R156-00-SDVX9-2026-V03.04
  const match = normalized.match(/^(R(?:155|156|157|79|13H|152|151|159))-(\d{2})-([A-Z0-9]{2,12})-(\d{4})-V(\d{2})\.(\d{2})$/);
  if (!match) {
    return {
      valid: false,
      normalized,
      reason: 'RXSWIN must match UNECE R156 format R<reg>-<series>-<platform>-<year>-V<major>.<minor> (e.g. R156-00-SDVX9-2026-V03.04)',
    };
  }
  return {
    valid: true,
    normalized,
    regulation: match[1],
    series: match[2],
    platformCode: match[3],
    year: Number(match[4]),
    major: Number(match[5]),
    minor: Number(match[6]),
  };
}

function validateUneceEMark(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  // UNECE Type Approval Mark: e.g. E1*155R00/00*0412*01 or E4*156R00/00*0881*00
  const match = normalized.match(/^E([1-9]|[1-5][0-9]|6[0-3])\*(155R|156R|157R|79R|13HR)(\d{2})\/(\d{2})\*(\d{4,6})\*(\d{2})$/);
  if (!match) {
    return {
      valid: false,
      normalized,
      reason: 'UNECE Type-Approval E-Mark must match E<1-63>*<reg>R<series>/<supp>*<approval>*<ext> (e.g. E1*155R00/00*0412*01)',
    };
  }
  return {
    valid: true,
    normalized,
    contractingPartyCode: `E${match[1]}`,
    regulation: match[2],
    series: match[3],
    supplement: match[4],
    approvalNumber: match[5],
    extension: match[6],
  };
}

const DRIVER_PII_PATTERNS = [
  { type: 'US_SSN', regex: /\b\d{3}-\d{2}-\d{4}\b/ },
  { type: 'DRIVER_EMAIL', regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i },
  { type: 'PHONE_NUMBER', regex: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/ },
  { type: 'CREDIT_CARD', regex: /\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b/ },
];

function scanForDriverPii(payload) {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload || {});
  const findings = [];
  for (const pat of DRIVER_PII_PATTERNS) {
    if (pat.regex.test(serialized)) {
      findings.push(pat.type);
    }
  }
  return { hasPii: findings.length > 0, findings };
}

// ISO/SAE 21434 Annex G Attack-Potential Feasibility Factors
const ATTACK_POTENTIAL_WEIGHTS = {
  elapsedTime: {
    LE_1_DAY: 0,
    LE_1_WEEK: 1,
    LE_1_MONTH: 4,
    LE_6_MONTHS: 17,
    GT_6_MONTHS: 19,
  },
  expertise: {
    LAYMAN: 0,
    PROFICIENT: 3,
    EXPERT: 6,
    MULTIPLE_EXPERTS: 8,
  },
  knowledge: {
    PUBLIC: 0,
    RESTRICTED: 3,
    CONFIDENTIAL: 7,
    STRICTLY_CONFIDENTIAL: 11,
  },
  windowOfOpportunity: {
    UNLIMITED: 0,
    EASY: 1,
    MODERATE: 4,
    DIFFICULT: 10,
  },
  equipment: {
    STANDARD: 0,
    SPECIALIZED: 4,
    BESPOKE: 7,
    MULTIPLE_BESPOKE: 9,
  },
};

const IMPACT_RANKS = {
  NEGLIGIBLE: 0,
  MODERATE: 1,
  MAJOR: 2,
  SEVERE: 3,
};

const IMPACT_LABELS = ['NEGLIGIBLE', 'MODERATE', 'MAJOR', 'SEVERE'];

// ISO/SAE 21434 Table H.8 Risk Matrix (Impact x Feasibility -> 1..5)
const RISK_MATRIX = {
  SEVERE: { VERY_LOW: 2, LOW: 3, MEDIUM: 4, HIGH: 5 },
  MAJOR: { VERY_LOW: 1, LOW: 2, MEDIUM: 3, HIGH: 4 },
  MODERATE: { VERY_LOW: 1, LOW: 2, MEDIUM: 2, HIGH: 3 },
  NEGLIGIBLE: { VERY_LOW: 1, LOW: 1, MEDIUM: 1, HIGH: 1 },
};

const ATTACK_VECTOR_CAL_OFFSET = {
  PHYSICAL: 0,
  LOCAL_BUS: 0,
  SHORT_RANGE_RF: 1,
  REMOTE_BACKEND_OTA: 1,
};

function scoreAttackFeasibility(factors = {}) {
  const etKey = String(factors.elapsedTime || 'LE_1_WEEK').toUpperCase();
  const exKey = String(factors.expertise || 'PROFICIENT').toUpperCase();
  const knKey = String(factors.knowledge || 'RESTRICTED').toUpperCase();
  const woKey = String(factors.windowOfOpportunity || 'EASY').toUpperCase();
  const eqKey = String(factors.equipment || 'STANDARD').toUpperCase();

  const elapsedTime = ATTACK_POTENTIAL_WEIGHTS.elapsedTime[etKey];
  const expertise = ATTACK_POTENTIAL_WEIGHTS.expertise[exKey];
  const knowledge = ATTACK_POTENTIAL_WEIGHTS.knowledge[knKey];
  const windowOfOpportunity = ATTACK_POTENTIAL_WEIGHTS.windowOfOpportunity[woKey];
  const equipment = ATTACK_POTENTIAL_WEIGHTS.equipment[eqKey];

  if (
    elapsedTime === undefined ||
    expertise === undefined ||
    knowledge === undefined ||
    windowOfOpportunity === undefined ||
    equipment === undefined
  ) {
    const err = new Error('Invalid ISO/SAE 21434 Annex G attack-potential factor value');
    err.status = 400;
    err.code = 'INVALID_TARA_FACTORS';
    throw err;
  }

  const totalScore = elapsedTime + expertise + knowledge + windowOfOpportunity + equipment;
  let feasibility = 'VERY_LOW';
  if (totalScore <= 13) feasibility = 'HIGH';
  else if (totalScore <= 19) feasibility = 'MEDIUM';
  else if (totalScore <= 24) feasibility = 'LOW';

  return {
    factors: {
      elapsedTime: etKey,
      expertise: exKey,
      knowledge: knKey,
      windowOfOpportunity: woKey,
      equipment: eqKey,
    },
    breakdown: { elapsedTime, expertise, knowledge, windowOfOpportunity, equipment },
    totalScore,
    feasibility,
  };
}

function evaluateTaraScenario(input = {}) {
  const sfop = input.impact || {};
  const safetyKey = String(sfop.safety || 'NEGLIGIBLE').toUpperCase();
  const financialKey = String(sfop.financial || 'NEGLIGIBLE').toUpperCase();
  const operationalKey = String(sfop.operational || 'NEGLIGIBLE').toUpperCase();
  const privacyKey = String(sfop.privacy || 'NEGLIGIBLE').toUpperCase();

  const ranks = [
    IMPACT_RANKS[safetyKey],
    IMPACT_RANKS[financialKey],
    IMPACT_RANKS[operationalKey],
    IMPACT_RANKS[privacyKey],
  ];
  if (ranks.some((r) => r === undefined)) {
    const err = new Error('Invalid ISO/SAE 21434 SFOP impact rating (expected NEGLIGIBLE|MODERATE|MAJOR|SEVERE)');
    err.status = 400;
    err.code = 'INVALID_SFOP_IMPACT';
    throw err;
  }
  const maxImpactRank = Math.max(...ranks);
  const overallImpact = IMPACT_LABELS[maxImpactRank];

  const preFeasibility = scoreAttackFeasibility(input.attackPotential || {});
  const preRiskValue = RISK_MATRIX[overallImpact][preFeasibility.feasibility];

  const attackVector = String(input.attackVector || 'REMOTE_BACKEND_OTA').toUpperCase();
  const vectorOffset = ATTACK_VECTOR_CAL_OFFSET[attackVector] !== undefined
    ? ATTACK_VECTOR_CAL_OFFSET[attackVector]
    : 1;

  // ISO/SAE 21434 Annex E Cybersecurity Assurance Level (CAL 1-4)
  let cal = 1;
  if (overallImpact === 'SEVERE' && vectorOffset >= 1) cal = 4;
  else if (overallImpact === 'SEVERE' || (overallImpact === 'MAJOR' && vectorOffset >= 1)) cal = 3;
  else if (overallImpact === 'MAJOR' || (overallImpact === 'MODERATE' && vectorOffset >= 1)) cal = 2;
  else cal = 1;

  let residual = null;
  if (input.postMitigationPotential) {
    const postFeasibility = scoreAttackFeasibility(input.postMitigationPotential);
    const postRiskValue = RISK_MATRIX[overallImpact][postFeasibility.feasibility];
    residual = {
      ...postFeasibility,
      riskValue: postRiskValue,
      riskLevel: riskValueToLabel(postRiskValue),
    };
  }

  const effectiveRiskValue = residual ? residual.riskValue : preRiskValue;
  const treatment = String(input.riskTreatment || (effectiveRiskValue >= 4 ? 'REDUCE' : 'RETAIN')).toUpperCase();
  const treatmentValid = !(treatment === 'RETAIN' && (effectiveRiskValue >= 4 || (safetyKey === 'SEVERE' && effectiveRiskValue >= 3)));

  return {
    impact: {
      safety: safetyKey,
      financial: financialKey,
      operational: operationalKey,
      privacy: privacyKey,
      overall: overallImpact,
    },
    attackVector,
    preMitigation: {
      ...preFeasibility,
      riskValue: preRiskValue,
      riskLevel: riskValueToLabel(preRiskValue),
    },
    residual,
    effectiveRiskValue,
    effectiveRiskLevel: riskValueToLabel(effectiveRiskValue),
    cal: `CAL${cal}`,
    calNumber: cal,
    riskTreatment: treatment,
    treatmentValid,
    blocksTypeApproval: effectiveRiskValue >= 4 || !treatmentValid,
  };
}

function riskValueToLabel(val) {
  if (val >= 5) return 'CRITICAL';
  if (val === 4) return 'HIGH';
  if (val === 3) return 'MEDIUM';
  if (val === 2) return 'LOW';
  return 'VERY_LOW';
}

// UNECE R155 Annex 5 Part A Threat Categories & Part B Mitigations
const UNECE_R155_ANNEX5_CATALOG = {
  '4.3.1': {
    code: '4.3.1',
    name: 'Threats regarding back-end servers related to vehicles in the field',
    mandatoryMitigations: ['M1', 'M2', 'M3', 'M4', 'M5'],
  },
  '4.3.2': {
    code: '4.3.2',
    name: 'Threats to vehicles regarding their communication channels',
    mandatoryMitigations: ['M10', 'M11', 'M12'],
  },
  '4.3.3': {
    code: '4.3.3',
    name: 'Threats to vehicles regarding their update procedures',
    mandatoryMitigations: ['M10', 'M11', 'M13'],
  },
  '4.3.4': {
    code: '4.3.4',
    name: 'Threats to vehicles regarding unintended human actions',
    mandatoryMitigations: ['M1', 'M14', 'M15'],
  },
  '4.3.5': {
    code: '4.3.5',
    name: 'Threats to vehicles regarding their external connectivity and connections',
    mandatoryMitigations: ['M10', 'M16', 'M18'],
  },
  '4.3.6': {
    code: '4.3.6',
    name: 'Threats to vehicle data/code',
    mandatoryMitigations: ['M10', 'M19', 'M20', 'M21'],
  },
  '4.3.7': {
    code: '4.3.7',
    name: 'Potential vulnerabilities that could be exploited if not sufficiently protected',
    mandatoryMitigations: ['M22', 'M23', 'M24'],
  },
};

function evaluateAnnex5Coverage(taraThreats = []) {
  const categories = Object.keys(UNECE_R155_ANNEX5_CATALOG);
  const coveredCategories = new Set();
  const appliedMitigations = new Set();
  let openHighRisks = 0;

  for (const t of taraThreats) {
    if (t.r155Category && UNECE_R155_ANNEX5_CATALOG[t.r155Category]) {
      coveredCategories.add(t.r155Category);
    }
    for (const m of t.r155Mitigations || []) {
      appliedMitigations.add(String(m).toUpperCase());
    }
    if (t.evaluation && t.evaluation.blocksTypeApproval) {
      openHighRisks += 1;
    }
  }

  const missingCategories = categories.filter((c) => !coveredCategories.has(c));
  return {
    totalCategories: categories.length,
    coveredCategoriesCount: coveredCategories.size,
    missingCategories,
    appliedMitigations: Array.from(appliedMitigations).sort(),
    openHighRisks,
    annex5Complete: missingCategories.length === 0 && openHighRisks === 0,
  };
}

// UNECE R156 §7.2 RXSWIN & OTA Software Update Integrity Gate
function evaluateOtaIntegrity(pkg = {}) {
  const issues = [];
  const rxCheck = validateRxswin(pkg.rxswin);
  if (!rxCheck.valid) {
    issues.push({ code: 'INVALID_RXSWIN', severity: 'CRITICAL', message: rxCheck.reason });
  }

  const prevSec = Number(pkg.previousSecurityVersion || 0);
  const nextSec = Number(pkg.securityVersion || 0);
  if (!Number.isInteger(nextSec) || nextSec <= prevSec) {
    issues.push({
      code: 'ANTI_ROLLBACK_VIOLATION',
      severity: 'CRITICAL',
      message: `Monotonic anti-rollback securityVersion (${nextSec}) must be strictly greater than previousSecurityVersion (${prevSec})`,
    });
  }

  const hasValidSha256 = /^[0-9a-f]{64}$/i.test(String(pkg.imageSha256 || ''));
  if (!hasValidSha256) {
    issues.push({
      code: 'MISSING_IMAGE_DIGEST',
      severity: 'CRITICAL',
      message: 'OTA binary imageSha256 must be a valid 64-hex SHA-256 digest',
    });
  }

  if (!pkg.cryptographicSignaturePresent) {
    issues.push({
      code: 'UNSIGNED_OTA_IMAGE',
      severity: 'CRITICAL',
      message: 'UNECE R156 §7.2.2.1.3 requires asymmetric cryptographic authenticity/integrity signature on OTA package',
    });
  }

  const minSoc = Number(pkg.minBatterySocPercent ?? 0);
  if (!Number.isFinite(minSoc) || minSoc < 30) {
    issues.push({
      code: 'INSUFFICIENT_POWER_PRECONDITION',
      severity: 'HIGH',
      message: `UNECE R156 §7.2.2.2 requires sufficient vehicle power precondition (minBatterySocPercent ${minSoc}% < 30%)`,
    });
  }

  const affectsTa = Boolean(pkg.affectsTypeApproval);
  const safetyRelevant = Boolean(pkg.safetyRelevant);
  if ((affectsTa || safetyRelevant) && !pkg.requiresStandstillSafeState) {
    issues.push({
      code: 'MISSING_STANDSTILL_SAFE_STATE',
      severity: 'CRITICAL',
      message: 'UNECE R156 §7.2.2.2.1 mandates SAFE_STATE_STANDSTILL precondition for safety/type-approval OTA updates',
    });
  }

  if (!pkg.rollbackTested) {
    issues.push({
      code: 'ROLLBACK_UNVERIFIED',
      severity: 'CRITICAL',
      message: 'UNECE R156 §7.2.2.1.2 mandates verified fail-safe automatic rollback on interrupted OTA flash',
    });
  }

  if (!pkg.userNotificationEnabled) {
    issues.push({
      code: 'MISSING_USER_NOTIFICATION',
      severity: 'HIGH',
      message: 'UNECE R156 §7.2.2.2.2 requires driver/owner notification prior to OTA execution',
    });
  }

  if (affectsTa && pkg.previousRxswin && String(pkg.previousRxswin).toUpperCase() === String(pkg.rxswin || '').toUpperCase()) {
    issues.push({
      code: 'RXSWIN_NOT_INCREMENTED',
      severity: 'CRITICAL',
      message: 'Type-approval-affecting software update must increment RXSWIN identifier',
    });
  }

  return {
    passed: issues.length === 0,
    criticalCount: issues.filter((i) => i.severity === 'CRITICAL').length,
    issues,
    rxswin: rxCheck,
  };
}

// Exact BigInt Financial Fleet Recall / Type-Approval Withdrawal Exposure
function computeFleetRecallExposure(input = {}) {
  const fleetSize = BigInt(Math.max(0, Math.floor(Number(input.fleetSize || 0))));
  const perVehicleCents = BigInt(Math.max(0, Math.floor(Number(input.perVehicleRemediationCents || 45000))));
  const regulatoryPenaltyCents = BigInt(Math.max(0, Math.floor(Number(input.regulatoryPenaltyCents || 0))));
  const dealerDowntimeCents = BigInt(Math.max(0, Math.floor(Number(input.dealerDowntimeCents || 0))));

  const remediationTotalCents = fleetSize * perVehicleCents;
  const totalExposureCents = remediationTotalCents + regulatoryPenaltyCents + dealerDowntimeCents;

  return {
    fleetSize: Number(fleetSize),
    remediationTotalCents: remediationTotalCents.toString(),
    regulatoryPenaltyCents: regulatoryPenaltyCents.toString(),
    dealerDowntimeCents: dealerDowntimeCents.toString(),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureEur: formatCentsToDecimal(totalExposureCents),
  };
}

function formatCentsToDecimal(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const whole = abs / 100n;
  const frac = (abs % 100n).toString().padStart(2, '0');
  return `${neg ? '-' : ''}${whole.toString()}.${frac}`;
}

const BASELINE_CONTROLS_TEMPLATE = [
  { code: 'CSMS-01', standard: 'UNECE R155 §7.2', title: 'CSMS Organizational Governance, Roles & Independence', statutoryCritical: true },
  { code: 'CSMS-02', standard: 'ISO/SAE 21434 Cl. 7', title: 'Distributed Cybersecurity Interface Agreements (Tier-1/2 CIA)', statutoryCritical: false },
  { code: 'CSMS-03', standard: 'ISO/SAE 21434 Cl. 9', title: 'Item Definition, Cybersecurity Goals & Concept Specification', statutoryCritical: false },
  { code: 'CSMS-04', standard: 'ISO/SAE 21434 Cl. 10', title: 'ECU Hardware Security Module (HSM), Secure Boot & SecOC Design', statutoryCritical: false },
  { code: 'CSMS-05', standard: 'ISO/SAE 21434 Cl. 11', title: 'Independent Penetration Testing & CAN/Ethernet Fuzzing V&V', statutoryCritical: true },
  { code: 'CSMS-06', standard: 'ISO/SAE 21434 Cl. 12', title: 'Manufacturing Plant HSM Key Provisioning & Debug Port Lock', statutoryCritical: false },
  { code: 'CSMS-07', standard: 'ISO/SAE 21434 Cl. 13', title: '24/7 VSOC Telemetry & PSIRT Vulnerability Monitoring', statutoryCritical: true },
  { code: 'CSMS-08', standard: 'ISO/SAE 21434 Cl. 14', title: 'End-of-Support & Vehicle Decommissioning Key Erasure', statutoryCritical: false },
  { code: 'CSMS-09', standard: 'ISO/SAE 21434 Cl. 15', title: 'Threat Analysis & Risk Assessment (TARA) & CAL 1-4 Coverage', statutoryCritical: true },
  { code: 'CSMS-10', standard: 'UNECE R155 Annex 5', title: 'Annex 5 Part A/B Threat-Mitigation Traceability Matrix', statutoryCritical: true },
  { code: 'CSMS-11', standard: 'UNECE R156 §7.1-7.2', title: 'SUMS Process & RXSWIN Configuration Integrity', statutoryCritical: true },
  { code: 'CSMS-12', standard: 'UNECE R156 §7.2.2', title: 'OTA Safe-State Standstill, Anti-Rollback & Fail-Safe Recovery', statutoryCritical: true },
];

function createProgramBaselineControls(programId, region, defaultStatus = 'NOT_STARTED') {
  return BASELINE_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${programId}_${tpl.code.toLowerCase()}`,
    programId,
    region,
    code: tpl.code,
    standard: tpl.standard,
    title: tpl.title,
    statutoryCritical: tpl.statutoryCritical,
    status: defaultStatus,
    evidenceRef: null,
    updatedBy: 'system',
    updatedAt: new Date().toISOString(),
  }));
}

module.exports = {
  ATTACK_POTENTIAL_WEIGHTS,
  IMPACT_RANKS,
  RISK_MATRIX,
  UNECE_R155_ANNEX5_CATALOG,
  BASELINE_CONTROLS_TEMPLATE,
  validateVin,
  validateRxswin,
  validateUneceEMark,
  scanForDriverPii,
  scoreAttackFeasibility,
  evaluateTaraScenario,
  evaluateAnnex5Coverage,
  evaluateOtaIntegrity,
  computeFleetRecallExposure,
  formatCentsToDecimal,
  createProgramBaselineControls,
};
