'use strict';

const VALID_REGIONAL_ENTITIES = new Set(['WECC', 'NPCC', 'RF', 'SERC', 'MRO', 'TEXAS_RE']);

const VALID_FUNCTIONAL_ROLES = new Set(['RC', 'BA', 'TOP', 'TO', 'GOP', 'GO', 'DP']);

const VALID_FACILITY_TYPES = new Set([
  'CONTROL_CENTER',
  'TRANSMISSION_SUBSTATION',
  'GENERATION_PLANT',
  'BESS_SOLAR_WIND_IPP',
  'DATACENTER_MICROGRID',
  'BLACKSTART_RESOURCE',
]);

const CIP_CONTROL_CATALOG = [
  {
    code: 'CIP-002-5.1a-R1',
    standard: 'CIP-002-5.1a',
    title: 'BES Cyber System Categorization & Bright-Line Impact Rating (Attachment 1)',
    category: 'BES_CATEGORIZATION',
    mandatoryFor: ['HIGH', 'MEDIUM', 'LOW'],
  },
  {
    code: 'CIP-003-8-R1',
    standard: 'CIP-003-8',
    title: 'CIP Senior Manager Designation & Annual Cyber Security Policy Review',
    category: 'GOVERNANCE',
    mandatoryFor: ['HIGH', 'MEDIUM', 'LOW'],
  },
  {
    code: 'CIP-004-7-R5',
    standard: 'CIP-004-7',
    title: 'Personnel Risk Assessment (7-Yr PRA) & 24-Hour Termination Access Revocation',
    category: 'PERSONNEL_ACCESS',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
  {
    code: 'CIP-005-7-R2',
    standard: 'CIP-005-7',
    title: 'Electronic Security Perimeter (ESP) & Interactive Remote Access (IRA) MFA/Jump-Host',
    category: 'ESP_NETWORK',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
  {
    code: 'CIP-006-6-R1',
    standard: 'CIP-006-6',
    title: 'Physical Security Perimeter (PSP) 6-Wall Boundary & Visitor Escort Logging',
    category: 'PHYSICAL_SECURITY',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
  {
    code: 'CIP-007-6-R2',
    standard: 'CIP-007-6',
    title: '35-Day Security Patch Evaluation, Deployment & Mitigation Plan Tracking',
    category: 'SYSTEM_SECURITY',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
  {
    code: 'CIP-008-6-R4',
    standard: 'CIP-008-6',
    title: '1-Hour Reportable Cyber Incident & Next-Day Attempt-to-Compromise E-ISAC/CISA Filing',
    category: 'INCIDENT_RESPONSE',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
  {
    code: 'CIP-009-6-R2',
    standard: 'CIP-009-6',
    title: 'BES Cyber System Recovery Plan & 15-Month Backup Restoration Test',
    category: 'RECOVERY',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
  {
    code: 'CIP-010-4-R1',
    standard: 'CIP-010-4',
    title: '5-Item Baseline Configuration Management, 30-Day Update & TCA/Removable Media Scanning',
    category: 'CONFIGURATION_TCA',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
  {
    code: 'CIP-013-2-R1',
    standard: 'CIP-013-2',
    title: 'Supply Chain Cyber Security Risk Management Plan (6 Mandatory Vendor Controls)',
    category: 'SUPPLY_CHAIN',
    mandatoryFor: ['HIGH', 'MEDIUM'],
  },
];

// FERC 2025/2026 inflation-adjusted statutory maximum civil penalty under FPA §316A:
// $1,584,648.00 per violation per day (exact BigInt integer cents)
const FERC_HIGH_MEDIUM_PENALTY_CENTS_PER_DAY = 158464800n;
const FERC_LOW_PENALTY_CENTS_PER_DAY = 25000000n;
const FORCED_OUTAGE_RISK_CENTS_PER_MW_DAY = 120000n; // $1,200/MW-day grid dispatch exposure

function formatCentsUsd(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = (abs % 100n).toString().padStart(2, '0');
  const dStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dStr}.${cents}`;
}

function validateNcrId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  if (!/^NCR\d{5}$/.test(value)) {
    return {
      valid: false,
      normalized: value,
      reason: 'NERC Compliance Registry ID must match NCR followed by 5 digits (e.g., NCR01482)',
    };
  }
  if (value === 'NCR00000') {
    return {
      valid: false,
      normalized: value,
      reason: 'NCR00000 is a reserved null registry identifier',
    };
  }
  return { valid: true, normalized: value };
}

function validateEspId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  if (!/^ESP-[A-Z0-9]{2,12}-\d{2,4}$/.test(value)) {
    return {
      valid: false,
      normalized: value,
      reason: 'Electronic Security Perimeter ID must match ESP-<SITE>-<NUM> (e.g., ESP-WECC-001)',
    };
  }
  return { valid: true, normalized: value };
}

function validateBesAssetId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  if (!/^BCA-[A-Z0-9]{2,12}-\d{2,4}$/.test(value)) {
    return {
      valid: false,
      normalized: value,
      reason: 'BES Cyber Asset ID must match BCA-<ZONE>-<NUM> (e.g., BCA-SUB500-001)',
    };
  }
  return { valid: true, normalized: value };
}

function validateSha256Hex(raw) {
  const value = String(raw || '').trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(value);
}

/**
 * Deterministic NERC CIP-002-5.1a Attachment 1 Bright-Line Impact Rating Classifier
 */
function classifyBesImpact(input = {}) {
  const functionalRole = String(input.functionalRole || 'TOP').trim().toUpperCase();
  const facilityType = String(input.facilityType || 'TRANSMISSION_SUBSTATION').trim().toUpperCase();
  const isControlCenter = Boolean(input.isControlCenter) || facilityType === 'CONTROL_CENTER';
  const generationMw = Number(input.generationMw || 0);
  const reactiveMvar = Number(input.reactiveMvar || 0);
  const maxVoltageKv = Number(input.maxVoltageKv || 0);
  const lines200to299Kv = Math.max(0, Math.floor(Number(input.lines200to299Kv || 0)));
  const lines300to499Kv = Math.max(0, Math.floor(Number(input.lines300to499Kv || 0)));
  const isBlackstart = Boolean(input.isBlackstart) || facilityType === 'BLACKSTART_RESOURCE';
  const isUflsUvlsOrRas = Boolean(input.isUflsUvlsOrRas);

  // Official CIP-002-5.1a Attachment 1 Criterion 2.5 weighted line score:
  // 200-299 kV = 700 pts/line; 300-499 kV = 1,300 pts/line; threshold >= 3,000
  const weightedLineScore = lines200to299Kv * 700 + lines300to499Kv * 1300;
  const matchedCriteria = [];
  let impactRating = 'LOW';

  // Section 1: HIGH Impact Bright-Line Criteria
  if (isControlCenter && functionalRole === 'RC') {
    matchedCriteria.push('ATT1-1.1: Reliability Coordinator (RC) Control Center');
    impactRating = 'HIGH';
  }
  if (isControlCenter && functionalRole === 'BA' && generationMw >= 3000) {
    matchedCriteria.push('ATT1-1.2: Balancing Authority Control Center >= 3,000 MW aggregate');
    impactRating = 'HIGH';
  }
  if (isControlCenter && functionalRole === 'TOP' && (maxVoltageKv >= 500 || weightedLineScore >= 3000)) {
    matchedCriteria.push('ATT1-1.3: Transmission Operator Control Center controlling >= 500 kV or >= 3,000 weighted BES lines');
    impactRating = 'HIGH';
  }
  if (isControlCenter && functionalRole === 'GOP' && generationMw >= 1500) {
    matchedCriteria.push('ATT1-1.4: Generator Operator Control Center >= 1,500 MW in a single Interconnection');
    impactRating = 'HIGH';
  }

  // Section 2: MEDIUM Impact Bright-Line Criteria (if not already HIGH)
  if (impactRating !== 'HIGH') {
    if (generationMw >= 1500) {
      matchedCriteria.push('ATT1-2.1: Generation / BESS / Solar / Wind facility >= 1,500 MW');
      impactRating = 'MEDIUM';
    }
    if (isBlackstart) {
      matchedCriteria.push('ATT1-2.2: Commissioned Blackstart Resource');
      impactRating = 'MEDIUM';
    }
    if (reactiveMvar >= 1000) {
      matchedCriteria.push('ATT1-2.3: Reactive Resource >= 1,000 MVAR');
      impactRating = 'MEDIUM';
    }
    if (maxVoltageKv >= 500) {
      matchedCriteria.push('ATT1-2.4: Transmission Facility operated at >= 500 kV');
      impactRating = 'MEDIUM';
    }
    if (maxVoltageKv >= 200 && maxVoltageKv < 500 && weightedLineScore >= 3000) {
      matchedCriteria.push(`ATT1-2.5: 200-499 kV Substation aggregate weighted line value ${weightedLineScore} >= 3,000`);
      impactRating = 'MEDIUM';
    }
    if (isUflsUvlsOrRas) {
      matchedCriteria.push('ATT1-2.6/2.10: Remedial Action Scheme (RAS/SPS) or UFLS/UVLS');
      impactRating = 'MEDIUM';
    }
    if (isControlCenter && ['TOP', 'BA', 'GOP', 'TO'].includes(functionalRole)) {
      matchedCriteria.push(`ATT1-2.11/2.12: ${functionalRole} Control Center (below High Impact threshold)`);
      impactRating = 'MEDIUM';
    }
  }

  if (matchedCriteria.length === 0) {
    matchedCriteria.push('ATT1-3.1: Low Impact BES Cyber System (CIP-003-8/9 Low-Impact Plan required)');
  }

  const requiresEspPsp = impactRating === 'HIGH' || impactRating === 'MEDIUM';
  return {
    impactRating,
    functionalRole,
    facilityType,
    weightedLineScore,
    matchedCriteria,
    requiresEspPsp,
    requiresCip007Patch35d: requiresEspPsp,
    requiresCip004Pra24h: requiresEspPsp,
    requiresCip010Baseline: requiresEspPsp,
    requiresCip010Active35dMonitor: impactRating === 'HIGH',
    requiresCip013SupplyChain: requiresEspPsp,
    cip008ReportingTier: requiresEspPsp ? '1H_REPORTABLE_AND_NEXTDAY_ATTEMPT' : 'CIP003_LOW_IMPACT_RESPONSE',
  };
}

/**
 * CIP-007-6 R2 35-Day Security Patch Assessment & Mitigation Plan Evaluator
 */
function evaluatePatchSla(patch, nowMs = Date.now()) {
  const releasedMs = new Date(patch.releasedAt || nowMs).getTime();
  const evaluatedMs = patch.evaluatedAt ? new Date(patch.evaluatedAt).getTime() : null;
  const installedMs = patch.installedAt ? new Date(patch.installedAt).getTime() : null;
  const mitigationDueMs = patch.mitigationDueDate ? new Date(patch.mitigationDueDate).getTime() : null;

  const evalDeadlineMs = releasedMs + 35 * 24 * 3600 * 1000;
  const evalElapsedDays = Math.max(0, Math.round(((evaluatedMs || nowMs) - releasedMs) / (24 * 3600 * 1000) * 10) / 10);
  const assessmentOverdue = !evaluatedMs && nowMs > evalDeadlineMs;

  const applicable = Boolean(patch.applicable !== false);
  let remediationDeadlineMs = evaluatedMs ? evaluatedMs + 35 * 24 * 3600 * 1000 : evalDeadlineMs + 35 * 24 * 3600 * 1000;
  const hasMitigationPlan =
    Boolean(patch.mitigationPlanText && String(patch.mitigationPlanText).trim().length >= 12) &&
    Boolean(patch.mitigationApproved);
  const mitigationExpired = Boolean(hasMitigationPlan && mitigationDueMs && nowMs > mitigationDueMs && !installedMs);

  let remediationOverdue = false;
  if (applicable && !installedMs) {
    if (!hasMitigationPlan && evaluatedMs && nowMs > remediationDeadlineMs) {
      remediationOverdue = true;
    }
    if (mitigationExpired) {
      remediationOverdue = true;
    }
  }

  const slaBreached = assessmentOverdue || remediationOverdue || mitigationExpired;
  let complianceStatus = 'COMPLIANT';
  if (assessmentOverdue) complianceStatus = 'ASSESSMENT_OVERDUE_35D';
  else if (mitigationExpired) complianceStatus = 'MITIGATION_PLAN_EXPIRED';
  else if (remediationOverdue) complianceStatus = 'REMEDIATION_OVERDUE_35D';
  else if (applicable && !installedMs && !hasMitigationPlan && evaluatedMs) complianceStatus = 'PENDING_INSTALL_OR_MITIGATION';
  else if (!evaluatedMs) complianceStatus = 'PENDING_35D_EVALUATION';
  else if (installedMs) complianceStatus = 'PATCH_INSTALLED';
  else if (!applicable) complianceStatus = 'NOT_APPLICABLE_DOCUMENTED';
  else if (hasMitigationPlan) complianceStatus = 'MITIGATION_PLAN_ACTIVE';

  return {
    evalElapsedDays,
    evalDeadlineAt: new Date(evalDeadlineMs).toISOString(),
    remediationDeadlineAt: new Date(remediationDeadlineMs).toISOString(),
    assessmentOverdue,
    remediationOverdue,
    mitigationExpired,
    slaBreached,
    complianceStatus,
  };
}

/**
 * CIP-004-7 R4/R5 24-Hour Access Revocation & 7-Year PRA Evaluator
 */
function evaluateAccessRevocation(revocation, nowMs = Date.now()) {
  const triggerType = String(revocation.triggerType || 'FOR_CAUSE_TERMINATION').toUpperCase();
  const triggeredMs = new Date(revocation.triggeredAt || nowMs).getTime();
  const revokedMs = revocation.revokedAt ? new Date(revocation.revokedAt).getTime() : null;
  const elapsedHours = Math.max(0, Math.round((((revokedMs || nowMs) - triggeredMs) / (3600 * 1000)) * 100) / 100);

  // CIP-004-7 R5.1: 24h for termination; R5.2: 24h for interactive remote access on transfer, 48h for local physical/electronic
  const slaHoursLimit =
    triggerType === 'FOR_CAUSE_TERMINATION' ||
    triggerType === 'INVOLUNTARY_TERMINATION' ||
    Boolean(revocation.hadInteractiveRemoteAccess)
      ? 24
      : 48;

  const deadlineAt = new Date(triggeredMs + slaHoursLimit * 3600 * 1000).toISOString();
  const slaBreached = elapsedHours > slaHoursLimit;
  const blockers = [];

  if (!revokedMs) {
    blockers.push(`Active BES access not yet revoked for ${revocation.personnelName || revocation.id} (limit ${slaHoursLimit}h)`);
  }
  if (slaBreached) {
    blockers.push(`CIP-004-7 R5 ${slaHoursLimit}h revocation SLA breached (${elapsedHours}h elapsed)`);
  }
  if (revocation.hadSharedAccounts && !revocation.sharedAccountPasswordRotated) {
    blockers.push('CIP-004-7 R5.5 shared account password rotation pending (7-calendar-day mandate)');
  }
  if (revocation.hadBcsiAccess && !revocation.bcsiAccessRevoked) {
    blockers.push('CIP-004-7 R5.4 BCSI repository access revocation incomplete');
  }
  if (revocation.praVerified === false) {
    blockers.push('CIP-004-7 R3 7-year Personnel Risk Assessment (PRA) missing or expired');
  }

  return {
    triggerType,
    slaHoursLimit,
    elapsedHours,
    deadlineAt,
    slaBreached,
    compliant: blockers.length === 0,
    blockers,
  };
}

/**
 * CIP-010-4 R1/R2/R4 Configuration Baseline Drift & Transient Cyber Asset (TCA) Gate
 */
function evaluateBaselineChange(record, impactRating = 'HIGH') {
  const defects = [];
  let integrityScore = 100;

  const assetCheck = validateBesAssetId(record.besAssetId);
  if (!assetCheck.valid) {
    defects.push(`Invalid BES Cyber Asset ID: ${assetCheck.reason}`);
    integrityScore -= 20;
  }
  if (!record.osFirmwareVersion || String(record.osFirmwareVersion).trim().length < 2) {
    defects.push('CIP-010-4 R1.1.1 Operating System / Firmware baseline missing');
    integrityScore -= 15;
  }
  if (!Array.isArray(record.logicalPorts) || record.logicalPorts.length === 0) {
    defects.push('CIP-010-4 R1.1.3 Logical network accessible ports baseline missing');
    integrityScore -= 15;
  }
  if (!validateSha256Hex(record.expectedBaselineSha256) || !validateSha256Hex(record.observedBaselineSha256)) {
    defects.push('CIP-010-4 R1 expectedBaselineSha256 and observedBaselineSha256 must be valid 64-hex SHA-256 digests');
    integrityScore -= 25;
  }

  const driftDetected =
    validateSha256Hex(record.expectedBaselineSha256) &&
    validateSha256Hex(record.observedBaselineSha256) &&
    String(record.expectedBaselineSha256).toLowerCase() !== String(record.observedBaselineSha256).toLowerCase();

  if (driftDetected && !record.changeAuthorized) {
    defects.push('CIP-010-4 R1.2 Unauthorized baseline configuration drift detected (observed SHA-256 != golden baseline)');
    integrityScore -= 30;
  }
  if (driftDetected && impactRating === 'HIGH' && !record.testEnvValidated) {
    defects.push('CIP-010-4 R1.5 High Impact BES baseline change requires pre-production test-environment validation');
    integrityScore -= 20;
  }
  if (record.isTransientCyberAsset) {
    if (!record.tcaMalwareScanPassed) {
      defects.push('CIP-010-4 R4 Transient Cyber Asset (TCA) malware scan failed or missing prior to ESP connection');
      integrityScore -= 30;
    }
    const avAgeDays = Number(record.tcaAvSignatureAgeDays ?? 999);
    if (!Number.isFinite(avAgeDays) || avAgeDays > 7) {
      defects.push(`CIP-010-4 R4 TCA malware signature definitions stale (${avAgeDays}d > 7d max)`);
      integrityScore -= 15;
    }
  }
  if (impactRating === 'HIGH' && Number(record.daysSinceLastActiveMonitor ?? 0) > 35) {
    defects.push('CIP-010-4 R2.1 High Impact active baseline monitoring interval exceeded 35 calendar days');
    integrityScore -= 15;
  }

  integrityScore = Math.max(0, integrityScore);
  const passed = defects.length === 0;
  return {
    passed,
    driftDetected,
    integrityScore,
    blocksEnergization: !passed,
    defects,
  };
}

/**
 * CIP-008-6 R4 1-Hour Reportable Cyber Security Incident / Next-Day Attempt-to-Compromise E-ISAC & CISA SLA
 */
function evaluateCip008IncidentSla(incident, nowMs = Date.now()) {
  const classification = String(incident.classification || 'REPORTABLE_CYBER_INCIDENT').toUpperCase();
  const determinedMs = new Date(incident.determinedAt || incident.createdAt || nowMs).getTime();
  const reportedMs = incident.reportedToEisacAt ? new Date(incident.reportedToEisacAt).getTime() : null;
  const elapsedMinutes = Math.max(0, Math.round((((reportedMs || nowMs) - determinedMs) / 60000) * 10) / 10);

  const slaMinutesLimit = classification === 'REPORTABLE_CYBER_INCIDENT' ? 60 : 24 * 60;
  const deadlineAt = new Date(determinedMs + slaMinutesLimit * 60000).toISOString();
  const slaBreached = elapsedMinutes > slaMinutesLimit;

  const missingFilings = [];
  if (!incident.eisacRefNumber) missingFilings.push('E-ISAC notification reference missing');
  if (!incident.cisaRefNumber) missingFilings.push('CISA (NCCIC) notification reference missing');

  return {
    classification,
    slaMinutesLimit,
    elapsedMinutes,
    deadlineAt,
    slaBreached,
    reportedOnTime: Boolean(reportedMs) && !slaBreached && missingFilings.length === 0,
    missingFilings,
  };
}

/**
 * CIP-013-2 R1.2 Supply Chain Cyber Security Risk Management 6-Clause Vendor Evaluator
 */
function evaluateSupplyChainVendor(vendor = {}) {
  const requiredClauses = [
    ['incidentNotificationClause', 'CIP-013-2 R1.2.1 Vendor security incident notification clause'],
    ['coordinatedResponseClause', 'CIP-013-2 R1.2.2 Coordinated incident response clause'],
    ['accessRevocationNoticeClause', 'CIP-013-2 R1.2.3 Notification when vendor remote/onsite access terminates'],
    ['vulnDisclosureClause', 'CIP-013-2 R1.2.4 Disclosure of known OT/BES vulnerabilities'],
    ['softwareIntegrityClause', 'CIP-013-2 R1.2.5 Software/firmware integrity & authenticity verification (SHA-256/signing)'],
    ['vendorRemoteAccessClause', 'CIP-013-2 R1.2.6 Coordination of controls for vendor Interactive Remote Access (IRA)'],
  ];

  const missingClauses = [];
  for (const [key, label] of requiredClauses) {
    if (!vendor[key]) missingClauses.push(label);
  }
  const presentCount = requiredClauses.length - missingClauses.length;
  const score = Math.round((presentCount / requiredClauses.length) * 100);
  const riskTier = missingClauses.length === 0 ? 'LOW' : missingClauses.length <= 2 ? 'MEDIUM' : 'HIGH';

  return {
    passed: missingClauses.length === 0,
    score,
    presentCount,
    totalRequired: requiredClauses.length,
    missingClauses,
    riskTier,
  };
}

/**
 * Exact BigInt FERC Statutory Civil Penalty & Grid Outage Exposure Calculator
 */
function computeFercPenaltyExposure(facilities = [], openViolations = 0, openIncidents = []) {
  let totalDailyPenaltyCents = 0n;
  let totalGridMw = 0;

  for (const f of facilities) {
    totalGridMw += Math.max(0, Number(f.generationMw || 0));
    const impact = f.classification ? f.classification.impactRating : 'MEDIUM';
    if (impact === 'HIGH' || impact === 'MEDIUM') {
      totalDailyPenaltyCents += FERC_HIGH_MEDIUM_PENALTY_CENTS_PER_DAY;
    } else {
      totalDailyPenaltyCents += FERC_LOW_PENALTY_CENTS_PER_DAY;
    }
  }

  const activeViolationMultiplier = BigInt(Math.max(0, openViolations));
  const statutoryPenaltyExposureCents =
    activeViolationMultiplier > 0n
      ? activeViolationMultiplier * FERC_HIGH_MEDIUM_PENALTY_CENTS_PER_DAY
      : 0n;

  const activeIncidentCount = BigInt(openIncidents.length);
  const forcedOutageExposureCents =
    activeIncidentCount * BigInt(Math.max(100, totalGridMw)) * FORCED_OUTAGE_RISK_CENTS_PER_MW_DAY;

  const combinedExposureCents = statutoryPenaltyExposureCents + forcedOutageExposureCents;

  return {
    totalGridMw,
    fercMaxDailyRateUsd: formatCentsUsd(FERC_HIGH_MEDIUM_PENALTY_CENTS_PER_DAY),
    openViolationCount: openViolations,
    openIncidentCount: openIncidents.length,
    statutoryPenaltyExposureCents: statutoryPenaltyExposureCents.toString(),
    statutoryPenaltyExposureUsd: formatCentsUsd(statutoryPenaltyExposureCents),
    forcedOutageExposureCents: forcedOutageExposureCents.toString(),
    forcedOutageExposureUsd: formatCentsUsd(forcedOutageExposureCents),
    combinedExposureCents: combinedExposureCents.toString(),
    combinedExposureUsd: formatCentsUsd(combinedExposureCents),
    baselineDailyCeilingUsd: formatCentsUsd(totalDailyPenaltyCents),
  };
}

module.exports = {
  VALID_REGIONAL_ENTITIES,
  VALID_FUNCTIONAL_ROLES,
  VALID_FACILITY_TYPES,
  CIP_CONTROL_CATALOG,
  FERC_HIGH_MEDIUM_PENALTY_CENTS_PER_DAY,
  formatCentsUsd,
  validateNcrId,
  validateEspId,
  validateBesAssetId,
  validateSha256Hex,
  classifyBesImpact,
  evaluatePatchSla,
  evaluateAccessRevocation,
  evaluateBaselineChange,
  evaluateCip008IncidentSla,
  evaluateSupplyChainVendor,
  computeFercPenaltyExposure,
};
