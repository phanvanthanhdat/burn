'use strict';

const ROBOT_DOMAINS = [
  'AUTOMOTIVE_WELDING_CELL',
  'COLLABORATIVE_COBOT_ASSEMBLY',
  'WAREHOUSE_AMR_AGV_FLEET',
  'SEMICONDUCTOR_CLEANROOM_ROBOT',
  'PHARMA_ASEPTIC_PALLETIZING',
  'HUMANOID_AI_ACTUATED_WORKCELL',
];

const ROBOT_REGIONS = [
  'EU_MACHINERY_2023_1230',
  'US_OSHA_ANSI_R15_06',
  'UK_UKCA_SMSR_2008',
  'JP_JIS_B8433_ISO10218',
  'GLOBAL_ISO10218_2025_MULTI',
];

const SAFETY_TIERS = ['PL_E_SIL_3', 'PL_D_SIL_2', 'PL_C_SIL_1', 'ANNEX_I_PART_A_AI_ML'];

const ALLOWED_SAFETY_FIELDBUS = new Set(['PROFISAFE', 'CIP_SAFETY', 'FSOE', 'OPENSAFETY']);

const PL_RANK = {
  PL_A: 1,
  PL_B: 2,
  PL_C: 3,
  PL_D: 4,
  PL_E: 5,
};

// ISO/TS 15066:2016 Table A.2 Biomechanical Contact Limits (Quasi-Static & Transient Force [N] & Pressure [N/cm^2])
// Note: ISO/TS 15066 Table A.2 prohibits transient contact on Skull/Forehead, Face, and Neck (transientProhibited: true)
const ISO15066_BODY_LIMITS = {
  SKULL_FOREHEAD: { label: 'Skull & Forehead', quasiStaticForceN: 130, transientForceN: 130, quasiStaticPressureNcm2: 130, transientPressureNcm2: 130, transientProhibited: true },
  FACE: { label: 'Face', quasiStaticForceN: 65, transientForceN: 65, quasiStaticPressureNcm2: 110, transientPressureNcm2: 110, transientProhibited: true },
  NECK: { label: 'Neck', quasiStaticForceN: 150, transientForceN: 150, quasiStaticPressureNcm2: 140, transientPressureNcm2: 140, transientProhibited: true },
  BACK_SHOULDERS: { label: 'Back & Shoulders', quasiStaticForceN: 210, transientForceN: 420, quasiStaticPressureNcm2: 210, transientPressureNcm2: 420 },
  CHEST: { label: 'Chest', quasiStaticForceN: 140, transientForceN: 280, quasiStaticPressureNcm2: 120, transientPressureNcm2: 240 },
  ABDOMEN: { label: 'Abdomen', quasiStaticForceN: 110, transientForceN: 220, quasiStaticPressureNcm2: 140, transientPressureNcm2: 280 },
  PELVIS: { label: 'Pelvis', quasiStaticForceN: 180, transientForceN: 360, quasiStaticPressureNcm2: 210, transientPressureNcm2: 420 },
  UPPER_ARMS: { label: 'Upper Arms & Elbow', quasiStaticForceN: 150, transientForceN: 300, quasiStaticPressureNcm2: 190, transientPressureNcm2: 380 },
  FOREARMS: { label: 'Lower Arms & Wrist', quasiStaticForceN: 160, transientForceN: 320, quasiStaticPressureNcm2: 180, transientPressureNcm2: 360 },
  HANDS_FINGERS: { label: 'Hands & Fingers', quasiStaticForceN: 140, transientForceN: 280, quasiStaticPressureNcm2: 190, transientPressureNcm2: 380 },
  THIGHS: { label: 'Thighs & Knees', quasiStaticForceN: 220, transientForceN: 440, quasiStaticPressureNcm2: 250, transientPressureNcm2: 500 },
  LOWER_LEGS: { label: 'Lower Legs', quasiStaticForceN: 130, transientForceN: 260, quasiStaticPressureNcm2: 210, transientPressureNcm2: 420 },
};

const MANDATORY_CONTROLS = [
  {
    code: 'EMR-COR-1',
    pillar: 'ANNEX_III_1_1_9_CORRUPTION',
    title: 'EU 2023/1230 Annex III §1.1.9 Protection Against Safety-Function Corruption & 5-Year Intervention Logging',
    clause: 'EU 2023/1230 Annex III §1.1.9',
    nonWaivable: true,
  },
  {
    code: 'EMR-COR-2',
    pillar: 'ANNEX_III_1_1_9_CORRUPTION',
    title: 'Safety-PLC Physical Key-Switch RUN Lock & USB/SD Maintenance Port Blocker',
    clause: 'EU 2023/1230 Annex III §1.2.1 / IEC 62443-4-2',
    nonWaivable: false,
  },
  {
    code: 'ISO-STO-1',
    pillar: 'SAFETY_PLC_STO_SLS',
    title: 'ISO 10218-1:2025 / ISO 13849-1 Safety-Rated Stop (STO/SS1/SLS) Dual-Channel Air-Gap from IT/MES',
    clause: 'ISO 10218-1:2025 §5.4 / ISO 13849-1 PL d/e',
    nonWaivable: true,
  },
  {
    code: 'ISO-STO-2',
    pillar: 'SAFETY_PLC_STO_SLS',
    title: 'PROFIsafe / CIP Safety / FSoE Cryptographic CRC & Safety-VLAN Firewall Enforcement',
    clause: 'IEC 61784-3 / IEC 62443-3-3 SR 5.1',
    nonWaivable: false,
  },
  {
    code: 'COB-PFL-1',
    pillar: 'COBOT_AMR_FORCE_SPEED',
    title: 'ISO/TS 15066 Power & Force Limiting (<=140N Quasi-Static) & Speed/Separation Monitoring (SSM)',
    clause: 'ISO/TS 15066 §5.5 / ISO 10218-2:2025',
    nonWaivable: false,
  },
  {
    code: 'COB-PFL-2',
    pillar: 'COBOT_AMR_FORCE_SPEED',
    title: 'ISO 3691-4 / ANSI R15.08 Warehouse AMR 2D/3D Safety LiDAR Zone Integrity & Fleet-Manager Anti-Spoof',
    clause: 'ISO 3691-4 §4.8 / ANSI/RIA R15.08',
    nonWaivable: false,
  },
  {
    code: 'AI-ML-1',
    pillar: 'ANNEX_I_AI_SAFETY',
    title: 'EU 2023/1230 Annex I Part A Self-Evolving AI/ML Safety-Boundary & Notified-Body Module B Assessment',
    clause: 'EU 2023/1230 Art. 25 / Annex I Part A',
    nonWaivable: false,
  },
  {
    code: 'AI-ML-2',
    pillar: 'ANNEX_I_AI_SAFETY',
    title: 'Deterministic Safety-Envelope Hard-Stop Override Independent of AI/Vision Inference Stack',
    clause: 'EU 2023/1230 Annex III §1.2.1(d)',
    nonWaivable: false,
  },
  {
    code: 'FW-CRC-1',
    pillar: 'SIGNED_SAFETY_FIRMWARE',
    title: 'Cryptographically Signed Safety-PLC / Robot-Controller Firmware & Locked F-Signature Checksum',
    clause: 'EU 2023/1230 Annex III §1.1.9 / EU CRA',
    nonWaivable: true,
  },
  {
    code: 'FW-CRC-2',
    pillar: 'SIGNED_SAFETY_FIRMWARE',
    title: 'Offline Dual-Engine Malware Scan of Teach-Pendant & Engineering-Workstation Project Files',
    clause: 'IEC 62443-2-4 / ISO 10218-2:2025 Cyber',
    nonWaivable: false,
  },
  {
    code: 'DOC-TF-1',
    pillar: 'CE_DOC_INCIDENT_OPS',
    title: 'EU 2023/1230 Annex IV Technical File (10-Year Retention) & Digital EU Declaration of Conformity (CE-DoC)',
    clause: 'EU 2023/1230 Art. 10(3) & Annex IV/V',
    nonWaivable: false,
  },
  {
    code: 'DOC-TF-2',
    pillar: 'CE_DOC_INCIDENT_OPS',
    title: '24h EU CRA / Market Surveillance Authority (MSA) & OSHA Severe Safety-Cyber Incident Playbook',
    clause: 'EU 2023/1230 Art. 10(9) / EU CRA Art. 14',
    nonWaivable: false,
  },
];

const NON_WAIVABLE_CODES = new Set(MANDATORY_CONTROLS.filter((c) => c.nonWaivable).map((c) => c.code));

const KNOWN_NOTIFIED_BODIES = {
  'NB-0035': 'TUV Rheinland Industrie Service GmbH (Germany)',
  'NB-0123': 'TUV SUD Product Service GmbH (Germany)',
  'NB-0044': 'TUV NORD CERT GmbH (Germany)',
  'NB-0340': 'DGUV Test Pruf- und Zertifizierungsstelle (Germany)',
  'NB-0082': 'APAVE Exploitation France SAS (France)',
  'NB-0402': 'RISE Research Institutes of Sweden AB (Sweden)',
};

function parseStrictFiniteNumber(val) {
  if (val === null || val === undefined || val === '' || typeof val === 'boolean') return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

function validateRobotCellId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const match = value.match(/^(CELL|AMR)-([A-Z]{2})-([A-Z0-9]{3})-(\d{4})$/);
  if (!match) {
    return {
      valid: false,
      value,
      reason:
        'Robot Cell / AMR Fleet ID must match CELL-CC-OEM-NNNN or AMR-CC-OEM-NNNN (e.g. CELL-DE-KUK-1042 or AMR-DE-MIR-3020)',
    };
  }
  return {
    valid: true,
    value,
    assetClass: match[1] === 'AMR' ? 'WAREHOUSE_AMR_FLEET' : 'INDUSTRIAL_ROBOT_CELL',
    countryCode: match[2],
    oemCode: match[3],
    serialNumber: match[4],
  };
}

function validateNotifiedBodyId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const nb = value.match(/^NB-(\d{4})$/);
  if (nb) {
    return {
      valid: true,
      value,
      scheme: 'EU_NANDO_NOTIFIED_BODY',
      bodyNumber: nb[1],
      organization: KNOWN_NOTIFIED_BODIES[value] || `EU NANDO Notified Body #${nb[1]}`,
    };
  }
  const nrtl = value.match(/^NRTL-([A-Z]{2,6})-(\d{3,4})$/);
  if (nrtl) {
    return {
      valid: true,
      value,
      scheme: 'US_OSHA_NRTL_RECOGNIZED_LAB',
      labCode: nrtl[1],
      accreditationNumber: nrtl[2],
      organization: `OSHA NRTL Accredited Lab (${nrtl[1]}-${nrtl[2]})`,
    };
  }
  return {
    valid: false,
    value,
    reason: 'Notified Body / NRTL ID must match NB-NNNN (e.g. NB-0123) or NRTL-LAB-NNN (e.g. NRTL-UL-104)',
  };
}

function validateSafetyPlcId(raw) {
  const value = String(raw || '').trim().toUpperCase();
  const match = value.match(/^SPLC-([A-Z0-9]{3,10})-(PLA|PLB|PLC|PLD|PLE|SIL1|SIL2|SIL3)-(\d{4})$/);
  if (!match) {
    return {
      valid: false,
      value,
      reason:
        'Safety-PLC ID must match SPLC-VENDOR-(PLa..PLe|SIL1..SIL3)-NNNN (e.g. SPLC-SIEMENS-PLE-1518 or SPLC-PILZ-PLD-4000)',
    };
  }
  return {
    valid: true,
    value,
    vendor: match[1],
    ratingCode: match[2],
    controllerSerial: match[3],
  };
}

function evaluateSafetyAssetCompliance(asset, cell) {
  const reasons = [];
  const safetyTier = String((asset && asset.safetyTier) || (cell && cell.safetyTier) || 'PL_D_SIL_2').toUpperCase();
  const highIntegrity = safetyTier === 'PL_E_SIL_3' || safetyTier === 'ANNEX_I_PART_A_AI_ML';
  const requiredPl = highIntegrity ? 'PL_E' : safetyTier === 'PL_C_SIL_1' ? 'PL_C' : 'PL_D';
  const requiredSil = highIntegrity ? 3 : safetyTier === 'PL_C_SIL_1' ? 1 : 2;
  const requiredSl = highIntegrity ? 3 : 2;

  if (!asset || typeof asset !== 'object') {
    return { compliant: false, reasons: ['INVALID_SAFETY_ASSET'], requiredPl, requiredSil, requiredSl, safetyTier };
  }

  if (!asset.safetyPlcChecksumLocked) {
    reasons.push('SAFETY_PLC_CHECKSUM_UNLOCKED: EU 2023/1230 §1.1.9 requires locked Safety-PLC F-signature checksum');
  }
  if (!asset.keySwitchInRunMode) {
    reasons.push('KEY_SWITCH_NOT_IN_RUN: Safety-PLC physical key-switch must be locked in RUN (not PROGRAM/REMOTE)');
  }
  if (!asset.stoSlsAirGapped) {
    reasons.push('STO_SLS_NOT_AIRGAPPED: Safety-Rated Stop (STO/SS1/SLS) channels must be isolated from IT/MES network');
  }
  const bus = String(asset.safetyFieldbusProtocol || '').toUpperCase();
  if (!ALLOWED_SAFETY_FIELDBUS.has(bus)) {
    reasons.push(
      `UNSAFE_FIELDBUS_PROTOCOL: "${asset.safetyFieldbusProtocol || 'NONE'}" rejected; PROFISAFE, CIP_SAFETY, FSOE, or OPENSAFETY required`
    );
  }
  const actualPl = String(asset.performanceLevel || '').toUpperCase();
  if ((PL_RANK[actualPl] || 0) < (PL_RANK[requiredPl] || 4)) {
    reasons.push(`PERFORMANCE_LEVEL_INSUFFICIENT: ${actualPl || 'NONE'} below required ISO 13849-1 ${requiredPl}`);
  }
  const actualSil = parseStrictFiniteNumber(asset.silLevel);
  if (actualSil === null || actualSil < requiredSil || actualSil > 4) {
    reasons.push(`SIL_LEVEL_INSUFFICIENT: IEC 62061 SIL ${asset.silLevel ?? 'INVALID'} below required SIL ${requiredSil}`);
  }
  const logYears = parseStrictFiniteNumber(asset.interventionLogRetentionYears);
  if (logYears === null || logYears < 5) {
    reasons.push(
      `INTERVENTION_LOG_BELOW_5YR: EU 2023/1230 Annex III §1.1.9 mandates >=5yr safety-software intervention logging (got ${asset.interventionLogRetentionYears ?? 'INVALID'})`
    );
  }
  const sl = parseStrictFiniteNumber(asset.iec62443SlAchieved);
  if (sl === null || sl < requiredSl || sl > 4) {
    reasons.push(`IEC62443_SL_INSUFFICIENT: Achieved SL-${asset.iec62443SlAchieved ?? 'INVALID'} below required IEC 62443 SL-${requiredSl}`);
  }
  if (!asset.cobotForceLimitVerified) {
    reasons.push('FORCE_OR_LIDAR_UNVERIFIED: ISO/TS 15066 PFL/SSM force limit or AMR safety LiDAR field verification required');
  }
  if (!asset.eStopDualChannelVerified) {
    reasons.push('ESTOP_DUAL_CHANNEL_UNVERIFIED: ISO 13850 Category 0/1 hardwired dual-channel E-Stop must be verified');
  }
  if (!asset.usbMaintenancePortsLocked) {
    reasons.push('USB_MAINTENANCE_PORTS_OPEN: Teach-pendant / Safety-PLC USB and SD maintenance ports must be locked');
  }
  const unpatched = parseStrictFiniteNumber(asset.unpatchedCriticalCveCount ?? 0);
  if (unpatched === null || unpatched < 0 || unpatched > 0) {
    reasons.push(
      `UNPATCHED_CRITICAL_ROBOT_CVES: Invalid or nonzero unpatched critical CVE count (${asset.unpatchedCriticalCveCount})`
    );
  }

  return {
    compliant: reasons.length === 0,
    reasons,
    requiredPl,
    requiredSil,
    requiredSl,
    safetyTier,
  };
}

function evaluateRoboAuditCompliance(audit, cell) {
  const reasons = [];
  if (!audit || typeof audit !== 'object') {
    return { compliant: false, reasons: ['INVALID_AUDIT_RECORD'] };
  }
  const daysAgo = parseStrictFiniteNumber(audit.conductedWithinDays);
  if (daysAgo === null || daysAgo < 0 || daysAgo > 365) {
    reasons.push(
      `ANNUAL_ROBOT_SAFETY_AUDIT_OVERDUE: Conducted ${audit.conductedWithinDays ?? 'INVALID'}d ago (must be 0..365d annual cadence)`
    );
  }
  if (!audit.stoBypassAttackBlocked) {
    reasons.push('STO_BYPASS_VULNERABLE: Red-team OPC-UA/MES attempt to override STO/SLS was not blocked');
  }
  if (!audit.safetyPlcTamperLogged) {
    reasons.push('SAFETY_PLC_TAMPER_UNLOGGED: EU 2023/1230 §1.1.9 illegitimate intervention log test failed');
  }
  if (!audit.pflForceTestPassed) {
    reasons.push('PFL_FORCE_OR_LIDAR_TEST_FAILED: ISO/TS 15066 biofidelic force-gauge or AMR safety-field validation failed');
  }
  const openCrit = parseStrictFiniteNumber(audit.openCriticalFindings ?? 0);
  if (openCrit === null || openCrit < 0 || openCrit > 0) {
    reasons.push(
      `OPEN_CRITICAL_AUDIT_FINDINGS: Invalid or unresolved critical safety/cyber audit findings (${audit.openCriticalFindings})`
    );
  }
  const safetyTier = String((cell && cell.safetyTier) || audit.safetyTier || '').toUpperCase();
  if (safetyTier === 'ANNEX_I_PART_A_AI_ML' && !audit.notifiedBodyModuleBPassed) {
    reasons.push('ANNEX_I_PART_A_MODULE_B_REQUIRED: EU 2023/1230 Annex I Part A AI/ML machinery requires Notified-Body Module B pass');
  }

  return {
    compliant: reasons.length === 0,
    reasons,
  };
}

function evaluateFirmwareReleaseCompliance(item) {
  const reasons = [];
  if (!item || typeof item !== 'object') {
    return { compliant: false, reasons: ['INVALID_FIRMWARE_RECORD'], recordType: 'UNKNOWN' };
  }
  const type = String(item.recordType || 'SAFETY_PLC_FIRMWARE').toUpperCase();

  if (!item.signedByOemPki) {
    reasons.push('UNSIGNED_OEM_FIRMWARE: Firmware/envelope package must carry valid OEM PKI cryptographic signature');
  }

  if (type === 'AI_SAFETY_ENVELOPE_UPDATE') {
    if (!item.hardStopEnvelopeIndependent) {
      reasons.push('AI_COUPLED_HARD_STOP: Deterministic Safety-PLC hard-stop envelope must remain independent of AI/ML weights');
    }
    if (!item.notifiedBodyReassessed) {
      reasons.push('SUBSTANTIAL_MOD_NB_REQUIRED: EU 2023/1230 Art. 18 substantial AI safety modification requires Notified-Body reassessment');
    }
    const maxForce = parseStrictFiniteNumber(item.maxForceNewtons);
    if (maxForce === null || maxForce <= 0 || maxForce > 140) {
      reasons.push(
        `ISO15066_FORCE_EXCEEDED: Configured quasi-static force ${item.maxForceNewtons ?? 'INVALID'}N violates 1..140N ISO/TS 15066 ceiling`
      );
    }
    const maxSpeed = parseStrictFiniteNumber(item.maxCobotSpeedMmSec);
    if (maxSpeed === null || maxSpeed <= 0 || maxSpeed > 250) {
      reasons.push(
        `ISO10218_REDUCED_SPEED_EXCEEDED: Configured reduced speed ${item.maxCobotSpeedMmSec ?? 'INVALID'}mm/s violates 1..250mm/s ceiling`
      );
    }
  } else {
    if (!item.safetyChecksumVerified) {
      reasons.push('SAFETY_CHECKSUM_UNVERIFIED: Safety-PLC F-signature CRC checksum verification is required');
    }
    const scans = parseStrictFiniteNumber(item.dualEngineMalwareScanCount);
    if (scans === null || scans < 2) {
      reasons.push(
        `INSUFFICIENT_OFFLINE_MALWARE_SCANS: ${item.dualEngineMalwareScanCount ?? 'INVALID'} scan(s); >=2 offline AV scans of teach-pendant/PLC project required`
      );
    }
    if (!item.dryRunCellTestPassed) {
      reasons.push('DRY_RUN_CELL_TEST_MISSING: Offline twin / unpopulated cell dry-run STO validation required');
    }
    if (!item.rollbackChecksumArchived) {
      reasons.push('ROLLBACK_CHECKSUM_MISSING: Previous known-good Safety-PLC checksum image must be archived');
    }
    const sev = String(item.cveSeverity || 'MEDIUM').toUpperCase();
    const remDays = parseStrictFiniteNumber(item.remediationDays ?? 0);
    const maxDays = sev === 'CRITICAL' || sev === 'KEV' ? 15 : 30;
    if (remDays === null || remDays < 0 || remDays > maxDays) {
      reasons.push(`PATCH_SLA_BREACHED: ${sev} remediation took ${item.remediationDays ?? 'INVALID'}d (must be 0..${maxDays}d)`);
    }
  }

  return {
    compliant: reasons.length === 0,
    reasons,
    recordType: type,
  };
}

function classifyPfhdIntegrity(pfhd) {
  const val = parseStrictFiniteNumber(pfhd);
  if (val === null || val <= 0 || val > 1) {
    return { valid: false, achievedPl: 'NONE', achievedSil: 0, reason: 'PFHd must be a positive finite probability per hour in (0, 1] (e.g. 4.2e-8)' };
  }
  if (val < 1e-7) return { valid: true, pfhd: val, achievedPl: 'PL_E', achievedSil: 3 };
  if (val < 1e-6) return { valid: true, pfhd: val, achievedPl: 'PL_D', achievedSil: 2 };
  if (val < 3e-6) return { valid: true, pfhd: val, achievedPl: 'PL_C', achievedSil: 1 };
  if (val < 1e-5) return { valid: true, pfhd: val, achievedPl: 'PL_B', achievedSil: 1 };
  if (val < 1e-4) return { valid: true, pfhd: val, achievedPl: 'PL_A', achievedSil: 0 };
  return { valid: true, pfhd: val, achievedPl: 'BELOW_PL_A', achievedSil: 0 };
}

/**
 * ISO/TS 15066 (SSM + PFL) & ISO 13855 / ISO 13849-1 Robotics Safety-Envelope Engineering Calculator
 *
 * Formulas:
 * - ISO/TS 15066 §5.5.4.2.3 & ISO 13855 Protective Separation Distance:
 *   S_min(mm) = v_h * (T_r + T_s) + v_r * T_r + B_s + C + Z_d + Z_r
 * - ISO/TS 15066 Table A.2 Biomechanical Contact Limits (Quasi-Static & Transient Force/Pressure)
 * - ISO 10218-1:2025 Reduced Speed Ceiling (<=250 mm/s)
 * - ISO 13849-1 / IEC 62061 PFHd -> Performance Level (PL a-e) & SIL (1-3)
 */
function calculateRoboticsSafetyEnvelope(input = {}) {
  const errors = [];
  const warnings = [];

  const bodyRegionKey = String(input.bodyRegion || 'HANDS_FINGERS').trim().toUpperCase();
  const bodyLimit = ISO15066_BODY_LIMITS[bodyRegionKey];
  if (!bodyLimit) {
    const err = new Error(`Unsupported ISO/TS 15066 bodyRegion "${bodyRegionKey}"`);
    err.status = 400;
    err.code = 'INVALID_BODY_REGION';
    throw err;
  }

  const contactMode = String(input.contactMode || 'QUASI_STATIC').trim().toUpperCase();
  if (!['QUASI_STATIC', 'TRANSIENT'].includes(contactMode)) {
    const err = new Error(`Unsupported contactMode "${contactMode}" (expected QUASI_STATIC or TRANSIENT)`);
    err.status = 400;
    err.code = 'INVALID_CONTACT_MODE';
    throw err;
  }

  const safetyTier = String(input.safetyTier || 'PL_D_SIL_2').trim().toUpperCase();
  if (!SAFETY_TIERS.includes(safetyTier)) {
    const err = new Error(`Unsupported safetyTier "${safetyTier}"`);
    err.status = 400;
    err.code = 'INVALID_SAFETY_TIER';
    throw err;
  }

  const humanSpeedMmS = parseStrictFiniteNumber(input.humanApproachSpeedMmSec ?? 1600);
  const robotSpeedMmS = parseStrictFiniteNumber(input.robotSpeedMmSec ?? 250);
  const reactionTimeMs = parseStrictFiniteNumber(input.systemReactionTimeMs ?? 45);
  const stoppingTimeMs = parseStrictFiniteNumber(input.robotStoppingTimeMs ?? 120);
  const brakingDistanceMm = parseStrictFiniteNumber(input.robotBrakingDistanceMm ?? 65);
  const intrusionDistanceMm = parseStrictFiniteNumber(input.intrusionDistanceMm ?? 850);
  const sensorUncertaintyMm = parseStrictFiniteNumber(input.sensorUncertaintyMm ?? 40);
  const robotUncertaintyMm = parseStrictFiniteNumber(input.robotPositionUncertaintyMm ?? 15);
  const actualSeparationMm = parseStrictFiniteNumber(input.actualSeparationMm ?? 1600);
  const measuredForceN = parseStrictFiniteNumber(input.measuredContactForceN ?? 110);
  const measuredPressureNcm2 = parseStrictFiniteNumber(input.measuredContactPressureNcm2 ?? 120);
  const pfhd = parseStrictFiniteNumber(input.safetyPlcPfhd ?? 4.5e-8);

  const numericChecks = [
    ['humanApproachSpeedMmSec', humanSpeedMmS, 100, 5000],
    ['robotSpeedMmSec', robotSpeedMmS, 1, 5000],
    ['systemReactionTimeMs', reactionTimeMs, 1, 5000],
    ['robotStoppingTimeMs', stoppingTimeMs, 1, 5000],
    ['robotBrakingDistanceMm', brakingDistanceMm, 0, 10000],
    ['intrusionDistanceMm', intrusionDistanceMm, 0, 5000],
    ['sensorUncertaintyMm', sensorUncertaintyMm, 0, 2000],
    ['robotPositionUncertaintyMm', robotUncertaintyMm, 0, 2000],
    ['actualSeparationMm', actualSeparationMm, 0, 50000],
    ['measuredContactForceN', measuredForceN, 0, 2000],
    ['measuredContactPressureNcm2', measuredPressureNcm2, 0, 2000],
    ['safetyPlcPfhd', pfhd, 1e-12, 1],
  ];
  for (const [field, val, min, max] of numericChecks) {
    if (val === null || val < min || val > max) {
      const err = new Error(`Parameter "${field}" must be a finite number between ${min} and ${max}`);
      err.status = 400;
      err.code = 'INVALID_ENGINEERING_PARAMETER';
      throw err;
    }
  }

  // 1. ISO/TS 15066 & ISO 13855 Protective Separation Distance S_min
  const tReactSec = reactionTimeMs / 1000;
  const tStopSec = stoppingTimeMs / 1000;
  const sHumanMm = humanSpeedMmS * (tReactSec + tStopSec);
  const sRobotReactMm = robotSpeedMmS * tReactSec;
  const sMinMm = Math.ceil(
    sHumanMm + sRobotReactMm + brakingDistanceMm + intrusionDistanceMm + sensorUncertaintyMm + robotUncertaintyMm
  );
  const separationMarginMm = actualSeparationMm < sMinMm
    ? -Math.ceil(sMinMm - actualSeparationMm)
    : Math.floor(actualSeparationMm - sMinMm);
  const ssmCompliant = actualSeparationMm >= sMinMm;
  if (!ssmCompliant) {
    errors.push(
      `SSM_SEPARATION_INSUFFICIENT: Actual separation ${actualSeparationMm}mm < ISO/TS 15066 minimum ${sMinMm}mm (deficit ${Math.abs(separationMarginMm)}mm)`
    );
  }
  if (humanSpeedMmS < 1600) {
    warnings.push('ISO 13855 default human approach speed is 1600 mm/s; values below 1600 mm/s require documented site risk justification');
  }

  // 2. ISO/TS 15066 Table A.2 PFL Force & Pressure Check + ISO 10218-1:2025 Reduced Speed Check
  const transientProhibited = contactMode === 'TRANSIENT' && Boolean(bodyLimit.transientProhibited);
  if (transientProhibited) {
    errors.push(
      `ISO15066_TRANSIENT_HEAD_NECK_PROHIBITED: ISO/TS 15066 Table A.2 prohibits transient contact on ${bodyRegionKey} (${bodyLimit.label})`
    );
  }
  const maxAllowedForceN =
    contactMode === 'TRANSIENT' ? bodyLimit.transientForceN : bodyLimit.quasiStaticForceN;
  const maxAllowedPressureNcm2 =
    contactMode === 'TRANSIENT' ? bodyLimit.transientPressureNcm2 : bodyLimit.quasiStaticPressureNcm2;

  const forceCompliant = !transientProhibited && measuredForceN <= maxAllowedForceN;
  const pressureCompliant = !transientProhibited && measuredPressureNcm2 <= maxAllowedPressureNcm2;
  if (!forceCompliant) {
    errors.push(
      `ISO15066_FORCE_LIMIT_EXCEEDED: ${measuredForceN}N exceeds ${bodyRegionKey} ${contactMode} limit of ${maxAllowedForceN}N`
    );
  }
  if (!pressureCompliant) {
    errors.push(
      `ISO15066_PRESSURE_LIMIT_EXCEEDED: ${measuredPressureNcm2}N/cm2 exceeds ${bodyRegionKey} ${contactMode} limit of ${maxAllowedPressureNcm2}N/cm2`
    );
  }
  const reducedSpeedCompliant = robotSpeedMmS <= 250;
  if (Boolean(input.collaborativeReducedSpeedMode) && !reducedSpeedCompliant) {
    errors.push(
      `ISO10218_REDUCED_SPEED_EXCEEDED: ${robotSpeedMmS}mm/s exceeds ISO 10218-1:2025 collaborative reduced-speed ceiling (250mm/s)`
    );
  }

  // 3. ISO 13849-1 / IEC 62061 PFHd Integrity Classification
  const pfhdEval = classifyPfhdIntegrity(pfhd);
  const highIntegrity = safetyTier === 'PL_E_SIL_3' || safetyTier === 'ANNEX_I_PART_A_AI_ML';
  const requiredPl = highIntegrity ? 'PL_E' : safetyTier === 'PL_C_SIL_1' ? 'PL_C' : 'PL_D';
  const requiredSil = highIntegrity ? 3 : safetyTier === 'PL_C_SIL_1' ? 1 : 2;
  const pfhdCompliant =
    pfhdEval.valid &&
    (PL_RANK[pfhdEval.achievedPl] || 0) >= (PL_RANK[requiredPl] || 4) &&
    pfhdEval.achievedSil >= requiredSil;
  if (!pfhdCompliant) {
    errors.push(
      `ISO13849_PFHD_INSUFFICIENT: PFHd=${pfhd} yields ${pfhdEval.achievedPl}/SIL ${pfhdEval.achievedSil}; tier ${safetyTier} requires ${requiredPl}/SIL ${requiredSil}`
    );
  }

  return {
    standard: 'ISO/TS 15066:2016 + ISO 13855 + ISO 10218-1/2:2025 + ISO 13849-1',
    compliant: errors.length === 0,
    ssm: {
      humanTravelMm: Math.round(sHumanMm),
      robotReactionTravelMm: Math.round(sRobotReactMm),
      robotBrakingDistanceMm: brakingDistanceMm,
      intrusionDistanceMm,
      uncertaintyTotalMm: sensorUncertaintyMm + robotUncertaintyMm,
      minProtectiveSeparationMm: sMinMm,
      actualSeparationMm,
      marginMm: separationMarginMm,
      compliant: ssmCompliant,
    },
    pfl: {
      bodyRegion: bodyRegionKey,
      bodyRegionLabel: bodyLimit.label,
      contactMode,
      measuredForceN,
      maxAllowedForceN,
      forceCompliant,
      measuredPressureNcm2,
      maxAllowedPressureNcm2,
      pressureCompliant,
      robotSpeedMmSec: robotSpeedMmS,
      reducedSpeedCeilingMmSec: 250,
      reducedSpeedCompliant,
    },
    functionalSafety: {
      safetyTier,
      pfhd,
      achievedPl: pfhdEval.achievedPl,
      achievedSil: pfhdEval.achievedSil,
      requiredPl,
      requiredSil,
      compliant: pfhdCompliant,
    },
    errors,
    warnings,
    calculatedAt: new Date().toISOString(),
  };
}

function evaluateRoboIncidentDeadlines(incident) {
  const parsedMs = incident && incident.detectedAt ? new Date(incident.detectedAt).getTime() : NaN;
  const detectedMs = Number.isFinite(parsedMs) ? parsedMs : Date.now();
  const msaCra24hDeadlineAt = new Date(detectedMs + 24 * 3600 * 1000).toISOString();
  const formal72hDeadlineAt = new Date(detectedMs + 72 * 3600 * 1000).toISOString();
  const forensic15dDeadlineAt = new Date(detectedMs + 15 * 24 * 3600 * 1000).toISOString();
  const now = Date.now();
  return {
    msaCra24hDeadlineAt,
    formal72hDeadlineAt,
    forensic15dDeadlineAt,
    msaCra24hBreached: incident && incident.status !== 'CLOSED' && now > new Date(msaCra24hDeadlineAt).getTime(),
    formal72hBreached: incident && incident.status !== 'CLOSED' && now > new Date(formal72hDeadlineAt).getTime(),
  };
}

function formatCentsUsd(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const formattedDollars = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${formattedDollars}.${cents.toString().padStart(2, '0')}`;
}

function safeNonNegativeBigInt(val, fallback) {
  const n = parseStrictFiniteNumber(val);
  if (n === null || n < 0) return BigInt(fallback);
  return BigInt(Math.round(n));
}

function computeRoboExposure(cell, blockerCount, openIncidentCount) {
  const bCount = safeNonNegativeBigInt(blockerCount, 0);
  const iCount = safeNonNegativeBigInt(openIncidentCount, 0);

  if (bCount === 0n && iCount === 0n) {
    return {
      euMachineryRecallPenaltyCents: '0',
      oshaWillfulPenaltyCents: '0',
      factoryLineStoppageCents: '0',
      totalExposureCents: '0',
      totalExposureUsd: '$0.00',
    };
  }

  // 1. EU 2023/1230 Art. 50 Member-State Penalty & Market Withdrawal Reserve:
  //    max($500,000, 3% of annual EU machinery line revenue)
  const annualRevenueUsd = safeNonNegativeBigInt(cell && cell.annualMachineryRevenueUsd, 18000000);
  const threePctRevenueCents = (annualRevenueUsd * 100n * 3n) / 100n;
  const minEuPenaltyCents = 50000000n; // $500,000.00
  const euMachineryRecallPenaltyCents =
    threePctRevenueCents > minEuPenaltyCents ? threePctRevenueCents : minEuPenaltyCents;

  // 2. US OSHA 29 CFR 1910.212 Willful Machinery Guarding Civil Penalty ($161,323 per violation)
  const oshaPerViolationCents = 16132300n;
  const violationCount = bCount > 0n ? bCount : 1n;
  const oshaWillfulPenaltyCents = oshaPerViolationCents * violationCount;

  // 3. Automated Factory Line Stoppage Loss: hourlyLineDowntimeUsd * hours impacted
  const hourlyDowntimeUsd = safeNonNegativeBigInt(cell && cell.hourlyLineDowntimeUsd, 45000);
  const cappedBlockers = bCount > 6n ? 6n : bCount;
  const impactedHours = iCount * 8n + cappedBlockers * 2n;
  const effectiveHours = impactedHours > 0n ? impactedHours : 1n;
  const factoryLineStoppageCents = hourlyDowntimeUsd * 100n * effectiveHours;

  const totalExposureCents =
    euMachineryRecallPenaltyCents + oshaWillfulPenaltyCents + factoryLineStoppageCents;

  return {
    euMachineryRecallPenaltyCents: euMachineryRecallPenaltyCents.toString(),
    oshaWillfulPenaltyCents: oshaWillfulPenaltyCents.toString(),
    factoryLineStoppageCents: factoryLineStoppageCents.toString(),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCentsUsd(totalExposureCents),
  };
}

module.exports = {
  ROBOT_DOMAINS,
  ROBOT_REGIONS,
  SAFETY_TIERS,
  ALLOWED_SAFETY_FIELDBUS,
  ISO15066_BODY_LIMITS,
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CODES,
  parseStrictFiniteNumber,
  validateRobotCellId,
  validateNotifiedBodyId,
  validateSafetyPlcId,
  evaluateSafetyAssetCompliance,
  evaluateRoboAuditCompliance,
  evaluateFirmwareReleaseCompliance,
  classifyPfhdIntegrity,
  calculateRoboticsSafetyEnvelope,
  evaluateRoboIncidentDeadlines,
  computeRoboExposure,
  formatCentsUsd,
};
