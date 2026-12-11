'use strict';

const VALID_MSHA_STATE_CODES = new Set([
  '01', '02', '03', '04', '05', '06', '07', '08', '09', '10',
  '11', '12', '13', '15', '16', '17', '18', '19', '20', '21',
  '22', '23', '24', '25', '26', '27', '28', '29', '30', '31',
  '32', '33', '34', '35', '36', '37', '38', '39', '40', '41',
  '42', '44', '45', '46', '47', '48', '49', '50', '51', '53',
  '54', '55', '56', '66', '72', '78',
]);

const GISTM_CONSEQUENCE_CLASSES = {
  LOW: {
    code: 'LOW',
    rank: 1,
    dsrIntervalYears: 10,
    itrbRequired: false,
    eprpAnnualDrillRequired: false,
    minSafetyFactor: 1.3,
    remediationReserveCents: 150000000n, // $1.5M
  },
  SIGNIFICANT: {
    code: 'SIGNIFICANT',
    rank: 2,
    dsrIntervalYears: 10,
    itrbRequired: false,
    eprpAnnualDrillRequired: true,
    minSafetyFactor: 1.4,
    remediationReserveCents: 500000000n, // $5M
  },
  HIGH: {
    code: 'HIGH',
    rank: 3,
    dsrIntervalYears: 7,
    itrbRequired: true,
    eprpAnnualDrillRequired: true,
    minSafetyFactor: 1.5,
    remediationReserveCents: 2500000000n, // $25M
  },
  VERY_HIGH: {
    code: 'VERY_HIGH',
    rank: 4,
    dsrIntervalYears: 5,
    itrbRequired: true,
    eprpAnnualDrillRequired: true,
    minSafetyFactor: 1.5,
    remediationReserveCents: 7500000000n, // $75M
  },
  EXTREME: {
    code: 'EXTREME',
    rank: 5,
    dsrIntervalYears: 5,
    itrbRequired: true,
    eprpAnnualDrillRequired: true,
    minSafetyFactor: 1.5,
    remediationReserveCents: 20000000000n, // $200M
  },
};

const COMMODITY_TYPES = new Set([
  'COPPER',
  'LITHIUM',
  'IRON_ORE',
  'GOLD',
  'NICKEL',
  'ZINC',
  'COBALT',
  'POTASH',
  'URANIUM',
  'PGM',
]);

const SENSOR_TYPES = {
  VWP: { code: 'VWP', name: 'Vibrating-Wire Piezometer', unit: 'kPa' },
  INC: { code: 'INC', name: 'Slope Inclinometer', unit: 'mm' },
  FBR: { code: 'FBR', name: 'Pond Freeboard Radar', unit: 'm' },
  SWF: { code: 'SWF', name: 'Seepage Weir Flowmeter', unit: 'L/s' },
};

const TARP_LEVELS = new Set(['GREEN', 'AMBER', 'RED', 'EMERGENCY_EVAC']);

const INCIDENT_DEADLINES = {
  MSHA_IMPOUNDMENT_EMERGENCY: {
    code: 'MSHA_IMPOUNDMENT_EMERGENCY',
    statute: 'MSHA 30 CFR §50.10 (Immediate 15-Minute Emergency Notification)',
    initialNoticeMinutes: 15,
    followUpHours: 240, // 10 days MSHA Form 7000-1
    regulator: 'MSHA National Call Center (1-800-746-1553)',
  },
  AHS_COLLISION_OR_ASTOP_FAILURE: {
    code: 'AHS_COLLISION_OR_ASTOP_FAILURE',
    statute: 'MSHA 30 CFR §50.10 & ISO 17757 Autonomous Fleet Safety Notice',
    initialNoticeMinutes: 15,
    followUpHours: 240,
    regulator: 'MSHA District Office & Fleet Safety Authority',
  },
  GISTM_TARP_RED_ESCALATION: {
    code: 'GISTM_TARP_RED_ESCALATION',
    statute: 'GISTM Principle 13 (Emergency Preparedness & Community Escalation)',
    initialNoticeMinutes: 60,
    followUpHours: 24,
    regulator: 'Engineer of Record (EoR), ITRB & Local Civil Protection',
  },
  AHS_DISPATCH_OT_INTRUSION: {
    code: 'AHS_DISPATCH_OT_INTRUSION',
    statute: 'IEC 62443 / EU NIS2 / CISA Mining Critical-Infrastructure OT Incident',
    initialNoticeMinutes: 1440, // 24 hours
    followUpHours: 72,
    regulator: 'Mining-ISAC / CISA / National CSIRT',
  },
};

// MSHA 30 CFR §100.5 Flagrant Violation Statutory Maximum (2025/2026 inflation-adjusted): $326,955
const MSHA_FLAGRANT_PENALTY_CENTS = 32695500n;
// MSHA 30 CFR §100.3 Significant & Substantial / Unwarrantable Failure Maximum: $88,354
const MSHA_SS_PENALTY_CENTS = 8835400n;

const MANDATORY_CONTROLS = [
  {
    code: 'GISTM-P4',
    framework: 'GISTM Principle 4',
    title: 'Consequence Classification & ALARP Tailings Design Criteria',
    nonWaivable: true,
    weight: 10,
  },
  {
    code: 'GISTM-P7',
    framework: 'GISTM Principle 7',
    title: 'Geotechnical Instrumentation & Piezometer Telemetry Integrity',
    nonWaivable: true,
    weight: 10,
  },
  {
    code: 'GISTM-P8',
    framework: 'GISTM Principle 8',
    title: 'OMS Manual & Trigger Action Response Plan (TARP) Governance',
    nonWaivable: true,
    weight: 10,
  },
  {
    code: 'GISTM-P10',
    framework: 'GISTM Principle 10',
    title: 'Engineer of Record (EoR) & ITRB Independent Dam Safety Review',
    nonWaivable: true,
    weight: 10,
  },
  {
    code: 'GISTM-P13',
    framework: 'GISTM Principle 13',
    title: 'Emergency Preparedness & Response Plan (EPRP) & Community Drills',
    nonWaivable: false,
    weight: 6,
  },
  {
    code: 'GISTM-P15',
    framework: 'GISTM Principle 15',
    title: 'Public Tailings Conformance Disclosure & Regulator Portal',
    nonWaivable: false,
    weight: 6,
  },
  {
    code: 'MSHA-56-14100',
    framework: 'MSHA 30 CFR §56.14100',
    title: 'Pre-Shift Safety Defect & Autonomous Haul-Truck Inspection Gate',
    nonWaivable: true,
    weight: 9,
  },
  {
    code: 'MSHA-50-10',
    framework: 'MSHA 30 CFR §50.10',
    title: 'Immediate 15-Minute Mine Emergency & Impoundment Notification Protocol',
    nonWaivable: true,
    weight: 9,
  },
  {
    code: 'MSHA-48',
    framework: 'MSHA 30 CFR Part 48',
    title: 'Miner & Autonomous Operating Zone (AOZ) Safety Training Ledger',
    nonWaivable: false,
    weight: 5,
  },
  {
    code: 'IEC62443-Z1',
    framework: 'IEC 62443-3-3 Zone/Conduit',
    title: 'Purdue L2/L3 Autonomous Fleet Dispatch OT/IT Air-Gap & DMZ Segmentation',
    nonWaivable: true,
    weight: 10,
  },
  {
    code: 'IEC62443-AHS',
    framework: 'ISO 17757 / IEC 62443-4-2',
    title: 'Autonomous Haul-Truck Hardware A-Stop & Remote Override Air-Gap Interlock',
    nonWaivable: true,
    weight: 10,
  },
  {
    code: 'IEC62443-PATCH',
    framework: 'IEC 62443-2-4',
    title: 'Fleet Telemetry & PLC Firmware Cryptographic Signing & Dual-Scan Gate',
    nonWaivable: false,
    weight: 5,
  },
];

const NON_WAIVABLE_CONTROLS = new Set(
  MANDATORY_CONTROLS.filter((c) => c.nonWaivable).map((c) => c.code)
);

function validateMshaMineId(input) {
  if (!input || typeof input !== 'string') {
    return { valid: false, reason: 'MSHA Mine ID is required (format XX-YYYYY)' };
  }
  const clean = input.trim().replace(/\s+/g, '');
  const match = clean.match(/^(\d{2})-?(\d{5})$/);
  if (!match) {
    return { valid: false, reason: 'MSHA Mine ID must be 7 digits (XX-YYYYY)' };
  }
  const [, stateCode, seq] = match;
  if (!VALID_MSHA_STATE_CODES.has(stateCode)) {
    return { valid: false, reason: `Invalid MSHA 2-digit state/territory code "${stateCode}"` };
  }
  if (seq === '00000') {
    return { valid: false, reason: 'MSHA Mine ID sequence cannot be 00000' };
  }
  return {
    valid: true,
    normalized: `${stateCode}-${seq}`,
    stateCode,
    sequence: seq,
  };
}

function validateTsfId(input) {
  if (!input || typeof input !== 'string') {
    return { valid: false, reason: 'ICOLD TSF ID is required (format TSF-CC-NNNN)' };
  }
  const normalized = input.trim().toUpperCase();
  const match = normalized.match(/^TSF-([A-Z]{2,3})-(\d{4})$/);
  if (!match) {
    return { valid: false, reason: 'TSF ID must match TSF-CC-NNNN (e.g., TSF-US-0288 or TSF-CL-0104)' };
  }
  if (match[2] === '0000') {
    return { valid: false, reason: 'TSF sequence number cannot be 0000' };
  }
  return {
    valid: true,
    normalized,
    countryCode: match[1],
    sequence: match[2],
  };
}

function validateGistmClass(input) {
  const key = String(input || '').trim().toUpperCase().replace(/\s+/g, '_');
  const spec = GISTM_CONSEQUENCE_CLASSES[key];
  if (!spec) {
    return {
      valid: false,
      reason: `Unknown GISTM Consequence Class "${input}". Expected LOW, SIGNIFICANT, HIGH, VERY_HIGH, or EXTREME`,
    };
  }
  return {
    valid: true,
    normalized: spec.code,
    spec: {
      ...spec,
      remediationReserveCents: spec.remediationReserveCents.toString(),
    },
  };
}

function validateAhsFleetId(input) {
  if (!input || typeof input !== 'string') {
    return { valid: false, reason: 'AHS Fleet ID is required (format AHS-OEM-NNNN)' };
  }
  const normalized = input.trim().toUpperCase();
  const match = normalized.match(/^AHS-([A-Z]{2,6})-(\d{3,4})$/);
  if (!match) {
    return { valid: false, reason: 'AHS Fleet ID must match AHS-OEM-NNNN (e.g., AHS-CAT-7974)' };
  }
  return {
    valid: true,
    normalized,
    oemCode: match[1],
    fleetNumber: match[2],
  };
}

function evaluateAhsFleetZone(zone) {
  const slTarget = Number(zone.slTarget || 3);
  const slAchieved = Number(zone.slAchieved || 0);
  const issues = [];

  if (!Number.isInteger(slTarget) || slTarget < 1 || slTarget > 4) {
    issues.push('IEC 62443 SL-T must be an integer between 1 and 4');
  }
  if (!Number.isInteger(slAchieved) || slAchieved < 0 || slAchieved > 4) {
    issues.push('IEC 62443 SL-A must be an integer between 0 and 4');
  }
  if (slAchieved < slTarget) {
    issues.push(`IEC 62443 Security Level gap: SL-A (${slAchieved}) < SL-T (${slTarget})`);
  }
  if (zone.aStopAirGapped !== true) {
    issues.push('ISO 17757 Hardware A-Stop circuit is not physically air-gapped from corporate IT/Wi-Fi');
  }
  if (zone.remoteOverrideDisabled !== true) {
    issues.push('Unauthenticated remote haul-truck steering/braking override is NOT blocked at dispatch firewall');
  }
  if (zone.itOtDmzEnforced !== true) {
    issues.push('Purdue L2/L3 Fleet Dispatch OT/IT DMZ segmentation is not enforced');
  }
  if (zone.firmwareSigned !== true) {
    issues.push('Haul-truck PLC/ECU firmware cryptographic signature verification is disabled');
  }

  return {
    compliant: issues.length === 0,
    issues,
    slTarget,
    slAchieved,
  };
}

function evaluateSensorTelemetry(reading) {
  const sensorType = String(reading.sensorType || 'VWP').toUpperCase();
  const meta = SENSOR_TYPES[sensorType];
  const issues = [];
  if (!meta) {
    issues.push(`Unsupported geotechnical sensor type "${reading.sensorType}"`);
  }
  const value = Number(reading.readingValue);
  const amberThreshold = Number(reading.amberThreshold);
  const redThreshold = Number(reading.redThreshold);

  if (!Number.isFinite(value) || !Number.isFinite(amberThreshold) || !Number.isFinite(redThreshold)) {
    issues.push('Sensor reading, amber threshold, and red threshold must be finite numbers');
  }
  if (reading.sensorSignatureValid !== true) {
    issues.push('TELEMETRY_TAMPER_SUSPECTED: Piezometer gateway HMAC/Ed25519 signature verification failed');
  }
  if (reading.flatlineDetected === true) {
    issues.push('TELEMETRY_FLATLINE_TAMPER: Zero-variance frozen sensor stream detected over 12+ intervals');
  }

  // For freeboard (FBR), lower values are more dangerous (less freeboard above pond); for VWP/INC/SWF, higher is worse.
  let computedTarp = 'GREEN';
  if (sensorType === 'FBR') {
    if (value <= redThreshold) computedTarp = 'RED';
    else if (value <= amberThreshold) computedTarp = 'AMBER';
  } else {
    if (value >= redThreshold) computedTarp = 'RED';
    else if (value >= amberThreshold) computedTarp = 'AMBER';
  }

  const declaredTarp = reading.tarpLevel ? String(reading.tarpLevel).toUpperCase() : computedTarp;
  const finalTarp =
    declaredTarp === 'EMERGENCY_EVAC' || computedTarp === 'RED'
      ? declaredTarp === 'EMERGENCY_EVAC'
        ? 'EMERGENCY_EVAC'
        : 'RED'
      : declaredTarp === 'RED'
        ? 'RED'
        : declaredTarp === 'AMBER' || computedTarp === 'AMBER'
          ? 'AMBER'
          : 'GREEN';

  if (finalTarp === 'RED' || finalTarp === 'EMERGENCY_EVAC') {
    issues.push(`GISTM_TARP_${finalTarp}: Sensor ${reading.sensorId || 'UNKNOWN'} breached critical dam-safety threshold`);
  }

  return {
    sensorType,
    unit: meta ? meta.unit : '',
    computedTarp: finalTarp,
    tamperSuspected: reading.sensorSignatureValid !== true || reading.flatlineDetected === true,
    integrityPassed: reading.sensorSignatureValid === true && reading.flatlineDetected !== true && finalTarp !== 'RED' && finalTarp !== 'EMERGENCY_EVAC',
    issues,
  };
}

function formatUsdFromCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dollarStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dollarStr}.${cents.toString().padStart(2, '0')}`;
}

function computeFinancialExposure(site, blockersCount, openRedTarpCount, openCriticalIncidents) {
  const gistm = GISTM_CONSEQUENCE_CLASSES[site.gistmClass] || GISTM_CONSEQUENCE_CLASSES.HIGH;
  const dailyOreRevenueCents = BigInt(site.dailyOreRevenueCents || '125000000'); // default $1.25M/day
  const flagrantViolations = BigInt(Math.max(0, blockersCount));
  const ssViolations = BigInt(Math.max(0, openCriticalIncidents));

  const mshaFlagrantCents = flagrantViolations * MSHA_FLAGRANT_PENALTY_CENTS;
  const mshaSsCents = ssViolations * MSHA_SS_PENALTY_CENTS;
  const mshaPenaltyCents = mshaFlagrantCents + mshaSsCents;

  // Each active blocker or RED TARP implies estimated curtailment days (3 days per blocker, 14 days per RED TARP)
  const curtailmentDays = BigInt(blockersCount * 3 + openRedTarpCount * 14);
  const curtailmentExposureCents = dailyOreRevenueCents * curtailmentDays;

  // Environmental remediation reserve triggered if RED TARP or EXTREME/VERY_HIGH uncertified blockers exist
  const remediationExposureCents =
    openRedTarpCount > 0 ? gistm.remediationReserveCents : 0n;

  const totalExposureCents = mshaPenaltyCents + curtailmentExposureCents + remediationExposureCents;

  return {
    mshaPenaltyCents: mshaPenaltyCents.toString(),
    mshaPenaltyUsd: formatUsdFromCents(mshaPenaltyCents),
    curtailmentDays: Number(curtailmentDays),
    curtailmentExposureCents: curtailmentExposureCents.toString(),
    curtailmentExposureUsd: formatUsdFromCents(curtailmentExposureCents),
    remediationExposureCents: remediationExposureCents.toString(),
    remediationExposureUsd: formatUsdFromCents(remediationExposureCents),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatUsdFromCents(totalExposureCents),
  };
}

function buildDefaultControls() {
  return MANDATORY_CONTROLS.map((c) => ({
    code: c.code,
    framework: c.framework,
    title: c.title,
    nonWaivable: c.nonWaivable,
    weight: c.weight,
    status: 'PENDING',
    evidenceRef: null,
    updatedAt: null,
    updatedBy: null,
  }));
}

module.exports = {
  VALID_MSHA_STATE_CODES,
  GISTM_CONSEQUENCE_CLASSES,
  COMMODITY_TYPES,
  SENSOR_TYPES,
  TARP_LEVELS,
  INCIDENT_DEADLINES,
  MSHA_FLAGRANT_PENALTY_CENTS,
  MSHA_SS_PENALTY_CENTS,
  MANDATORY_CONTROLS,
  NON_WAIVABLE_CONTROLS,
  validateMshaMineId,
  validateTsfId,
  validateGistmClass,
  validateAhsFleetId,
  evaluateAhsFleetZone,
  evaluateSensorTelemetry,
  formatUsdFromCents,
  computeFinancialExposure,
  buildDefaultControls,
};
