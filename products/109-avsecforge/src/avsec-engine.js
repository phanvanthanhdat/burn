'use strict';

const { randomId } = require('./security');

// Pure-JS IEEE 802.3 CRC-32 table for ARINC 665 LOAD.LUH integrity verification
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function computeCrc32Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input || ''), 'utf8');
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

// ICAO 24-bit Mode-S Aircraft Address Validator (Annex 10 Vol III)
function validateIcao24(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  if (!/^[0-9A-F]{6}$/.test(normalized)) {
    return {
      valid: false,
      normalized,
      reason: 'ICAO 24-bit Mode-S address must be exactly 6 uppercase hexadecimal characters (e.g. 3C6442 or A4B91C)',
    };
  }
  if (normalized === '000000' || normalized === 'FFFFFF') {
    return {
      valid: false,
      normalized,
      reason: `ICAO 24-bit Mode-S address "${normalized}" is reserved/unassigned`,
    };
  }
  const value = parseInt(normalized, 16);
  let allocation = 'INTERNATIONAL_ICAO';
  if (value >= 0xa00000 && value <= 0xafffff) allocation = 'US_FAA';
  else if (value >= 0x3c0000 && value <= 0x3fffff) allocation = 'DE_EASA';
  else if (value >= 0x380000 && value <= 0x3bffff) allocation = 'FR_EASA';
  else if (value >= 0x400000 && value <= 0x43ffff) allocation = 'UK_CAA';
  else if (value >= 0x880000 && value <= 0x887fff) allocation = 'VN_CAAV';
  else if (value >= 0x780000 && value <= 0x7bffff) allocation = 'CN_CAAC';
  else if (value >= 0x840000 && value <= 0x87ffff) allocation = 'JP_JCAB';
  return { valid: true, normalized, allocation };
}

// DO-178C / ARINC 665 Airborne Field-Loadable Software (FLS) Part Number Validator
function validateFlsPartNumber(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  const match = normalized.match(/^(FLS|SW|OPS|OPC|DB)-([A-Z0-9]{2,8})-([A-Z0-9]{2,8})-(\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (!match) {
    return {
      valid: false,
      normalized,
      reason: 'FLS Part Number must follow ARINC 665 format: (FLS|SW|OPS|OPC|DB)-<AIRCRAFT>-<LRU>-<MAJOR.MINOR.PATCH> (e.g. FLS-A350-FMS-04.2.1)',
    };
  }
  return {
    valid: true,
    normalized,
    partClass: match[1],
    aircraftFamily: match[2],
    lruCode: match[3],
    version: match[4],
  };
}

// EASA DOA/POA/Part-145/Part-CAMO or FAA TC/STC Organization Approval Number Validator
function validateOrgApproval(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  const easaMatch = normalized.match(/^EASA\.(21J|21G|145|CAMO|CAO)\.(\d{4,6})$/);
  if (easaMatch) {
    const scopeMap = {
      '21J': 'DESIGN_ORG_DOA',
      '21G': 'PRODUCTION_ORG_POA',
      '145': 'MAINTENANCE_ORG_MRO',
      CAMO: 'CONTINUING_AIRWORTHINESS_CAMO',
      CAO: 'COMBINED_AIRWORTHINESS_CAO',
    };
    return {
      valid: true,
      normalized,
      authority: 'EASA_EU',
      scopeType: scopeMap[easaMatch[1]] || easaMatch[1],
    };
  }
  const faaMatch = normalized.match(/^FAA\.(TC|STC|PMA|TSOA|145)\.[A-Z0-9]{4,12}$/);
  if (faaMatch) {
    return {
      valid: true,
      normalized,
      authority: 'FAA_US',
      scopeType: `FAA_${faaMatch[1]}`,
    };
  }
  const apacMatch = normalized.match(/^(CAAV|CAAS|JCAB|CASA)\.(DOA|POA|AMO|CAMO)\.\d{3,6}$/);
  if (apacMatch) {
    return {
      valid: true,
      normalized,
      authority: 'APAC_CAA',
      scopeType: `${apacMatch[1]}_${apacMatch[2]}`,
    };
  }
  return {
    valid: false,
    normalized,
    reason: 'Organization approval must match EASA.(21J|21G|145|CAMO|CAO).<NNNN>, FAA.(TC|STC|PMA|TSOA|145).<ID>, or (CAAV|CAAS|JCAB|CASA).<TYPE>.<NNN>',
  };
}

// EASA Part-IS (EU 2022/1645 & 2023/203) + DO-326A / DO-355 14-Control Statutory Baseline
const PART_IS_BASELINE_CONTROLS = [
  { code: 'IS.D.OR.200', title: 'Information Security Management System (ISMS) Scope & Governance', category: 'ISMS_GOVERNANCE', mandatory: true, nonWaivable: true },
  { code: 'IS.D.OR.205', title: 'Information Security Risk Assessment (DO-326A / ED-202A Asset & Threat Identification)', category: 'RISK_ASSESSMENT', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.210', title: 'Information Security Risk Treatment & Residual Risk Acceptance', category: 'RISK_TREATMENT', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.215', title: 'Internal Information Security Reporting Scheme (Just Culture)', category: 'REPORTING', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.220', title: 'Information Security Incidents — Detection, Response & Recovery', category: 'INCIDENT_RESPONSE', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.225', title: 'Response to Competent Authority Findings & Corrective Action Plans', category: 'AUTHORITY_OVERSIGHT', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.230', title: 'External Information Security Reporting (72h ECCAIRS2 / Reg. 376/2014)', category: 'EXTERNAL_REPORTING', mandatory: true, nonWaivable: true },
  { code: 'IS.D.OR.235', title: 'Contracting of Information Security Management Activities & Avionics Suppliers', category: 'SUPPLY_CHAIN', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.240', title: 'Personnel Competency, Independence & CVE/DER Authorization', category: 'PERSONNEL', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.245', title: 'Record-Keeping, Archiving & 15-Year Airworthiness Evidence Retention', category: 'RECORD_KEEPING', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.250', title: 'Information Security Management Manual (ISMM) Controlled Revision', category: 'MANUAL', mandatory: true, nonWaivable: false },
  { code: 'IS.D.OR.255', title: 'Changes to the Information Security Management System (Prior Approval Gate)', category: 'CHANGE_MGMT', mandatory: true, nonWaivable: false },
  { code: 'DO-326A-PSECAC', title: 'Plan for Security Aspects of Certification (PSecAC) & Security Accomplishment Summary', category: 'AIRWORTHINESS_SEC', mandatory: true, nonWaivable: false },
  { code: 'DO-355-FLS', title: 'Airborne Field-Loadable Software (ARINC 665 / 827) Distribution & WoW Loading Interlock', category: 'FLS_AIRBORNE', mandatory: true, nonWaivable: false },
];

// EASA Part-IS & DO-356A Aviation Threat Categories Catalog
const AVIATION_THREAT_CATALOG = [
  { id: 'AV-T01', domain: 'FLIGHT_CONTROL_DOMAIN', title: 'Unauthorized manipulation of Fly-By-Wire / Flight Control Computer (FCC) buses (ARINC 429 / AFDX)' },
  { id: 'AV-T02', domain: 'AVIONICS_FLS_LOADING', title: 'Malicious or spoofed ARINC 665 Field-Loadable Software (FLS) / NavDB upload via maintenance port' },
  { id: 'AV-T03', domain: 'SATCOM_ACARS_DATALINK', title: 'Remote exploitation over Ka-Band SATCOM, ACARS, CPDLC, or AeroMACS air-ground datalink' },
  { id: 'AV-T04', domain: 'CABIN_IFE_PASSENGER', title: 'Lateral pivot from Cabin IFE / Passenger Wi-Fi into Aircraft Control Domain (ACD) across diode/gateway' },
  { id: 'AV-T05', domain: 'EFB_GROUND_SYNC', title: 'Compromised Electronic Flight Bag (EFB) or GateLink ground server injecting tainted performance/W&B data' },
  { id: 'AV-T06', domain: 'GNSS_ADSB_SPOOFING', title: 'GNSS/GPS navigation spoofing or ADS-B / Mode-S transponder injection affecting FMS/TCAS' },
  { id: 'AV-T07', domain: 'SUPPLY_CHAIN_LRU', title: 'Tampered Tier-1/Tier-2 LRU firmware, counterfeit FPGA bitstream, or compromised MRO test loader' },
  { id: 'AV-T08', domain: 'AIRPORT_ANSP_OPS', title: 'Ransomware or credential compromise on CAMO maintenance planning, flight dispatch, or ground PKI' },
];

function createProgramBaselineControls(programId, authority = 'EASA_EU', defaultStatus = 'NOT_STARTED') {
  const now = new Date().toISOString();
  return PART_IS_BASELINE_CONTROLS.map((tpl) => ({
    id: randomId('ctl'),
    programId,
    authority,
    code: tpl.code,
    title: tpl.title,
    category: tpl.category,
    mandatory: tpl.mandatory,
    nonWaivable: tpl.nonWaivable,
    status: defaultStatus,
    evidenceRef: defaultStatus === 'PASS' ? `ISMM-${tpl.code}-VERIFIED` : '',
    notes: '',
    updatedBy: 'system',
    updatedAt: now,
  }));
}

// DO-326A / ED-202A & DO-356A / ED-203A Security Risk Assessment (SRA) — SAL 1-3 & DAL A-E Engine
const SAFETY_SEVERITY_MAP = {
  NO_SAFETY_EFFECT: { score: 0, dal: 'DAL_E' },
  MINOR: { score: 1, dal: 'DAL_D' },
  MAJOR: { score: 2, dal: 'DAL_C' },
  HAZARDOUS: { score: 3, dal: 'DAL_B' },
  CATASTROPHIC: { score: 4, dal: 'DAL_A' },
};

const ATTACK_POTENTIAL_WEIGHTS = {
  elapsedTime: { LE_1_DAY: 0, LE_1_WEEK: 1, LE_1_MONTH: 4, LE_6_MONTHS: 10, GT_6_MONTHS: 19 },
  expertise: { LAYMAN: 0, PROFICIENT: 3, EXPERT: 6, MULTIPLE_EXPERTS: 8 },
  knowledge: { PUBLIC: 0, RESTRICTED: 3, CONFIDENTIAL: 7, STRICTLY_CONFIDENTIAL: 11 },
  windowOfOpportunity: { UNLIMITED: 0, EASY: 1, MODERATE: 4, DIFFICULT: 10 },
  equipment: { STANDARD: 0, SPECIALIZED: 4, BESPOKE: 7, MULTIPLE_BESPOKE: 9 },
};

const ATTACK_PATH_MODIFIER = {
  REMOTE_SATCOM_ACARS: 0,
  PASSENGER_IFE_WIFI: 1,
  GROUND_EFB_GATESLINK: 2,
  MAINTENANCE_ARINC615A: 3,
  SUPPLY_CHAIN_LRU: 4,
  PHYSICAL_AVIONICS_BAY: 5,
};

function evaluateSraThreat(input = {}) {
  const safetyEffect = String(input.safetyEffect || 'MINOR').trim().toUpperCase();
  const sevInfo = SAFETY_SEVERITY_MAP[safetyEffect] || SAFETY_SEVERITY_MAP.MINOR;

  const attackPath = String(input.attackPath || 'REMOTE_SATCOM_ACARS').trim().toUpperCase();
  const ap = input.attackPotential || {};
  const elapsed = ATTACK_POTENTIAL_WEIGHTS.elapsedTime[String(ap.elapsedTime || 'LE_1_WEEK').toUpperCase()] ?? 1;
  const expertise = ATTACK_POTENTIAL_WEIGHTS.expertise[String(ap.expertise || 'PROFICIENT').toUpperCase()] ?? 3;
  const knowledge = ATTACK_POTENTIAL_WEIGHTS.knowledge[String(ap.knowledge || 'RESTRICTED').toUpperCase()] ?? 3;
  const windowOpp = ATTACK_POTENTIAL_WEIGHTS.windowOfOpportunity[String(ap.windowOfOpportunity || 'EASY').toUpperCase()] ?? 1;
  const equipment = ATTACK_POTENTIAL_WEIGHTS.equipment[String(ap.equipment || 'STANDARD').toUpperCase()] ?? 0;
  const pathBonus = ATTACK_PATH_MODIFIER[attackPath] ?? 2;

  const totalAttackPotential = elapsed + expertise + knowledge + windowOpp + equipment + pathBonus;

  let feasibility = 'VERY_LOW';
  let feasibilityScore = 1;
  if (totalAttackPotential <= 12) {
    feasibility = 'HIGH';
    feasibilityScore = 4;
  } else if (totalAttackPotential <= 19) {
    feasibility = 'MEDIUM';
    feasibilityScore = 3;
  } else if (totalAttackPotential <= 26) {
    feasibility = 'LOW';
    feasibilityScore = 2;
  }

  // Deterministic DO-356A SAL (0..3) & Risk Level matrix
  let salLevel = 'SAL_0';
  let riskLevel = 'LOW';
  if (sevInfo.score === 4) {
    // CATASTROPHIC (DAL A)
    if (feasibilityScore >= 3) {
      salLevel = 'SAL_3';
      riskLevel = 'UNACCEPTABLE';
    } else if (feasibilityScore === 2) {
      salLevel = 'SAL_3';
      riskLevel = 'HIGH';
    } else {
      salLevel = 'SAL_2';
      riskLevel = 'MEDIUM';
    }
  } else if (sevInfo.score === 3) {
    // HAZARDOUS (DAL B)
    if (feasibilityScore === 4) {
      salLevel = 'SAL_3';
      riskLevel = 'UNACCEPTABLE';
    } else if (feasibilityScore === 3) {
      salLevel = 'SAL_2';
      riskLevel = 'HIGH';
    } else if (feasibilityScore === 2) {
      salLevel = 'SAL_2';
      riskLevel = 'MEDIUM';
    } else {
      salLevel = 'SAL_1';
      riskLevel = 'LOW';
    }
  } else if (sevInfo.score === 2) {
    // MAJOR (DAL C)
    if (feasibilityScore === 4) {
      salLevel = 'SAL_2';
      riskLevel = 'HIGH';
    } else if (feasibilityScore === 3) {
      salLevel = 'SAL_2';
      riskLevel = 'MEDIUM';
    } else {
      salLevel = 'SAL_1';
      riskLevel = 'LOW';
    }
  } else if (sevInfo.score === 1) {
    // MINOR (DAL D)
    if (feasibilityScore === 4) {
      salLevel = 'SAL_1';
      riskLevel = 'MEDIUM';
    } else {
      salLevel = 'SAL_1';
      riskLevel = 'LOW';
    }
  }

  const treatment = String(input.riskTreatment || 'MITIGATE').trim().toUpperCase();
  const mitigated = Boolean(input.mitigationVerified) && treatment === 'MITIGATE';
  const residualRisk =
    mitigated
      ? riskLevel === 'UNACCEPTABLE'
        ? 'MEDIUM'
        : riskLevel === 'HIGH'
          ? 'LOW'
          : 'LOW'
      : riskLevel;

  const blocksAirworthiness =
    residualRisk === 'UNACCEPTABLE' ||
    (salLevel === 'SAL_3' && !mitigated && sevInfo.score >= 3);

  return {
    safetyEffect,
    severityScore: sevInfo.score,
    requiredDal: sevInfo.dal,
    attackPath,
    totalAttackPotential,
    feasibility,
    feasibilityScore,
    salLevel,
    riskLevel,
    riskTreatment: treatment,
    mitigationVerified: mitigated,
    residualRisk,
    blocksAirworthiness,
  };
}

// DO-355 / ARINC 665 / DO-178C Airborne Field-Loadable Software (FLS) Integrity Gate
function evaluateFlsRelease(input = {}) {
  const blockers = [];
  const checks = {};

  const flsCheck = validateFlsPartNumber(input.flsPartNumber);
  checks.validFlsPartNumber = flsCheck.valid;
  if (!flsCheck.valid) blockers.push(`INVALID_FLS_PART_NUMBER: ${flsCheck.reason}`);

  const affectsTypeDesign = Boolean(input.affectsTypeDesign);
  const partNumberChanged =
    Boolean(input.previousFlsPartNumber) &&
    String(input.previousFlsPartNumber).trim().toUpperCase() !== flsCheck.normalized;
  checks.typeDesignPartNumberIncremented = !affectsTypeDesign || partNumberChanged;
  if (!checks.typeDesignPartNumberIncremented) {
    blockers.push('DO-178C/ARINC 665 requires a new FLS Part Number when the load affects Type Design (TC/STC)');
  }

  const prevVer = Number(input.previousSecurityVersion ?? 0);
  const nextVer = Number(input.securityVersion ?? 0);
  checks.antiRollbackMonotonic = Number.isInteger(nextVer) && Number.isInteger(prevVer) && nextVer > prevVer;
  if (!checks.antiRollbackMonotonic) {
    blockers.push(`Anti-downgrade violation: securityVersion (${nextVer}) must strictly exceed previousSecurityVersion (${prevVer})`);
  }

  const sha256Valid = /^[0-9a-f]{64}$/i.test(String(input.packageSha256 || '').trim());
  checks.sha256Valid = sha256Valid;
  if (!sha256Valid) blockers.push('Missing or malformed 64-hex SHA-256 airborne load digest');

  const crcValid = /^[0-9a-f]{8}$/i.test(String(input.luhCrc32 || '').trim());
  checks.arinc665LuhCrc32Valid = crcValid;
  if (!crcValid) blockers.push('Missing or malformed 8-hex ARINC 665 LOAD.LUH CRC-32 checksum');

  checks.arinc827Signed = Boolean(input.arinc827SignaturePresent);
  if (!checks.arinc827Signed) blockers.push('DO-355 / ARINC 827 electronic software distribution signature missing');

  checks.weightOnWheelsInterlock = Boolean(input.weightOnWheelsInterlockVerified);
  if (!checks.weightOnWheelsInterlock) {
    blockers.push('Weight-on-Wheels (WoW) ground-only loading interlock not verified — in-flight load risk');
  }

  checks.rollbackToKnownGoodVerified = Boolean(input.rollbackVerified);
  if (!checks.rollbackToKnownGoodVerified) {
    blockers.push('Deterministic rollback to previous airworthy FLS load on HIL bench not verified');
  }

  const dalLevel = String(input.dalLevel || 'DAL_C').trim().toUpperCase();
  const isHighDal = dalLevel === 'DAL_A' || dalLevel === 'DAL_B';
  checks.mcdcCoverageVerified = !isHighDal || Boolean(input.mcdcCoverageVerified);
  if (!checks.mcdcCoverageVerified) {
    blockers.push(`DO-178C ${dalLevel} requires verified MC/DC structural coverage before FLS release`);
  }

  checks.scrIndependentReview = !isHighDal || Boolean(input.scrApproved);
  if (!checks.scrIndependentReview) {
    blockers.push(`DO-178C ${dalLevel} requires independent Software Conformity Review (SCR) approval`);
  }

  const totalChecks = Object.keys(checks).length;
  const passedChecks = Object.values(checks).filter(Boolean).length;
  const integrityScore = Math.round((passedChecks / totalChecks) * 100);

  return {
    passed: blockers.length === 0,
    dalLevel,
    flsPartNumber: flsCheck.normalized,
    checks,
    blockers,
    integrityScore,
    requiresDerSignoff: isHighDal || affectsTypeDesign,
  };
}

// EASA Part-IS IS.D.OR.230 72-Hour ECCAIRS2 Occurrence Reporting SLA Calculator
function evaluateEccairsSla(occurrence, nowMs = Date.now()) {
  const detectedMs = new Date(occurrence.detectedAt || occurrence.createdAt || nowMs).getTime();
  const deadlineMs = detectedMs + 72 * 3600 * 1000;
  const reportedMs = occurrence.eccairsReportedAt ? new Date(occurrence.eccairsReportedAt).getTime() : null;
  const closed = occurrence.status === 'CLOSED';
  const refMs = reportedMs || (closed ? new Date(occurrence.closedAt || nowMs).getTime() : nowMs);
  const remainingMs = deadlineMs - refMs;
  const hoursRemaining = Math.round((remainingMs / (3600 * 1000)) * 10) / 10;
  const slaBreached = !reportedMs && !closed && nowMs > deadlineMs;
  const reportedLate = Boolean(reportedMs && reportedMs > deadlineMs);
  const severity = String(occurrence.safetyEffect || 'MAJOR').toUpperCase();
  const requiresEmergencyAd =
    severity === 'CATASTROPHIC' ||
    severity === 'HAZARDOUS' ||
    Boolean(occurrence.avionicsIntegrityCompromised);

  return {
    deadlineAt: new Date(deadlineMs).toISOString(),
    hoursRemaining,
    slaBreached,
    reportedLate,
    requiresEmergencyAd,
  };
}

// Exact BigInt Fleet AOG (Aircraft-On-Ground) & Regulatory Penalty Exposure Calculator
function computeFleetAogExposure(programs = [], openOccurrences = []) {
  let totalFleetAircraft = 0n;
  let totalAogExposureCents = 0n;
  let totalRegulatoryPenaltyCents = 0n;

  const overdueByProgram = new Map();
  for (const occ of openOccurrences) {
    const sla = evaluateEccairsSla(occ);
    if (sla.slaBreached || occ.safetyEffect === 'CATASTROPHIC' || occ.safetyEffect === 'HAZARDOUS') {
      overdueByProgram.set(occ.programId, (overdueByProgram.get(occ.programId) || 0) + 1);
    }
  }

  for (const prog of programs) {
    const aircraft = BigInt(Math.max(0, Math.floor(Number(prog.fleetAircraftCount || 0))));
    const dailyAogCents = BigInt(Math.max(0, Math.floor(Number(prog.aogDailyCostCents || 15000000)))); // default $150,000/day per aircraft
    const groundedDays = BigInt(Math.max(0, Math.floor(Number(prog.estimatedGroundedDays || 3))));
    totalFleetAircraft += aircraft;

    const riskEvents = BigInt(overdueByProgram.get(prog.id) || 0);
    if (!prog.ismsCertified || riskEvents > 0n) {
      totalAogExposureCents += aircraft * dailyAogCents * groundedDays;
      // EASA / FAA statutory civil penalty baseline: $500,000 (50_000_000 cents) per uncertified program or breached 72h occurrence
      const penaltyUnits = (!prog.ismsCertified ? 1n : 0n) + riskEvents;
      totalRegulatoryPenaltyCents += penaltyUnits * 50000000n;
    }
  }

  const combinedCents = totalAogExposureCents + totalRegulatoryPenaltyCents;
  return {
    totalFleetAircraft: totalFleetAircraft.toString(),
    totalAogExposureCents: totalAogExposureCents.toString(),
    totalRegulatoryPenaltyCents: totalRegulatoryPenaltyCents.toString(),
    combinedExposureCents: combinedCents.toString(),
    combinedExposureUsd: formatBigIntCentsUsd(combinedCents),
  };
}

function formatBigIntCentsUsd(centsBig) {
  const neg = centsBig < 0n;
  const abs = neg ? -centsBig : centsBig;
  const dollars = abs / 100n;
  const cents = (abs % 100n).toString().padStart(2, '0');
  return `${neg ? '-' : ''}$${dollars.toString()}.${cents}`;
}

// Crew / Passenger PII Blocker (prevents PNR, passport, SSN, personal email, credit cards in airworthiness payloads)
const PII_PATTERNS = [
  { name: 'SSN', regex: /\b\d{3}-\d{2}-\d{4}\b/ },
  { name: 'PAYMENT_CARD', regex: /\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{3,4}\b/ },
  { name: 'PASSPORT_ID', regex: /\bPASSPORT\s*[:#-]?\s*[A-Z0-9]{6,10}\b/i },
  { name: 'PASSENGER_PNR', regex: /\bPNR\s*[:#-]?\s*[A-Z0-9]{6}\b/i },
  { name: 'PERSONAL_EMAIL', regex: /\b[A-Z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|icloud)\.com\b/i },
];

function scanForCrewPassengerPii(obj, pathPrefix = '', findings = []) {
  if (obj === null || obj === undefined) return { hasPii: findings.length > 0, findings };
  if (typeof obj === 'string') {
    for (const pat of PII_PATTERNS) {
      if (pat.regex.test(obj)) {
        findings.push(`${pat.name}@${pathPrefix || 'root'}`);
      }
    }
    return { hasPii: findings.length > 0, findings };
  }
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => scanForCrewPassengerPii(item, `${pathPrefix}[${idx}]`, findings));
    return { hasPii: findings.length > 0, findings };
  }
  if (typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      if (/^(passportNumber|passengerName|pnrCode|crewSsn|pilotMedicalId)$/i.test(k) && v) {
        findings.push(`FORBIDDEN_PII_FIELD:${pathPrefix ? `${pathPrefix}.` : ''}${k}`);
        continue;
      }
      scanForCrewPassengerPii(v, pathPrefix ? `${pathPrefix}.${k}` : k, findings);
    }
  }
  return { hasPii: findings.length > 0, findings };
}

module.exports = {
  PART_IS_BASELINE_CONTROLS,
  AVIATION_THREAT_CATALOG,
  computeCrc32Hex,
  validateIcao24,
  validateFlsPartNumber,
  validateOrgApproval,
  createProgramBaselineControls,
  evaluateSraThreat,
  evaluateFlsRelease,
  evaluateEccairsSla,
  computeFleetAogExposure,
  formatBigIntCentsUsd,
  scanForCrewPassengerPii,
};
