'use strict';

const SHA256_RE = /^[0-9a-f]{64}$/i;

const EXPORT_DIVISIONS = new Set([
  'US_DEFENSE_AEROSPACE',
  'US_SPACE_LAUNCH_SAT',
  'US_SEMICONDUCTOR_DUALUSE',
  'US_NAVAL_AUTONOMOUS',
  'NATO_AUKUS_TAA',
  'COMMERCIAL_EAR_GLOBAL',
]);

// 22 CFR §126.1 ITAR Proscribed / Arms-Embargoed Destinations (ISO 3166-1 alpha-2)
const PROSCRIBED_126_1_COUNTRIES = new Set([
  'AF', 'BY', 'CF', 'CN', 'CU', 'CD', 'ER', 'HT', 'IR', 'IQ',
  'KH', 'KP', 'LB', 'LY', 'MM', 'NI', 'RU', 'SO', 'SD', 'SS',
  'SY', 'VE', 'YE', 'ZW',
]);

const VALID_USML_ROMAN = new Set([
  'I', 'II', 'III', 'IV', 'V', 'VI', 'VII', 'VIII', 'IX', 'X',
  'XI', 'XII', 'XIII', 'XIV', 'XV', 'XVI', 'XVII', 'XVIII', 'XIX', 'XX', 'XXI',
]);

const ECCN_REASON_MAP = {
  0: 'National Security (NS)',
  1: 'Missile Technology (MT)',
  2: 'Nuclear Nonproliferation (NP)',
  3: 'Chemical & Biological (CB)',
  5: 'USML-Transferred / 500-Series',
  6: '600-Series Munitions Control',
  9: 'Anti-Terrorism / Unilateral (AT)',
};

const ITAR_CONTROLS_TEMPLATE = [
  {
    code: 'ITAR-REG-1',
    pillar: 'DDTC_REGISTRATION',
    title: '22 CFR §122.1 Active DDTC Manufacturer/Exporter Registration & Annual Renewal',
    regulation: 'US ITAR 22 CFR Part 122',
    nonWaivable: false,
  },
  {
    code: 'ITAR-REG-2',
    pillar: 'DDTC_REGISTRATION',
    title: '22 CFR §120.67 Designated US-Person Empowered Official (EO) & Binding Authority',
    regulation: 'US ITAR 22 CFR §120.67',
    nonWaivable: false,
  },
  {
    code: 'ITAR-126-1',
    pillar: 'DEEMED_EXPORT_SCREENING',
    title: '22 CFR §126.1 Zero-Tolerance Arms-Embargoed / Proscribed Country Access Prohibition',
    regulation: 'US ITAR 22 CFR §126.1',
    nonWaivable: true,
  },
  {
    code: 'ITAR-DE-2',
    pillar: 'DEEMED_EXPORT_SCREENING',
    title: '22 CFR §120.50 / 15 CFR §734.13 Pre-Access Citizenship Verification & Deemed-Export Gate',
    regulation: 'US ITAR / EAR Deemed Export',
    nonWaivable: false,
  },
  {
    code: 'ITAR-TCP-1',
    pillar: 'TCP_ACCESS_CONTROL',
    title: 'Written Technology Control Plan (TCP), Technical Data Marking & Physical/Logical Segregation',
    regulation: 'US ITAR / NISPOM / BIS TCP',
    nonWaivable: false,
  },
  {
    code: 'ITAR-TCP-2',
    pillar: 'TCP_ACCESS_CONTROL',
    title: 'Annual Mandatory ITAR/EAR Export Compliance Training & Foreign-Visitor Escort Ledger',
    regulation: 'US ITAR 22 CFR Part 122 / BIS',
    nonWaivable: false,
  },
  {
    code: 'ITAR-CLD-1',
    pillar: 'US_SOVEREIGN_CLOUD',
    title: '22 CFR §120.54 End-to-End FIPS 140-3 Encryption & Zero Foreign-Sysadmin Key Custody',
    regulation: 'US ITAR 22 CFR §120.54(a)(5)',
    nonWaivable: false,
  },
  {
    code: 'ITAR-CLD-2',
    pillar: 'US_SOVEREIGN_CLOUD',
    title: 'US-Soil Sovereign Hosting (GovCloud / GCC High / On-Prem) with Geo-IP Enforcement',
    regulation: 'US ITAR 22 CFR §120.54 / DFARS',
    nonWaivable: false,
  },
  {
    code: 'ITAR-LIC-1',
    pillar: 'LICENSE_TAA_TRACKING',
    title: '22 CFR Part 124 Technical Assistance Agreement (TAA) & DSP-5 Proviso/Expiry Tracking',
    regulation: 'US ITAR 22 CFR Parts 123-124',
    nonWaivable: false,
  },
  {
    code: 'ITAR-LIC-2',
    pillar: 'LICENSE_TAA_TRACKING',
    title: '22 CFR §122.5 Five-Year Immutable Export & Technical Data Transaction Recordkeeping',
    regulation: 'US ITAR 22 CFR §122.5 / 15 CFR §762',
    nonWaivable: false,
  },
  {
    code: 'ITAR-VSD-1',
    pillar: 'VSD_BREACH_REPORTING',
    title: '22 CFR §127.12 / §126.1(e)(2) Mandatory 5-Day DDTC Initial Notification & 60-Day VSD Filing',
    regulation: 'US ITAR 22 CFR §127.12 / §126.1(e)(2)',
    nonWaivable: true,
  },
  {
    code: 'ITAR-VSD-2',
    pillar: 'VSD_BREACH_REPORTING',
    title: 'Sub-Tier Defense Supplier Flow-Down Verification & Unauthorized-Export Kill-Switch',
    regulation: 'US ITAR 22 CFR §123.9 / EAR',
    nonWaivable: false,
  },
];

const NON_WAIVABLE_CONTROLS = new Set(
  ITAR_CONTROLS_TEMPLATE.filter((c) => c.nonWaivable).map((c) => c.code)
);

function isValidSha256(digest) {
  return typeof digest === 'string' && SHA256_RE.test(digest.trim());
}

function validateDdtcCode(rawCode) {
  const cleaned = String(rawCode || '')
    .trim()
    .toUpperCase()
    .replace(/\s+/g, '');
  const m = cleaned.match(/^([MKB])-?(\d{5})$/);
  if (!m) {
    return {
      valid: false,
      input: rawCode,
      reason: 'DDTC Registrant Code must be M-NNNNN (Manufacturer/Exporter), K-NNNNN (Broker), or B-NNNNN',
    };
  }
  if (m[2] === '00000') {
    return { valid: false, input: rawCode, reason: 'All-zero DDTC registrant number is invalid' };
  }
  const typeMap = { M: 'MANUFACTURER_EXPORTER', K: 'BROKER', B: 'BOTH_MANUFACTURER_BROKER' };
  return {
    valid: true,
    normalized: `${m[1]}-${m[2]}`,
    registrantType: typeMap[m[1]],
  };
}

function validateUsmlOrEccn(rawCode) {
  const cleaned = String(rawCode || '')
    .trim()
    .toUpperCase()
    .replace(/\s+/g, '');
  if (!cleaned) {
    return { valid: false, input: rawCode, reason: 'USML category or BIS ECCN is required' };
  }

  if (cleaned === 'EAR99') {
    return {
      valid: true,
      regime: 'EAR',
      normalized: 'EAR99',
      category: 'EAR99',
      controlReason: 'General Commercial Dual-Use (No CCL Listing)',
    };
  }

  // USML Category I..XXI with optional paragraph/subparagraph e.g. USML-IV(a)(1), USML-XI(c)
  const usml = cleaned.match(/^USML-([IVX]+)(?:\(([a-z0-9]+)\))?(?:\(([a-z0-9]+)\))?$/i);
  if (usml) {
    const roman = usml[1].toUpperCase();
    if (!VALID_USML_ROMAN.has(roman)) {
      return { valid: false, input: rawCode, reason: `Invalid USML Category "${roman}" (must be I–XXI)` };
    }
    return {
      valid: true,
      regime: 'ITAR',
      normalized: cleaned,
      category: `USML-${roman}`,
      controlReason: 'US Munitions List Defense Article / Technical Data (22 CFR Part 121)',
    };
  }

  // BIS ECCN: [0-9][A-E][0-9]{3} e.g. 3E001, 9E003, 5A002, 0A606
  const eccn = cleaned.match(/^([0-9])([A-E])([0-9])([0-9]{2})$/);
  if (eccn) {
    const reasonDigit = Number(eccn[3]);
    if (!ECCN_REASON_MAP[reasonDigit]) {
      return { valid: false, input: rawCode, reason: `Unsupported ECCN reason-of-control digit "${eccn[3]}"` };
    }
    return {
      valid: true,
      regime: 'EAR',
      normalized: cleaned,
      category: `CCL Category ${eccn[1]} / Group ${eccn[2]}`,
      controlReason: ECCN_REASON_MAP[reasonDigit],
    };
  }

  return {
    valid: false,
    input: rawCode,
    reason: 'Must match USML-<I..XXI>[(p)][(s)] (e.g. USML-IV(a)(1)), BIS ECCN (e.g. 3E001), or EAR99',
  };
}

// Official DLA CAGE / NCAGE 5-char validator (excludes confusable I and O)
function validateCageCode(rawCode) {
  const cleaned = String(rawCode || '')
    .trim()
    .toUpperCase();
  if (!/^[A-HJ-NP-Z0-9]{5}$/.test(cleaned)) {
    return {
      valid: false,
      input: rawCode,
      reason: 'DLA CAGE/NCAGE code must be 5 alphanumeric characters excluding letters I and O (e.g. 1ABC9)',
    };
  }
  if (/^00000$/.test(cleaned)) {
    return { valid: false, input: rawCode, reason: 'All-zero CAGE code is invalid' };
  }
  return { valid: true, normalized: cleaned };
}

function isProscribed1261Country(countryCode) {
  const cc = String(countryCode || '').trim().toUpperCase();
  return PROSCRIBED_126_1_COUNTRIES.has(cc);
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dollarStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dollarStr}.${cents.toString().padStart(2, '0')}`;
}

function classifyExportProgramScope(input = {}) {
  const jurisdiction = validateUsmlOrEccn(input.classificationCode || 'USML-IV(a)(1)');
  const isItar = jurisdiction.valid ? jurisdiction.regime === 'ITAR' : true;
  const violationCount = Math.max(1, Number(input.projectedViolationCount || 3));
  const transactionValueUsd = Math.max(0, Number(input.transactionValueUsd || 500000));

  const tier = isItar
    ? 'ITAR_USML_DEFENSE_PROGRAM'
    : jurisdiction.normalized === 'EAR99'
      ? 'EAR99_STANDARD_COMMERCIAL'
      : 'EAR_CCL_DUALUSE_CONTROLLED';

  const requiredRegimes = isItar
    ? ['US_ITAR_22CFR_120_130', 'US_ITAR_22CFR_126_1', 'DDTC_VSD_22CFR_127_12']
    : ['US_EAR_15CFR_730_774', 'BIS_DEEMED_EXPORT_734_13'];

  // Exact BigInt USD-cent statutory penalty exposure:
  // ITAR 22 CFR §127.10 = $1,238,892 per violation (123889200n cents)
  // EAR 15 CFR §764.3 = max($364,992 per violation, 2x transaction value)
  const itarPenaltyUsdCents = isItar ? 123889200n * BigInt(violationCount) : 0n;
  const earFixed = 36499200n * BigInt(violationCount);
  const earDoubleTx = BigInt(Math.round(transactionValueUsd)) * 100n * 2n;
  const earPenaltyUsdCents = !isItar ? (earFixed > earDoubleTx ? earFixed : earDoubleTx) : 0n;
  const totalExposureUsdCents = itarPenaltyUsdCents + earPenaltyUsdCents;

  return {
    tier,
    regime: isItar ? 'ITAR' : 'EAR',
    requiredRegimes,
    financialExposure: {
      itarPenaltyUsdCents: itarPenaltyUsdCents.toString(),
      earPenaltyUsdCents: earPenaltyUsdCents.toString(),
      totalExposureUsdCents: totalExposureUsdCents.toString(),
      totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
    },
  };
}

function evaluateTechDataEnclave(enclave) {
  const issues = [];
  if (!enclave.usPersonSysAdminsOnly) {
    issues.push({
      code: 'FOREIGN_SYSADMIN_ACCESS',
      message: '22 CFR §120.54 violation: ITAR technical data enclave must restrict sysadmin/key access to US Persons only',
    });
  }
  if (!enclave.fips1403Encrypted) {
    issues.push({
      code: 'NO_FIPS_140_3_E2EE',
      message: '22 CFR §120.54(a)(5) violation: FIPS 140-3 end-to-end encryption required for cloud technical data',
    });
  }
  if (!enclave.usSoilOnlyHosting) {
    issues.push({
      code: 'NON_US_SOIL_HOSTING',
      message: 'ITAR enclave must be hosted exclusively on US-soil infrastructure (GovCloud / GCC High / On-Prem)',
    });
  }
  if (!enclave.zero1261Access) {
    issues.push({
      code: 'PROSCRIBED_126_1_EXPOSURE',
      message: '22 CFR §126.1 violation: enclave cannot route through or allow access from proscribed §126.1 destinations',
    });
  }
  if (!enclave.tcpBannerEnforced) {
    issues.push({
      code: 'TCP_MARKING_MISSING',
      message: 'Export control warning banner and USML/ECCN document markings must be enforced',
    });
  }
  if (!isValidSha256(enclave.dlpPolicySha256)) {
    issues.push({
      code: 'INVALID_DLP_POLICY_SHA256',
      message: 'DLP / access-control policy SHA-256 digest must be a valid 64-hex string',
    });
  }
  return { compliant: issues.length === 0, issues };
}

function evaluateTcpAudit(audit) {
  const issues = [];
  if (!audit.empoweredOfficialDesignated) {
    issues.push({
      code: 'EMPOWERED_OFFICIAL_MISSING',
      message: '22 CFR §120.67 requires a designated US-Person Empowered Official',
    });
  }
  if (!audit.jurisdictionMatrixCurrent) {
    issues.push({
      code: 'USML_ECCN_MATRIX_STALE',
      message: 'Commodity Jurisdiction (CJ) / USML-ECCN classification matrix is outdated',
    });
  }
  if (!audit.foreignPersonSegregationVerified) {
    issues.push({
      code: 'FOREIGN_PERSON_SEGREGATION_GAP',
      message: 'Logical/physical segregation of Foreign Persons from ITAR repositories failed verification',
    });
  }
  const trainDays = Number(audit.daysSinceLastTrainingAudit);
  if (!Number.isFinite(trainDays) || trainDays < 0 || trainDays > 365) {
    issues.push({
      code: 'ANNUAL_ITAR_AUDIT_OVERDUE',
      message: `Annual TCP audit & ITAR training overdue (<=365d required; reported ${audit.daysSinceLastTrainingAudit}d)`,
    });
  }
  if (Number(audit.open1261Findings || 0) > 0) {
    issues.push({
      code: 'OPEN_126_1_FINDINGS',
      message: `${audit.open1261Findings} unresolved 22 CFR §126.1 / DDTC audit finding(s) remain open`,
    });
  }
  if (!isValidSha256(audit.tcpPlanSha256)) {
    issues.push({
      code: 'INVALID_TCP_SHA256',
      message: 'Signed Technology Control Plan (TCP) SHA-256 digest must be a valid 64-hex string',
    });
  }
  return { compliant: issues.length === 0, issues };
}

function evaluateDeemedExportRequest(reqItem) {
  const issues = [];
  const cc = String(reqItem.nationalityCountryCode || '').trim().toUpperCase();
  const isUsPerson = Boolean(reqItem.verifiedUsPerson);

  if (!isUsPerson && isProscribed1261Country(cc)) {
    issues.push({
      code: 'ITAR_126_1_PROSCRIBED_COUNTRY',
      message: `22 CFR §126.1 HARD BLOCK: Nationality "${cc}" is a proscribed arms-embargoed destination`,
    });
  }
  if (!isUsPerson && !reqItem.validLicenseOrTaaRef) {
    issues.push({
      code: 'MISSING_DDTC_TAA_DSP5_LICENSE',
      message: 'Foreign Person requires an active DDTC DSP-5/TAA or BIS deemed-export license before technical data access',
    });
  }
  if (!reqItem.empoweredOfficialAuthorized) {
    issues.push({
      code: 'EO_AUTHORIZATION_MISSING',
      message: 'Empowered Official pre-access authorization is required under TCP',
    });
  }
  if (!reqItem.scopedRepoIsolationVerified) {
    issues.push({
      code: 'SCOPED_REPO_ISOLATION_MISSING',
      message: 'Repository/folder boundary isolation must be verified prior to granting access',
    });
  }
  return { compliant: issues.length === 0, issues };
}

function computeVsdClocks(incident, nowMs = Date.now()) {
  const detectedMs = new Date(incident.detectedAt || incident.createdAt || nowMs).getTime();
  const elapsedHours = Math.max(0, (nowMs - detectedMs) / (3600 * 1000));
  const ddtc5DayDeadlineIso = new Date(detectedMs + 5 * 24 * 3600 * 1000).toISOString();
  const full60DayVsdDeadlineIso = new Date(detectedMs + 60 * 24 * 3600 * 1000).toISOString();

  const initial5dOverdue = !incident.ddtcInitialNoticeAt && elapsedHours > 120;
  const full60dOverdue = !incident.fullVsdSubmittedAt && elapsedHours > 60 * 24;

  return {
    elapsedHours: Number(elapsedHours.toFixed(2)),
    ddtc5DayDeadlineIso,
    full60DayVsdDeadlineIso,
    ddtcInitialStatus: incident.ddtcInitialNoticeAt ? 'FILED' : initial5dOverdue ? 'OVERDUE' : 'PENDING',
    full60dVsdStatus: incident.fullVsdSubmittedAt ? 'SUBMITTED' : full60dOverdue ? 'OVERDUE' : 'PENDING',
    anyOverdue: initial5dOverdue || full60dOverdue,
  };
}

module.exports = {
  EXPORT_DIVISIONS,
  PROSCRIBED_126_1_COUNTRIES,
  ITAR_CONTROLS_TEMPLATE,
  NON_WAIVABLE_CONTROLS,
  isValidSha256,
  validateDdtcCode,
  validateUsmlOrEccn,
  validateCageCode,
  isProscribed1261Country,
  formatUsdCents,
  classifyExportProgramScope,
  evaluateTechDataEnclave,
  evaluateTcpAudit,
  evaluateDeemedExportRequest,
  computeVsdClocks,
};
