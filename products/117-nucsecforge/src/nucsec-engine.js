'use strict';

const NUCLEAR_REGIONS = [
  'US_NRC_REGION_I',
  'US_NRC_REGION_II',
  'US_NRC_REGION_III',
  'US_NRC_REGION_IV',
  'EU_IAEA_EURATOM',
  'APAC_CNSC_NRA',
];

const REGULATORS = [
  'US_NRC_NSIR',
  'UK_ONR_SYAPS',
  'FR_ASN_IRSN',
  'CA_CNSC_CSA_N290_7',
  'IAEA_NSS17_IEC62645',
  'JP_NRA_NUCLEAR',
];

// Official IAEA PRIS (Power Reactor Information System) Member State Country Catalog
const KNOWN_IAEA_COUNTRIES = {
  US: { country: 'United States', region: 'US_NRC_REGION_I' },
  FR: { country: 'France', region: 'EU_IAEA_EURATOM' },
  GB: { country: 'United Kingdom', region: 'EU_IAEA_EURATOM' },
  FI: { country: 'Finland', region: 'EU_IAEA_EURATOM' },
  SE: { country: 'Sweden', region: 'EU_IAEA_EURATOM' },
  DE: { country: 'Germany', region: 'EU_IAEA_EURATOM' },
  BE: { country: 'Belgium', region: 'EU_IAEA_EURATOM' },
  NL: { country: 'Netherlands', region: 'EU_IAEA_EURATOM' },
  ES: { country: 'Spain', region: 'EU_IAEA_EURATOM' },
  CZ: { country: 'Czech Republic', region: 'EU_IAEA_EURATOM' },
  CA: { country: 'Canada', region: 'APAC_CNSC_NRA' },
  JP: { country: 'Japan', region: 'APAC_CNSC_NRA' },
  KR: { country: 'South Korea', region: 'APAC_CNSC_NRA' },
  AE: { country: 'United Arab Emirates', region: 'APAC_CNSC_NRA' },
  VN: { country: 'Vietnam', region: 'APAC_CNSC_NRA' },
};

const NUCLEAR_FACILITY_DOMAINS = {
  COMMERCIAL_LWR_NPP: {
    label: 'Commercial Light-Water Reactor (PWR / BWR) Nuclear Power Plant',
    statuteRef: 'US NRC 10 CFR 73.54 / RG 5.71 / NEI 08-09 / 10 CFR 73.77',
    safetyCritical: true,
    defaultDailyOutageLossUsd: 1250000,
    defaultOutageDays: 4,
    capacityUnit: 'MWe',
  },
  SMALL_MODULAR_REACTOR_SMR: {
    label: 'Small Modular Reactor (SMR) & Gen-IV Advanced Reactor Station',
    statuteRef: 'US NRC 10 CFR 73.54 / 10 CFR Part 53 / IEC 62645 / IAEA NSS-17',
    safetyCritical: true,
    defaultDailyOutageLossUsd: 480000,
    defaultOutageDays: 3,
    capacityUnit: 'MWe',
  },
  NUCLEAR_FUEL_CYCLE_ENRICHMENT: {
    label: 'Uranium Enrichment, Fuel Fabrication & Nuclear Reprocessing Facility',
    statuteRef: 'US NRC 10 CFR Part 70 / 10 CFR 73.53 / IAEA NSS-17 / IEC 62645',
    safetyCritical: true,
    defaultDailyOutageLossUsd: 620000,
    defaultOutageDays: 3,
    capacityUnit: 'tSWU',
  },
  SPENT_FUEL_ISFSI_STORAGE: {
    label: 'Independent Spent Fuel Storage Installation (ISFSI) & Dry-Cask Site',
    statuteRef: 'US NRC 10 CFR Part 72 / 10 CFR 73.51 / RG 5.71',
    safetyCritical: true,
    defaultDailyOutageLossUsd: 220000,
    defaultOutageDays: 2,
    capacityUnit: 'MTHM',
  },
  RESEARCH_TEST_REACTOR: {
    label: 'University / National Research & Test Reactor Facility',
    statuteRef: 'US NRC 10 CFR 73.67 / IAEA NSS-17 / IEC 62645',
    safetyCritical: false,
    defaultDailyOutageLossUsd: 140000,
    defaultOutageDays: 2,
    capacityUnit: 'MWth',
  },
  MEDICAL_ISOTOPE_PRODUCTION: {
    label: 'Mo-99 / Medical Radioisotope Production & Target Processing Facility',
    statuteRef: 'US NRC 10 CFR Part 50/70 / IAEA NSS-17 / IEC 62645',
    safetyCritical: true,
    defaultDailyOutageLossUsd: 390000,
    defaultOutageDays: 2,
    capacityUnit: 'Ci/wk',
  },
};

// 12 Mandatory US NRC 10 CFR 73.54 / RG 5.71 / NEI 08-09 & IAEA NSS-17 / IEC 62645 Controls
const NUC_SEC_CONTROLS_TEMPLATE = [
  {
    code: 'NUC-DCSA-1',
    pillar: 'DCSA_AIRGAP',
    title: '10 CFR 73.54 / RG 5.71 — 5-Level Defensive Cyber Security Architecture (Levels 0-4) & Hardware Unidirectional Data Diode Isolation',
    standardRef: '10 CFR 73.54(c)(2) / NRC RG 5.71 §C.3.2 / NEI 08-09 §4.3',
    mandatory: true,
  },
  {
    code: 'NUC-DCSA-2',
    pillar: 'DCSA_AIRGAP',
    title: 'NEI 08-09 App. D — Deterministic Boundary Protection, Zero Inbound Traffic to Level 4 Safety/EP CDAs & Air-Gap Verification',
    standardRef: 'NEI 08-09 App. D §1.1 / IEC 62645 §6.3 (S1 Security Degree)',
    mandatory: true,
  },
  {
    code: 'NUC-CDA-1',
    pillar: 'CDA_HARDENING',
    title: '10 CFR 73.54(b)(1) — Complete Critical Digital Asset (CDA) Inventory (SSEP: Safety, Security, EP, BOP) & Hardened Baselines',
    standardRef: '10 CFR 73.54(b)(1) / NEI 13-10 Cyber Security Control Assessments',
    mandatory: true,
  },
  {
    code: 'NUC-CDA-2',
    pillar: 'CDA_HARDENING',
    title: 'RG 5.71 C.3.1 — Physical USB/Serial Port Blocking, Hardware Run/Program Key-Switches & Local-Only Class 1E Maintenance',
    standardRef: 'NRC RG 5.71 App. B §1 / IEC 62645 / IAEA NSS-17',
    mandatory: true,
  },
  {
    code: 'NUC-PMMD-1',
    pillar: 'PMMD_SUPPLY_CHAIN',
    title: 'NEI 08-09 App. E §1.19 — Portable Media & Mobile Device (PMMD) Dual-Engine Air-Gapped Malware Scanning Kiosk Gate',
    standardRef: 'NEI 08-09 App. E §1.19 / RG 5.71 App. B §4.1 (PMMD Control)',
    mandatory: true,
  },
  {
    code: 'NUC-PMMD-2',
    pillar: 'PMMD_SUPPLY_CHAIN',
    title: '10 CFR 73.54(c)(1) & 10 CFR Part 21 — Class 1E Digital I&C Supply-Chain Provenance, Signed Firmware SBOM & Cyber FAT (CFAT)',
    standardRef: '10 CFR Part 21 / RG 5.71 App. C §12 / IEC 62645 Supply Chain',
    mandatory: true,
  },
  {
    code: 'NUC-MON-1',
    pillar: 'CONTINUOUS_MON',
    title: 'RG 5.71 C.3.3 — Unidirectional Outbound SIEM Telemetry from Levels 2-4 & 36-Month Immutable Nuclear Security Log Retention',
    standardRef: 'NRC RG 5.71 App. B §2 / NEI 08-09 App. D §2 (Audit Logs)',
    mandatory: true,
  },
  {
    code: 'NUC-MON-2',
    pillar: 'CONTINUOUS_MON',
    title: 'NEI 08-09 App. E §3.4 — CSAT Periodic Vulnerability Assessment & 30-Day Critical / 60-Day High Remediation or Compensating Controls',
    standardRef: 'NEI 08-09 App. E §3.4 / IAEA NSS-17 Periodic Assessment',
    mandatory: true,
  },
  {
    code: 'NUC-CHG-1',
    pillar: 'CLASS1E_CHANGE',
    title: '10 CFR 50.59 / RG 5.71 — Cyber Security Impact Analysis (CSIA) & Plant Operations Review Committee (PORC) Dual-Control Approval',
    standardRef: '10 CFR 50.59 / RG 5.71 §C.4.2 (Configuration Management)',
    mandatory: true,
  },
  {
    code: 'NUC-CHG-2',
    pillar: 'CLASS1E_CHANGE',
    title: 'RG 5.71 C.3.10 — Air-Gapped Golden Backup Recovery Media & Tested Off-Line Class 1E Safety PLC Restoration Procedures',
    standardRef: 'NRC RG 5.71 App. C §9 / NEI 08-09 App. E §9 (Contingency)',
    mandatory: true,
  },
  {
    code: 'NUC-INC-1',
    pillar: 'NRC7377_INCIDENT',
    title: '10 CFR 73.77 Cyber Security Event Notification — 1-Hour Active Cyber Attack, 4-Hour SSEP Adverse Impact & 8-Hour Tampering Clocks',
    standardRef: '10 CFR 73.77(a)(1)-(3) / NRC RG 5.83 / IAEA NSS-17 Reporting',
    mandatory: true,
  },
  {
    code: 'NUC-INC-2',
    pillar: 'NRC7377_INCIDENT',
    title: 'SSEP Manual Reactor Trip / Safe-Shutdown Continuity & 10 CFR 73.21 Safeguards Information (SGI) Cryptographic Protection',
    standardRef: '10 CFR 73.54(a)(1) / 10 CFR 73.21 (SGI Protection)',
    mandatory: true,
  },
];

const AUDIT_STAGES = [
  'NRC_TRIENNIAL_CYBER_INSPECTION',
  'NEI_08_09_CSP_ANNUAL_REVIEW',
  'IAEA_IPPAS_CYBER_MISSION',
  'PMMD_KIOSK_PENETRATION_AUDIT',
  'SSEP_MANUAL_FALLBACK_DRILL',
];

const INCIDENT_CATEGORIES = [
  'ACTIVE_CYBER_ATTACK_SSEP',
  'ATTEMPTED_LEVEL4_INTRUSION',
  'PMMD_MALWARE_KIOSK_DETECTION',
  'DATA_DIODE_BYPASS_TAMPERING',
  'CLASS1E_FIRMWARE_ANOMALY',
  'SGI_SAFEGUARDS_INFO_EXPOSURE',
];

const NOTIFICATION_TIERS = {
  TIER_1H_ACTIVE_ATTACK: { hours: 1, citation: '10 CFR 73.77(a)(1) — 1-Hour NRC Operations Center Active Cyber Attack Clock' },
  TIER_4H_ADVERSE_SSEP: { hours: 4, citation: '10 CFR 73.77(a)(2) — 4-Hour NRC Adverse SSEP Impact / Attempted Attack Clock' },
  TIER_8H_TAMPERING_SUSPICIOUS: { hours: 8, citation: '10 CFR 73.77(a)(3) — 8-Hour NRC Suspicious Activity / Tampering Clock' },
};

// Official US NRC 8-Digit Docket Number Validator
// Accepts: 05000348, 50-348, 050-00348 (Part 50), 05200025 / 52-025 (Part 52), 07003103 / 70-3103 (Part 70), 07200010 / 72-010 (Part 72)
function validateNrcDocket(raw) {
  const trimmed = String(raw || '').trim().toUpperCase();
  if (!trimmed) {
    return { valid: false, normalized: '', reason: 'NRC Docket Number is required (e.g. 05000348, 50-348, 05200025, or 07003103)' };
  }

  let part = null;
  let seq = null;

  const hyphenMatch = trimmed.match(/^(?:DOCKET[-\s]*)?0?(50|52|70|72)-(\d{1,5})$/);
  if (hyphenMatch) {
    part = `0${hyphenMatch[1]}`;
    seq = hyphenMatch[2].padStart(5, '0');
  } else {
    const digits = trimmed.replace(/[\s-]+/g, '');
    if (/^(050|052|070|072)\d{5}$/.test(digits)) {
      part = digits.slice(0, 3);
      seq = digits.slice(3, 8);
    }
  }

  if (!part || !seq) {
    return {
      valid: false,
      normalized: trimmed,
      reason: 'US NRC Docket must be an 8-digit code starting with 050 (Part 50), 052 (Part 52), 070 (Part 70), or 072 (Part 72), or hyphenated form (e.g. 50-348)',
    };
  }

  if (seq === '00000') {
    return {
      valid: false,
      normalized: `${part}${seq}`,
      reason: `NRC Docket sequence "${seq}" cannot be all zeroes`,
    };
  }

  const cfrMap = {
    '050': '10 CFR Part 50 (Commercial Power / Research Reactor)',
    '052': '10 CFR Part 52 (Combined License / AP1000 / SMR)',
    '070': '10 CFR Part 70 (Special Nuclear Material / Fuel Cycle)',
    '072': '10 CFR Part 72 (Independent Spent Fuel Storage ISFSI)',
  };

  return {
    valid: true,
    normalized: `${part}${seq}`,
    formatted: `${part}-${seq}`,
    cfrPart: part,
    cfrDescription: cfrMap[part],
    sequenceNumber: Number(seq),
  };
}

// Official IAEA PRIS (Power Reactor Information System) Unit / Facility Identifier Validator
// Format: CC-NNNN or PRIS-CC-NNNN (e.g. US-0348, FR-0074, GB-0024, CA-0018, JP-0055)
function validateIaeaPrisId(raw) {
  const trimmed = String(raw || '').trim().toUpperCase();
  const match = trimmed.match(/^(?:PRIS-)?([A-Z]{2})-(\d{1,4})$/);
  if (!match) {
    return {
      valid: false,
      normalized: trimmed,
      reason: 'IAEA PRIS ID must match CC-NNNN format (2-letter IAEA state code + 1-4 digit unit number, e.g. US-0348 or FR-0074)',
    };
  }
  const countryCode = match[1];
  const unitNum = Number(match[2]);
  if (!KNOWN_IAEA_COUNTRIES[countryCode]) {
    return {
      valid: false,
      normalized: trimmed,
      reason: `Country code "${countryCode}" is not in the supported IAEA PRIS member-state catalog`,
    };
  }
  if (!Number.isInteger(unitNum) || unitNum <= 0) {
    return {
      valid: false,
      normalized: `${countryCode}-${match[2].padStart(4, '0')}`,
      reason: 'IAEA PRIS reactor unit number must be greater than 0000',
    };
  }
  const meta = KNOWN_IAEA_COUNTRIES[countryCode];
  return {
    valid: true,
    normalized: `${countryCode}-${String(unitNum).padStart(4, '0')}`,
    countryCode,
    unitNumber: unitNum,
    country: meta.country,
    suggestedRegion: meta.region,
  };
}

// Official Nuclear Operating License / Regulator Authorization ID Validator
// Supports US NRC NPF-NN / DPR-NN / SNM-NNNN, UK ONR-NSL-NNNN, FR ASN-INB-NNN, CA CNSC-PROL-NN.NN, IAEA-FAC-NNNN
function validateLicenseNumber(raw) {
  const trimmed = String(raw || '').trim().toUpperCase();
  const nrcMatch = trimmed.match(/^(NPF|DPR|SNM)-(\d{1,4})$/);
  if (nrcMatch) {
    if (Number(nrcMatch[2]) <= 0) {
      return { valid: false, normalized: trimmed, reason: `US NRC license numeric suffix "${nrcMatch[2]}" cannot be zero` };
    }
    return {
      valid: true,
      normalized: `${nrcMatch[1]}-${nrcMatch[2]}`,
      formatted: `${nrcMatch[1]}-${nrcMatch[2]}`,
      regime: 'US_NRC_10CFR73_54',
      jurisdiction: 'US',
    };
  }
  const onrMatch = trimmed.match(/^ONR-NSL-(\d{3,5})$/);
  if (onrMatch) {
    if (Number(onrMatch[1]) <= 0) {
      return { valid: false, normalized: trimmed, reason: 'UK ONR NSL numeric suffix cannot be zero' };
    }
    return {
      valid: true,
      normalized: trimmed,
      formatted: trimmed,
      regime: 'UK_ONR_SYAPS',
      jurisdiction: 'GB',
    };
  }
  const asnMatch = trimmed.match(/^ASN-INB-(\d{2,4})$/);
  if (asnMatch) {
    if (Number(asnMatch[1]) <= 0) {
      return { valid: false, normalized: trimmed, reason: 'French ASN INB numeric suffix cannot be zero' };
    }
    return {
      valid: true,
      normalized: trimmed,
      formatted: trimmed,
      regime: 'EU_IAEA_EURATOM',
      jurisdiction: 'FR',
    };
  }
  const cnscMatch = trimmed.match(/^CNSC-PROL-(\d{2})\.(\d{2})$/);
  if (cnscMatch) {
    if (cnscMatch[1] === '00') {
      return { valid: false, normalized: trimmed, reason: 'CNSC PROL prefix cannot be 00' };
    }
    return {
      valid: true,
      normalized: trimmed,
      formatted: trimmed,
      regime: 'CA_CNSC_CSA_N290_7',
      jurisdiction: 'CA',
    };
  }
  const iaeaMatch = trimmed.match(/^IAEA-FAC-(\d{4})$/);
  if (iaeaMatch) {
    if (iaeaMatch[1] === '0000') {
      return { valid: false, normalized: trimmed, reason: 'IAEA Facility ID numeric suffix 0000 is invalid' };
    }
    return {
      valid: true,
      normalized: trimmed,
      formatted: trimmed,
      regime: 'IAEA_NSS17_IEC62645',
      jurisdiction: 'INTL',
    };
  }

  return {
    valid: false,
    normalized: trimmed,
    reason: 'License ID must match US NRC (NPF-NN / DPR-NN / SNM-NNNN), UK ONR-NSL-NNNN, FR ASN-INB-NNN, CA CNSC-PROL-NN.NN, or IAEA-FAC-NNNN',
  };
}

function classifyNuclearFacilityScope(input) {
  const facilityDomain = String(input.facilityDomain || 'COMMERCIAL_LWR_NPP').toUpperCase();
  const domainMeta = NUCLEAR_FACILITY_DOMAINS[facilityDomain] || NUCLEAR_FACILITY_DOMAINS.COMMERCIAL_LWR_NPP;

  const nuclearRegionRaw = String(input.nuclearRegion || 'US_NRC_REGION_I').toUpperCase();
  const nuclearRegion = NUCLEAR_REGIONS.includes(nuclearRegionRaw) ? nuclearRegionRaw : 'US_NRC_REGION_I';
  const regulatorRaw = String(input.leadRegulator || 'US_NRC_NSIR').toUpperCase();
  const leadRegulator = REGULATORS.includes(regulatorRaw) ? regulatorRaw : 'US_NRC_NSIR';

  const reactorUnitsCount =
    Number.isFinite(Number(input.reactorUnitsCount)) && Number(input.reactorUnitsCount) >= 0
      ? Math.round(Number(input.reactorUnitsCount))
      : 2;

  const ratedThermalMw =
    Number.isFinite(Number(input.ratedThermalMw)) && Number(input.ratedThermalMw) >= 0
      ? Number(Number(input.ratedThermalMw).toFixed(1))
      : 3411.0;

  const dcsaLevel4AirGapPct =
    Number.isFinite(Number(input.dcsaLevel4AirGapPct)) && Number(input.dcsaLevel4AirGapPct) >= 0
      ? Number(Number(input.dcsaLevel4AirGapPct).toFixed(1))
      : 100.0;

  const pmmdScanCompliancePct =
    Number.isFinite(Number(input.pmmdScanCompliancePct)) && Number(input.pmmdScanCompliancePct) >= 0
      ? Number(Number(input.pmmdScanCompliancePct).toFixed(1))
      : 100.0;

  const cdaInventoryCoveragePct =
    Number.isFinite(Number(input.cdaInventoryCoveragePct)) && Number(input.cdaInventoryCoveragePct) >= 0
      ? Number(Number(input.cdaInventoryCoveragePct).toFixed(1))
      : 100.0;

  const requiredRegimes = ['DCSA_5_LEVEL_DATA_DIODE', 'PMMD_DUAL_KIOSK_SCANNING'];
  const reasons = [];
  let cspTier;
  let regulatoryMandatory = true;
  let ssepCritical = Boolean(domainMeta.safetyCritical);

  if (nuclearRegion.startsWith('US_NRC_')) {
    if (facilityDomain === 'COMMERCIAL_LWR_NPP' || facilityDomain === 'SMALL_MODULAR_REACTOR_SMR') {
      cspTier = 'US_NRC_10CFR73_54_FULL_CSP';
      ssepCritical = true;
      requiredRegimes.push('US_NRC_10CFR73_54_RG571', 'NEI_08_09_CDA_CONTROLS', 'US_NRC_10CFR73_77_1H_4H_8H', 'US_NRC_10CFR73_21_SGI');
      reasons.push(`Power reactor station (${ratedThermalMw} MWth, ${reactorUnitsCount} unit(s)) requires full US NRC 10 CFR 73.54 Cyber Security Plan & 73.77 reporting`);
    } else if (facilityDomain === 'NUCLEAR_FUEL_CYCLE_ENRICHMENT' || facilityDomain === 'SPENT_FUEL_ISFSI_STORAGE') {
      cspTier = 'US_NRC_PART70_72_FUEL_ISFSI_CSP';
      ssepCritical = true;
      requiredRegimes.push('US_NRC_PART70_72_CYBER', 'US_NRC_10CFR73_77_1H_4H_8H', 'US_NRC_10CFR73_21_SGI');
      reasons.push('Special Nuclear Material / ISFSI site requires NRC Part 70/72 digital protection & SGI vault controls');
    } else {
      cspTier = 'US_NRC_RESEARCH_ISOTOPE_BASELINE';
      regulatoryMandatory = facilityDomain === 'MEDICAL_ISOTOPE_PRODUCTION';
      requiredRegimes.push('US_NRC_10CFR73_67_GRADED');
      reasons.push('Research/isotope nuclear facility operates under graded NRC 10 CFR 73.67 & IAEA NSS-17 cyber controls');
    }
  } else {
    if (ssepCritical || ratedThermalMw >= 100) {
      cspTier = 'IAEA_NSS17_IEC62645_S1_HIGH';
      ssepCritical = true;
      requiredRegimes.push('IAEA_NSS17_COMPUTER_SECURITY', 'IEC_62645_S1_S2_DCSA', 'NATIONAL_NRA_CYBER_REPORTING');
      reasons.push(`International nuclear facility (${ratedThermalMw} MWth) requires IEC 62645 Degree S1 DCSA isolation & IAEA NSS-17 computer security programme`);
    } else {
      cspTier = 'IAEA_NSS17_GRADED_BASELINE';
      regulatoryMandatory = false;
      requiredRegimes.push('IAEA_NSS17_COMPUTER_SECURITY');
      reasons.push('Low-thermal international research nuclear facility under graded IAEA NSS-17 baseline');
    }
  }

  const dailyOutageLossUsd =
    Number.isFinite(Number(input.dailyOutageLossUsd)) && Number(input.dailyOutageLossUsd) > 0
      ? Math.round(Number(input.dailyOutageLossUsd))
      : domainMeta.defaultDailyOutageLossUsd;

  return {
    cspTier,
    regulatoryMandatory,
    ssepCritical,
    reactorUnitsCount,
    ratedThermalMw,
    dcsaLevel4AirGapPct,
    pmmdScanCompliancePct,
    cdaInventoryCoveragePct,
    facilityDomain,
    facilityDomainLabel: domainMeta.label,
    statuteRef: domainMeta.statuteRef,
    capacityUnit: domainMeta.capacityUnit,
    nuclearRegion,
    leadRegulator,
    dailyOutageLossUsd,
    defaultOutageDays: domainMeta.defaultOutageDays,
    requiredRegimes,
    reasons,
  };
}

function buildDefaultNuclearControls(facilityId, nuclearRegion, initialStatus = 'VERIFIED') {
  const now = new Date().toISOString();
  return NUC_SEC_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${facilityId}_${tpl.code}`,
    facilityId,
    nuclearRegion,
    code: tpl.code,
    pillar: tpl.pillar,
    title: tpl.title,
    standardRef: tpl.standardRef,
    mandatory: tpl.mandatory,
    status: initialStatus,
    evidenceSummary:
      initialStatus === 'VERIFIED'
        ? `Verified against ${tpl.standardRef}`
        : 'Pending NRC 10 CFR 73.54 / RG 5.71 / IAEA NSS-17 CSAT verification evidence',
    updatedAt: now,
  }));
}

function evaluateCdaAsset(cda) {
  const level = String(cda.dcsaLevel || 'LEVEL_4_SAFETY_EP').toUpperCase();
  const ssep = String(cda.ssepFunction || 'SAFETY_CLASS_1E').toUpperCase();
  const isHighDefensiveLevel = level === 'LEVEL_4_SAFETY_EP' || level === 'LEVEL_3_IMPORTANT_TO_SAFETY';
  const isClass1E = ssep === 'SAFETY_CLASS_1E';
  const hasFirmwareHash = /^[0-9a-f]{64}$/i.test(String(cda.firmwareSha256 || ''));
  const blockers = [];

  if (isHighDefensiveLevel && !cda.hardwareDataDiodeEnforced) {
    blockers.push(`CRITICAL RG 5.71 / NEI 08-09 DCSA VIOLATION: ${level} CDA lacks hardware-enforced unidirectional data diode isolation`);
  }
  if (isHighDefensiveLevel && !cda.zeroInboundConnectivity) {
    blockers.push(`CRITICAL 10 CFR 73.54 VIOLATION: Bidirectional or inbound network pathway detected into ${level} Safety/Security CDA`);
  }
  if (isClass1E && !cda.physicalKeySwitchLocked) {
    blockers.push('IEC 62645 / RG 5.71 violation: Class 1E Safety PLC/RPS hardware Run/Program key-switch not physically locked');
  }
  if (!cda.usbPortsPhysicallyBlocked) {
    blockers.push('NEI 08-09 App. D violation: Unused USB/serial/RJ45 maintenance ports on CDA not physically blocked');
  }
  if (!cda.pmmdDualKioskEnforced) {
    blockers.push('NEI 08-09 App. E §1.19 violation: CDA maintenance bypasses mandatory dual-engine air-gapped PMMD malware scanning kiosk');
  }
  if (!hasFirmwareHash) {
    blockers.push('64-hex SHA-256 signed Class 1E / CDA firmware golden baseline digest missing or malformed');
  }
  if (cda.approvalStatus === 'NON_COMPLIANT') {
    blockers.push('Critical Digital Asset marked NON_COMPLIANT during CSAT / NRC inspection');
  }
  if (cda.approvalStatus === 'PENDING_CSAT') {
    blockers.push('Critical Digital Asset awaiting dual-control Nuclear Cyber Director / Plant Security Manager approval');
  }

  const compliant =
    blockers.length === 0 &&
    (cda.approvalStatus === 'APPROVED' || cda.approvalStatus === 'CSAT_VERIFIED');

  return {
    dcsaLevel: level,
    ssepFunction: ssep,
    isHighDefensiveLevel,
    isClass1E,
    compliant,
    blockers,
  };
}

function evaluateCspAudit(audit) {
  const blockers = [];
  const stage = String(audit.stage || 'NRC_TRIENNIAL_CYBER_INSPECTION').toUpperCase();
  const unresolvedCriticalFindings = Math.max(0, Number(audit.unresolvedCriticalFindings || 0));
  const minorObservationsCount = Math.max(0, Number(audit.minorObservationsCount || 0));
  const level4DirectInboundPaths = Number.isFinite(Number(audit.level4DirectInboundPaths))
    ? Number(audit.level4DirectInboundPaths)
    : 1;
  const pmmdDualKioskPassRatePct = Number.isFinite(Number(audit.pmmdDualKioskPassRatePct))
    ? Number(audit.pmmdDualKioskPassRatePct)
    : 0;
  const cdaInventoryCoveragePct = Number.isFinite(Number(audit.cdaInventoryCoveragePct))
    ? Number(audit.cdaInventoryCoveragePct)
    : 0;
  const logRetentionMonths = Number.isFinite(Number(audit.logRetentionMonths)) ? Number(audit.logRetentionMonths) : 0;
  const hasGoldenHash = /^[0-9a-f]{64}$/i.test(String(audit.goldenBackupSha256 || ''));

  if (!AUDIT_STAGES.includes(stage)) {
    blockers.push(`Unknown Nuclear CSP inspection stage "${stage}"`);
  }
  if (unresolvedCriticalFindings > 0) {
    blockers.push(`${unresolvedCriticalFindings} unresolved CRITICAL / NRC Severity Level I-II finding(s) block ${stage}`);
  }
  if (level4DirectInboundPaths > 0) {
    blockers.push(`RG 5.71 DCSA BREACH: ${level4DirectInboundPaths} direct inbound network path(s) detected into Level 4 Safety/EP boundary (must be strictly 0)`);
  }
  if (pmmdDualKioskPassRatePct < 100) {
    blockers.push(`NEI 08-09 PMMD Dual-Kiosk compliance (${pmmdDualKioskPassRatePct}%) is below mandatory 100% air-gap scan requirement`);
  }
  if (cdaInventoryCoveragePct < 98) {
    blockers.push(`10 CFR 73.54(b)(1) CDA SSEP inventory coverage (${cdaInventoryCoveragePct}%) is below 98% inspection floor`);
  }
  if (logRetentionMonths < 36) {
    blockers.push(`RG 5.71 nuclear security log retention (${logRetentionMonths} months) is below 36-month minimum`);
  }
  if (!audit.manualScramFallbackVerified) {
    blockers.push('Analog/hardwired Manual Reactor Trip (SCRAM) & SSEP safe-shutdown fallback drill not verified');
  }
  if (!hasGoldenHash) {
    blockers.push('64-hex SHA-256 air-gapped golden Class 1E / CDA recovery backup digest missing');
  }
  if (audit.status !== 'APPROVED') {
    blockers.push(`Nuclear CSP audit "${stage}" status is ${audit.status || 'PENDING_APPROVAL'} (dual-control approval required)`);
  }

  return {
    stage,
    unresolvedCriticalFindings,
    minorObservationsCount,
    level4DirectInboundPaths,
    pmmdDualKioskPassRatePct,
    cdaInventoryCoveragePct,
    logRetentionMonths,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluatePmmdOrChangeItem(item, nowMs = Date.now()) {
  const kind = String(item.kind || 'PMMD_MEDIA_TRANSFER').toUpperCase();
  const status = String(item.status || 'OPEN').toUpperCase();
  const blockers = [];

  if (kind === 'PMMD_MEDIA_TRANSFER') {
    const expiresMs = item.expiresAt ? new Date(item.expiresAt).getTime() : 0;
    const isExpired = expiresMs > 0 && nowMs > expiresMs;
    const cleanScanEnginesCount = Number(item.cleanScanEnginesCount || 0);
    const hasPayloadHash = /^[0-9a-f]{64}$/i.test(String(item.transferPayloadSha256 || ''));
    if (!item.dualAvKioskScanned || cleanScanEnginesCount < 2) {
      blockers.push('NEI 08-09 App. E §1.19 violation: PMMD media transfer lacks clean dual-engine air-gapped malware kiosk scan (>=2 independent engines)');
    }
    if (!item.mediaSanitizedPostUse) {
      blockers.push('PMMD chain-of-custody violation: Portable media post-transfer sanitization/destruction not attested');
    }
    if (!item.csatAuthorized) {
      blockers.push('CSAT / Plant Operations Review Committee (PORC) authorization missing for Level 3/4 PMMD transfer');
    }
    if (!item.esigTicketApproved) {
      blockers.push('10 CFR 50.59 / CSIA engineering change work-order ticket not approved');
    }
    if (!item.noWirelessBluetoothEnabled) {
      blockers.push('RG 5.71 violation: Maintenance laptop/device wireless (Wi-Fi/Bluetooth/Cellular) hardware radios not physically disabled');
    }
    if (!hasPayloadHash) {
      blockers.push('64-hex SHA-256 verified transfer payload digest missing or malformed');
    }
    if (status === 'ACTIVE' && isExpired) {
      blockers.push('Time-boxed PMMD Level 3/4 maintenance window expired without automatic media check-in');
    }
    if (status !== 'APPROVED' && status !== 'COMPLETED') {
      blockers.push(`PMMD transfer "${item.title}" is ${status} (dual-control approval required)`);
    }
    return { kind, status, isExpired, cleanScanEnginesCount, compliant: blockers.length === 0, blockers };
  }

  // CDA_CSIA_PATCH (30-Day CRITICAL / 60-Day HIGH CSAT Vulnerability Remediation or Compensating Control)
  const severity = String(item.severity || 'CRITICAL').toUpperCase();
  const slaDays = severity === 'CRITICAL' ? 30 : 60;
  const discoveredMs = item.discoveredAt ? new Date(item.discoveredAt).getTime() : nowMs;
  const ageDays = Math.floor((nowMs - discoveredMs) / (24 * 3600 * 1000));
  const slaBreached = ageDays > slaDays && status !== 'PATCHED' && status !== 'MITIGATED_COMPENSATING';

  if (status === 'MITIGATED_COMPENSATING' && !item.compensatingControls) {
    blockers.push('NEI 08-09 / RG 5.71 violation: Unpatchable qualified Class 1E CDA lacks documented deterministic air-gap/data-diode compensating measures');
  }
  if (slaBreached) {
    blockers.push(`Nuclear ${severity} CSIA/CDA vulnerability "${item.cveId || item.title}" exceeded ${slaDays}-day CSAT remediation SLA (${ageDays} days old)`);
  } else if (status !== 'PATCHED' && status !== 'MITIGATED_COMPENSATING') {
    blockers.push(`Nuclear CSIA/CDA patch "${item.cveId || item.title}" is ${status} (must be PATCHED or MITIGATED_COMPENSATING)`);
  }

  return { kind, status, severity, slaDays, ageDays, slaBreached, compliant: blockers.length === 0, blockers };
}

function evaluateNuclearIncident(inc, nowMs = Date.now()) {
  const detectedMs = inc.detectedAt ? new Date(inc.detectedAt).getTime() : nowMs;
  const elapsedHours = Math.max(0, (nowMs - detectedMs) / (3600 * 1000));
  const tierKey = String(inc.notificationTier || 'TIER_1H_ACTIVE_ATTACK').toUpperCase();
  const tierMeta = NOTIFICATION_TIERS[tierKey] || NOTIFICATION_TIERS.TIER_1H_ACTIVE_ATTACK;
  const nrcDeadlineHours = tierMeta.hours;
  const nrcDeadlineIso = new Date(detectedMs + nrcDeadlineHours * 3600 * 1000).toISOString();
  const writtenFollowup60dIso = new Date(detectedMs + 60 * 24 * 3600 * 1000).toISOString();

  const nrcClockOverdue = !inc.nrcOpsCenterNotifiedAt && elapsedHours > nrcDeadlineHours;
  const blockers = [];

  if (inc.status !== 'CLOSED') {
    if (nrcClockOverdue) {
      blockers.push(
        `US NRC 10 CFR 73.77 ${nrcDeadlineHours}-hour notification clock BREACHED (${elapsedHours.toFixed(1)}h elapsed — ${tierMeta.citation})`
      );
    }
    if (!inc.ssepSafeShutdownVerified) {
      blockers.push('SSEP Safety / Security / Emergency Preparedness safe-shutdown & manual reactor-trip continuity not verified during active cyber event');
    }
    if (inc.severity === 'CRITICAL' && inc.status === 'OPEN') {
      blockers.push(`Active CRITICAL nuclear cyber event "${inc.category}" blocks reactor/facility operational compliance gate`);
    }
  }

  return {
    elapsedHours: Number(elapsedHours.toFixed(2)),
    notificationTier: tierKey,
    nrcDeadlineHours,
    nrcDeadlineIso,
    writtenFollowup60dIso,
    nrcClockOverdue,
    hoursRemainingNrc: Number(Math.max(0, nrcDeadlineHours - elapsedHours).toFixed(2)),
    blockers,
  };
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dollarStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const centStr = cents.toString().padStart(2, '0');
  return `${neg ? '-' : ''}$${dollarStr}.${centStr}`;
}

// Exact BigInt USD-Cent Financial Exposure:
// 1. Forced Reactor Outage / Replacement Power Loss (dailyOutageLossUsd * defaultOutageDays)
// 2. US NRC 10 CFR 2.205 Base Civil Penalty ($360,000.00/violation = 36000000n cents, capped 10x = $3,600,000.00) + $360,000.00 surcharge per overdue 10 CFR 73.77 1h/4h/8h clock
// 3. NRC Confirmatory Order / Supplemental Inspection 95003 / Mandatory Derate Exposure ($500,000.00/blocker for safety-critical sites, capped $5,000,000.00)
function calculateNuclearExposure(facility, metrics = {}) {
  const blockerCount = BigInt(Math.max(0, Number(metrics.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(metrics.overdueIncidentCount || 0)));

  const dailyLossCents = BigInt(Math.max(0, Number(facility.dailyOutageLossUsd || 1250000))) * 100n;
  const outageDays = BigInt(Math.max(1, Number(facility.defaultOutageDays || 4)));
  const forcedOutageLossUsdCents = blockerCount > 0n ? dailyLossCents * outageDays : 0n;

  const NRC_SL1_PENALTY_CENTS = 36000000n;
  const NRC_PENALTY_CAP_CENTS = 360000000n;
  const rawNrc = blockerCount * NRC_SL1_PENALTY_CENTS;
  const cappedNrc = rawNrc > NRC_PENALTY_CAP_CENTS ? NRC_PENALTY_CAP_CENTS : rawNrc;
  const overdueSurcharge = overdueIncidentCount * NRC_SL1_PENALTY_CENTS;
  const nrcCivilPenaltyUsdCents = cappedNrc + overdueSurcharge;

  let derateEnforcementUsdCents = 0n;
  if (blockerCount > 0n && facility.ssepCritical) {
    const ORDER_PER_BLOCKER_CENTS = 50000000n;
    const ORDER_CAP_CENTS = 500000000n;
    const rawOrder = ORDER_PER_BLOCKER_CENTS * (blockerCount > 10n ? 10n : blockerCount);
    derateEnforcementUsdCents = rawOrder > ORDER_CAP_CENTS ? ORDER_CAP_CENTS : rawOrder;
  }

  const totalExposureUsdCents =
    forcedOutageLossUsdCents + nrcCivilPenaltyUsdCents + derateEnforcementUsdCents;

  return {
    currency: 'USD',
    forcedOutageLossUsdCents: forcedOutageLossUsdCents.toString(),
    forcedOutageLossFormatted: formatUsdCents(forcedOutageLossUsdCents),
    nrcCivilPenaltyUsdCents: nrcCivilPenaltyUsdCents.toString(),
    nrcCivilPenaltyFormatted: formatUsdCents(nrcCivilPenaltyUsdCents),
    derateEnforcementUsdCents: derateEnforcementUsdCents.toString(),
    derateEnforcementFormatted: formatUsdCents(derateEnforcementUsdCents),
    totalExposureUsdCents: totalExposureUsdCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
  };
}

module.exports = {
  NUCLEAR_REGIONS,
  REGULATORS,
  KNOWN_IAEA_COUNTRIES,
  NUCLEAR_FACILITY_DOMAINS,
  NUC_SEC_CONTROLS_TEMPLATE,
  AUDIT_STAGES,
  INCIDENT_CATEGORIES,
  NOTIFICATION_TIERS,
  validateNrcDocket,
  validateIaeaPrisId,
  validateLicenseNumber,
  classifyNuclearFacilityScope,
  buildDefaultNuclearControls,
  evaluateCdaAsset,
  evaluateCspAudit,
  evaluatePmmdOrChangeItem,
  evaluateNuclearIncident,
  formatUsdCents,
  calculateNuclearExposure,
};
