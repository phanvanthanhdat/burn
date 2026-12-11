'use strict';

const CHEM_REGIONS = [
  'US_DHS_CFATS_GULF_COAST',
  'US_DHS_CFATS_MIDWEST',
  'US_DHS_CFATS_NORTHEAST',
  'US_DHS_CFATS_WEST',
  'EU_SEVESO_III_CHEM',
  'UK_COMAH_CHEM',
];

const REGULATORS = [
  'DHS_CISA_CFATS',
  'US_EPA_RMP_OEM',
  'OSHA_PSM_29CFR1910',
  'EU_SEVESO_III_CA',
  'UK_HSE_COMAH',
];

// Notable DHS CFATS Appendix A & EPA RMP 40 CFR 68 Chemicals of Interest (COI) with verified CAS Registry Numbers
const KNOWN_COI_CATALOG = {
  '7664-41-7': { name: 'Anhydrous Ammonia', stqLbs: 10000, securityIssue: 'RELEASE_TOXIC' },
  '7782-50-5': { name: 'Chlorine', stqLbs: 2500, securityIssue: 'RELEASE_TOXIC' },
  '75-21-8': { name: 'Ethylene Oxide', stqLbs: 10000, securityIssue: 'RELEASE_FLAMMABLE_TOXIC' },
  '74-90-8': { name: 'Hydrogen Cyanide', stqLbs: 2500, securityIssue: 'RELEASE_TOXIC' },
  '7664-39-3': { name: 'Hydrogen Fluoride (Anhydrous)', stqLbs: 1000, securityIssue: 'RELEASE_TOXIC' },
  '6484-52-2': { name: 'Ammonium Nitrate (Explosive Grade)', stqLbs: 2000, securityIssue: 'THEFT_EXPLOSIVES' },
  '75-44-5': { name: 'Phosgene', stqLbs: 500, securityIssue: 'RELEASE_TOXIC' },
};

const CHEM_FACILITY_DOMAINS = {
  PETROCHEMICAL_CRACKER_REFINERY: {
    label: 'Petrochemical Ethylene Cracker, Hydrocracker & Refinery Complex',
    statuteRef: 'DHS CFATS 6 CFR Part 27 / EPA RMP 40 CFR 68 Program 3 / OSHA PSM 29 CFR 1910.119',
    highConsequence: true,
    defaultDailyShutdownLossUsd: 480000,
    defaultOutageDays: 5,
    capacityUnit: 'KTA',
  },
  AMMONIA_FERTILIZER_COMPLEX: {
    label: 'Anhydrous Ammonia & Ammonium Nitrate Fertilizer Manufacturing Complex',
    statuteRef: 'DHS CFATS Appendix A / EPA RMP 40 CFR 68 / IEC 61511 SIL-3',
    highConsequence: true,
    defaultDailyShutdownLossUsd: 360000,
    defaultOutageDays: 4,
    capacityUnit: 'KTA',
  },
  CHLOR_ALKALI_CHEMICAL_PLANT: {
    label: 'Chlor-Alkali, Chlorine Liquefaction & Phosgene Synthesis Plant',
    statuteRef: 'DHS CFATS Tier 1 / EPA RMP Program 3 / IEC 61511 SIL-3',
    highConsequence: true,
    defaultDailyShutdownLossUsd: 410000,
    defaultOutageDays: 5,
    capacityUnit: 'KTA',
  },
  SPECIALTY_CHEMICAL_REACTOR_SITE: {
    label: 'Exothermic Batch/Continuous Reactor Site (Ethylene Oxide / HCN / HF)',
    statuteRef: 'DHS CFATS 6 CFR Part 27 / OSHA PSM / EU Seveso III Upper-Tier',
    highConsequence: true,
    defaultDailyShutdownLossUsd: 320000,
    defaultOutageDays: 4,
    capacityUnit: 'KTA',
  },
  BULK_HAZMAT_TERMINAL_STORAGE: {
    label: 'Pressurized Toxic/Flammable Sphere Tank Farm & Railcar Terminal',
    statuteRef: 'DHS CFATS RBPS 8/12 / EPA RMP 40 CFR Part 68',
    highConsequence: true,
    defaultDailyShutdownLossUsd: 245000,
    defaultOutageDays: 3,
    capacityUnit: 'KTA',
  },
  SMALL_CHEMICAL_BLENDING_FACILITY: {
    label: 'Small Chemical Blending & Packaging Facility (Below STQ / Lower Tier)',
    statuteRef: 'EPA RMP Program 1 / Voluntary CISA Chemical Cyber Baseline',
    highConsequence: false,
    defaultDailyShutdownLossUsd: 95000,
    defaultOutageDays: 2,
    capacityUnit: 'KTA',
  },
};

// 12 Mandatory DHS CISA CFATS (RBPS 8/12), EPA RMP (40 CFR 68), EU Seveso III & IEC 61511 SIS Controls
const CHEM_SEC_CONTROLS_TEMPLATE = [
  {
    code: 'CHEM-RBPS-8',
    pillar: 'CFATS_RBPS',
    title: 'CFATS RBPS 8 Cyber Security — Critical Cyber Systems (DCS/SIS/Historian) Inventory & Site Security Plan (SSP)',
    standardRef: '6 CFR §27.230(a)(8) / DHS CISA CFATS RBPS 8',
    mandatory: true,
  },
  {
    code: 'CHEM-RBPS-12',
    pillar: 'CFATS_RBPS',
    title: 'CFATS RBPS 12 Personnel Surety — Background & TSDB Vetting for Unescorted Physical/Cyber SIS & DCS Access',
    standardRef: '6 CFR §27.230(a)(12) / DHS CISA CFATS RBPS 12',
    mandatory: true,
  },
  {
    code: 'CHEM-SIS-1',
    pillar: 'SIS_AIRGAP',
    title: 'IEC 61511 Physical/Logical Air-Gap Between BPCS (DCS) and Safety Instrumented Systems (SIS) — Zero Shared Engineering Stations',
    standardRef: 'IEC 61511-1 Clause 8.2.4 / IEC 62443-3-3 SR 5.1',
    mandatory: true,
  },
  {
    code: 'CHEM-SIS-2',
    pillar: 'SIS_AIRGAP',
    title: 'Safety PLC Physical Key-Switch Locked in RUN Mode (Hardware Write-Protect Anti-TRITON/TRISIS Guard)',
    standardRef: 'IEC 61511 / CISA ICS Advisory TRITON-TRISIS',
    mandatory: true,
  },
  {
    code: 'CHEM-SIS-3',
    pillar: 'SIS_AIRGAP',
    title: 'Unidirectional Data Diode / Purdue L3.5 Industrial DMZ & Zero Direct Public Internet Exposure for Plant OT',
    standardRef: 'IEC 62443-3-2 / DHS CISA CFATS RBPS 8',
    mandatory: true,
  },
  {
    code: 'CHEM-PHA-1',
    pillar: 'RMP_PHA_PSM',
    title: '5-Year EPA RMP (40 CFR §68.67) & OSHA PSM Process Hazard Analysis (PHA) Cyber-Consequence & LOPA Validation',
    standardRef: '40 CFR §68.67 / 29 CFR §1910.119(e) / EU Seveso III Art. 10',
    mandatory: true,
  },
  {
    code: 'CHEM-PHA-2',
    pillar: 'RMP_PHA_PSM',
    title: 'Formal Management of Change (MOC) & Pre-Startup Safety Review (PSSR) for Every DCS/SIS Logic or Firmware Update',
    standardRef: '40 CFR §68.75 / 29 CFR §1910.119(l)',
    mandatory: true,
  },
  {
    code: 'CHEM-MON-1',
    pillar: 'MONITOR_PATCH',
    title: 'Continuous Passive Chemical OT DPI (TriStation, OPC UA, Modbus TCP, HART-IP) & Unauthorized SIS Key-Switch Alerting',
    standardRef: 'CISA Chemical Sector Guidance / IEC 62443-3-3 SR 6.2',
    mandatory: true,
  },
  {
    code: 'CHEM-MON-2',
    pillar: 'MONITOR_PATCH',
    title: 'CISA KEV / Critical DCS & SIS Vulnerability Patching (30-Day SLA) & Compensating Controls for Unpatchable Legacy Safety PLCs',
    standardRef: 'CISA KEV Directive / EPA RMP Cyber Guidance',
    mandatory: true,
  },
  {
    code: 'CHEM-INC-1',
    pillar: 'INCIDENT_ESD',
    title: '15-Minute National Response Center (NRC) / EPA CERCLA Toxic Release & 24-Hour DHS CISA CFATS Cyber Incident Reporting',
    standardRef: 'CERCLA §103 / 6 CFR §27.230(a)(15) / CIRCIA 24h / Seveso III Art. 16',
    mandatory: true,
  },
  {
    code: 'CHEM-INC-2',
    pillar: 'INCIDENT_ESD',
    title: 'Tested Hardwired Emergency Shutdown (ESD) Manual Safe-State Depressurization & Air-Gapped Golden SIS/DCS Logic Backups',
    standardRef: 'IEC 61511-1 / 40 CFR §68.95 Emergency Response Program',
    mandatory: true,
  },
  {
    code: 'CHEM-SUP-1',
    pillar: 'SUPPLY_CHAIN',
    title: 'SIS / DCS Integrator & Safety PLC Vendor Vetting (IEC 61511, RBPS 12 Personnel Surety, Signed Firmware, Zero Persistent SIS Access)',
    standardRef: 'IEC 62443-2-4 / 6 CFR §27.230(a)(8)/(12)',
    mandatory: true,
  },
];

const PHA_REVIEW_STAGES = [
  'EPA_RMP_5YR_REVAL',
  'CFATS_SSP_RBPS8_INSPECTION',
  'IEC61511_SIS_MOC_PSSR',
  'HARDWIRED_ESD_SAFESTATE_DRILL',
  'EU_SEVESO_III_SAFETY_REPORT',
];

const INCIDENT_CATEGORIES = [
  'SIS_SAFETY_PLC_INTRUSION',
  'BPCS_REACTOR_SETPOINT_TAMPER',
  'TOXIC_RELEASE_CYBER_TRIGGER',
  'HISTORIAN_OT_RANSOMWARE',
  'SIS_VENDOR_ENGINEERING_COMPROMISE',
  'RBPS12_UNAUTHORIZED_OT_ACCESS',
];

// Official US EPA 12-Digit Risk Management Plan (RMP) Facility Identifier Validator
// Format: 1000-00XX-XXXX (12 numeric digits starting with 1000; also supports EU Seveso III EU-SEV-CC-NNNN)
function validateEpaRmpId(raw) {
  const trimmed = String(raw || '').trim().toUpperCase();
  const euMatch = trimmed.match(/^EU-SEV-([A-Z]{2})-(\d{4})$/);
  if (euMatch) {
    if (euMatch[2] === '0000') {
      return { valid: false, normalized: trimmed, reason: 'EU Seveso III numeric facility suffix 0000 is invalid' };
    }
    return {
      valid: true,
      normalized: trimmed,
      formatted: trimmed,
      regime: 'EU_SEVESO_III',
      jurisdiction: euMatch[1],
      serial: euMatch[2],
    };
  }

  const digits = trimmed.replace(/[\s-]+/g, '');
  if (!/^1000\d{8}$/.test(digits)) {
    return {
      valid: false,
      normalized: digits,
      reason: 'EPA RMP Facility ID must be 12 numeric digits starting with 1000 (e.g. 1000-0048-2915) or EU-SEV-CC-NNNN',
    };
  }
  const serial = digits.slice(4);
  if (serial === '00000000') {
    return {
      valid: false,
      normalized: digits,
      reason: 'EPA RMP Facility ID 100000000000 is reserved/invalid',
    };
  }
  const formatted = `${digits.slice(0, 4)}-${digits.slice(4, 8)}-${digits.slice(8, 12)}`;
  return {
    valid: true,
    normalized: digits,
    formatted,
    regime: 'US_EPA_RMP',
    jurisdiction: 'US',
    serial,
  };
}

// Official CAS Registry Number Validator with Weighted Mod-10 Check Digit Verification
// Format: N{2..7}-NN-R where R = (sum of digits right-to-left * position weight 1,2,3...) mod 10
function validateCasNumber(raw) {
  const normalized = String(raw || '').trim();
  const match = normalized.match(/^(\d{2,7})-(\d{2})-(\d)$/);
  if (!match) {
    return {
      valid: false,
      normalized,
      reason: 'CAS Registry Number must match format NNNNNNN-NN-R (e.g. 7664-41-7 for Anhydrous Ammonia or 7782-50-5 for Chlorine)',
    };
  }
  const bodyDigits = `${match[1]}${match[2]}`;
  const checkDigit = Number(match[3]);
  let weightedSum = 0;
  let weight = 1;
  for (let i = bodyDigits.length - 1; i >= 0; i -= 1) {
    weightedSum += Number(bodyDigits[i]) * weight;
    weight += 1;
  }
  const expectedCheckDigit = weightedSum % 10;
  if (expectedCheckDigit !== checkDigit) {
    return {
      valid: false,
      normalized,
      expectedCheckDigit,
      actualCheckDigit: checkDigit,
      reason: `CAS Registry Number weighted Mod-10 checksum failed (expected check digit ${expectedCheckDigit}, got ${checkDigit})`,
    };
  }
  const catalogEntry = KNOWN_COI_CATALOG[normalized] || null;
  return {
    valid: true,
    normalized,
    checkDigit,
    chemicalName: catalogEntry ? catalogEntry.name : 'Custom Chemical of Interest (COI)',
    defaultStqLbs: catalogEntry ? catalogEntry.stqLbs : 10000,
    securityIssue: catalogEntry ? catalogEntry.securityIssue : 'RELEASE_TOXIC',
  };
}

function classifyChemFacilityScope(input) {
  const facilityDomain = String(input.facilityDomain || 'PETROCHEMICAL_CRACKER_REFINERY').toUpperCase();
  const domainMeta = CHEM_FACILITY_DOMAINS[facilityDomain] || CHEM_FACILITY_DOMAINS.PETROCHEMICAL_CRACKER_REFINERY;

  const chemRegionRaw = String(input.chemRegion || 'US_DHS_CFATS_GULF_COAST').toUpperCase();
  const chemRegion = CHEM_REGIONS.includes(chemRegionRaw) ? chemRegionRaw : 'US_DHS_CFATS_GULF_COAST';
  const regulatorRaw = String(input.leadRegulator || 'DHS_CISA_CFATS').toUpperCase();
  const leadRegulator = REGULATORS.includes(regulatorRaw) ? regulatorRaw : 'DHS_CISA_CFATS';

  const casInfo = validateCasNumber(input.primaryCoiCas || '7664-41-7');
  const thresholdQuantityLbs =
    Number.isFinite(Number(input.thresholdQuantityLbs)) && Number(input.thresholdQuantityLbs) > 0
      ? Math.round(Number(input.thresholdQuantityLbs))
      : casInfo.valid
      ? casInfo.defaultStqLbs
      : 10000;

  const coiQuantityLbs =
    Number.isFinite(Number(input.coiQuantityLbs)) && Number(input.coiQuantityLbs) >= 0
      ? Math.round(Number(input.coiQuantityLbs))
      : thresholdQuantityLbs * 12;

  const ratio = thresholdQuantityLbs > 0 ? coiQuantityLbs / thresholdQuantityLbs : 0;
  const rmpProgramLevelRaw = String(input.rmpProgramLevel || (ratio >= 1 ? 'PROGRAM_3' : 'PROGRAM_1')).toUpperCase();
  const rmpProgramLevel = ['PROGRAM_1', 'PROGRAM_2', 'PROGRAM_3'].includes(rmpProgramLevelRaw)
    ? rmpProgramLevelRaw
    : 'PROGRAM_3';

  const sisSilLevelRaw = String(input.sisSilLevel || (domainMeta.highConsequence ? 'SIL_3' : 'SIL_1')).toUpperCase();
  const sisSilLevel = ['SIL_1', 'SIL_2', 'SIL_3'].includes(sisSilLevelRaw) ? sisSilLevelRaw : 'SIL_3';

  const requiredRegimes = ['IEC_61511_SIS_CYBER_SECURITY'];
  const reasons = [];
  let cfatsTier;
  let cfatsMandatory = false;
  let isHighRiskTier = false;

  if (chemRegion === 'EU_SEVESO_III_CHEM' || chemRegion === 'UK_COMAH_CHEM') {
    if (ratio >= 5 || String(input.cfatsTier || '').toUpperCase() === 'SEVESO_III_UPPER_TIER') {
      cfatsTier = 'SEVESO_III_UPPER_TIER';
      cfatsMandatory = true;
      isHighRiskTier = true;
      requiredRegimes.push('EU_SEVESO_III_2012_18_EU_UPPER', 'EU_NIS2_IMPORTANT_CHEM', 'EU_CER_CHEM_CRITICAL');
      reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs, ${ratio.toFixed(1)}x STQ) places site in EU Seveso III / COMAH Upper-Tier`);
    } else if (ratio >= 1) {
      cfatsTier = 'SEVESO_III_LOWER_TIER';
      cfatsMandatory = true;
      requiredRegimes.push('EU_SEVESO_III_2012_18_EU_LOWER', 'EU_NIS2_IMPORTANT_CHEM');
      reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs) places site in EU Seveso III / COMAH Lower-Tier`);
    } else {
      cfatsTier = 'EXEMPT_BELOW_STQ';
      cfatsMandatory = false;
      reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs) is below Seveso III qualifying threshold (${thresholdQuantityLbs.toLocaleString()} lbs)`);
    }
  } else if (ratio >= 10) {
    cfatsTier = 'CFATS_TIER_1_CRITICAL';
    cfatsMandatory = true;
    isHighRiskTier = true;
    requiredRegimes.push('DHS_CISA_CFATS_6CFR27_TIER1_RBPS8_12', 'US_EPA_RMP_40CFR68_PROGRAM3', 'OSHA_PSM_29CFR1910_119', 'NRC_15MIN_CERCLA_EPCRA');
    reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs = ${ratio.toFixed(1)}x STQ) mandates DHS CFATS Tier 1 Critical RBPS 8/12 & EPA RMP Program 3`);
  } else if (ratio >= 5) {
    cfatsTier = 'CFATS_TIER_2_HIGH';
    cfatsMandatory = true;
    isHighRiskTier = true;
    requiredRegimes.push('DHS_CISA_CFATS_6CFR27_TIER2_RBPS8_12', 'US_EPA_RMP_40CFR68_PROGRAM3', 'OSHA_PSM_29CFR1910_119', 'NRC_15MIN_CERCLA_EPCRA');
    reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs = ${ratio.toFixed(1)}x STQ) mandates DHS CFATS Tier 2 High & EPA RMP Program 3`);
  } else if (ratio >= 2) {
    cfatsTier = 'CFATS_TIER_3_ELEVATED';
    cfatsMandatory = true;
    requiredRegimes.push('DHS_CISA_CFATS_6CFR27_TIER3_RBPS8_12', 'US_EPA_RMP_40CFR68_PROGRAM2', 'NRC_15MIN_CERCLA_EPCRA');
    reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs = ${ratio.toFixed(1)}x STQ) mandates DHS CFATS Tier 3 Elevated & EPA RMP`);
  } else if (ratio >= 1) {
    cfatsTier = 'CFATS_TIER_4_STANDARD';
    cfatsMandatory = true;
    requiredRegimes.push('DHS_CISA_CFATS_6CFR27_TIER4_RBPS8_12', 'US_EPA_RMP_40CFR68_PROGRAM2');
    reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs >= ${thresholdQuantityLbs.toLocaleString()} lbs STQ) mandates DHS CFATS Tier 4 & EPA RMP`);
  } else {
    cfatsTier = 'EXEMPT_BELOW_STQ';
    cfatsMandatory = false;
    reasons.push(`COI inventory (${coiQuantityLbs.toLocaleString()} lbs) below DHS Appendix A / EPA RMP STQ (${thresholdQuantityLbs.toLocaleString()} lbs); voluntary cyber baseline`);
  }

  const dailyShutdownLossUsd =
    Number.isFinite(Number(input.dailyShutdownLossUsd)) && Number(input.dailyShutdownLossUsd) > 0
      ? Math.round(Number(input.dailyShutdownLossUsd))
      : domainMeta.defaultDailyShutdownLossUsd;

  const annualCapacityKta =
    Number.isFinite(Number(input.annualCapacityKta)) && Number(input.annualCapacityKta) > 0
      ? Number(Number(input.annualCapacityKta).toFixed(2))
      : 420.0;

  return {
    cfatsTier,
    cfatsMandatory,
    isHighRiskTier,
    rmpProgramLevel,
    sisSilLevel,
    primaryCoiCas: casInfo.valid ? casInfo.normalized : String(input.primaryCoiCas || '7664-41-7'),
    primaryCoiName: String(input.primaryCoiName || (casInfo.valid ? casInfo.chemicalName : 'Anhydrous Ammonia')),
    coiQuantityLbs,
    thresholdQuantityLbs,
    facilityDomain,
    facilityDomainLabel: domainMeta.label,
    statuteRef: domainMeta.statuteRef,
    capacityUnit: domainMeta.capacityUnit,
    annualCapacityKta,
    chemRegion,
    leadRegulator,
    dailyShutdownLossUsd,
    defaultOutageDays: domainMeta.defaultOutageDays,
    requiredRegimes,
    reasons,
  };
}

function buildDefaultChemControls(facilityId, chemRegion, initialStatus = 'VERIFIED') {
  const now = new Date().toISOString();
  return CHEM_SEC_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${facilityId}_${tpl.code}`,
    facilityId,
    chemRegion,
    code: tpl.code,
    pillar: tpl.pillar,
    title: tpl.title,
    standardRef: tpl.standardRef,
    mandatory: tpl.mandatory,
    status: initialStatus,
    evidenceSummary:
      initialStatus === 'VERIFIED'
        ? `Verified against ${tpl.standardRef}`
        : 'Pending DHS CFATS RBPS 8/12, EPA RMP & IEC 61511 SIS evidence',
    updatedAt: now,
  }));
}

function evaluateSisAsset(asset) {
  const purdueLevel = Number.isFinite(Number(asset.purdueLevel)) ? Number(asset.purdueLevel) : 1;
  const silLevel = String(asset.silLevel || 'SIL_3').toUpperCase();
  const isSafetyPlc = Boolean(asset.isSafetyInstrumentedSystem !== false);
  const hasFirmwareHash = /^[0-9a-f]{64}$/i.test(String(asset.firmwareSha256 || ''));
  const blockers = [];

  if (!asset.noDirectInternetExposure) {
    blockers.push('CFATS RBPS 8 violation: Chemical DCS/SIS controller or engineering station exposed to public internet');
  }
  if (!asset.unidirectionalDiodeOrDmz) {
    blockers.push('Purdue L3.5 Industrial DMZ / Unidirectional Data Diode isolation missing between Enterprise IT and Plant OT');
  }
  if (isSafetyPlc && !asset.bpcsSisAirGapped) {
    blockers.push('CRITICAL IEC 61511-1 GAP: Safety Instrumented System (SIS) shares network or engineering workstation with BPCS/DCS');
  }
  if (isSafetyPlc && !asset.safetyPlcKeySwitchRunLocked) {
    blockers.push('CRITICAL ANTI-TRITON/TRISIS GUARD: Safety PLC physical hardware key-switch is NOT locked in RUN mode (PROGRAM/REMOTE write exposed)');
  }
  if (!asset.phishingResistantMfa) {
    blockers.push('CFATS RBPS 8/12 violation: Phishing-resistant MFA & named RBPS-12 vetted credentials missing for OT engineering access');
  }
  if (!asset.passiveOtDpiActive) {
    blockers.push('Continuous passive Chemical OT DPI (TriStation/OPC-UA/Modbus/HART-IP) & mode-change alerting inactive');
  }
  if (!hasFirmwareHash) {
    blockers.push('64-hex SHA-256 golden SIS/DCS safety-logic firmware digest missing or malformed');
  }
  if (asset.approvalStatus === 'NON_COMPLIANT') {
    blockers.push('Chemical OT / SIS asset marked NON_COMPLIANT during CFATS / RMP inspection');
  }
  if (asset.approvalStatus === 'PENDING_CISO') {
    blockers.push('Chemical OT / SIS asset awaiting dual-control Plant CISO / Process Safety Director approval');
  }

  const compliant =
    blockers.length === 0 &&
    (asset.approvalStatus === 'APPROVED' || asset.approvalStatus === 'CFATS_VERIFIED');

  return {
    purdueLevel,
    silLevel,
    isSafetyPlc,
    compliant,
    blockers,
  };
}

function evaluatePhaOrSspReview(review) {
  const blockers = [];
  const stage = String(review.stage || 'EPA_RMP_5YR_REVAL').toUpperCase();
  const unresolvedHighRiskLopaFindings = Math.max(0, Number(review.unresolvedHighRiskLopaFindings || 0));
  const minorObservationsCount = Math.max(0, Number(review.minorObservationsCount || 0));
  const rmpPhaAgeDays = Number.isFinite(Number(review.rmpPhaAgeDays)) ? Number(review.rmpPhaAgeDays) : 9999;
  const cfatsRbps12VettingCurrent = Boolean(review.cfatsRbps12VettingCurrent);
  const esdSafeStateSeconds = Number.isFinite(Number(review.esdSafeStateSeconds))
    ? Number(review.esdSafeStateSeconds)
    : 999;
  const hasGoldenHash = /^[0-9a-f]{64}$/i.test(String(review.goldenSisBackupSha256 || ''));

  if (!PHA_REVIEW_STAGES.includes(stage)) {
    blockers.push(`Unknown EPA RMP / CFATS / IEC 61511 review stage "${stage}"`);
  }
  if (unresolvedHighRiskLopaFindings > 0) {
    blockers.push(`${unresolvedHighRiskLopaFindings} unresolved High-Risk Cyber-PHA / LOPA safety finding(s) block ${stage}`);
  }
  if (rmpPhaAgeDays > 1825) {
    blockers.push(`EPA RMP 40 CFR §68.67 / OSHA PSM 5-year PHA revalidation clock EXPIRED (${rmpPhaAgeDays} days > 1825-day statutory maximum)`);
  }
  if (!cfatsRbps12VettingCurrent) {
    blockers.push('DHS CFATS RBPS 12 Personnel Surety (TSDB) vetting roster is not current for SIS/DCS engineers');
  }
  if (!review.hardwiredEsdDrillVerified) {
    blockers.push('Hardwired Emergency Shutdown (ESD) manual safe-state depressurization drill not verified');
  }
  if (esdSafeStateSeconds > 60) {
    blockers.push(`Hardwired ESD safe-state actuation exceeded 60-second safety limit (${esdSafeStateSeconds}s)`);
  }
  if (!review.offlineGoldenSisBackupVerified) {
    blockers.push('Air-gapped offline golden SIS/DCS safety-logic backup verification incomplete');
  }
  if (!hasGoldenHash) {
    blockers.push('64-hex SHA-256 air-gapped golden SIS recovery digest missing');
  }
  if (review.status !== 'APPROVED') {
    blockers.push(`PHA / SSP review "${stage}" status is ${review.status || 'PENDING_APPROVAL'} (dual-control approval required)`);
  }

  return {
    stage,
    unresolvedHighRiskLopaFindings,
    minorObservationsCount,
    rmpPhaAgeDays,
    rmpPhaDaysRemaining: Math.max(0, 1825 - rmpPhaAgeDays),
    cfatsRbps12VettingCurrent,
    esdSafeStateSeconds,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateMocOrPatchItem(item, nowMs = Date.now()) {
  const kind = String(item.kind || 'SIS_MOC_MAINTENANCE_WINDOW').toUpperCase();
  const status = String(item.status || 'OPEN').toUpperCase();
  const blockers = [];

  if (kind === 'SIS_MOC_MAINTENANCE_WINDOW') {
    const expiresMs = item.expiresAt ? new Date(item.expiresAt).getTime() : 0;
    const isExpired = expiresMs > 0 && nowMs > expiresMs;
    if (!item.processSafetyManagerAuthorized) {
      blockers.push('OSHA PSM / EPA RMP §68.75 violation: SIS MOC maintenance window lacks Process Safety Manager authorization');
    }
    if (!item.mocTicketApproved) {
      blockers.push('Management of Change (MOC) & PSSR ticket not formally approved prior to OT change');
    }
    if (!item.mfaAndJumpHostRecorded) {
      blockers.push('OT maintenance session lacks phishing-resistant MFA or recorded jump-host audit trail');
    }
    if (!item.noRemoteSisBypassAllowed) {
      blockers.push('CRITICAL ANTI-TRITON GUARD: Remote bypass of Safety PLC hardware key-switch or direct remote SIS write detected');
    }
    if (status === 'ACTIVE' && isExpired) {
      blockers.push('Time-boxed SIS/DCS MOC maintenance window expired without automatic session kill-switch');
    }
    if (status !== 'APPROVED' && status !== 'COMPLETED') {
      blockers.push(`SIS MOC maintenance window "${item.title}" is ${status} (dual-control approval required)`);
    }
    return { kind, status, isExpired, compliant: blockers.length === 0, blockers };
  }

  // CHEM_OT_PATCH (CISA KEV / DCS & Safety PLC Vulnerability SLA)
  const severity = String(item.severity || 'CRITICAL').toUpperCase();
  const slaDays = severity === 'CRITICAL' ? 30 : 90;
  const discoveredMs = item.discoveredAt ? new Date(item.discoveredAt).getTime() : nowMs;
  const ageDays = Math.floor((nowMs - discoveredMs) / (24 * 3600 * 1000));
  const slaBreached = ageDays > slaDays && status !== 'PATCHED' && status !== 'MITIGATED_UNPATCHABLE_SIS';

  if (status === 'MITIGATED_UNPATCHABLE_SIS' && !item.compensatingControls) {
    blockers.push('CISA/IEC 61511 violation: Unpatchable legacy Safety PLC mitigation lacks documented compensating controls');
  }
  if (slaBreached) {
    blockers.push(`Chemical OT ${severity} patch "${item.cveId || item.title}" exceeded ${slaDays}-day CISA KEV SLA (${ageDays} days old)`);
  } else if (status !== 'PATCHED' && status !== 'MITIGATED_UNPATCHABLE_SIS') {
    blockers.push(`Chemical OT patch "${item.cveId || item.title}" is ${status} (must be PATCHED or MITIGATED_UNPATCHABLE_SIS)`);
  }

  return { kind, status, severity, slaDays, ageDays, slaBreached, compliant: blockers.length === 0, blockers };
}

function evaluateChemIncident(inc, nowMs = Date.now()) {
  const detectedMs = inc.detectedAt ? new Date(inc.detectedAt).getTime() : nowMs;
  const elapsedMinutes = Math.max(0, (nowMs - detectedMs) / (60 * 1000));
  const elapsedHours = elapsedMinutes / 60;
  const involvesToxicReleaseOrEsdTrip = Boolean(inc.involvesToxicReleaseOrEsdTrip);
  const nrc15MinDeadlineIso = new Date(detectedMs + 15 * 60 * 1000).toISOString();
  const cisa24hDeadlineIso = new Date(detectedMs + 24 * 3600 * 1000).toISOString();

  const nrc15MinOverdue = involvesToxicReleaseOrEsdTrip && !inc.nrcEpaNotifiedAt && elapsedMinutes > 15;
  const cisaCfats24hOverdue = !inc.cisaCfatsNotifiedAt && elapsedHours > 24;
  const blockers = [];

  if (inc.status !== 'CLOSED') {
    if (nrc15MinOverdue) {
      blockers.push(`15-minute NRC / EPA CERCLA-EPCRA toxic release / ESD trip notification clock BREACHED (${elapsedMinutes.toFixed(0)} min elapsed)`);
    }
    if (cisaCfats24hOverdue) {
      blockers.push(`24-hour DHS CISA CFATS / CIRCIA / EU Seveso III cyber incident notification clock BREACHED (${elapsedHours.toFixed(1)}h elapsed)`);
    }
    if (!inc.hardwiredEsdSafeStateVerified) {
      blockers.push('Hardwired Emergency Shutdown (ESD) safe-state reactor posture not verified during active chemical cyber incident');
    }
    if (inc.severity === 'CRITICAL' && inc.status === 'OPEN') {
      blockers.push(`Active CRITICAL chemical plant cyber incident "${inc.category}" blocks CFATS / EPA RMP operational gate`);
    }
  }

  return {
    elapsedMinutes: Number(elapsedMinutes.toFixed(1)),
    elapsedHours: Number(elapsedHours.toFixed(2)),
    involvesToxicReleaseOrEsdTrip,
    nrc15MinDeadlineIso,
    cisa24hDeadlineIso,
    nrc15MinOverdue,
    cisaCfats24hOverdue,
    hoursRemaining24h: Number(Math.max(0, 24 - elapsedHours).toFixed(2)),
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
// 1. Unplanned Chemical Reactor / Complex Emergency Shutdown Loss (dailyShutdownLossUsd * defaultOutageDays)
// 2. US EPA Clean Air Act §113(d) / RMP 40 CFR Part 68 Civil Penalty ($59,114.00/day = 5911400n cents/day, capped 15d = $886,710.00) + $75,000 overdue 15m NRC / 24h CISA breach surcharge
// 3. DHS CISA CFATS 6 CFR §27.300 ($44,539.00/day = 4453900n cents/day) / EU Seveso III Upper-Tier Administrative Order
function calculateChemExposure(facility, metrics = {}) {
  const blockerCount = BigInt(Math.max(0, Number(metrics.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(metrics.overdueIncidentCount || 0)));

  const dailyLossCents = BigInt(Math.max(0, Number(facility.dailyShutdownLossUsd || 480000))) * 100n;
  const outageDays = BigInt(Math.max(1, Number(facility.defaultOutageDays || 5)));
  const plantShutdownLossUsdCents = blockerCount > 0n ? dailyLossCents * outageDays : 0n;

  // US EPA Clean Air Act §113(d) RMP Civil Penalty: $59,114.00/day per violation (40 CFR Part 19 adjusted) * 5 days per blocker (cap 15 days = $886,710) + $75,000 per overdue 15m NRC/24h CISA incident
  const EPA_CAA_DAILY_CENTS = 5911400n;
  const EPA_CAA_CAP_CENTS = 88671000n;
  const rawCaa = blockerCount * EPA_CAA_DAILY_CENTS * 5n;
  const cappedCaa = rawCaa > EPA_CAA_CAP_CENTS ? EPA_CAA_CAP_CENTS : rawCaa;
  const incidentSurcharge = overdueIncidentCount * 7500000n;
  const epaCaaRmpPenaltyUsdCents = cappedCaa + incidentSurcharge;

  // DHS CFATS 6 CFR §27.300 ($44,539.00/day, cap 10 days = $445,390.00) / EU Seveso III Upper-Tier Suspension Order
  let cfatsSevesoPenaltyUsdCents = 0n;
  if (blockerCount > 0n && facility.isHighRiskTier) {
    const CFATS_DAILY_CENTS = 4453900n;
    const CFATS_CAP_CENTS = 44539000n;
    const rawCfats = CFATS_DAILY_CENTS * (blockerCount > 10n ? 10n : blockerCount);
    cfatsSevesoPenaltyUsdCents = rawCfats > CFATS_CAP_CENTS ? CFATS_CAP_CENTS : rawCfats;
  }

  const totalExposureUsdCents =
    plantShutdownLossUsdCents + epaCaaRmpPenaltyUsdCents + cfatsSevesoPenaltyUsdCents;

  return {
    currency: 'USD',
    plantShutdownLossUsdCents: plantShutdownLossUsdCents.toString(),
    plantShutdownLossFormatted: formatUsdCents(plantShutdownLossUsdCents),
    epaCaaRmpPenaltyUsdCents: epaCaaRmpPenaltyUsdCents.toString(),
    epaCaaRmpPenaltyFormatted: formatUsdCents(epaCaaRmpPenaltyUsdCents),
    cfatsSevesoPenaltyUsdCents: cfatsSevesoPenaltyUsdCents.toString(),
    cfatsSevesoPenaltyFormatted: formatUsdCents(cfatsSevesoPenaltyUsdCents),
    totalExposureUsdCents: totalExposureUsdCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
  };
}

module.exports = {
  CHEM_REGIONS,
  REGULATORS,
  KNOWN_COI_CATALOG,
  CHEM_FACILITY_DOMAINS,
  CHEM_SEC_CONTROLS_TEMPLATE,
  PHA_REVIEW_STAGES,
  INCIDENT_CATEGORIES,
  validateEpaRmpId,
  validateCasNumber,
  classifyChemFacilityScope,
  buildDefaultChemControls,
  evaluateSisAsset,
  evaluatePhaOrSspReview,
  evaluateMocOrPatchItem,
  evaluateChemIncident,
  formatUsdCents,
  calculateChemExposure,
};
