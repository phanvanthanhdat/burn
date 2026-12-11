'use strict';

const EPA_REGIONS = [
  'EPA_REGION_4_SOUTHEAST',
  'EPA_REGION_9_PACIFIC',
  'EPA_REGION_6_SOUTH_CENTRAL',
  'EPA_REGION_5_GREAT_LAKES',
  'EPA_REGION_2_NORTHEAST',
  'EU_NIS2_CER_WATER',
];

const REGULATORS = [
  'US_EPA_OW',
  'STATE_PRIMACY_DEP',
  'CISA_WATERISAC',
  'EU_NIS2_WATER_CA',
  'UK_DWI_DEFRA',
];

const VALID_US_PRIMACY_PREFIXES = new Set([
  'AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'DC', 'FL', 'GA', 'HI', 'ID', 'IL', 'IN', 'IA',
  'KS', 'KY', 'LA', 'ME', 'MD', 'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH', 'NJ', 'NM',
  'NY', 'NC', 'ND', 'OH', 'OK', 'OR', 'PA', 'RI', 'SC', 'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA',
  'WV', 'WI', 'WY', 'PR', 'VI', 'GU', 'AS', 'MP', 'NN', '01', '02', '04', '05', '06', '07', '08', '09', '10',
]);

const WATER_UTILITY_DOMAINS = {
  SURFACE_WATER_TREATMENT_PLANT: {
    label: 'Surface Water Treatment Plant (Intake, Coagulation, Chlorination/Fluoridation)',
    statuteRef: 'US EPA AWIA §2013 / SDWA 42 U.S.C. §300i-2',
    highConsequence: true,
    defaultDailyBwaCostUsd: 185000,
    defaultOutageDays: 4,
    flowUnit: 'MGD',
    isWastewater: false,
  },
  GROUNDWATER_WELLFIELD_DISTRIBUTION: {
    label: 'Groundwater Wellfield, Booster Pumping & Elevated Storage SCADA',
    statuteRef: 'US EPA AWIA §2013 / SDWA 40 CFR Part 141',
    highConsequence: true,
    defaultDailyBwaCostUsd: 135000,
    defaultOutageDays: 3,
    flowUnit: 'MGD',
    isWastewater: false,
  },
  WASTEWATER_TREATMENT_POTW: {
    label: 'Wastewater Treatment Plant (POTW), Digester & CSO Lift Stations',
    statuteRef: 'Clean Water Act NPDES 40 CFR 122 / EU NIS2 Essential Water',
    highConsequence: true,
    defaultDailyBwaCostUsd: 160000,
    defaultOutageDays: 4,
    flowUnit: 'MGD',
    isWastewater: true,
  },
  DESALINATION_REVERSE_OSMOSIS_PLANT: {
    label: 'Seawater / Brackish Desalination High-Pressure RO & Chemical Pre-Treatment',
    statuteRef: 'US EPA AWIA §2013 / EU CER & NIS2 Critical Water',
    highConsequence: true,
    defaultDailyBwaCostUsd: 240000,
    defaultOutageDays: 5,
    flowUnit: 'MGD',
    isWastewater: false,
  },
  REGIONAL_AQUEDUCT_PUMP_TRANSMISSION: {
    label: 'Regional Raw-Water Aqueduct, Dam Spillway & Pump Transmission SCADA',
    statuteRef: 'US EPA AWIA §2013 / CISA Dams & Water Sector',
    highConsequence: true,
    defaultDailyBwaCostUsd: 210000,
    defaultOutageDays: 4,
    flowUnit: 'MGD',
    isWastewater: false,
  },
  SMALL_MUNICIPAL_CWS_SYSTEM: {
    label: 'Small Municipal Community Water System (3,301–49,999 Population)',
    statuteRef: 'US EPA AWIA §2013 Tier 3 / State Primacy Sanitary Survey',
    highConsequence: false,
    defaultDailyBwaCostUsd: 65000,
    defaultOutageDays: 3,
    flowUnit: 'MGD',
    isWastewater: false,
  },
};

// 12 Mandatory US EPA AWIA §2013, 8-Category Sanitary Survey & CISA/EU NIS2 Water SCADA Controls
const WATER_SEC_CONTROLS_TEMPLATE = [
  {
    code: 'EPA-RRA-1',
    pillar: 'AWIA_RRA_ERP',
    title: '5-Year AWIA Section 2013 Risk & Resilience Assessment (RRA) Certified to EPA (Including Electronic/SCADA Systems)',
    standardRef: 'AWIA §2013 / 42 U.S.C. §300i-2(a) / AWWA J100',
    mandatory: true,
  },
  {
    code: 'EPA-RRA-2',
    pillar: 'AWIA_RRA_ERP',
    title: 'Emergency Response Plan (ERP) Certified Within 6 Months of RRA with Cyber Incident & Manual Operation Playbooks',
    standardRef: 'AWIA §2013 / 42 U.S.C. §300i-2(b)',
    mandatory: true,
  },
  {
    code: 'EPA-SSV-1',
    pillar: 'SANITARY_SURVEY',
    title: 'EPA 8-Category Sanitary Survey OT Asset Inventory & Chemical-Dosing PLC / HMI / RTU Architecture Baseline',
    standardRef: 'EPA Sanitary Survey Cyber Memo (SDWA §1414) / 40 CFR §142.16',
    mandatory: true,
  },
  {
    code: 'EPA-SSV-2',
    pillar: 'SANITARY_SURVEY',
    title: 'Zero Direct Internet-Exposed Water HMIs/PLCs & 100% Elimination of Default Vendor Passwords (Oldsmar/Unitronics Guard)',
    standardRef: 'EPA Enforcement Alert (May 2024) / CISA Water Top Actions #1-#2',
    mandatory: true,
  },
  {
    code: 'EPA-SSV-3',
    pillar: 'SANITARY_SURVEY',
    title: 'Phishing-Resistant MFA & Unique Named Operator Credentials for All Local & Remote Water SCADA Access',
    standardRef: 'CISA/EPA Water Sector Guidance / EU NIS2 Art. 21(2)(j)',
    mandatory: true,
  },
  {
    code: 'EPA-DOS-1',
    pillar: 'CHEM_INTERLOCK',
    title: 'Hardwired Chemical-Dosing Safety Interlocks & Physical Max-Feed Rate Limiters (NaOH, Chlorine, Fluoride, Alum)',
    standardRef: 'AWWA G430 / EPA Chemical Safety Cyber Control',
    mandatory: true,
  },
  {
    code: 'EPA-DOS-2',
    pillar: 'CHEM_INTERLOCK',
    title: 'IT/OT Network Segmentation (Purdue L3.5 Industrial DMZ) & Encrypted Private APN/Radio Telemetry for Lift Stations',
    standardRef: 'EPA Sanitary Survey / IEC 62443-3-2 / CISA Water Action #1',
    mandatory: true,
  },
  {
    code: 'EPA-MON-1',
    pillar: 'MONITOR_PATCH',
    title: 'Continuous Passive Water OT Monitoring (Modbus TCP, DNP3, EtherNet/IP) & Unauthorized Setpoint-Change Alerting',
    standardRef: 'CISA Water Sector Action #5 / EU NIS2 Art. 21(2)(b)',
    mandatory: true,
  },
  {
    code: 'EPA-MON-2',
    pillar: 'MONITOR_PATCH',
    title: 'CISA KEV / Critical Water OT Vulnerability Patching (30-Day SLA) & Compensating Controls for Legacy Unpatchable PLCs',
    standardRef: 'CISA KEV Directive / EPA Cyber Assessment Tool',
    mandatory: true,
  },
  {
    code: 'EPA-INC-1',
    pillar: 'INCIDENT_MANUAL',
    title: '24-Hour CISA / EPA / WaterISAC & EU NIS2 Early-Warning Cyber Incident Notification Protocol',
    standardRef: 'CIRCIA 24h / EPA SDWA / EU NIS2 Art. 23(4)(a)',
    mandatory: true,
  },
  {
    code: 'EPA-INC-2',
    pillar: 'INCIDENT_MANUAL',
    title: 'Tested Manual Valve & Chemical-Feed Island-Mode Safe Water Operations & Air-Gapped Golden PLC/SCADA Backups',
    standardRef: 'AWIA §2013 ERP / EPA Cyber Incident Action Checklist',
    mandatory: true,
  },
  {
    code: 'EPA-SUP-1',
    pillar: 'SUPPLY_CHAIN',
    title: 'Water SCADA Integrator & Telemetry Vendor Vetting with Time-Boxed Jump-Host Kill-Switch Enforcement',
    standardRef: 'EU NIS2 Art. 21(2)(d) / CISA Water Action #8',
    mandatory: true,
  },
];

const SURVEY_RRA_STAGES = [
  'AWIA_RRA_5YR_CERT',
  'AWIA_ERP_6MO_CERT',
  'EPA_SANITARY_SURVEY_8CAT',
  'MANUAL_ISLAND_MODE_DRILL',
  'NIS2_CER_WATER_AUDIT',
];

const INCIDENT_CATEGORIES = [
  'CHEM_DOSING_SETPOINT_TAMPER',
  'SCADA_HMI_REMOTE_INTRUSION',
  'LIFT_STATION_PLC_HIJACK',
  'UTILITY_BILLING_RANSOMWARE',
  'WATER_QUALITY_SENSOR_SPOOFING',
  'INTEGRATOR_VPN_COMPROMISE',
];

// Official US EPA 9-Character Public Water System Identification (PWSID) Validator
// Format: 2-char US State/Territory/EPA Primacy prefix + 7 numeric digits (e.g., FL6521315, CA1910067)
function validateEpaPwsid(raw) {
  const normalized = String(raw || '').trim().toUpperCase().replace(/[\s-]+/g, '');
  const match = normalized.match(/^([A-Z0-9]{2})(\d{7})$/);
  if (!match) {
    return {
      valid: false,
      normalized,
      reason: 'EPA PWSID must be exactly 9 characters: 2-char State/Primacy code + 7 digits (e.g. FL6521315 or CA1910067)',
    };
  }
  const [, prefix, serial] = match;
  if (!VALID_US_PRIMACY_PREFIXES.has(prefix)) {
    return {
      valid: false,
      normalized,
      reason: `Unrecognized US EPA State/Tribal primacy prefix "${prefix}" in PWSID`,
    };
  }
  if (serial === '0000000') {
    return {
      valid: false,
      normalized,
      reason: 'PWSID numeric identifier 0000000 is reserved/invalid',
    };
  }
  return {
    valid: true,
    normalized,
    primacyCode: prefix,
    systemNumber: serial,
  };
}

// Official EPA NPDES Wastewater / Discharge Permit ID Validator (e.g., CA0109991, FL0020940, TX0026417)
// Also supports EU NIS2 Water Facility IDs (e.g., EU-WTP-DE-4012, EU-WWTP-NL-1104)
function validateNpdesPermitId(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  const euMatch = normalized.match(/^EU-(WTP|WWTP)-([A-Z]{2})-(\d{4})$/);
  if (euMatch) {
    if (euMatch[3] === '0000') {
      return { valid: false, normalized, reason: 'EU Water facility numeric suffix 0000 is invalid' };
    }
    return {
      valid: true,
      normalized,
      regime: 'EU_NIS2_CER',
      facilityType: euMatch[1],
      jurisdiction: euMatch[2],
      permitSerial: euMatch[3],
    };
  }
  const usMatch = normalized.match(/^([A-Z]{2})([A-Z0-9]{7})$/);
  if (!usMatch) {
    return {
      valid: false,
      normalized,
      reason: 'NPDES Permit ID must be 9 chars (2-letter state + 7 alphanumeric, e.g. CA0109991) or EU-WTP-CC-NNNN',
    };
  }
  const [, stateCode, serial] = usMatch;
  if (!VALID_US_PRIMACY_PREFIXES.has(stateCode)) {
    return {
      valid: false,
      normalized,
      reason: `Unrecognized US State prefix "${stateCode}" in NPDES Permit ID`,
    };
  }
  const digitCount = (serial.match(/\d/g) || []).length;
  if (digitCount < 4 || /^0+$/.test(serial)) {
    return {
      valid: false,
      normalized,
      reason: 'NPDES Permit serial must contain at least 4 digits and cannot be all zeros',
    };
  }
  return {
    valid: true,
    normalized,
    regime: 'US_EPA_NPDES',
    jurisdiction: stateCode,
    permitSerial: serial,
  };
}

function classifyWaterUtilityScope(input) {
  const utilityDomain = String(input.utilityDomain || 'SURFACE_WATER_TREATMENT_PLANT').toUpperCase();
  const domainMeta = WATER_UTILITY_DOMAINS[utilityDomain] || WATER_UTILITY_DOMAINS.SURFACE_WATER_TREATMENT_PLANT;

  const populationServed =
    Number.isFinite(Number(input.populationServed)) && Number(input.populationServed) > 0
      ? Math.round(Number(input.populationServed))
      : 125000;

  const epaRegionRaw = String(input.epaRegion || 'EPA_REGION_4_SOUTHEAST').toUpperCase();
  const epaRegion = EPA_REGIONS.includes(epaRegionRaw) ? epaRegionRaw : 'EPA_REGION_4_SOUTHEAST';
  const regulatorRaw = String(input.leadRegulator || 'US_EPA_OW').toUpperCase();
  const leadRegulator = REGULATORS.includes(regulatorRaw) ? regulatorRaw : 'US_EPA_OW';

  const hasChemicalDosing = input.hasChemicalDosing !== false;
  const requiredRegimes = ['AWWA_J100_G430_BASELINE'];
  const reasons = [];
  let awiaTier;
  let awiaMandatory = false;

  if (epaRegion === 'EU_NIS2_CER_WATER') {
    awiaTier = 'EU_NIS2_ESSENTIAL_WATER';
    awiaMandatory = true;
    requiredRegimes.push('EU_NIS2_DIRECTIVE_2022_2555', 'EU_CER_DIRECTIVE_2022_2557', 'EU_DRINKING_WATER_2020_2184');
    reasons.push('EU drinking water / wastewater utility classified as NIS2 Essential Entity & CER Critical Infrastructure');
  } else if (populationServed >= 100000) {
    awiaTier = 'AWIA_TIER_1_LARGE';
    awiaMandatory = true;
    requiredRegimes.push('US_EPA_AWIA_2013_TIER1', 'SDWA_SANITARY_SURVEY_8CAT', 'CISA_CIRCIA_24H_WATER');
    reasons.push(`Community Water System serving ${populationServed.toLocaleString()} (>=100,000) mandates AWIA §2013 Tier 1 5-yr RRA/ERP & EPA Sanitary Survey`);
  } else if (populationServed >= 50000) {
    awiaTier = 'AWIA_TIER_2_MEDIUM';
    awiaMandatory = true;
    requiredRegimes.push('US_EPA_AWIA_2013_TIER2', 'SDWA_SANITARY_SURVEY_8CAT', 'CISA_CIRCIA_24H_WATER');
    reasons.push(`Community Water System serving ${populationServed.toLocaleString()} (50,000–99,999) mandates AWIA §2013 Tier 2 5-yr RRA/ERP`);
  } else if (populationServed > 3300) {
    awiaTier = 'AWIA_TIER_3_SMALL';
    awiaMandatory = true;
    requiredRegimes.push('US_EPA_AWIA_2013_TIER3', 'SDWA_SANITARY_SURVEY_8CAT');
    reasons.push(`Community Water System serving ${populationServed.toLocaleString()} (3,301–49,999) mandates AWIA §2013 Tier 3 5-yr RRA/ERP`);
  } else {
    awiaTier = 'EXEMPT_VOLUNTARY_SMALL';
    awiaMandatory = false;
    reasons.push(`Small water system serving ${populationServed} (<=3,300) exempt from AWIA §2013 RRA filing; follows voluntary EPA/AWWA cyber baseline`);
  }

  if (domainMeta.isWastewater) {
    requiredRegimes.push('CLEAN_WATER_ACT_NPDES_40CFR122');
    reasons.push('POTW / Wastewater SCADA subject to Clean Water Act NPDES discharge integrity & CSO overflow prevention');
  }
  if (hasChemicalDosing) {
    requiredRegimes.push('EPA_CHEM_DOSING_PLC_SAFETY_INTERLOCK');
    reasons.push('Active chemical-dosing PLC/SCADA (chlorine/NaOH/fluoride) requires hardwired max-feed safety interlocks');
  }

  const dailyBwaCostUsd =
    Number.isFinite(Number(input.dailyBwaCostUsd)) && Number(input.dailyBwaCostUsd) > 0
      ? Math.round(Number(input.dailyBwaCostUsd))
      : domainMeta.defaultDailyBwaCostUsd;

  const dailyFlowMgd =
    Number.isFinite(Number(input.dailyFlowMgd)) && Number(input.dailyFlowMgd) > 0
      ? Number(Number(input.dailyFlowMgd).toFixed(2))
      : 42.5;

  return {
    awiaTier,
    awiaMandatory,
    populationServed,
    hasChemicalDosing,
    isWastewater: domainMeta.isWastewater,
    utilityDomain,
    utilityDomainLabel: domainMeta.label,
    statuteRef: domainMeta.statuteRef,
    flowUnit: domainMeta.flowUnit,
    dailyFlowMgd,
    epaRegion,
    leadRegulator,
    dailyBwaCostUsd,
    defaultOutageDays: domainMeta.defaultOutageDays,
    requiredRegimes,
    reasons,
  };
}

function buildDefaultWaterControls(utilityId, epaRegion, initialStatus = 'VERIFIED') {
  const now = new Date().toISOString();
  return WATER_SEC_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${utilityId}_${tpl.code}`,
    utilityId,
    epaRegion,
    code: tpl.code,
    pillar: tpl.pillar,
    title: tpl.title,
    standardRef: tpl.standardRef,
    mandatory: tpl.mandatory,
    status: initialStatus,
    evidenceSummary:
      initialStatus === 'VERIFIED'
        ? `Verified against ${tpl.standardRef}`
        : 'Pending EPA AWIA §2013 / Sanitary Survey evidence',
    updatedAt: now,
  }));
}

function evaluateWaterOtAsset(asset) {
  const purdueLevel = Number.isFinite(Number(asset.purdueLevel)) ? Number(asset.purdueLevel) : 1;
  const hasFirmwareHash = /^[0-9a-f]{64}$/i.test(String(asset.firmwareSha256 || ''));
  const blockers = [];

  if (!asset.noDirectInternetExposure) {
    blockers.push('EPA Enforcement Alert violation: Water PLC/HMI/SCADA directly exposed to public internet (Oldsmar/Unitronics vector)');
  }
  if (!asset.defaultCredentialsEliminated) {
    blockers.push('EPA Sanitary Survey violation: Default vendor PLC/HMI credentials not eliminated');
  }
  if (!asset.itOtSegmentedDmz) {
    blockers.push('Purdue L3.5 Industrial DMZ / IT-OT network segmentation not verified');
  }
  if (!asset.phishingResistantMfa) {
    blockers.push('CISA/EPA Water Guidance violation: Phishing-resistant MFA missing on remote SCADA/HMI access');
  }
  if (asset.controlsChemicalDosing && !asset.hardwareDosingInterlockVerified) {
    blockers.push('CRITICAL SAFETY GAP: Chemical-dosing PLC lacks hardwired max-feed safety interlock (NaOH/Chlorine overdose protection)');
  }
  if (!asset.passiveOtMonitoringActive) {
    blockers.push('Continuous passive Water OT IDS/DPI (Modbus TCP/DNP3/EtherNet-IP) setpoint monitoring inactive');
  }
  if (!hasFirmwareHash) {
    blockers.push('64-hex SHA-256 golden PLC/HMI ladder-logic firmware digest missing or malformed');
  }
  if (asset.approvalStatus === 'NON_COMPLIANT') {
    blockers.push('Water OT asset marked NON_COMPLIANT during EPA Sanitary Survey');
  }
  if (asset.approvalStatus === 'PENDING_CISO') {
    blockers.push('Water OT asset awaiting dual-control Utility CISO / Water SCADA Director approval');
  }

  const compliant =
    blockers.length === 0 &&
    (asset.approvalStatus === 'APPROVED' || asset.approvalStatus === 'EPA_VERIFIED');

  return {
    purdueLevel,
    compliant,
    blockers,
  };
}

function evaluateSanitarySurveyOrRra(survey) {
  const blockers = [];
  const stage = String(survey.stage || 'EPA_SANITARY_SURVEY_8CAT').toUpperCase();
  const significantDeficienciesCount = Math.max(0, Number(survey.significantDeficienciesCount || 0));
  const minorFindingsCount = Math.max(0, Number(survey.minorFindingsCount || 0));
  const rraAgeDays = Number.isFinite(Number(survey.rraAgeDays)) ? Number(survey.rraAgeDays) : 9999;
  const erpCertifiedWithin6Months = Boolean(survey.erpCertifiedWithin6Months);
  const manualSwitchoverMinutes = Number.isFinite(Number(survey.manualSwitchoverMinutes))
    ? Number(survey.manualSwitchoverMinutes)
    : 999;
  const hasGoldenHash = /^[0-9a-f]{64}$/i.test(String(survey.goldenPlcBackupSha256 || ''));

  if (!SURVEY_RRA_STAGES.includes(stage)) {
    blockers.push(`Unknown EPA Sanitary Survey / AWIA stage "${stage}"`);
  }
  if (significantDeficienciesCount > 0) {
    blockers.push(`${significantDeficienciesCount} unresolved EPA Sanitary Survey Significant Deficiency(ies) block ${stage}`);
  }
  if (rraAgeDays > 1825) {
    blockers.push(`AWIA §2013 5-year RRA recertification clock EXPIRED (${rraAgeDays} days > 1825-day statutory maximum)`);
  }
  if (!erpCertifiedWithin6Months) {
    blockers.push('AWIA §2013 violation: Emergency Response Plan (ERP) not certified to EPA within 6 months of RRA');
  }
  if (!survey.manualChemicalAndValveOpVerified) {
    blockers.push('Manual chemical-feed & valve island-mode safe water operation drill not verified');
  }
  if (manualSwitchoverMinutes > 30) {
    blockers.push(`Manual island-mode switchover exceeded 30-minute safety SLA (${manualSwitchoverMinutes} min)`);
  }
  if (!survey.offlineGoldenPlcBackupVerified) {
    blockers.push('Air-gapped offline golden PLC/HMI/SCADA backup verification incomplete');
  }
  if (!hasGoldenHash) {
    blockers.push('64-hex SHA-256 air-gapped golden PLC/SCADA recovery digest missing');
  }
  if (survey.status !== 'APPROVED') {
    blockers.push(`Survey / RRA gate "${stage}" status is ${survey.status || 'PENDING_APPROVAL'} (dual-control approval required)`);
  }

  return {
    stage,
    significantDeficienciesCount,
    minorFindingsCount,
    rraAgeDays,
    rraDaysRemaining: Math.max(0, 1825 - rraAgeDays),
    erpCertifiedWithin6Months,
    manualSwitchoverMinutes,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateOtAccessOrPatch(item, nowMs = Date.now()) {
  const kind = String(item.kind || 'INTEGRATOR_REMOTE_SESSION').toUpperCase();
  const status = String(item.status || 'OPEN').toUpperCase();
  const blockers = [];

  if (kind === 'INTEGRATOR_REMOTE_SESSION') {
    const expiresMs = item.expiresAt ? new Date(item.expiresAt).getTime() : 0;
    const isExpired = expiresMs > 0 && nowMs > expiresMs;
    if (!item.chiefOperatorAuthorized) {
      blockers.push('EPA Water SCADA Access violation: Integrator remote session lacks Chief Water Operator authorization');
    }
    if (!item.mfaAndJumpHostRecorded) {
      blockers.push('Remote SCADA session lacks phishing-resistant MFA or jump-host session recording');
    }
    if (!item.noSharedTeamviewerOrDirectPlc) {
      blockers.push('CRITICAL OLDSMAR GUARD: Shared TeamViewer/VNC or direct internet PLC access detected');
    }
    if (status === 'ACTIVE' && isExpired) {
      blockers.push('Time-boxed SCADA integrator remote session expired without kill-switch termination');
    }
    if (status !== 'APPROVED' && status !== 'COMPLETED') {
      blockers.push(`Integrator remote session "${item.title}" is ${status} (dual-control approval required)`);
    }
    return { kind, status, isExpired, compliant: blockers.length === 0, blockers };
  }

  // WATER_OT_PATCH (CISA KEV / Water PLC/HMI Vulnerability SLA)
  const severity = String(item.severity || 'CRITICAL').toUpperCase();
  const slaDays = severity === 'CRITICAL' ? 30 : 90;
  const discoveredMs = item.discoveredAt ? new Date(item.discoveredAt).getTime() : nowMs;
  const ageDays = Math.floor((nowMs - discoveredMs) / (24 * 3600 * 1000));
  const slaBreached = ageDays > slaDays && status !== 'PATCHED' && status !== 'MITIGATED_UNPATCHABLE_PLC';

  if (status === 'MITIGATED_UNPATCHABLE_PLC' && !item.compensatingControls) {
    blockers.push('CISA/EPA Water Guidance violation: Legacy unpatchable PLC mitigation lacks documented compensating controls');
  }
  if (slaBreached) {
    blockers.push(`Water OT ${severity} patch "${item.cveId || item.title}" exceeded ${slaDays}-day CISA KEV/EPA SLA (${ageDays} days old)`);
  } else if (status !== 'PATCHED' && status !== 'MITIGATED_UNPATCHABLE_PLC') {
    blockers.push(`Water OT patch "${item.cveId || item.title}" is ${status} (must be PATCHED or MITIGATED_UNPATCHABLE_PLC)`);
  }

  return { kind, status, severity, slaDays, ageDays, slaBreached, compliant: blockers.length === 0, blockers };
}

function evaluateWaterIncident(inc, nowMs = Date.now()) {
  const detectedMs = inc.detectedAt ? new Date(inc.detectedAt).getTime() : nowMs;
  const elapsedHours = Math.max(0, (nowMs - detectedMs) / (3600 * 1000));
  const cisaWaterIsacDeadlineIso = new Date(detectedMs + 24 * 3600 * 1000).toISOString();
  const primacyUpdateDeadlineIso = new Date(detectedMs + 72 * 3600 * 1000).toISOString();

  const cisaWaterIsacOverdue = !inc.cisaWaterIsacNotifiedAt && elapsedHours > 24;
  const epaPrimacyOverdue = !inc.epaPrimacyNotifiedAt && elapsedHours > 24;
  const blockers = [];

  if (inc.status !== 'CLOSED') {
    if (cisaWaterIsacOverdue) {
      blockers.push(`24-hour CISA / WaterISAC / EU NIS2 early-warning cyber incident clock BREACHED (${elapsedHours.toFixed(1)}h elapsed)`);
    }
    if (epaPrimacyOverdue) {
      blockers.push(`EPA / State Primacy Agency drinking-water cyber notification OVERDUE (${elapsedHours.toFixed(1)}h elapsed)`);
    }
    if (!inc.manualFallbackSafeWaterVerified) {
      blockers.push('Safe potable water quality / manual chemical-feed fallback posture not verified during active cyber incident');
    }
    if (inc.severity === 'CRITICAL' && inc.status === 'OPEN') {
      blockers.push(`Active CRITICAL water utility cyber incident "${inc.category}" blocks EPA AWIA/SDWA compliance gate`);
    }
  }

  return {
    elapsedHours: Number(elapsedHours.toFixed(2)),
    cisaWaterIsacDeadlineIso,
    primacyUpdateDeadlineIso,
    cisaWaterIsacOverdue,
    epaPrimacyOverdue,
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
// 1. Boil-Water Advisory / Emergency Bulk-Water & Utility Disruption Loss
// 2. US EPA SDWA 42 U.S.C. §300g-3 / 40 CFR Part 19 Civil Penalty ($70,117.00/day = 7011700n cents/day) + $50,000 overdue 24h breach surcharge
// 3. AWIA §2013 / Clean Water Act NPDES ($66,712.00/day) / EU NIS2 Essential Entity Administrative Order Exposure
function calculateWaterExposure(utility, metrics = {}) {
  const blockerCount = BigInt(Math.max(0, Number(metrics.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(metrics.overdueIncidentCount || 0)));

  const dailyBwaCents = BigInt(Math.max(0, Number(utility.dailyBwaCostUsd || 185000))) * 100n;
  const outageDays = BigInt(Math.max(1, Number(utility.defaultOutageDays || 4)));
  const bwaDisruptionUsdCents = blockerCount > 0n ? dailyBwaCents * outageDays : 0n;

  // US EPA SDWA Statutory Civil Penalty: $70,117.00/day per violation (40 CFR Part 19 adjusted) * capped days (max 15 days = $1,051,755) + $50,000 per overdue 24h CISA/WaterISAC breach
  const EPA_SDWA_DAILY_CENTS = 7011700n;
  const EPA_SDWA_CAP_CENTS = 105175500n;
  const rawSdwa = blockerCount * EPA_SDWA_DAILY_CENTS * 5n;
  const cappedSdwa = rawSdwa > EPA_SDWA_CAP_CENTS ? EPA_SDWA_CAP_CENTS : rawSdwa;
  const breachSurcharge = overdueIncidentCount * 5000000n;
  const epaSdwaPenaltyUsdCents = cappedSdwa + breachSurcharge;

  // AWIA §2013 / NPDES CWA ($66,712/day) / EU NIS2 Tier-1 Administrative Order Surcharge
  let regulatoryOrderUsdCents = 0n;
  if (blockerCount > 0n) {
    if (utility.isWastewater) {
      const CWA_NPDES_DAILY_CENTS = 6671200n;
      const CWA_CAP_CENTS = 66712000n;
      const rawCwa = CWA_NPDES_DAILY_CENTS * (blockerCount > 10n ? 10n : blockerCount);
      regulatoryOrderUsdCents = rawCwa > CWA_CAP_CENTS ? CWA_CAP_CENTS : rawCwa;
    } else if (utility.awiaTier === 'AWIA_TIER_1_LARGE' || utility.awiaTier === 'EU_NIS2_ESSENTIAL_WATER') {
      const rawOrder = blockerCount * 2500000n;
      regulatoryOrderUsdCents = rawOrder > 250000000n ? 250000000n : rawOrder;
    }
  }

  const totalExposureUsdCents = bwaDisruptionUsdCents + epaSdwaPenaltyUsdCents + regulatoryOrderUsdCents;

  return {
    currency: 'USD',
    bwaDisruptionUsdCents: bwaDisruptionUsdCents.toString(),
    bwaDisruptionFormatted: formatUsdCents(bwaDisruptionUsdCents),
    epaSdwaPenaltyUsdCents: epaSdwaPenaltyUsdCents.toString(),
    epaSdwaPenaltyFormatted: formatUsdCents(epaSdwaPenaltyUsdCents),
    regulatoryOrderUsdCents: regulatoryOrderUsdCents.toString(),
    regulatoryOrderFormatted: formatUsdCents(regulatoryOrderUsdCents),
    totalExposureUsdCents: totalExposureUsdCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
  };
}

module.exports = {
  EPA_REGIONS,
  REGULATORS,
  WATER_UTILITY_DOMAINS,
  WATER_SEC_CONTROLS_TEMPLATE,
  SURVEY_RRA_STAGES,
  INCIDENT_CATEGORIES,
  validateEpaPwsid,
  validateNpdesPermitId,
  classifyWaterUtilityScope,
  buildDefaultWaterControls,
  evaluateWaterOtAsset,
  evaluateSanitarySurveyOrRra,
  evaluateOtAccessOrPatch,
  evaluateWaterIncident,
  formatUsdCents,
  calculateWaterExposure,
};
