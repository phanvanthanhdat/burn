'use strict';

const ASSESSOR_BODIES = [
  'TUV_SUD',
  'BUREAU_VERITAS',
  'CERTIFER',
  'RICARDO_RAIL',
  'RINA_RAIL',
  'TUV_RHEINLAND',
  'DEKRA_RAIL',
  'LRQA_RAIL',
];

const NATIONAL_AUTHORITIES = ['ERA_EU', 'EBA_DE', 'EPSF_FR', 'BAV_CH', 'ANSFISA_IT', 'ORR_UK', 'ILT_NL', 'AESF_ES'];

const RAIL_DOMAINS = {
  ETCS_L2_L3_SIGNALLING: {
    label: 'ETCS Level 2/3 RBC, Eurobalise & Signalling',
    defaultSil: 'SIL4',
    defaultSlT: 4,
    highConsequence: true,
    defaultDailyClosureEur: 185000,
    defaultOutageDays: 5,
  },
  CBTC_METRO_GOA4: {
    label: 'Driverless Metro CBTC (GoA3/GoA4)',
    defaultSil: 'SIL4',
    defaultSlT: 4,
    highConsequence: true,
    defaultDailyClosureEur: 210000,
    defaultOutageDays: 4,
  },
  HIGH_SPEED_ROLLING_STOCK: {
    label: 'High-Speed EMU Rolling Stock & Onboard EVC',
    defaultSil: 'SIL4',
    defaultSlT: 3,
    highConsequence: true,
    defaultDailyClosureEur: 145000,
    defaultOutageDays: 5,
  },
  WAYSIDE_INTERLOCKING_EULYNX: {
    label: 'Digital Electronic Interlocking / EULYNX Object Controllers',
    defaultSil: 'SIL4',
    defaultSlT: 4,
    highConsequence: true,
    defaultDailyClosureEur: 160000,
    defaultOutageDays: 5,
  },
  OCC_SCADA_TRACTION_POWER: {
    label: 'Operations Control Centre (OCC) & 25kV Traction SCADA',
    defaultSil: 'SIL2',
    defaultSlT: 3,
    highConsequence: true,
    defaultDailyClosureEur: 130000,
    defaultOutageDays: 4,
  },
  PASSENGER_INFO_TICKETING: {
    label: 'Station PIS, Onboard Wi-Fi & AFC Ticketing',
    defaultSil: 'SIL0',
    defaultSlT: 2,
    highConsequence: false,
    defaultDailyClosureEur: 45000,
    defaultOutageDays: 3,
  },
};

const VALID_SILS = ['SIL0', 'SIL1', 'SIL2', 'SIL3', 'SIL4'];

// 12 Mandatory CENELEC TS 50701 / EN 50701 & IEC 62443 Rail Lifecycle Controls
const TS50701_CONTROLS_TEMPLATE = [
  {
    code: 'TS50701-RC-1',
    pillar: 'RISK_SUC',
    title: 'System under Consideration (SuC) Scope Boundary & Rail Asset Inventory',
    standardRef: 'CENELEC TS 50701 §7.2 / IEC 62443-3-2 ZCR-1',
    mandatory: true,
  },
  {
    code: 'TS50701-RC-2',
    pillar: 'RISK_SUC',
    title: 'Railway Threat Modeling, Impact/Likelihood Risk Assessment & SL-T Derivation',
    standardRef: 'CENELEC TS 50701 §7.3 / ERA CSM-RA (EU 402/2013)',
    mandatory: true,
  },
  {
    code: 'TS50701-ZC-1',
    pillar: 'ZONE_CONDUIT',
    title: 'Zone & Conduit Segmentation (Vital SIL-4 Signalling vs Depot/Passenger IT)',
    standardRef: 'CENELEC TS 50701 §8.2 / IEC 62443-3-3 FR5',
    mandatory: true,
  },
  {
    code: 'TS50701-ZC-2',
    pillar: 'ZONE_CONDUIT',
    title: 'EN 50159 Category 3 Cryptographic Integrity & Authentication on GSM-R/FRMCS/CBTC Links',
    standardRef: 'EN 50159 §7.3 / CENELEC TS 50701 §8.4',
    mandatory: true,
  },
  {
    code: 'TS50701-ZC-3',
    pillar: 'ZONE_CONDUIT',
    title: 'Unidirectional Hardware Data Diode for SIL-3/SIL-4 Telemetry to Non-Vital Diagnostics',
    standardRef: 'CENELEC TS 50701 §8.3 / IEC 62443-4-2 CR 5.2',
    mandatory: true,
  },
  {
    code: 'TS50701-SI-1',
    pillar: 'SAFETY_INDEP',
    title: 'Safety-Cybersecurity Independence Proof (No Interference with EN 50128/50129 Vital Timing)',
    standardRef: 'CENELEC TS 50701 §6.4 / EN 50129',
    mandatory: true,
  },
  {
    code: 'TS50701-SI-2',
    pillar: 'SAFETY_INDEP',
    title: 'Physical Wayside Cabinet Tamper Switches, Depot USB Locks & Signed Firmware Boot',
    standardRef: 'IEC 62443-4-2 CR 3.4 / TS 50701 §8.5',
    mandatory: true,
  },
  {
    code: 'TS50701-DR-1',
    pillar: 'DETECT_RESPOND',
    title: 'Passive Rail OT Intrusion Detection (EULYNX/Euroradio/Modbus) & Immutable Syslog Forwarding',
    standardRef: 'IEC 62443-3-3 FR6 / NIS2 Art. 21(2)(b)',
    mandatory: true,
  },
  {
    code: 'TS50701-DR-2',
    pillar: 'DETECT_RESPOND',
    title: 'Degraded-Mode Safe Fallback Procedure (ETCS L0/L1, Written Movement Authority, GoA2 Override)',
    standardRef: 'CENELEC TS 50701 §10.2 / ERA TSI OPE',
    mandatory: true,
  },
  {
    code: 'TS50701-DR-3',
    pillar: 'DETECT_RESPOND',
    title: '24-Hour NIS2 Rail CSIRT Early Warning & 72-Hour ERA/NSA Formal Incident Reporting',
    standardRef: 'NIS2 Art. 23 / ERA Rail Cyber Guideline',
    mandatory: true,
  },
  {
    code: 'TS50701-MD-1',
    pillar: 'MAINTAIN_DECOM',
    title: 'Controlled Depot / Track-Possession Patch Management & Vulnerability Disclosure (PSIRT)',
    standardRef: 'CENELEC TS 50701 §11.2 / IEC 62443-4-1 SM-9',
    mandatory: true,
  },
  {
    code: 'TS50701-MD-2',
    pillar: 'MAINTAIN_DECOM',
    title: 'Offline Golden Recovery Media, Cryptographic Key Zeroization & Rolling-Stock Decommissioning',
    standardRef: 'CENELEC TS 50701 §12 / IEC 62443-3-3 FR7',
    mandatory: true,
  },
];

const ISA_RELEASE_STAGES = [
  'CONCEPT_SUC_DEF',
  'SYSTEM_DESIGN_SRS',
  'LAB_FAT_SIL_TEST',
  'TRACKSIDE_SAT_COMMISSIONING',
  'ISA_SECURITY_CASE_SIGN_OFF',
];

const INCIDENT_CATEGORIES = [
  'ETCS_RBC_COMMS_JAMMING',
  'CBTC_WIFI_SPOOFING',
  'INTERLOCKING_PLC_ANOMALY',
  'DEPOT_USB_MALWARE',
  'OCC_SCADA_RANSOMWARE',
  'PASSENGER_PIS_DEFACEMENT',
];

const UIC_COUNTRY_CODES = {
  70: 'GBR',
  71: 'ESP',
  72: 'SRB',
  74: 'SWE',
  76: 'NOR',
  80: 'DEU',
  81: 'AUT',
  82: 'LUX',
  83: 'ITA',
  84: 'NLD',
  85: 'CHE',
  86: 'DNK',
  87: 'FRA',
  88: 'BEL',
};

// Official UIC 438 / ERA TSI OPE 12-Digit European Vehicle Number (EVN) Luhn Checksum Validator
// Base 11 digits: 1-indexed odd positions (1,3,5,7,9,11) * 2, even positions (2,4,6,8,10) * 1; sum digits -> (10 - sum%10)%10 === d12
function validateUicEvn(raw) {
  const cleaned = String(raw || '').replace(/[\s-]/g, '');
  if (!/^\d{12}$/.test(cleaned)) {
    return {
      valid: false,
      normalized: cleaned,
      reason: 'UIC European Vehicle Number (EVN) must contain exactly 12 digits (e.g. 91 80 6193 001-5)',
    };
  }
  const digits = cleaned.split('').map(Number);
  let sum = 0;
  for (let i = 0; i < 11; i += 1) {
    const weight = i % 2 === 0 ? 2 : 1;
    const prod = digits[i] * weight;
    sum += prod >= 10 ? Math.floor(prod / 10) + (prod % 10) : prod;
  }
  const expectedCheck = (10 - (sum % 10)) % 10;
  if (digits[11] !== expectedCheck) {
    return {
      valid: false,
      normalized: `${cleaned.slice(0, 2)} ${cleaned.slice(2, 4)} ${cleaned.slice(4, 8)} ${cleaned.slice(8, 11)}-${cleaned[11]}`,
      reason: `UIC EVN Luhn check digit mismatch: expected ${expectedCheck}, got ${digits[11]}`,
    };
  }
  const typeCode = cleaned.slice(0, 2);
  const countryCode = cleaned.slice(2, 4);
  return {
    valid: true,
    digits: cleaned,
    normalized: `${typeCode} ${countryCode} ${cleaned.slice(4, 8)} ${cleaned.slice(8, 11)}-${cleaned[11]}`,
    typeCode,
    countryCode,
    countryIso: UIC_COUNTRY_CODES[Number(countryCode)] || 'EU',
    checkDigit: digits[11],
  };
}

// Validate ERA RINF Corridor / Line-Section Identifier (e.g., DE-HSL-2650, FR-LGV-0010, EU-RFC-01)
function validateRinfCorridor(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  if (!/^[A-Z]{2}-[A-Z0-9]{2,6}-\d{2,5}$/.test(normalized)) {
    return {
      valid: false,
      normalized,
      reason: 'ERA RINF corridor ID must match CC-LINE-NNNN (e.g. DE-HSL-2650 or EU-RFC-01)',
    };
  }
  const [countryPrefix, lineType, sectionCode] = normalized.split('-');
  return {
    valid: true,
    normalized,
    countryPrefix,
    lineType,
    sectionCode,
  };
}

function classifyRailSucScope(input) {
  const railDomain = String(input.railDomain || 'ETCS_L2_L3_SIGNALLING').toUpperCase();
  const domainMeta = RAIL_DOMAINS[railDomain] || RAIL_DOMAINS.ETCS_L2_L3_SIGNALLING;
  const silInput = String(input.safetyIntegrityLevel || domainMeta.defaultSil).toUpperCase();
  const safetyIntegrityLevel = VALID_SILS.includes(silInput) ? silInput : domainMeta.defaultSil;
  const silNum = Number(safetyIntegrityLevel.replace('SIL', ''));

  const frmcsOrGsmrConnected = input.frmcsOrGsmrConnected !== false;
  const crossBorderTenT = Boolean(input.crossBorderTenT);
  const nis2EssentialOperator = input.nis2EssentialOperator !== false;
  const assessorBodyRaw = String(input.assessorBody || 'TUV_SUD').toUpperCase();
  const assessorBody = ASSESSOR_BODIES.includes(assessorBodyRaw) ? assessorBodyRaw : 'TUV_SUD';
  const nationalAuthorityRaw = String(input.nationalAuthority || 'ERA_EU').toUpperCase();
  const nationalAuthority = NATIONAL_AUTHORITIES.includes(nationalAuthorityRaw)
    ? nationalAuthorityRaw
    : 'ERA_EU';

  let targetSlT = Number.isFinite(Number(input.targetSlT))
    ? Math.max(1, Math.min(4, Math.round(Number(input.targetSlT))))
    : domainMeta.defaultSlT;
  if (silNum >= 3 && targetSlT < 3) {
    targetSlT = 3;
  }

  const requiredRegimes = ['CENELEC_TS_50701', 'IEC_62443_4_2'];
  const reasons = [];

  let complianceTier = 'TS50701_STANDARD_OT';
  if (silNum >= 3 || domainMeta.highConsequence) {
    complianceTier = 'TS50701_SIL4_CRITICAL';
    requiredRegimes.push('EN_50129_SAFETY_CYBER_INDEP', 'ERA_CSM_RA_402_2013');
    reasons.push(
      `${railDomain} at ${safetyIntegrityLevel} requires CENELEC TS 50701 Full ISA Security Case & SL-T ${targetSlT} verification`
    );
  } else if (nis2EssentialOperator) {
    complianceTier = 'TS50701_ESSENTIAL_NIS2';
    reasons.push(`Essential rail operator under NIS2 Annex I Transport requires TS 50701 & SL-T ${targetSlT}`);
  } else {
    reasons.push(`Non-vital station/auxiliary rail SuC governed by baseline TS 50701 SL-T ${targetSlT}`);
  }

  if (frmcsOrGsmrConnected) {
    requiredRegimes.push('EN_50159_CAT3_OPEN_NETWORK');
    reasons.push('Open radio/IP bearer (GSM-R/FRMCS/CBTC Wi-Fi) mandates EN 50159 Category 3 cryptographic defenses');
  }
  if (nis2EssentialOperator) {
    requiredRegimes.push('EU_NIS2_2022_2555_RAIL');
    reasons.push('NIS2 Essential Rail Undertaking triggers 24h CSIRT Early Warning & 72h ERA/NSA formal notification');
  }
  if (crossBorderTenT) {
    requiredRegimes.push('ERA_TSI_CCS_INTEROPERABILITY');
    reasons.push('Cross-border TEN-T corridor triggers ERA TSI CCS & Notified Body (NoBo) EC Declaration');
  }

  const dailyClosureEur =
    Number.isFinite(Number(input.dailyClosureEur)) && Number(input.dailyClosureEur) > 0
      ? Math.round(Number(input.dailyClosureEur))
      : domainMeta.defaultDailyClosureEur;

  return {
    complianceTier,
    isSilCritical: silNum >= 3,
    railDomain,
    railDomainLabel: domainMeta.label,
    safetyIntegrityLevel,
    targetSlT,
    assessorBody,
    nationalAuthority,
    frmcsOrGsmrConnected,
    crossBorderTenT,
    nis2EssentialOperator,
    dailyClosureEur,
    defaultOutageDays: domainMeta.defaultOutageDays,
    requiredRegimes,
    reasons,
  };
}

function buildDefaultTs50701Controls(sucId, assessorBody, initialStatus = 'VERIFIED') {
  const now = new Date().toISOString();
  return TS50701_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${sucId}_${tpl.code}`,
    sucId,
    assessorBody,
    code: tpl.code,
    pillar: tpl.pillar,
    title: tpl.title,
    standardRef: tpl.standardRef,
    mandatory: tpl.mandatory,
    status: initialStatus,
    evidenceSummary:
      initialStatus === 'VERIFIED'
        ? `ISA/AsBo verified against ${tpl.standardRef}`
        : 'Pending wayside/rolling-stock commissioning evidence',
    updatedAt: now,
  }));
}

function evaluateZoneConduit(zone) {
  const targetSlT = Math.max(1, Math.min(4, Math.round(Number(zone.targetSlT || 3))));
  const achievedSlA = Math.max(0, Math.min(4, Math.round(Number(zone.achievedSlA || 0))));
  const frImplemented = Math.max(0, Math.min(7, Math.round(Number(zone.frImplemented || 0))));
  const requiredFr = targetSlT >= 3 ? 7 : 5;
  const sil = String(zone.safetyIntegrityLevel || 'SIL4').toUpperCase();
  const silNum = Number(sil.replace('SIL', '')) || 0;
  const hasFirmwareHash = /^[0-9a-f]{64}$/i.test(String(zone.firmwareSha256 || ''));
  const blockers = [];

  if (achievedSlA < targetSlT) {
    blockers.push(`IEC 62443-4-2 Security Level deficit: SL-A ${achievedSlA} < SL-T ${targetSlT}`);
  }
  if (frImplemented < requiredFr) {
    blockers.push(`Foundational Requirements gap: ${frImplemented}/${requiredFr} IEC 62443 FRs satisfied`);
  }
  if (zone.openWirelessConduit && !zone.en50159Cat3Crypto) {
    blockers.push('EN 50159 Category 3 cryptographic authentication missing on open GSM-R/FRMCS/CBTC conduit');
  }
  if (silNum >= 3 && zone.connectedToNonVitalIt && !zone.unidirectionalDiode) {
    blockers.push('SIL-3/SIL-4 vital zone connected to non-vital IT/diagnostic bus lacks unidirectional hardware data diode');
  }
  if (!zone.physicalTamperHardened) {
    blockers.push('Wayside cabinet / onboard rack physical tamper switch & port locks not verified');
  }
  if (!hasFirmwareHash) {
    blockers.push('64-hex SHA-256 baseline firmware digest missing or malformed');
  }
  if (zone.approvalStatus === 'NON_COMPLIANT') {
    blockers.push('Zone/Conduit marked NON_COMPLIANT by ISA/NoBo assessor');
  }
  if (zone.approvalStatus === 'PENDING_ISA') {
    blockers.push('Zone/Conduit awaiting dual-control Rail CISO / Signalling Lead SL-A approval');
  }

  const compliant =
    blockers.length === 0 &&
    (zone.approvalStatus === 'APPROVED' || zone.approvalStatus === 'ISA_CERTIFIED');

  return {
    targetSlT,
    achievedSlA,
    slGap: Math.max(0, targetSlT - achievedSlA),
    frImplemented,
    requiredFr,
    frCoveragePct: Math.round((frImplemented / requiredFr) * 100),
    compliant,
    blockers,
  };
}

function evaluateIsaRelease(release) {
  const blockers = [];
  const stage = String(release.stage || 'ISA_SECURITY_CASE_SIGN_OFF').toUpperCase();
  const criticalFindings = Math.max(0, Number(release.criticalFindingsCount || 0));
  const highFindings = Math.max(0, Number(release.highFindingsCount || 0));
  const hasBaselineHash = /^[0-9a-f]{64}$/i.test(String(release.softwareBaselineSha256 || ''));

  if (!ISA_RELEASE_STAGES.includes(stage)) {
    blockers.push(`Unknown CENELEC TS 50701 V-model stage "${stage}"`);
  }
  if (criticalFindings > 0) {
    blockers.push(`${criticalFindings} unresolved CRITICAL signalling pentest / fuzzing finding(s) block ${stage}`);
  }
  if (!release.safetyCyberIndependenceVerified) {
    blockers.push('EN 50129/TS 50701 safety-cybersecurity independence proof not verified');
  }
  if (!release.en50159ConduitTested) {
    blockers.push('EN 50159 Category 3 Euroradio/CBTC replay & spoofing injection test not passed');
  }
  if (!release.rollbackGoldenImageVerified) {
    blockers.push('Offline signed golden software rollback image verification not completed');
  }
  if (!hasBaselineHash) {
    blockers.push('64-hex SHA-256 ETCS/CBTC software baseline digest missing');
  }
  if (release.status !== 'APPROVED') {
    blockers.push(`ISA release gate "${stage}" status is ${release.status || 'PENDING_APPROVAL'} (dual-control approval required)`);
  }

  return {
    stage,
    criticalFindings,
    highFindings,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateMaintenanceOrPatch(item, nowMs = Date.now()) {
  const kind = String(item.kind || 'DEPOT_DIAGNOSTIC_SESSION').toUpperCase();
  const status = String(item.status || 'OPEN').toUpperCase();
  const blockers = [];

  if (kind === 'DEPOT_DIAGNOSTIC_SESSION') {
    const expiresMs = item.expiresAt ? new Date(item.expiresAt).getTime() : 0;
    const isExpired = expiresMs > 0 && nowMs > expiresMs;
    if (!item.trafficControllerAuthorized) {
      blockers.push('TS 50701 §11 violation: Depot/wayside diagnostic session lacks OCC / Signalling Duty Manager authorization');
    }
    if (!item.safetyInterlockIsolated) {
      blockers.push('Safety violation: Diagnostic access attempted without train stabled / wayside track possession isolated');
    }
    if (!item.physicalKeySwitchArmed) {
      blockers.push('Physical local maintenance kill-switch / cabinet key interlock not armed');
    }
    if (status === 'ACTIVE' && isExpired) {
      blockers.push(`Orphaned depot/wayside diagnostic session "${item.id}" exceeded TTL (${item.expiresAt})`);
    }
    if (status === 'PENDING_APPROVAL') {
      blockers.push(`Depot/wayside diagnostic session "${item.id}" pending Rail CISO / Signalling Lead approval`);
    }
    return {
      kind,
      status,
      isOverdue: status === 'ACTIVE' && isExpired,
      compliant: blockers.length === 0,
      blockers,
    };
  }

  const severity = String(item.severity || 'HIGH').toUpperCase();
  const slaDays = severity === 'CRITICAL' ? 30 : 90;
  const detectedMs = item.detectedAt ? new Date(item.detectedAt).getTime() : nowMs;
  const dueAt = item.dueAt || new Date(detectedMs + slaDays * 24 * 3600 * 1000).toISOString();
  const dueMs = new Date(dueAt).getTime();
  const isOverdue = status !== 'MITIGATED' && status !== 'DEFERRED_POSSESSION_WINDOW' && nowMs > dueMs;

  if (isOverdue) {
    blockers.push(
      `Overdue ${severity} rail OT security patch "${item.cveId || item.id}" exceeded ${slaDays}-day SLA (due ${dueAt})`
    );
  }
  if (status === 'DEFERRED_POSSESSION_WINDOW' && !item.compensatingControls) {
    blockers.push(`Track-possession deferred patch "${item.cveId || item.id}" lacks compensating controls`);
  }
  if (status === 'PENDING_APPROVAL') {
    blockers.push(`Rail OT patch mitigation "${item.cveId || item.id}" awaiting dual-control approval`);
  }

  return {
    kind: 'RAIL_OT_PATCH',
    severity,
    slaDays,
    dueAt,
    status,
    isOverdue,
    compliant: blockers.length === 0,
    blockers,
  };
}

function evaluateRailIncident(inc, nowMs = Date.now()) {
  const detectedMs = inc.detectedAt ? new Date(inc.detectedAt).getTime() : nowMs;
  const csirtDeadlineMs = detectedMs + 24 * 3600 * 1000; // 24h NIS2 Art. 23 Early Warning to Rail CSIRT
  const eraDeadlineMs = detectedMs + 72 * 3600 * 1000; // 72h Formal ERA / National Safety Authority notification
  const csirtNotified = Boolean(inc.nis2CsirtNotifiedAt);
  const eraNotified = Boolean(inc.eraNsaNotifiedAt);
  const status = String(inc.status || 'OPEN').toUpperCase();

  const csirtHoursRemaining = Number(((csirtDeadlineMs - nowMs) / 3600000).toFixed(2));
  const eraHoursRemaining = Number(((eraDeadlineMs - nowMs) / 3600000).toFixed(2));
  const csirtOverdue = !csirtNotified && status !== 'CLOSED' && nowMs > csirtDeadlineMs;
  const eraOverdue = !eraNotified && status !== 'CLOSED' && nowMs > eraDeadlineMs;

  const blockers = [];
  if (status !== 'CLOSED' && (inc.severity === 'CRITICAL' || inc.severity === 'HIGH')) {
    blockers.push(`Active ${inc.severity} railway cyber incident "${inc.id}" (${inc.category}) open`);
  }
  if (csirtOverdue) {
    blockers.push(`24-hour NIS2 Rail CSIRT Early Warning deadline BREACHED for incident "${inc.id}"`);
  }
  if (eraOverdue) {
    blockers.push(`72-hour ERA / NSA formal incident dossier deadline BREACHED for incident "${inc.id}"`);
  }
  if (inc.trainProtectionImpacted && !inc.degradedModeFallbackActive && status !== 'CLOSED') {
    blockers.push(`Train protection / signalling impacted on "${inc.id}" without documented degraded-mode safe fallback`);
  }

  return {
    csirtDeadlineAt: new Date(csirtDeadlineMs).toISOString(),
    eraDeadlineAt: new Date(eraDeadlineMs).toISOString(),
    csirtHoursRemaining,
    eraHoursRemaining,
    csirtOverdue,
    eraOverdue,
    blockers,
  };
}

// Exact BigInt EUR-cent financial exposure calculator: Line Closure Franchise Penalties + NIS2 Art. 34 Fine Exposure + ERA Safety Certificate Impact
function formatEurCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const euros = abs / 100n;
  const cents = abs % 100n;
  const eStr = euros.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}€${eStr}.${cents.toString().padStart(2, '0')}`;
}

function calculateRailExposure(suc, gateSummary) {
  const blockerCount = BigInt(Math.max(0, Number(gateSummary.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(gateSummary.overdueIncidentCount || 0)));
  const dailyClosureCents = BigInt(Math.max(0, Math.round(Number(suc.dailyClosureEur || 145000)))) * 100n;
  const baseOutageDays = BigInt(Math.max(1, Number(suc.defaultOutageDays || 4)));

  const estimatedOutageDays = blockerCount > 0n ? baseOutageDays + (blockerCount > 3n ? 3n : 0n) : 0n;
  const lineClosurePenaltyCents = dailyClosureCents * estimatedOutageDays;

  // NIS2 Art. 34(4) Essential Transport Entity exposure unit (€250,000 per overdue statutory clock + €75,000 per unmitigated blocker, capped at €10,000,000)
  const rawNis2Cents = suc.nis2EssentialOperator
    ? overdueIncidentCount * 25000000n + blockerCount * 7500000n
    : overdueIncidentCount * 10000000n;
  const nis2CapCents = 1000000000n; // €10,000,000.00
  const nis2FineExposureCents = rawNis2Cents > nis2CapCents ? nis2CapCents : rawNis2Cents;

  // ERA / NSA Safety Certificate Suspension & Rolling-Stock Withdrawal Impact for blocked SIL-3/SIL-4 SuC
  const safetyCertImpactCents = blockerCount > 0n && suc.isSilCritical ? 35000000n : 0n; // €350,000.00

  const totalExposureCents = lineClosurePenaltyCents + nis2FineExposureCents + safetyCertImpactCents;

  return {
    currency: 'EUR',
    estimatedOutageDays: Number(estimatedOutageDays),
    dailyClosureEurCents: dailyClosureCents.toString(),
    lineClosurePenaltyEurCents: lineClosurePenaltyCents.toString(),
    lineClosurePenaltyFormatted: formatEurCents(lineClosurePenaltyCents),
    nis2FineExposureEurCents: nis2FineExposureCents.toString(),
    nis2FineExposureFormatted: formatEurCents(nis2FineExposureCents),
    safetyCertImpactEurCents: safetyCertImpactCents.toString(),
    safetyCertImpactFormatted: formatEurCents(safetyCertImpactCents),
    totalExposureEurCents: totalExposureCents.toString(),
    totalExposureFormatted: formatEurCents(totalExposureCents),
  };
}

module.exports = {
  ASSESSOR_BODIES,
  NATIONAL_AUTHORITIES,
  RAIL_DOMAINS,
  VALID_SILS,
  TS50701_CONTROLS_TEMPLATE,
  ISA_RELEASE_STAGES,
  INCIDENT_CATEGORIES,
  validateUicEvn,
  validateRinfCorridor,
  classifyRailSucScope,
  buildDefaultTs50701Controls,
  evaluateZoneConduit,
  evaluateIsaRelease,
  evaluateMaintenanceOrPatch,
  evaluateRailIncident,
  calculateRailExposure,
  formatEurCents,
};
