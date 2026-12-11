'use strict';

const CLASS_SOCIETIES = ['DNV', 'LR', 'ABS', 'CLASSNK', 'BV', 'RINA', 'CCS', 'KR'];
const FLAG_STATES = ['NOR', 'SGP', 'MHL', 'LBR', 'PAN', 'USA', 'GBR', 'JPN'];

const VESSEL_TYPES = {
  LNG_CARRIER: {
    label: 'LNG Carrier (Membrane / Moss)',
    highConsequence: true,
    defaultDailyCharterUsd: 78000,
    defaultPscDetentionDays: 7,
  },
  FPSO_OFFSHORE: {
    label: 'FPSO / Offshore Production Unit',
    highConsequence: true,
    defaultDailyCharterUsd: 165000,
    defaultPscDetentionDays: 10,
  },
  DP3_OSV: {
    label: 'DP3 Offshore Support / Subsea Vessel',
    highConsequence: true,
    defaultDailyCharterUsd: 92000,
    defaultPscDetentionDays: 6,
  },
  CRUISE_PASSENGER: {
    label: 'SOLAS Passenger / Cruise Vessel',
    highConsequence: true,
    defaultDailyCharterUsd: 120000,
    defaultPscDetentionDays: 5,
  },
  CONTAINER_SHIP: {
    label: 'Ultra-Large / Panamax Container Ship',
    highConsequence: false,
    defaultDailyCharterUsd: 54000,
    defaultPscDetentionDays: 5,
  },
  CHEMICAL_TANKER: {
    label: 'IMO Type II Chemical / Product Tanker',
    highConsequence: true,
    defaultDailyCharterUsd: 46000,
    defaultPscDetentionDays: 6,
  },
  BULK_CARRIER: {
    label: 'Capesize / Panamax Bulk Carrier',
    highConsequence: false,
    defaultDailyCharterUsd: 32000,
    defaultPscDetentionDays: 4,
  },
};

const E26_CUTOFF_DATE = '2024-07-01';

// IACS UR E26 Rev.1 (5 NIST/IACS functional areas, 12 ship-level controls)
const E26_CONTROLS_TEMPLATE = [
  {
    code: 'E26-ID-1',
    func: 'IDENTIFY',
    title: 'CBS Asset & Shipboard OT/IT Network Topology Inventory',
    standardRef: 'IACS UR E26 §4.1.1 / IMO MSC-FAL.1/Circ.3',
    mandatory: true,
  },
  {
    code: 'E26-ID-2',
    func: 'IDENTIFY',
    title: 'Vessel Cyber Risk Assessment & Critical Systems Register (Propulsion/Nav/Power/Safety)',
    standardRef: 'IACS UR E26 §4.1.2 / ISM Code',
    mandatory: true,
  },
  {
    code: 'E26-PR-1',
    func: 'PROTECT',
    title: 'OT/IT Network Segmentation, DMZ & Security Zones (Bridge vs Engine vs Crew Wi-Fi)',
    standardRef: 'IACS UR E26 §4.2.1 / IEC 62443-3-2',
    mandatory: true,
  },
  {
    code: 'E26-PR-2',
    func: 'PROTECT',
    title: 'Least-Privilege Authentication, MFA & Physical USB/Removable Media Hardening',
    standardRef: 'IACS UR E26 §4.2.3–4.2.4',
    mandatory: true,
  },
  {
    code: 'E26-PR-3',
    func: 'PROTECT',
    title: 'VSAT/Starlink Remote OEM Maintenance Kill-Switch & Master Authorization Gate',
    standardRef: 'IACS UR E26 §4.2.5',
    mandatory: true,
  },
  {
    code: 'E26-PR-4',
    func: 'PROTECT',
    title: 'Portable Diagnostic Laptop Malware Scanning & Quarantine Station (Shore-to-Ship Hygiene)',
    standardRef: 'IACS UR E26 §4.2.6 / USCG 33 CFR 101.650',
    mandatory: true,
  },
  {
    code: 'E26-DE-1',
    func: 'DETECT',
    title: 'Shipboard OT Network Intrusion Detection (NSM/IDS) & Centralized Syslog Capture',
    standardRef: 'IACS UR E26 §4.3.1',
    mandatory: true,
  },
  {
    code: 'E26-DE-2',
    func: 'DETECT',
    title: 'Bridge ECDIS/GNSS Spoofing & Engine Control Room Endpoint Anomaly Alerting',
    standardRef: 'IACS UR E26 §4.3.2',
    mandatory: true,
  },
  {
    code: 'E26-RS-1',
    func: 'RESPOND',
    title: 'Shipboard Cyber Incident Response Plan (CIRP) & Manual/Local Control Fallback Drills',
    standardRef: 'IACS UR E26 §4.4.1–4.4.2',
    mandatory: true,
  },
  {
    code: 'E26-RS-2',
    func: 'RESPOND',
    title: '24-Hour Flag-State / USCG NRC & Classification Society Cyber Incident Reporting Readiness',
    standardRef: 'IACS UR E26 §4.4.3 / USCG 33 CFR 101.650',
    mandatory: true,
  },
  {
    code: 'E26-RC-1',
    func: 'RECOVER',
    title: 'Offline Air-Gapped Golden Backup & Bare-Metal Recovery Media for Critical CBS',
    standardRef: 'IACS UR E26 §4.5.1',
    mandatory: true,
  },
  {
    code: 'E26-RC-2',
    func: 'RECOVER',
    title: 'Controlled Post-Incident Shipboard Restoration Verification & Reconnection Protocol',
    standardRef: 'IACS UR E26 §4.5.2',
    mandatory: true,
  },
];

// IACS UR E27 Rev.1 — 31 Mandatory Baseline + 10 Untrusted-Network Capabilities (total 41)
const E27_BASELINE_REQUIRED = 31;
const E27_UNTRUSTED_EXTRA = 10;

const TRIAL_STAGES = [
  'DESIGN_APPROVAL',
  'FAT',
  'INTEGRATION_HAT',
  'SEA_TRIAL',
  'ANNUAL_CLASS_SURVEY',
];

const INCIDENT_CATEGORIES = [
  'GPS_GNSS_SPOOFING',
  'ECDIS_RANSOMWARE',
  'PROPULSION_OT_ANOMALY',
  'VSAT_REMOTE_INTRUSION',
  'USB_MALWARE_BRIDGE',
  'AIS_MANIPULATION',
];

// Validate IMO 7-digit Ship Identification Number using official Mod-10 weighted checksum
// Weights: d1*7 + d2*6 + d3*5 + d4*4 + d5*3 + d6*2, unit digit must equal d7
function validateImoNumber(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/^IMO[\s:-]*/, '');
  if (!/^\d{7}$/.test(cleaned)) {
    return {
      valid: false,
      normalized: cleaned,
      reason: 'IMO number must contain exactly 7 digits (e.g. IMO 9074729)',
    };
  }
  const digits = cleaned.split('').map(Number);
  const weightedSum =
    digits[0] * 7 +
    digits[1] * 6 +
    digits[2] * 5 +
    digits[3] * 4 +
    digits[4] * 3 +
    digits[5] * 2;
  const expectedCheckDigit = weightedSum % 10;
  if (digits[6] !== expectedCheckDigit) {
    return {
      valid: false,
      normalized: `IMO ${cleaned}`,
      reason: `IMO Mod-10 check digit mismatch: expected ${expectedCheckDigit}, got ${digits[6]}`,
    };
  }
  return {
    valid: true,
    normalized: `IMO ${cleaned}`,
    digits: cleaned,
    checkDigit: digits[6],
  };
}

// Validate ITU-R M.585 9-digit Ship Station MMSI (MID prefix 201..775)
function validateMmsi(raw) {
  const cleaned = String(raw || '').replace(/[\s-]/g, '');
  if (!/^\d{9}$/.test(cleaned)) {
    return {
      valid: false,
      normalized: cleaned,
      reason: 'MMSI must contain exactly 9 digits (ITU-R M.585)',
    };
  }
  const mid = Number(cleaned.slice(0, 3));
  if (mid < 201 || mid > 775) {
    return {
      valid: false,
      normalized: cleaned,
      reason: `Invalid Maritime Identification Digits (MID ${mid}); ship stations require 201..775`,
    };
  }
  return {
    valid: true,
    normalized: cleaned,
    mid,
  };
}

function classifyVesselScope(input) {
  const vesselType = String(input.vesselType || 'CONTAINER_SHIP').toUpperCase();
  const typeMeta = VESSEL_TYPES[vesselType] || VESSEL_TYPES.CONTAINER_SHIP;
  const contractDate = String(input.contractDate || '2024-09-15').slice(0, 10);
  const grossTonnage = Math.max(0, Number(input.grossTonnage || 0));
  const autonomousBridge = Boolean(input.autonomousBridge);
  const vsatStarlinkConnected = input.vsatStarlinkConnected !== false;
  const uscgCallsPlanned = Boolean(input.uscgCallsPlanned);
  const classSociety = String(input.classSociety || 'DNV').toUpperCase();
  const flagState = String(input.flagState || 'NOR').toUpperCase();

  const isE26MandatoryByDate = contractDate >= E26_CUTOFF_DATE && grossTonnage >= 500;
  const reasons = [];

  let complianceTier = 'IMO_ISM_EXISTING_FLEET';
  let requiredRegimes = ['IMO_MSC_428_98_ISM', 'IMO_MSC_FAL_1_CIRC_3'];

  if (isE26MandatoryByDate) {
    requiredRegimes.unshift('IACS_UR_E26_REV1', 'IACS_UR_E27_REV1');
    if (typeMeta.highConsequence || autonomousBridge) {
      complianceTier = 'E26_MANDATORY_CRITICAL';
      reasons.push(
        `Contracted ${contractDate} (>= ${E26_CUTOFF_DATE}) & ${vesselType}${autonomousBridge ? ' + Autonomous/Remote Bridge' : ''} triggers IACS UR E26/E27 Critical Class-Survey Scope`
      );
    } else {
      complianceTier = 'E26_MANDATORY_STANDARD';
      reasons.push(
        `Contracted ${contractDate} (>= ${E26_CUTOFF_DATE}) with ${grossTonnage.toLocaleString('en-US')} GT (>= 500 GT SOLAS) triggers mandatory IACS UR E26 Rev.1 & UR E27 Rev.1`
      );
    }
  } else {
    reasons.push(
      `Contracted ${contractDate} (< ${E26_CUTOFF_DATE}) — governed by IMO Resolution MSC.428(98) ISM Code SMS & MSC-FAL.1/Circ.3 (voluntary UR E26 retrofit recommended)`
    );
  }

  if (uscgCallsPlanned || flagState === 'USA') {
    requiredRegimes.push('USCG_33_CFR_101_SUBPART_F');
    reasons.push('US port calls / US flag triggers USCG 33 CFR Part 101 Subpart F 24-hour NRC cyber reporting & MTSA Cybersecurity Plan');
  }

  if (vsatStarlinkConnected) {
    reasons.push('Untrusted satellite WAN (VSAT/Starlink) present — connected CBS require 41/41 IACS UR E27 capabilities & Master VPN kill-switch');
  }

  const dailyCharterUsd = Number.isFinite(Number(input.dailyCharterUsd)) && Number(input.dailyCharterUsd) > 0
    ? Math.round(Number(input.dailyCharterUsd))
    : typeMeta.defaultDailyCharterUsd;

  return {
    complianceTier,
    isE26Mandatory: isE26MandatoryByDate,
    contractDate,
    grossTonnage,
    vesselType,
    vesselTypeLabel: typeMeta.label,
    classSociety: CLASS_SOCIETIES.includes(classSociety) ? classSociety : 'DNV',
    flagState: FLAG_STATES.includes(flagState) ? flagState : 'NOR',
    autonomousBridge,
    vsatStarlinkConnected,
    uscgCallsPlanned: uscgCallsPlanned || flagState === 'USA',
    dailyCharterUsd,
    defaultPscDetentionDays: typeMeta.defaultPscDetentionDays,
    requiredRegimes,
    reasons,
  };
}

function buildDefaultE26Controls(vesselId, classSociety, initialStatus = 'VERIFIED') {
  const now = new Date().toISOString();
  return E26_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${vesselId}_${tpl.code}`,
    vesselId,
    classSociety,
    code: tpl.code,
    func: tpl.func,
    title: tpl.title,
    standardRef: tpl.standardRef,
    mandatory: tpl.mandatory,
    status: initialStatus,
    evidenceSummary:
      initialStatus === 'VERIFIED'
        ? `Class-survey verified against ${tpl.standardRef}`
        : 'Pending shipyard commissioning verification',
    updatedAt: now,
  }));
}

function evaluateCbsSystem(cbs) {
  const untrusted = Boolean(cbs.untrustedNetworkConnected);
  const requiredCapabilities = untrusted
    ? E27_BASELINE_REQUIRED + E27_UNTRUSTED_EXTRA
    : E27_BASELINE_REQUIRED;
  const implemented = Math.max(0, Math.min(41, Number(cbs.capabilitiesImplemented || 0)));
  const missingCapabilities = Math.max(0, requiredCapabilities - implemented);
  const hasFirmwareHash = /^[0-9a-f]{64}$/i.test(String(cbs.firmwareSha256 || ''));
  const blockers = [];

  if (missingCapabilities > 0) {
    blockers.push(
      `IACS UR E27 capability gap: ${implemented}/${requiredCapabilities} implemented (${missingCapabilities} missing${untrusted ? ', untrusted-network +10 required' : ''})`
    );
  }
  if (!cbs.usbHardened) {
    blockers.push('Physical USB / removable media ports not hardened per UR E27 §4.1');
  }
  if (!cbs.oemHardeningGuideAttached) {
    blockers.push('OEM Cyber Hardening & Patch Guidance manual missing per UR E27 §5.1');
  }
  if (!hasFirmwareHash) {
    blockers.push('64-hex SHA-256 firmware baseline digest missing or malformed');
  }
  if (cbs.e27ApprovalStatus === 'NON_COMPLIANT') {
    blockers.push('CBS flagged NON_COMPLIANT by Classification Society surveyor');
  }
  if (cbs.e27ApprovalStatus === 'PENDING_SURVEY') {
    blockers.push('CBS awaiting dual-control CSO/Class UR E27 approval sign-off');
  }

  const compliant = blockers.length === 0 && (cbs.e27ApprovalStatus === 'TYPE_APPROVED' || cbs.e27ApprovalStatus === 'CASE_BY_CASE_APPROVED');

  return {
    requiredCapabilities,
    implementedCapabilities: implemented,
    missingCapabilities,
    coveragePct: Math.round((implemented / requiredCapabilities) * 100),
    compliant,
    blockers,
  };
}

function evaluateSeaTrialRecord(trial) {
  const blockers = [];
  const stage = String(trial.stage || 'SEA_TRIAL').toUpperCase();
  const criticalFindings = Math.max(0, Number(trial.criticalFindingsCount || 0));
  const highFindings = Math.max(0, Number(trial.highFindingsCount || 0));
  const hasBaselineHash = /^[0-9a-f]{64}$/i.test(String(trial.configBaselineSha256 || ''));

  if (!TRIAL_STAGES.includes(stage)) {
    blockers.push(`Unknown commissioning stage "${stage}"`);
  }
  if (criticalFindings > 0) {
    blockers.push(`${criticalFindings} unresolved CRITICAL port-scan / OT pentest finding(s) block ${stage} release`);
  }
  if (!trial.manualFallbackVerified) {
    blockers.push('IACS UR E26 §4.4.2 manual/local ship-control fallback fail-safe drill not verified');
  }
  if (!trial.networkSegmentationTested) {
    blockers.push('Bridge/Engine OT vs Crew/VSAT DMZ firewall segmentation test not passed');
  }
  if (!trial.goldenBackupRestored) {
    blockers.push('Air-gapped golden backup bare-metal restoration test not completed');
  }
  if (!hasBaselineHash) {
    blockers.push('64-hex SHA-256 shipboard OT configuration baseline hash missing');
  }
  if (trial.status !== 'APPROVED') {
    blockers.push(`Commissioning gate "${stage}" status is ${trial.status || 'PENDING_APPROVAL'} (requires dual-control CSO release)`);
  }

  return {
    stage,
    criticalFindings,
    highFindings,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateRemoteSessionOrPatch(item, nowMs = Date.now()) {
  const kind = String(item.kind || 'REMOTE_SESSION').toUpperCase();
  const status = String(item.status || 'OPEN').toUpperCase();
  const blockers = [];

  if (kind === 'REMOTE_SESSION') {
    const expiresMs = item.expiresAt ? new Date(item.expiresAt).getTime() : 0;
    const isExpired = expiresMs > 0 && nowMs > expiresMs;
    if (!item.masterAuthorized) {
      blockers.push('UR E26 §4.2.5 violation: OEM satellite remote session lacks Ship Master / Chief Engineer authorization');
    }
    if (!item.killSwitchArmed) {
      blockers.push('UR E26 §4.2.5 violation: Physical/logical local remote-disconnect kill-switch not armed');
    }
    if (status === 'ACTIVE' && isExpired) {
      blockers.push(`Orphaned OEM remote session "${item.id}" exceeded TTL (${item.expiresAt}) without termination`);
    }
    if (status === 'PENDING_APPROVAL') {
      blockers.push(`OEM remote session "${item.id}" pending CSO/Fleet Cyber approval`);
    }
    return {
      kind,
      status,
      isOverdue: status === 'ACTIVE' && isExpired,
      compliant: blockers.length === 0,
      blockers,
    };
  }

  // OT_PATCH SLA: 30 days for CRITICAL, 90 days for HIGH (or compensating controls + dry-dock deferral)
  const severity = String(item.severity || 'HIGH').toUpperCase();
  const slaDays = severity === 'CRITICAL' ? 30 : 90;
  const detectedMs = item.detectedAt ? new Date(item.detectedAt).getTime() : nowMs;
  const dueAt = item.dueAt || new Date(detectedMs + slaDays * 24 * 3600 * 1000).toISOString();
  const dueMs = new Date(dueAt).getTime();
  const isOverdue = status !== 'MITIGATED' && status !== 'DEFERRED_DRYDOCK' && nowMs > dueMs;

  if (isOverdue) {
    blockers.push(
      `Overdue ${severity} shipboard OT patch "${item.cveId || item.id}" exceeded ${slaDays}-day SLA (due ${dueAt})`
    );
  }
  if (status === 'DEFERRED_DRYDOCK' && !item.compensatingControls) {
    blockers.push(`Dry-dock deferred patch "${item.cveId || item.id}" lacks compensating controls`);
  }
  if (status === 'PENDING_APPROVAL') {
    blockers.push(`OT patch mitigation "${item.cveId || item.id}" awaiting CSO approval`);
  }

  return {
    kind: 'OT_PATCH',
    severity,
    slaDays,
    dueAt,
    status,
    isOverdue,
    compliant: blockers.length === 0,
    blockers,
  };
}

function evaluateMaritimeIncident(inc, nowMs = Date.now()) {
  const detectedMs = inc.detectedAt ? new Date(inc.detectedAt).getTime() : nowMs;
  const flagDeadlineMs = detectedMs + 24 * 3600 * 1000; // 24h Flag-State / USCG NRC 33 CFR 101.650
  const classDeadlineMs = detectedMs + 72 * 3600 * 1000; // 72h Classification Society & P&I formal dossier
  const flagNotified = Boolean(inc.flagStateNotifiedAt);
  const classNotified = Boolean(inc.classSocietyNotifiedAt);
  const status = String(inc.status || 'OPEN').toUpperCase();

  const flagHoursRemaining = Number(((flagDeadlineMs - nowMs) / 3600000).toFixed(2));
  const classHoursRemaining = Number(((classDeadlineMs - nowMs) / 3600000).toFixed(2));
  const flagOverdue = !flagNotified && status !== 'CLOSED' && nowMs > flagDeadlineMs;
  const classOverdue = !classNotified && status !== 'CLOSED' && nowMs > classDeadlineMs;

  const blockers = [];
  if (status !== 'CLOSED' && (inc.severity === 'CRITICAL' || inc.severity === 'HIGH')) {
    blockers.push(`Active ${inc.severity} maritime cyber incident "${inc.id}" (${inc.category}) open`);
  }
  if (flagOverdue) {
    blockers.push(`24-hour Flag-State / USCG NRC cyber reporting deadline BREACHED for incident "${inc.id}"`);
  }
  if (classOverdue) {
    blockers.push(`72-hour Classification Society formal dossier deadline BREACHED for incident "${inc.id}"`);
  }
  if (inc.safetyOfNavigationImpacted && !inc.manualFallbackActivated && status !== 'CLOSED') {
    blockers.push(`Navigation/Propulsion safety impacted on "${inc.id}" without documented manual fallback activation`);
  }

  return {
    flagDeadlineAt: new Date(flagDeadlineMs).toISOString(),
    classDeadlineAt: new Date(classDeadlineMs).toISOString(),
    flagHoursRemaining,
    classHoursRemaining,
    flagOverdue,
    classOverdue,
    blockers,
  };
}

// Exact BigInt USD-cent calculator: Vessel Off-Hire Demurrage + USCG 33 CFR 101 Civil Penalty + CL380 Deductible
function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dStr}.${cents.toString().padStart(2, '0')}`;
}

function calculateMaritimeExposure(vessel, gateSummary) {
  const blockerCount = BigInt(Math.max(0, Number(gateSummary.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(gateSummary.overdueIncidentCount || 0)));
  const dailyCharterCents = BigInt(Math.max(0, Math.round(Number(vessel.dailyCharterUsd || 45000)))) * 100n;
  const baseDetentionDays = BigInt(Math.max(1, Number(vessel.defaultPscDetentionDays || 5)));

  // Off-hire / Port State Control detention exposure only accrues when blockers exist
  const estimatedDetentionDays = blockerCount > 0n ? baseDetentionDays + (blockerCount > 3n ? 3n : 0n) : 0n;
  const offHireDemurrageCents = dailyCharterCents * estimatedDetentionDays;

  // USCG / MTSA (46 U.S.C. 70119 / 33 CFR 101) civil penalty: $111,031/day (inflation-adjusted statutory max)
  const uscgDailyPenaltyCents = 11103100n;
  const uscgPenaltyDays = vessel.uscgCallsPlanned
    ? overdueIncidentCount * 5n + (blockerCount > 0n ? blockerCount : 0n)
    : overdueIncidentCount * 2n;
  const uscgCivilPenaltyCents = uscgDailyPenaltyCents * uscgPenaltyDays;

  // Institute Cyber Attack Exclusion Clause (CL380) / P&I deductible impact when unmitigated blockers exist
  const cl380DeductibleCents = blockerCount > 0n ? 25000000n : 0n; // $250,000.00 uninsured deductible

  const totalExposureCents = offHireDemurrageCents + uscgCivilPenaltyCents + cl380DeductibleCents;

  return {
    currency: 'USD',
    estimatedDetentionDays: Number(estimatedDetentionDays),
    dailyCharterUsdCents: dailyCharterCents.toString(),
    offHireDemurrageUsdCents: offHireDemurrageCents.toString(),
    offHireDemurrageFormatted: formatUsdCents(offHireDemurrageCents),
    uscgCivilPenaltyUsdCents: uscgCivilPenaltyCents.toString(),
    uscgCivilPenaltyFormatted: formatUsdCents(uscgCivilPenaltyCents),
    cl380DeductibleUsdCents: cl380DeductibleCents.toString(),
    cl380DeductibleFormatted: formatUsdCents(cl380DeductibleCents),
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
  };
}

module.exports = {
  CLASS_SOCIETIES,
  FLAG_STATES,
  VESSEL_TYPES,
  E26_CUTOFF_DATE,
  E26_CONTROLS_TEMPLATE,
  E27_BASELINE_REQUIRED,
  E27_UNTRUSTED_EXTRA,
  TRIAL_STAGES,
  INCIDENT_CATEGORIES,
  validateImoNumber,
  validateMmsi,
  classifyVesselScope,
  buildDefaultE26Controls,
  evaluateCbsSystem,
  evaluateSeaTrialRecord,
  evaluateRemoteSessionOrPatch,
  evaluateMaritimeIncident,
  calculateMaritimeExposure,
  formatUsdCents,
};
