'use strict';

const TSA_REGIONS = [
  'TSA_REGION_SOUTH',
  'TSA_REGION_MIDWEST',
  'TSA_REGION_WEST',
  'TSA_REGION_NORTHEAST',
  'PHMSA_FEDERAL',
  'CER_CANADA',
];

const REGULATORS = ['TSA_DHS', 'PHMSA_DOT', 'CISA_CIRCIA', 'FERC_LNG', 'CER_CA'];

const PIPELINE_DOMAINS = {
  CRUDE_REFINED_LIQUID_TRUNKLINE: {
    label: 'Hazardous Liquid / Crude & Refined Trunkline (49 CFR 195)',
    cfrPart: '49 CFR Part 195',
    defaultTier: 'TSA_SD02E_CRITICAL_OWNER',
    highConsequence: true,
    defaultDailyCurtailmentUsd: 320000,
    defaultOutageDays: 4,
    unit: 'BBL/DAY',
  },
  INTERSTATE_NATURAL_GAS_TRANSMISSION: {
    label: 'Interstate Natural Gas Transmission Trunkline (49 CFR 192)',
    cfrPart: '49 CFR Part 192',
    defaultTier: 'TSA_SD02E_CRITICAL_OWNER',
    highConsequence: true,
    defaultDailyCurtailmentUsd: 285000,
    defaultOutageDays: 4,
    unit: 'MMBTU/DAY',
  },
  LNG_LIQUEFACTION_EXPORT_TERMINAL: {
    label: 'LNG Liquefaction, Storage & Export Terminal (49 CFR 193)',
    cfrPart: '49 CFR Part 193',
    defaultTier: 'TSA_SD02E_CRITICAL_OWNER',
    highConsequence: true,
    defaultDailyCurtailmentUsd: 420000,
    defaultOutageDays: 5,
    unit: 'MMBTU/DAY',
  },
  COMPRESSOR_PUMP_STATION_OT: {
    label: 'Field Compressor / Booster Pump Station PLC & ESD',
    cfrPart: '49 CFR Part 192/195',
    defaultTier: 'TSA_SD02E_CRITICAL_OWNER',
    highConsequence: true,
    defaultDailyCurtailmentUsd: 195000,
    defaultOutageDays: 4,
    unit: 'MCFD',
  },
  MIDSTREAM_GATHERING_PROCESSING: {
    label: 'Midstream Gathering & Gas Processing SCADA',
    cfrPart: '49 CFR Part 192',
    defaultTier: 'API1164_MIDSTREAM_BASELINE',
    highConsequence: false,
    defaultDailyCurtailmentUsd: 135000,
    defaultOutageDays: 3,
    unit: 'BBL/DAY',
  },
  DISTRIBUTION_CITYGATE_LDC: {
    label: 'Natural Gas Local Distribution (LDC) & Citygate SCADA',
    cfrPart: '49 CFR Part 192',
    defaultTier: 'API1164_MIDSTREAM_BASELINE',
    highConsequence: false,
    defaultDailyCurtailmentUsd: 95000,
    defaultOutageDays: 3,
    unit: 'MMBTU/DAY',
  },
};

// 12 Mandatory TSA Security Directive Pipeline-2021-02E (49 CFR Part 1586) & API 1164 Controls
const TSA_SD02E_CONTROLS_TEMPLATE = [
  {
    code: 'TSA-SEG-1',
    pillar: 'CIP_SEGMENT',
    title: 'Critical Cyber Systems (CCS) Inventory & TSA-Approved CIP Architectural Boundary',
    standardRef: 'TSA SD Pipeline-2021-02E §III.A / 49 CFR §1586.201',
    mandatory: true,
  },
  {
    code: 'TSA-SEG-2',
    pillar: 'CIP_SEGMENT',
    title: 'IT/OT Network Segmentation & API 1164 Level 3.5 Industrial DMZ Enforcement',
    standardRef: 'TSA SD-02E §III.B.1 / API 1164 3rd Ed. §5.3',
    mandatory: true,
  },
  {
    code: 'TSA-SEG-3',
    pillar: 'CIP_SEGMENT',
    title: 'Unidirectional Hardware Data Diode / Protocol-Break Gateway for Historian & Billing Telemetry',
    standardRef: 'TSA SD-02E §III.B.2 / API 1164 §5.4',
    mandatory: true,
  },
  {
    code: 'TSA-ACP-1',
    pillar: 'ACP_IDENTITY',
    title: 'Phishing-Resistant MFA for All Local & Remote Access to Pipeline Critical Cyber Systems',
    standardRef: 'TSA SD-02E §III.C.1 / 49 CFR §1586.205',
    mandatory: true,
  },
  {
    code: 'TSA-ACP-2',
    pillar: 'ACP_IDENTITY',
    title: 'Separate IT & OT Identity Stores, Least Privilege & Shared-Account Elimination on SCADA/RTU',
    standardRef: 'TSA SD-02E §III.C.2 / API 1164 §6.2',
    mandatory: true,
  },
  {
    code: 'TSA-ACP-3',
    pillar: 'ACP_IDENTITY',
    title: '24-Hour Terminated Personnel & Third-Party SCADA Vendor Access Revocation Enforcement',
    standardRef: 'TSA SD-02E §III.C.3 / PHMSA CRM 49 CFR §192.631',
    mandatory: true,
  },
  {
    code: 'TSA-MON-1',
    pillar: 'MONITOR_DETECT',
    title: 'Continuous Passive OT IDS/DPI (DNP3, Modbus TCP, OPC-UA, IEC 104) & 24/7 SOC Monitoring',
    standardRef: 'TSA SD-02E §III.D.1 / API 1164 §7.1',
    mandatory: true,
  },
  {
    code: 'TSA-MON-2',
    pillar: 'MONITOR_DETECT',
    title: 'Immutable 90-Day Security Event Log Retention & Unauthorized PLC/RTU Logic Change Alerting',
    standardRef: 'TSA SD-02E §III.D.2 / API 1164 §7.3',
    mandatory: true,
  },
  {
    code: 'TSA-CCRP-1',
    pillar: 'CCRP_ISLAND',
    title: 'Cybersecurity Contingency/Response Plan (CCRP): Rapid IT-to-OT Disconnect & Safe Manual Island-Mode Operation',
    standardRef: 'TSA SD-02E §III.E / 49 CFR §1586.209',
    mandatory: true,
  },
  {
    code: 'TSA-CCRP-2',
    pillar: 'CCRP_ISLAND',
    title: '24-Hour CISA Cyber Incident Reporting & Designated TSA Cybersecurity Coordinator 24/7 Readiness',
    standardRef: 'TSA SD Pipeline-2021-01D / CIRCIA / 49 CFR §1586.105',
    mandatory: true,
  },
  {
    code: 'TSA-CAP-1',
    pillar: 'CAP_GOVERN',
    title: 'Cybersecurity Assessment Plan (CAP): Rolling 1/3 Annual Independent Audit (100% CIP Every 3 Years)',
    standardRef: 'TSA SD-02E §III.F / 49 CFR §1586.211',
    mandatory: true,
  },
  {
    code: 'TSA-CAP-2',
    pillar: 'CAP_GOVERN',
    title: 'Pipeline OT Patch Management & Documented Compensating Mitigations for Unpatchable Legacy PLCs/RTUs',
    standardRef: 'TSA SD-02E §III.D.3 / API 1164 §8.2',
    mandatory: true,
  },
];

const CAP_ASSESSMENT_STAGES = [
  'CIP_ARCHITECTURE_REVIEW',
  'CAP_ANNUAL_THIRD_AUDIT',
  'CCRP_ISLAND_MODE_DRILL',
  'IT_OT_DISCONNECT_TABLETOP',
  'TSA_INSPECTION_READINESS',
];

const INCIDENT_CATEGORIES = [
  'SCADA_HOST_RANSOMWARE',
  'COMPRESSOR_PLC_TAMPERING',
  'RTU_TELEMETRY_SPOOFING',
  'VENDOR_VPN_CREDENTIAL_THEFT',
  'LEAK_DETECTION_CPM_DISRUPTION',
  'IT_BILLING_SPILLOVER_CONTAINMENT',
];

// Official PHMSA 5-Digit Operator Identification Number (OPID) Validator
// Accepts "31452" or "OPID-31452"; rejects non-5-digit or all-zero "00000"
function validatePhmsaOpid(raw) {
  const trimmed = String(raw || '').trim().toUpperCase();
  const cleaned = trimmed.startsWith('OPID-') ? trimmed.slice(5) : trimmed;
  if (!/^\d{5}$/.test(cleaned)) {
    return {
      valid: false,
      normalized: trimmed,
      reason: 'PHMSA Operator ID (OPID) must contain exactly 5 numeric digits (e.g. 31452 or OPID-31452)',
    };
  }
  if (cleaned === '00000') {
    return {
      valid: false,
      normalized: `OPID-${cleaned}`,
      reason: 'PHMSA OPID 00000 is reserved/invalid',
    };
  }
  return {
    valid: true,
    digits: cleaned,
    normalized: `OPID-${cleaned}`,
  };
}

// Validate API 1164 Pipeline SCADA Zone Identifier (e.g., US-LIQ-Z3-SCADA1, US-GAS-Z1-COMP04, US-LNG-Z2-TERM09)
function validateApi1164ZoneId(raw) {
  const normalized = String(raw || '').trim().toUpperCase();
  const match = normalized.match(/^(US|CA|MX|EU|GL)-(LIQ|GAS|LNG|GTH)-Z([0-4])-([A-Z0-9]{2,8})$/);
  if (!match) {
    return {
      valid: false,
      normalized,
      reason:
        'API 1164 Zone ID must match CC-COMMODITY-Z[0-4]-STATION (e.g. US-LIQ-Z3-SCADA1 or US-GAS-Z1-COMP04)',
    };
  }
  return {
    valid: true,
    normalized,
    jurisdiction: match[1],
    commodity: match[2],
    purdueLevel: Number(match[3]),
    stationCode: match[4],
  };
}

function classifyPipelineCorridorScope(input) {
  const pipelineDomain = String(input.pipelineDomain || 'CRUDE_REFINED_LIQUID_TRUNKLINE').toUpperCase();
  const domainMeta = PIPELINE_DOMAINS[pipelineDomain] || PIPELINE_DOMAINS.CRUDE_REFINED_LIQUID_TRUNKLINE;

  const tsaDesignatedCritical = input.tsaDesignatedCritical !== false;
  const hcaCritical = input.hcaCritical !== undefined ? Boolean(input.hcaCritical) : domainMeta.highConsequence;
  const interstateTrunkline = input.interstateTrunkline !== false;
  const tsaRegionRaw = String(input.tsaRegion || 'TSA_REGION_SOUTH').toUpperCase();
  const tsaRegion = TSA_REGIONS.includes(tsaRegionRaw) ? tsaRegionRaw : 'TSA_REGION_SOUTH';
  const regulatorRaw = String(input.leadRegulator || 'TSA_DHS').toUpperCase();
  const leadRegulator = REGULATORS.includes(regulatorRaw) ? regulatorRaw : 'TSA_DHS';

  const requiredRegimes = ['API_1164_3RD_ED'];
  const reasons = [];
  let complianceTier = domainMeta.defaultTier;

  if (tsaDesignatedCritical || domainMeta.highConsequence) {
    complianceTier = 'TSA_SD02E_CRITICAL_OWNER';
    requiredRegimes.push('TSA_SD_PIPELINE_2021_02E', '49_CFR_PART_1586_PROPOSED', 'TSA_SD_PIPELINE_2021_01D_CISA_24H');
    reasons.push(
      `${pipelineDomain} is a TSA-designated Critical Pipeline Owner/Operator requiring TSA-approved CIP, ACP MFA, CCRP island-mode drills & rolling 1/3 CAP audits`
    );
  } else {
    complianceTier = 'API1164_MIDSTREAM_BASELINE';
    reasons.push(`Midstream/LDC pipeline SCADA governed by API 1164 3rd Edition segmentation & monitoring baseline`);
  }

  if (hcaCritical) {
    requiredRegimes.push('PHMSA_HCA_CRM_' + domainMeta.cfrPart.replace(/\s+/g, '_').toUpperCase());
    reasons.push(`High Consequence Area (HCA) corridor invokes ${domainMeta.cfrPart} Control Room Management & PHMSA enforcement`);
  }
  if (interstateTrunkline) {
    requiredRegimes.push('CISA_CIRCIA_CRITICAL_ENERGY');
    reasons.push('Interstate critical energy corridor mandates 24-hour CISA incident reporting & TSA Coordinator liaison');
  }

  const dailyCurtailmentUsd =
    Number.isFinite(Number(input.dailyCurtailmentUsd)) && Number(input.dailyCurtailmentUsd) > 0
      ? Math.round(Number(input.dailyCurtailmentUsd))
      : domainMeta.defaultDailyCurtailmentUsd;

  const dailyThroughput =
    Number.isFinite(Number(input.dailyThroughput)) && Number(input.dailyThroughput) > 0
      ? Math.round(Number(input.dailyThroughput))
      : 350000;

  return {
    complianceTier,
    tsaDesignatedCritical: tsaDesignatedCritical || domainMeta.highConsequence,
    hcaCritical,
    interstateTrunkline,
    pipelineDomain,
    pipelineDomainLabel: domainMeta.label,
    cfrPart: domainMeta.cfrPart,
    throughputUnit: domainMeta.unit,
    dailyThroughput,
    tsaRegion,
    leadRegulator,
    dailyCurtailmentUsd,
    defaultOutageDays: domainMeta.defaultOutageDays,
    requiredRegimes,
    reasons,
  };
}

function buildDefaultTsaControls(corridorId, tsaRegion, initialStatus = 'VERIFIED') {
  const now = new Date().toISOString();
  return TSA_SD02E_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${corridorId}_${tpl.code}`,
    corridorId,
    tsaRegion,
    code: tpl.code,
    pillar: tpl.pillar,
    title: tpl.title,
    standardRef: tpl.standardRef,
    mandatory: tpl.mandatory,
    status: initialStatus,
    evidenceSummary:
      initialStatus === 'VERIFIED'
        ? `Verified against ${tpl.standardRef}`
        : 'Pending TSA CIP / API 1164 commissioning evidence',
    updatedAt: now,
  }));
}

function evaluateCcsSystem(ccs) {
  const purdueLevel = Number.isFinite(Number(ccs.purdueLevel)) ? Number(ccs.purdueLevel) : 3;
  const hasFirmwareHash = /^[0-9a-f]{64}$/i.test(String(ccs.firmwareSha256 || ''));
  const blockers = [];

  if (!ccs.itOtSegmentedDmz) {
    blockers.push('TSA SD-02E §III.B violation: IT/OT segmentation & API 1164 Level 3.5 DMZ boundary not verified');
  }
  if (!ccs.phishingResistantMfa) {
    blockers.push('TSA SD-02E §III.C violation: Phishing-resistant MFA missing on Critical Cyber System access');
  }
  if (ccs.connectedToEnterpriseIt && !ccs.unidirectionalDiodeOrBreak) {
    blockers.push('CCS connected to enterprise IT/billing lacks unidirectional hardware data diode or protocol-break proxy');
  }
  if (!ccs.passiveOtIdsActive) {
    blockers.push('TSA SD-02E §III.D violation: Continuous passive OT IDS/DPI (DNP3/Modbus/OPC-UA) not active');
  }
  if (!ccs.separateOtDirectory) {
    blockers.push('ACP violation: Shared IT/OT directory or shared operator credentials detected');
  }
  if (!hasFirmwareHash) {
    blockers.push('64-hex SHA-256 baseline PLC/RTU/SCADA firmware digest missing or malformed');
  }
  if (ccs.approvalStatus === 'NON_COMPLIANT') {
    blockers.push('Critical Cyber System marked NON_COMPLIANT during TSA/CAP inspection');
  }
  if (ccs.approvalStatus === 'PENDING_CISO') {
    blockers.push('Critical Cyber System awaiting dual-control Pipeline CISO / SCADA Lead approval');
  }

  const compliant =
    blockers.length === 0 &&
    (ccs.approvalStatus === 'APPROVED' || ccs.approvalStatus === 'TSA_VERIFIED');

  return {
    purdueLevel,
    compliant,
    blockers,
  };
}

function evaluateCapAssessment(assessment) {
  const blockers = [];
  const stage = String(assessment.stage || 'CAP_ANNUAL_THIRD_AUDIT').toUpperCase();
  const criticalFindings = Math.max(0, Number(assessment.criticalFindingsCount || 0));
  const highFindings = Math.max(0, Number(assessment.highFindingsCount || 0));
  const annualCoveragePct = Math.max(0, Math.min(100, Number(assessment.annualCoveragePct || 0)));
  const disconnectMinutes = Number.isFinite(Number(assessment.itOtDisconnectMinutes))
    ? Number(assessment.itOtDisconnectMinutes)
    : 999;
  const hasGoldenHash = /^[0-9a-f]{64}$/i.test(String(assessment.goldenScadaImageSha256 || ''));

  if (!CAP_ASSESSMENT_STAGES.includes(stage)) {
    blockers.push(`Unknown TSA CAP/CCRP assessment stage "${stage}"`);
  }
  if (criticalFindings > 0) {
    blockers.push(`${criticalFindings} unresolved CRITICAL OT/SCADA finding(s) block ${stage}`);
  }
  if (annualCoveragePct < 33) {
    blockers.push(`TSA CAP rolling 1/3 annual requirement unmet: ${annualCoveragePct}% < 33% minimum`);
  }
  if (!assessment.islandModeManualOpVerified) {
    blockers.push('TSA CCRP violation: Manual island-mode pipeline operation / safe shutdown drill not verified');
  }
  if (disconnectMinutes > 15) {
    blockers.push(`IT-to-OT emergency disconnect exceeded 15-minute SLA (${disconnectMinutes} min)`);
  }
  if (!assessment.goldenBackupOfflineVerified) {
    blockers.push('Air-gapped offline golden SCADA/RTU recovery backup verification incomplete');
  }
  if (!hasGoldenHash) {
    blockers.push('64-hex SHA-256 golden SCADA/HMI recovery baseline digest missing');
  }
  if (assessment.status !== 'APPROVED') {
    blockers.push(`CAP/CCRP gate "${stage}" status is ${assessment.status || 'PENDING_APPROVAL'} (dual-control approval required)`);
  }

  return {
    stage,
    criticalFindings,
    highFindings,
    annualCoveragePct,
    disconnectMinutes,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateOtAccessOrPatch(item, nowMs = Date.now()) {
  const kind = String(item.kind || 'VENDOR_REMOTE_SESSION').toUpperCase();
  const status = String(item.status || 'OPEN').toUpperCase();
  const blockers = [];

  if (kind === 'VENDOR_REMOTE_SESSION') {
    const expiresMs = item.expiresAt ? new Date(item.expiresAt).getTime() : 0;
    const isExpired = expiresMs > 0 && nowMs > expiresMs;
    if (!item.controlRoomAuthorized) {
      blockers.push('TSA SD-02E ACP violation: Vendor SCADA remote session lacks Control Room Manager authorization');
    }
    if (!item.mfaAndJumpHostRecorded) {
      blockers.push('ACP violation: Remote session lacks phishing-resistant MFA or jump-host session recording');
    }
    if (!item.noDirectInternetExposure) {
      blockers.push('API 1164 violation: Direct internet-routable access to RTU/PLC/SCADA detected');
    }
    if (status === 'ACTIVE' && isExpired) {
      blockers.push('Time-boxed vendor SCADA remote session expired without automatic kill-switch termination');
    }
    if (status !== 'APPROVED' && status !== 'COMPLETED') {
      blockers.push(`Vendor remote session "${item.title}" is ${status} (dual-control approval required)`);
    }
    return { kind, status, isExpired, compliant: blockers.length === 0, blockers };
  }

  // PIPELINE_OT_PATCH
  const severity = String(item.severity || 'CRITICAL').toUpperCase();
  const slaDays = severity === 'CRITICAL' ? 30 : 90;
  const discoveredMs = item.discoveredAt ? new Date(item.discoveredAt).getTime() : nowMs;
  const ageDays = Math.floor((nowMs - discoveredMs) / (24 * 3600 * 1000));
  const slaBreached = ageDays > slaDays && status !== 'PATCHED' && status !== 'MITIGATED_UNPATCHABLE_PLC';

  if (status === 'MITIGATED_UNPATCHABLE_PLC' && !item.compensatingControls) {
    blockers.push('TSA SD-02E §III.D.3 violation: Unpatchable legacy PLC/RTU mitigation lacks documented compensating controls');
  }
  if (slaBreached) {
    blockers.push(`Pipeline OT ${severity} patch "${item.cveId || item.title}" exceeded ${slaDays}-day TSA SLA (${ageDays} days old)`);
  } else if (status !== 'PATCHED' && status !== 'MITIGATED_UNPATCHABLE_PLC') {
    blockers.push(`Pipeline OT patch "${item.cveId || item.title}" is ${status} (must be PATCHED or MITIGATED_UNPATCHABLE_PLC)`);
  }

  return { kind, status, severity, slaDays, ageDays, slaBreached, compliant: blockers.length === 0, blockers };
}

function evaluatePipelineIncident(inc, nowMs = Date.now()) {
  const detectedMs = inc.detectedAt ? new Date(inc.detectedAt).getTime() : nowMs;
  const elapsedHours = Math.max(0, (nowMs - detectedMs) / (3600 * 1000));
  const cisaDeadlineIso = new Date(detectedMs + 24 * 3600 * 1000).toISOString();
  const tsaUpdateDeadlineIso = new Date(detectedMs + 72 * 3600 * 1000).toISOString();

  const cisaOverdue = !inc.cisaNotifiedAt && elapsedHours > 24;
  const tsaCoordOverdue = !inc.tsaCoordNotifiedAt && elapsedHours > 24;
  const blockers = [];

  if (inc.status !== 'CLOSED') {
    if (cisaOverdue) {
      blockers.push(`TSA SD-01D / CIRCIA 24-hour CISA cyber incident clock BREACHED (${elapsedHours.toFixed(1)}h elapsed)`);
    }
    if (tsaCoordOverdue) {
      blockers.push(`Designated TSA Cybersecurity Coordinator notification OVERDUE (${elapsedHours.toFixed(1)}h elapsed)`);
    }
    if (!inc.islandModeFallbackReady) {
      blockers.push('CCRP manual pressure/valve island-mode fallback posture not confirmed during active cyber incident');
    }
    if (inc.severity === 'CRITICAL' && inc.status === 'OPEN') {
      blockers.push(`Active CRITICAL pipeline cyber incident "${inc.category}" blocks TSA compliance gate`);
    }
  }

  return {
    elapsedHours: Number(elapsedHours.toFixed(2)),
    cisaDeadlineIso,
    tsaUpdateDeadlineIso,
    cisaOverdue,
    tsaCoordOverdue,
    hoursRemainingCisa24h: Number(Math.max(0, 24 - elapsedHours).toFixed(2)),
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

// Exact BigInt USD-Cent Financial Exposure (Throughput Curtailment + 49 U.S.C. 114(v) TSA Civil Penalties + PHMSA 49 CFR 190.223)
function calculatePipelineExposure(corridor, metrics = {}) {
  const blockerCount = BigInt(Math.max(0, Number(metrics.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(metrics.overdueIncidentCount || 0)));

  const dailyCurtailmentCents = BigInt(Math.max(0, Number(corridor.dailyCurtailmentUsd || 250000))) * 100n;
  const outageDays = BigInt(Math.max(1, Number(corridor.defaultOutageDays || 4)));
  const curtailmentLossUsdCents = blockerCount > 0n ? dailyCurtailmentCents * outageDays : 0n;

  // 49 U.S.C. § 114(v) TSA Civil Penalty: $14,950/day per violation * 10-day inspection window (capped at $1,500,000.00) + $50,000 per overdue 24h CISA breach
  const TSA_DAILY_PENALTY_CENTS = 1495000n;
  const TSA_CAP_CENTS = 150000000n;
  const rawTsa = blockerCount * TSA_DAILY_PENALTY_CENTS * 10n;
  const cappedTsa = rawTsa > TSA_CAP_CENTS ? TSA_CAP_CENTS : rawTsa;
  const cisaBreachSurcharge = overdueIncidentCount * 5000000n;
  const tsaCivilPenaltyUsdCents = cappedTsa + cisaBreachSurcharge;

  // PHMSA 49 CFR § 190.223 HCA Control-Room Penalty: $266,015/day (capped at $2,660,135 related series max)
  const PHMSA_DAILY_CENTS = 26601500n;
  const PHMSA_SERIES_CAP_CENTS = 266013500n;
  let phmsaPenaltyUsdCents = 0n;
  if (corridor.hcaCritical && blockerCount > 0n) {
    const rawPhmsa = PHMSA_DAILY_CENTS * (blockerCount > 10n ? 10n : blockerCount);
    phmsaPenaltyUsdCents = rawPhmsa > PHMSA_SERIES_CAP_CENTS ? PHMSA_SERIES_CAP_CENTS : rawPhmsa;
  }

  const totalExposureUsdCents = curtailmentLossUsdCents + tsaCivilPenaltyUsdCents + phmsaPenaltyUsdCents;

  return {
    currency: 'USD',
    curtailmentLossUsdCents: curtailmentLossUsdCents.toString(),
    curtailmentLossFormatted: formatUsdCents(curtailmentLossUsdCents),
    tsaCivilPenaltyUsdCents: tsaCivilPenaltyUsdCents.toString(),
    tsaCivilPenaltyFormatted: formatUsdCents(tsaCivilPenaltyUsdCents),
    phmsaPenaltyUsdCents: phmsaPenaltyUsdCents.toString(),
    phmsaPenaltyFormatted: formatUsdCents(phmsaPenaltyUsdCents),
    totalExposureUsdCents: totalExposureUsdCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
  };
}

module.exports = {
  TSA_REGIONS,
  REGULATORS,
  PIPELINE_DOMAINS,
  TSA_SD02E_CONTROLS_TEMPLATE,
  CAP_ASSESSMENT_STAGES,
  INCIDENT_CATEGORIES,
  validatePhmsaOpid,
  validateApi1164ZoneId,
  classifyPipelineCorridorScope,
  buildDefaultTsaControls,
  evaluateCcsSystem,
  evaluateCapAssessment,
  evaluateOtAccessOrPatch,
  evaluatePipelineIncident,
  formatUsdCents,
  calculatePipelineExposure,
};
