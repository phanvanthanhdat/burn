'use strict';

const VALID_MARITIME_COUNTRIES = new Set([
  'US', 'CA', 'MX', 'BR', 'PA', 'CL', 'CO', 'PE',
  'NL', 'DE', 'BE', 'FR', 'GB', 'ES', 'IT', 'GR', 'PL', 'SE', 'NO', 'DK', 'FI', 'PT', 'IE',
  'SG', 'VN', 'JP', 'KR', 'TW', 'MY', 'ID', 'TH', 'PH', 'IN', 'AU', 'NZ',
  'AE', 'SA', 'OM', 'EG', 'MA', 'ZA', 'TR', 'QA',
]);

const PORT_REGIONS = new Set([
  'USCG_PACIFIC_AREA',
  'USCG_ATLANTIC_GULF',
  'EU_NORTH_SEA_NIS2',
  'APAC_STRAIT_ISPS',
  'GLOBAL_MULTI_PORT',
]);

const TERMINAL_DOMAINS = new Set([
  'CONTAINER_DEEPWATER_TERMINAL',
  'LNG_PETROCHEMICAL_MARINE_TERMINAL',
  'BULK_RORO_GENERAL_CARGO_TERMINAL',
  'CRUISE_PASSENGER_FERRY_TERMINAL',
  'AUTOMATED_CRANE_TOS_OPERATIONS',
  'INLAND_BARGE_FEEDER_TERMINAL',
]);

const OT_ASSET_CLASSES = new Set([
  'STS_SHIP_TO_SHORE_CRANE',
  'RTG_ASC_YARD_CRANE',
  'TOS_TERMINAL_OPERATING_SYSTEM',
  'GATE_OCR_ACCESS_PACS',
  'LNG_LOADING_ARM_SIS_PLC',
  'VESSEL_TRAFFIC_RADAR_OT',
]);

const AUDIT_STAGES = new Set([
  'MTSA_CSP_BIENNIAL_AUDIT',
  'MARSEC_105_4_CRANE_INSPECTION',
  'BIANNUAL_CYBER_DRILL',
  'ANNUAL_TABLETOP_EXERCISE',
  'USCG_COTP_ANNUAL_EXAM',
  'ISPS_NIS2_PORT_AUDIT',
]);

const INCIDENT_TIERS = new Set([
  'IMMEDIATE_USCG_NRC_1H',
  'EU_NIS2_MARITIME_24H',
  'CISA_CIRCIA_72H',
  'ISPS_PFSO_ADVISORY',
]);

const SHA256_RE = /^[0-9a-f]{64}$/i;

function validateUnLocode(input) {
  const raw = String(input || '').trim().toUpperCase().replace(/[\s-]+/g, '');
  if (!/^[A-Z]{2}[A-Z2-9]{3}$/.test(raw)) {
    return {
      valid: false,
      normalized: raw,
      reason: 'UN/LOCODE must be 5 characters: 2-letter ISO country + 3-char location code (e.g. USLAX, NLRTM, VNSGN)',
    };
  }
  const country = raw.slice(0, 2);
  const loc = raw.slice(2);
  if (!VALID_MARITIME_COUNTRIES.has(country)) {
    return { valid: false, normalized: raw, reason: `Unsupported maritime ISO country code "${country}"` };
  }
  if (loc === 'XXX' || loc === '000' || loc === 'ZZZ') {
    return { valid: false, normalized: raw, reason: `Placeholder UN/LOCODE location "${loc}" rejected` };
  }
  return {
    valid: true,
    normalized: raw,
    country,
    locationCode: loc,
  };
}

function validateImoGisisId(input) {
  const raw = String(input || '').trim().toUpperCase();
  const match = raw.match(/^([A-Z]{2}[A-Z2-9]{3})-(\d{4})$/);
  if (!match) {
    return {
      valid: false,
      normalized: raw,
      reason: 'IMO GISIS Port Facility Number must match UNLOCODE-NNNN (e.g. USLAX-0001, NLRTM-0042, VNSGN-0007)',
    };
  }
  const locCheck = validateUnLocode(match[1]);
  if (!locCheck.valid) {
    return { valid: false, normalized: raw, reason: `Invalid GISIS UN/LOCODE prefix: ${locCheck.reason}` };
  }
  if (match[2] === '0000') {
    return { valid: false, normalized: raw, reason: 'IMO GISIS sequence 0000 is invalid' };
  }
  return {
    valid: true,
    normalized: `${locCheck.normalized}-${match[2]}`,
    unLocode: locCheck.normalized,
    facilitySeq: match[2],
  };
}

function validateUscgFspId(input) {
  const raw = String(input || '').trim().toUpperCase();
  const patterns = [
    { regime: 'USCG_MTSA_FSP', re: /^MTSA-FSP-(20\d{2})-(\d{4,6})$/ },
    { regime: 'USCG_MISLE_COTP', re: /^USCG-COTP-[A-Z]{2,4}-(\d{4,6})$/ },
    { regime: 'IMO_ISPS_PFSP', re: /^ISPS-PF-[A-Z]{2}[A-Z2-9]{3}-(\d{4})$/ },
    { regime: 'EU_NIS2_PORT', re: /^NIS2-PORT-[A-Z]{2}-(\d{4,6})$/ },
  ];
  for (const p of patterns) {
    const m = raw.match(p.re);
    if (m) {
      const seq = m[m.length - 1];
      if (/^0+$/.test(seq)) {
        return { valid: false, normalized: raw, reason: 'Zeroed security plan sequence rejected' };
      }
      return { valid: true, normalized: raw, regime: p.regime };
    }
  }
  return {
    valid: false,
    normalized: raw,
    reason: 'Must match MTSA-FSP-YYYY-NNNN, USCG-COTP-XX-NNNNN, ISPS-PF-UNLOCODE-NNNN, or NIS2-PORT-CC-NNNN',
  };
}

function classifyTerminalScope(input) {
  const domain = TERMINAL_DOMAINS.has(String(input.terminalDomain || '').toUpperCase())
    ? String(input.terminalDomain).toUpperCase()
    : 'CONTAINER_DEEPWATER_TERMINAL';
  const region = PORT_REGIONS.has(String(input.portRegion || '').toUpperCase())
    ? String(input.portRegion).toUpperCase()
    : 'USCG_PACIFIC_AREA';

  const activeBerths = Math.max(1, Number(input.activeBerths || 4));
  const stsCraneCount = Math.max(0, Number(input.stsCraneCount || 0));
  const foreignManufacturedCranes = Math.max(0, Number(input.foreignManufacturedCranes || 0));
  const annualTeuThroughput = Math.max(0, Number(input.annualTeuThroughput || 250000));

  const isUsRegion = region === 'USCG_PACIFIC_AREA' || region === 'USCG_ATLANTIC_GULF';
  const isEuRegion = region === 'EU_NORTH_SEA_NIS2';

  let cspTier = 'TIER_2_MTSA_ISPS_PORT';
  if (
    domain === 'CONTAINER_DEEPWATER_TERMINAL' ||
    domain === 'LNG_PETROCHEMICAL_MARINE_TERMINAL' ||
    domain === 'AUTOMATED_CRANE_TOS_OPERATIONS' ||
    foreignManufacturedCranes > 0 ||
    annualTeuThroughput >= 500000
  ) {
    cspTier = 'TIER_1_CRITICAL_MARSEC_105_4';
  } else if (domain === 'INLAND_BARGE_FEEDER_TERMINAL' && annualTeuThroughput < 50000) {
    cspTier = 'TIER_3_FEEDER_VOLUNTARY';
  }

  const regulatoryMandatory = cspTier !== 'TIER_3_FEEDER_VOLUNTARY' || isUsRegion || isEuRegion;
  const requiredRegimes = [];
  if (isUsRegion) {
    requiredRegimes.push('USCG_33_CFR_101_SUBPART_F');
    if (foreignManufacturedCranes > 0 || stsCraneCount > 0) {
      requiredRegimes.push('USCG_MARSEC_DIRECTIVE_105_4');
    }
    requiredRegimes.push('USCG_MTSA_33_CFR_105');
  }
  if (isEuRegion) {
    requiredRegimes.push('EU_NIS2_ESSENTIAL_MARITIME');
    requiredRegimes.push('EU_REG_725_2004_ISPS');
  }
  if (requiredRegimes.length === 0) {
    requiredRegimes.push('IMO_ISPS_CODE_PFSP');
    requiredRegimes.push('IEC_62443_PORT_OT');
  } else {
    requiredRegimes.push('IMO_ISPS_CODE_PFSP');
  }

  const leadRegulator = isUsRegion
    ? 'US Coast Guard (USCG COTP / CGCYBER)'
    : isEuRegion
      ? 'EU National Maritime Authority / NIS2 CSIRT'
      : 'National Maritime Administration (ISPS Designated Authority)';

  const statuteRef = isUsRegion
    ? '33 CFR Part 101 Subpart F & MARSEC Directive 105-4 (46 U.S.C. §70119)'
    : isEuRegion
      ? 'EU NIS2 Directive (EU 2022/2555) Annex I & Reg. (EC) 725/2004'
      : 'IMO SOLAS Ch. XI-2 / ISPS Code & IEC 62443-3-3';

  return {
    terminalDomain: domain,
    portRegion: region,
    cspTier,
    regulatoryMandatory,
    requiredRegimes,
    leadRegulator,
    statuteRef,
    activeBerths,
    stsCraneCount,
    foreignManufacturedCranes,
    annualTeuThroughput,
  };
}

function buildBaselineControls(terminalId, portRegion) {
  const templates = [
    {
      code: 'PORT-GOV-1',
      pillar: 'CYSO_CSP_GOVERNANCE',
      title: 'Designated 24/7 Cybersecurity Officer (CySO) & COTP Contact Registry (33 CFR §101.620)',
      mandatory: true,
    },
    {
      code: 'PORT-GOV-2',
      pillar: 'CYSO_CSP_GOVERNANCE',
      title: 'USCG-Approved Cybersecurity Plan (CSP) & Annual Cybersecurity Assessment (§101.630)',
      mandatory: true,
    },
    {
      code: 'PORT-CRN-1',
      pillar: 'CRANE_MARSEC_105_4',
      title: 'Foreign-Manufactured STS/RTG Crane Cellular/5G Modem Physical Isolation (MARSEC 105-4)',
      mandatory: true,
    },
    {
      code: 'PORT-CRN-2',
      pillar: 'CRANE_MARSEC_105_4',
      title: 'Crane Safety PLC Key-Switch RUN Lock & 64-Hex SHA-256 Golden Firmware Verification',
      mandatory: true,
    },
    {
      code: 'PORT-SEG-1',
      pillar: 'TOS_OT_SEGMENTATION',
      title: 'Terminal Operating System (TOS) to Crane / Gate OCR OT VLAN Firewall Segmentation (§101.650(e))',
      mandatory: true,
    },
    {
      code: 'PORT-SEG-2',
      pillar: 'TOS_OT_SEGMENTATION',
      title: 'Phishing-Resistant MFA & Unique Accounts Across All Terminal IT/OT Interfaces (§101.650(a))',
      mandatory: true,
    },
    {
      code: 'PORT-PAT-1',
      pillar: 'PATCH_REMOTE_ACCESS',
      title: '30-Day CISA KEV / 60-Day Critical Patch SLA & Legacy PLC Compensating Measures (§101.650(c))',
      mandatory: true,
    },
    {
      code: 'PORT-PAT-2',
      pillar: 'PATCH_REMOTE_ACCESS',
      title: 'Dual-Control Crane OEM Remote-Access Kill-Switch & Dual-Engine Kiosk Media Scan',
      mandatory: true,
    },
    {
      code: 'PORT-DRL-1',
      pillar: 'DRILLS_RESILIENCE',
      title: 'Biannual Cyber Drills, Annual Tabletop & Manual Gate/Berth Continuity Verification (§101.635)',
      mandatory: true,
    },
    {
      code: 'PORT-DRL-2',
      pillar: 'DRILLS_RESILIENCE',
      title: 'Immutable Air-Gapped TOS & Crane PLC Golden Backups Verified for Recovery (§101.650(f))',
      mandatory: true,
    },
    {
      code: 'PORT-INC-1',
      pillar: 'NRC_INCIDENT_SSI',
      title: 'Immediate USCG National Response Center (NRC) / 24h EU NIS2 Cyber Incident Reporting (§101.650(g))',
      mandatory: true,
      nonWaivable: true,
    },
    {
      code: 'PORT-INC-2',
      pillar: 'NRC_INCIDENT_SSI',
      title: 'COTP Safe Berth/Crane Emergency-Stop Continuity & 49 CFR Part 1520 SSI Protection',
      mandatory: true,
      nonWaivable: true,
    },
  ];

  return templates.map((t) => ({
    id: `ctrl_${terminalId}_${t.code.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
    terminalId,
    portRegion,
    code: t.code,
    pillar: t.pillar,
    title: t.title,
    mandatory: t.mandatory,
    nonWaivable: Boolean(t.nonWaivable),
    status: 'IN_PROGRESS',
    evidenceRef: '',
    updatedAt: new Date().toISOString(),
  }));
}

function evaluateOtAsset(asset) {
  const blockers = [];
  const assetClass = OT_ASSET_CLASSES.has(String(asset.assetClass || '').toUpperCase())
    ? String(asset.assetClass).toUpperCase()
    : 'STS_SHIP_TO_SHORE_CRANE';
  const isCrane = assetClass === 'STS_SHIP_TO_SHORE_CRANE' || assetClass === 'RTG_ASC_YARD_CRANE';
  const isForeignCrane = Boolean(asset.foreignManufacturedCrane);

  if (isForeignCrane && !asset.cellularModemIsolated) {
    blockers.push('USCG MARSEC Directive 105-4 violation: foreign-manufactured crane cellular/5G telemetry modem is not physically removed or air-gapped');
  }
  if ((isCrane || isForeignCrane) && !asset.oemRemoteAccessDisabled) {
    blockers.push('USCG MARSEC Directive 105-4 violation: persistent OEM outbound/inbound remote access must be disabled by default');
  }
  if (!asset.otVlanSegmented) {
    blockers.push('33 CFR §101.650(e) violation: OT asset is not segmented from corporate/IT network via firewall DMZ');
  }
  if (!asset.mfaEnforced) {
    blockers.push('33 CFR §101.650(a) violation: phishing-resistant MFA is required for interactive OT/TOS access');
  }
  if ((isCrane || assetClass === 'LNG_LOADING_ARM_SIS_PLC') && !asset.plcRunSwitchLocked) {
    blockers.push('Safety PLC physical RUN/PROGRAM key-switch is not locked to prevent unauthorized ladder-logic modification');
  }
  if (!asset.usbPortsLocked) {
    blockers.push('Physical USB/maintenance ports are not locked or kiosk-gated');
  }
  if (!asset.firmwareSha256 || !SHA256_RE.test(String(asset.firmwareSha256).trim())) {
    blockers.push('Valid 64-hex SHA-256 golden firmware/controller baseline digest is required');
  }
  if (asset.approvalStatus !== 'APPROVED') {
    blockers.push(`OT asset "${asset.name}" is ${asset.approvalStatus || 'PENDING'} (CySO / FSO dual-control approval required)`);
  }

  return {
    assetClass,
    foreignManufacturedCrane: isForeignCrane,
    compliant: blockers.length === 0,
    blockers,
  };
}

function evaluateCspAudit(audit) {
  const blockers = [];
  const stage = AUDIT_STAGES.has(String(audit.stage || '').toUpperCase())
    ? String(audit.stage).toUpperCase()
    : 'MTSA_CSP_BIENNIAL_AUDIT';

  const unmanagedCraneModems = Number(audit.unmanagedCraneModems ?? 0);
  const mfaCoveragePct = Number(audit.mfaCoveragePct ?? 0);
  const otAssetInventoryCoveragePct = Number(audit.otAssetInventoryCoveragePct ?? 0);
  const logRetentionMonths = Number(audit.logRetentionMonths ?? 0);
  const criticalFindingsOpen = Number(audit.criticalFindingsOpen ?? 0);

  if (unmanagedCraneModems > 0) {
    blockers.push(`MARSEC Directive 105-4 blocker: ${unmanagedCraneModems} unmanaged crane cellular/remote modem(s) detected`);
  }
  if (mfaCoveragePct < 100) {
    blockers.push(`33 CFR §101.650(a) blocker: MFA coverage is ${mfaCoveragePct}% (100% mandatory across IT/OT boundary)`);
  }
  if (otAssetInventoryCoveragePct < 98) {
    blockers.push(`OT asset inventory coverage is ${otAssetInventoryCoveragePct}% (minimum 98% required)`);
  }
  if (logRetentionMonths < 24) {
    blockers.push(`Security log retention is ${logRetentionMonths} months (minimum 24 months required for USCG/NIS2 inspection)`);
  }
  if (criticalFindingsOpen > 0) {
    blockers.push(`${criticalFindingsOpen} critical COTP/CSP inspection finding(s) remain open`);
  }
  if (!audit.manualBerthGateFallbackVerified) {
    blockers.push('Manual gate/berth/crane fallback continuity procedure was not verified during drill');
  }
  if (!audit.offlineGoldenBackupSha256 || !SHA256_RE.test(String(audit.offlineGoldenBackupSha256).trim())) {
    blockers.push('Valid 64-hex SHA-256 offline air-gapped TOS/PLC golden backup digest is required');
  }
  if (audit.approvalStatus !== 'APPROVED') {
    blockers.push(`CSP audit "${audit.title}" is ${audit.approvalStatus || 'PENDING'} (CySO / FSO dual-control approval required)`);
  }

  return {
    stage,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateRemoteOrPatchItem(item, nowMs = Date.now()) {
  const blockers = [];
  const kind = String(item.kind || 'CRANE_OEM_REMOTE_SESSION').toUpperCase();

  if (kind === 'CRANE_OEM_REMOTE_SESSION') {
    const cleanEngines = Number(item.kioskCleanEngines ?? 0);
    const maxHours = Number(item.sessionDurationHours ?? 0);
    if (cleanEngines < 2) {
      blockers.push(`Maintenance laptop/media kiosk scan requires >=2 clean AV engines (found ${cleanEngines})`);
    }
    if (!item.killSwitchTested) {
      blockers.push('Physical/firewall remote-access kill-switch was not tested prior to vendor session');
    }
    if (!item.cysoEscortAssigned) {
      blockers.push('Live CySO / Terminal OT Engineer escort is mandatory for Crane OEM remote session');
    }
    if (maxHours <= 0 || maxHours > 8) {
      blockers.push(`Vendor remote session duration (${maxHours}h) must be time-boxed between 1 and 8 hours`);
    }
    if (!item.payloadSha256 || !SHA256_RE.test(String(item.payloadSha256).trim())) {
      blockers.push('Valid 64-hex SHA-256 diagnostic/firmware payload digest is required');
    }
  } else {
    // KEV_OT_PATCH
    const status = String(item.patchStatus || 'OPEN').toUpperCase();
    const isKev = Boolean(item.cisaKev);
    const slaDays = isKev ? 30 : 60;
    const detectedMs = item.detectedAt ? new Date(item.detectedAt).getTime() : nowMs;
    const elapsedDays = Math.floor((nowMs - detectedMs) / (24 * 3600 * 1000));

    if (status === 'OPEN') {
      if (elapsedDays > slaDays) {
        blockers.push(
          `${isKev ? 'CISA KEV 30-day' : 'Critical OT 60-day'} patch SLA breached (${elapsedDays}d elapsed) on ${item.targetAssetName || item.id}`
        );
      } else {
        blockers.push(`Critical OT patch "${item.cveId || item.id}" is still OPEN`);
      }
    } else if (status === 'MITIGATED_COMPENSATING') {
      if (!item.compensatingControls || String(item.compensatingControls).trim().length < 15) {
        blockers.push('MITIGATED_COMPENSATING status requires documented deterministic compensating controls (>=15 chars)');
      }
    } else if (status !== 'PATCHED') {
      blockers.push(`Unsupported patchStatus "${status}"`);
    }
  }

  if (item.approvalStatus !== 'APPROVED') {
    blockers.push(`${kind} "${item.title || item.id}" is ${item.approvalStatus || 'PENDING'} (dual-control approval required)`);
  }

  return {
    kind,
    compliant: blockers.length === 0,
    blockers,
  };
}

function evaluatePortIncident(incident, nowMs = Date.now()) {
  const blockers = [];
  const tier = INCIDENT_TIERS.has(String(incident.notificationTier || '').toUpperCase())
    ? String(incident.notificationTier).toUpperCase()
    : 'IMMEDIATE_USCG_NRC_1H';

  const deadlineHours =
    tier === 'IMMEDIATE_USCG_NRC_1H'
      ? 1
      : tier === 'EU_NIS2_MARITIME_24H'
        ? 24
        : tier === 'CISA_CIRCIA_72H'
          ? 72
          : 24;

  const detectedMs = incident.detectedAt ? new Date(incident.detectedAt).getTime() : nowMs;
  const deadlineMs = detectedMs + deadlineHours * 3600 * 1000;
  const notifiedMs = incident.nrcNotifiedAt ? new Date(incident.nrcNotifiedAt).getTime() : null;
  const nrcClockOverdue = notifiedMs ? notifiedMs > deadlineMs : nowMs > deadlineMs;

  if (incident.status !== 'CLOSED') {
    if (!incident.nrcNotifiedAt) {
      blockers.push(
        `Open ${tier} maritime cyber incident "${incident.id}" has not been reported to USCG NRC / Maritime CSIRT`
      );
    }
    if (nrcClockOverdue) {
      blockers.push(`Statutory ${deadlineHours}h notification clock breached for incident "${incident.id}"`);
    }
    if (!incident.safeBerthStopVerified) {
      blockers.push(`COTP safe berth/crane emergency-stop continuity not verified for incident "${incident.id}"`);
    }
    if (String(incident.severity || '').toUpperCase() === 'CRITICAL') {
      blockers.push(`CRITICAL maritime port cyber incident "${incident.id}" remains ${incident.status}`);
    }
  }

  return {
    notificationTier: tier,
    deadlineHours,
    deadlineAt: new Date(deadlineMs).toISOString(),
    nrcClockOverdue,
    remainingMinutes: Math.round((deadlineMs - nowMs) / 60000),
    blockers,
  };
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const formattedDollars = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${formattedDollars}.${cents.toString().padStart(2, '0')}`;
}

function calculatePortExposure(terminal, metrics = {}) {
  const blockerCount = BigInt(Math.max(0, Number(metrics.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(metrics.overdueIncidentCount || 0)));
  const activeBerths = BigInt(Math.max(1, Number(terminal.activeBerths || 4)));
  // Average deepwater container vessel demurrage & berth shutdown cost: $185,000/day per berth
  const dailyBerthDemurrageCents = BigInt(Math.max(25000, Number(terminal.dailyBerthDemurrageUsd || 185000))) * 100n;
  // 46 U.S.C. §70119 MTSA Civil Penalty: $111,031.00 per violation/day
  const mtsaDailyPenaltyCents = 11103100n;
  // Overdue USCG NRC / COTP reporting surcharge: $250,000.00 per overdue incident
  const overdueNrcSurchargeCents = 25000000n;

  const estimatedShutdownDays = blockerCount > 0n ? (blockerCount > 5n ? 5n : blockerCount) : 0n;
  const berthDemurrageExposureCents =
    blockerCount > 0n ? activeBerths * dailyBerthDemurrageCents * estimatedShutdownDays : 0n;
  const mtsaCivilPenaltyCents =
    blockerCount * mtsaDailyPenaltyCents * 3n + overdueIncidentCount * overdueNrcSurchargeCents;

  const isEu = String(terminal.portRegion || '').toUpperCase() === 'EU_NORTH_SEA_NIS2';
  // EU NIS2 Essential Maritime Port penalty exposure reserve ($10,800,000 equivalent if critical blockers exist)
  const nis2ReserveCents = isEu && blockerCount >= 2n ? 1080000000n : 0n;
  const totalExposureCents = berthDemurrageExposureCents + mtsaCivilPenaltyCents + nis2ReserveCents;

  return {
    currency: 'USD',
    berthDemurrageExposureUsdCents: berthDemurrageExposureCents.toString(),
    mtsaCivilPenaltyUsdCents: mtsaCivilPenaltyCents.toString(),
    nis2ReserveUsdCents: nis2ReserveCents.toString(),
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
  };
}

module.exports = {
  PORT_REGIONS,
  TERMINAL_DOMAINS,
  OT_ASSET_CLASSES,
  AUDIT_STAGES,
  INCIDENT_TIERS,
  SHA256_RE,
  validateUnLocode,
  validateImoGisisId,
  validateUscgFspId,
  classifyTerminalScope,
  buildBaselineControls,
  evaluateOtAsset,
  evaluateCspAudit,
  evaluateRemoteOrPatchItem,
  evaluatePortIncident,
  formatUsdCents,
  calculatePortExposure,
};
