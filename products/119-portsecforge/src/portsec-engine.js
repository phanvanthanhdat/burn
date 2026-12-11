'use strict';

const SHA256_RE = /^[0-9a-f]{64}$/i;

const PORT_REGIONS = new Set([
  'USCG_MTSA_PACIFIC',
  'USCG_MTSA_GULF_ATLANTIC',
  'EU_NIS2_TENT_PORT',
  'UK_DFT_ISPS_PORT',
  'APAC_MPA_ISPS_PORT',
  'GLOBAL_ISPS_TERMINAL',
]);

const MARITIME_COUNTRIES = {
  US: { country: 'United States', defaultRegion: 'USCG_MTSA_PACIFIC', authority: 'USCG / COTP' },
  NL: { country: 'Netherlands', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / Dutch ILT' },
  DE: { country: 'Germany', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / BSI Maritime' },
  BE: { country: 'Belgium', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / FPS Mobility' },
  FR: { country: 'France', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / ANSSI Maritime' },
  ES: { country: 'Spain', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / Puertos del Estado' },
  IT: { country: 'Italy', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / ACN Maritime' },
  SE: { country: 'Sweden', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / Transportstyrelsen' },
  DK: { country: 'Denmark', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / DMA' },
  PL: { country: 'Poland', defaultRegion: 'EU_NIS2_TENT_PORT', authority: 'EU NIS2 / Maritime Office' },
  GB: { country: 'United Kingdom', defaultRegion: 'UK_DFT_ISPS_PORT', authority: 'UK DfT / MCA' },
  SG: { country: 'Singapore', defaultRegion: 'APAC_MPA_ISPS_PORT', authority: 'MPA Singapore' },
  JP: { country: 'Japan', defaultRegion: 'APAC_MPA_ISPS_PORT', authority: 'MLIT Japan' },
  KR: { country: 'South Korea', defaultRegion: 'APAC_MPA_ISPS_PORT', authority: 'MOF Korea' },
  AU: { country: 'Australia', defaultRegion: 'APAC_MPA_ISPS_PORT', authority: 'Home Affairs SOCI Maritime' },
  VN: { country: 'Vietnam', defaultRegion: 'APAC_MPA_ISPS_PORT', authority: 'VINAMARINE' },
  CA: { country: 'Canada', defaultRegion: 'GLOBAL_ISPS_TERMINAL', authority: 'Transport Canada MTSR' },
  AE: { country: 'United Arab Emirates', defaultRegion: 'GLOBAL_ISPS_TERMINAL', authority: 'UAE Maritime Authority' },
  PA: { country: 'Panama', defaultRegion: 'GLOBAL_ISPS_TERMINAL', authority: 'AMP Panama' },
  BR: { country: 'Brazil', defaultRegion: 'GLOBAL_ISPS_TERMINAL', authority: 'ANTAQ / Brazilian Navy' },
};

const RESERVED_COUNTRY_CODES = new Set(['XX', 'ZZ', 'QQ', 'XA', 'XZ']);

const PORT_CONTROLS_TEMPLATE = [
  {
    code: 'PORT-CYSO-1',
    pillar: 'CYSO_GOVERNANCE',
    title: '33 CFR §101.620 Designated Cybersecurity Officer (CySO) & 24/7 COTP Contact',
    regulation: 'USCG MTSA 33 CFR §101.620 / ISPS Code',
    nonWaivable: false,
  },
  {
    code: 'PORT-CYSO-2',
    pillar: 'CYSO_GOVERNANCE',
    title: '33 CFR §101.630 Approved Facility Cybersecurity Plan (CSP) & Annual Review',
    regulation: 'USCG MTSA 33 CFR §101.630 / EU NIS2 Art. 21',
    nonWaivable: false,
  },
  {
    code: 'PORT-CRANE-1',
    pillar: 'CRANE_OT_ISOLATION',
    title: 'MARSEC Directive 105-4 — Disable Unsupervised External/OEM STS Crane Modems & Cellular Telemetry',
    regulation: 'USCG MARSEC Directive 105-4 / EO 14116',
    nonWaivable: true,
  },
  {
    code: 'PORT-CRANE-2',
    pillar: 'CRANE_OT_ISOLATION',
    title: '33 CFR §101.650(c) IT/OT Network Segmentation & DMZ Firewall Between Corporate IT, TOS & Crane PLCs',
    regulation: 'USCG MTSA 33 CFR §101.650(c) / IEC 62443',
    nonWaivable: false,
  },
  {
    code: 'PORT-TOS-1',
    pillar: 'TOS_ACCESS_MFA',
    title: '33 CFR §101.650(a) Phishing-Resistant MFA & Unique Named Accounts on TOS & OT Jump Hosts',
    regulation: 'USCG MTSA 33 CFR §101.650(a)',
    nonWaivable: false,
  },
  {
    code: 'PORT-TOS-2',
    pillar: 'TOS_ACCESS_MFA',
    title: '33 CFR §101.650(a)-(b) Removal of Default Vendor Credentials & Immediate Offboarding Revocation',
    regulation: 'USCG MTSA 33 CFR §101.650(a)-(b)',
    nonWaivable: false,
  },
  {
    code: 'PORT-KEV-1',
    pillar: 'KEV_PATCH_BACKUP',
    title: '33 CFR §101.650(e) CISA KEV 14-Day Patching SLA & Signed PLC/TOS Firmware Integrity',
    regulation: 'USCG MTSA 33 CFR §101.650(e) / CISA KEV',
    nonWaivable: false,
  },
  {
    code: 'PORT-KEV-2',
    pillar: 'KEV_PATCH_BACKUP',
    title: '33 CFR §101.650(f) Air-Gapped Immutable TOS & Crane Logic Backups Verified Quarterly',
    regulation: 'USCG MTSA 33 CFR §101.650(f) / EU NIS2',
    nonWaivable: false,
  },
  {
    code: 'PORT-DRILL-1',
    pillar: 'DRILL_AUDIT_CADENCE',
    title: '33 CFR §101.635 Semi-Annual Maritime Cyber Drills & Annual Full-Scale Tabletop Exercise',
    regulation: 'USCG MTSA 33 CFR §101.635',
    nonWaivable: false,
  },
  {
    code: 'PORT-DRILL-2',
    pillar: 'DRILL_AUDIT_CADENCE',
    title: '33 CFR §101.650(d) Annual Independent Cybersecurity Assessment & OT Asset Inventory Refresh',
    regulation: 'USCG MTSA 33 CFR §101.650(d) / ISPS Code',
    nonWaivable: false,
  },
  {
    code: 'PORT-INC-1',
    pillar: 'INCIDENT_COTP_REPORTING',
    title: '33 CFR §101.650(g) / NIS2 Art. 23 Immediate NRC & 24h CISA/CSIRT Reportable Cyber Incident Reporting',
    regulation: 'USCG MTSA 33 CFR §101.650(g) / CIRCIA / EU NIS2',
    nonWaivable: true,
  },
  {
    code: 'PORT-INC-2',
    pillar: 'INCIDENT_COTP_REPORTING',
    title: 'Manual Berth Fall-Back & TWIC Gate Continuity Plan Under MARSEC Level 2/3 Elevation',
    regulation: 'USCG MTSA 33 CFR §101.650(h) / ISPS Code',
    nonWaivable: false,
  },
];

const NON_WAIVABLE_CONTROLS = new Set(
  PORT_CONTROLS_TEMPLATE.filter((c) => c.nonWaivable).map((c) => c.code)
);

function isValidSha256(digest) {
  return typeof digest === 'string' && SHA256_RE.test(digest.trim());
}

function validateUnLocode(rawCode) {
  const cleaned = String(rawCode || '')
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, '');
  if (!/^[A-Z]{2}[A-Z2-9]{3}$/.test(cleaned)) {
    return {
      valid: false,
      input: rawCode,
      reason: 'UN/LOCODE must be 2-letter ISO country code + 3-character alphanumeric port code (e.g. USLAX, NLRTM, SGSIN)',
    };
  }
  const countryCode = cleaned.slice(0, 2);
  const locationCode = cleaned.slice(2, 5);
  if (RESERVED_COUNTRY_CODES.has(countryCode)) {
    return {
      valid: false,
      input: rawCode,
      reason: `Country prefix "${countryCode}" is reserved and not a valid maritime port country`,
    };
  }
  const meta = MARITIME_COUNTRIES[countryCode];
  if (!meta) {
    return {
      valid: false,
      input: rawCode,
      reason: `Unrecognized or non-maritime ISO country code "${countryCode}"`,
    };
  }
  if (/^000$/.test(locationCode) || locationCode === 'XXX' || locationCode === 'ZZZ') {
    return {
      valid: false,
      input: rawCode,
      reason: `Location code "${locationCode}" is reserved/invalid`,
    };
  }
  return {
    valid: true,
    normalized: cleaned,
    formatted: `${countryCode} ${locationCode}`,
    countryCode,
    locationCode,
    country: meta.country,
    authority: meta.authority,
    defaultRegion: meta.defaultRegion,
  };
}

function validateMtsaFacilityId(rawId) {
  const cleaned = String(rawId || '')
    .trim()
    .toUpperCase();
  if (!cleaned) {
    return { valid: false, input: rawId, reason: 'MTSA/GISIS/NIS2 Facility ID is required' };
  }

  let match = cleaned.match(/^USCG-FSP-(\d{6})$/);
  if (match) {
    if (match[1] === '000000') {
      return { valid: false, input: rawId, reason: 'All-zero USCG FSP number is invalid' };
    }
    return { valid: true, normalized: cleaned, scheme: 'USCG_MTSA_FSP', authority: 'US Coast Guard COTP' };
  }

  match = cleaned.match(/^MISLE-(\d{6,8})$/);
  if (match) {
    if (/^0+$/.test(match[1])) {
      return { valid: false, input: rawId, reason: 'All-zero USCG MISLE ID is invalid' };
    }
    return { valid: true, normalized: cleaned, scheme: 'USCG_MISLE', authority: 'US Coast Guard MISLE' };
  }

  match = cleaned.match(/^GISIS-([A-Z]{2}[A-Z2-9]{3})-(\d{4})$/);
  if (match) {
    const loc = validateUnLocode(match[1]);
    if (!loc.valid || match[2] === '0000') {
      return { valid: false, input: rawId, reason: 'Invalid UN/LOCODE or zero port facility suffix in GISIS ID' };
    }
    return { valid: true, normalized: cleaned, scheme: 'IMO_GISIS_ISPS', authority: 'IMO GISIS / Flag Port Authority' };
  }

  match = cleaned.match(/^EU-PORT-([A-Z]{2})-(\d{4})$/);
  if (match) {
    if (!MARITIME_COUNTRIES[match[1]] || match[2] === '0000') {
      return { valid: false, input: rawId, reason: 'Invalid EU member-state code or zero facility number' };
    }
    return { valid: true, normalized: cleaned, scheme: 'EU_NIS2_PORT_ID', authority: 'EU NIS2 Maritime Authority' };
  }

  return {
    valid: false,
    input: rawId,
    reason: 'Must match USCG-FSP-NNNNNN, MISLE-NNNNNNN, GISIS-CCLLL-NNNN, or EU-PORT-CC-NNNN',
  };
}

// Authoritative ISO 6346 Shipping Container BIC Code mathematical check-digit validator
function iso6346CharValue(ch) {
  if (ch >= '0' && ch <= '9') return ch.charCodeAt(0) - 48;
  const alphaIdx = ch.charCodeAt(0) - 65; // A=0..Z=25
  if (alphaIdx < 0 || alphaIdx > 25) return -1;
  // ISO 6346 assigns 10..38 skipping multiples of 11 (11, 22, 33)
  let val = 10;
  for (let i = 0; i <= alphaIdx; i += 1) {
    if (i > 0) {
      val += 1;
      if (val % 11 === 0) val += 1;
    }
  }
  return val;
}

function validateIso6346Container(rawCode) {
  const cleaned = String(rawCode || '')
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, '');
  if (!/^[A-Z]{3}[UJZR]\d{7}$/.test(cleaned)) {
    return {
      valid: false,
      input: rawCode,
      reason: 'ISO 6346 container code must be 3-letter owner + category (U/J/Z/R) + 6 serial digits + 1 check digit (e.g. CSQU3054383)',
    };
  }
  let weightedSum = 0;
  for (let i = 0; i < 10; i += 1) {
    const val = iso6346CharValue(cleaned[i]);
    if (val < 0) {
      return { valid: false, input: rawCode, reason: `Invalid ISO 6346 character "${cleaned[i]}"` };
    }
    weightedSum += val * (1 << i);
  }
  const remainder = weightedSum % 11;
  const expectedCheckDigit = remainder === 10 ? 0 : remainder;
  const actualCheckDigit = Number(cleaned[10]);
  if (actualCheckDigit !== expectedCheckDigit) {
    return {
      valid: false,
      input: rawCode,
      expectedCheckDigit,
      actualCheckDigit,
      reason: `ISO 6346 check digit mismatch: expected ${expectedCheckDigit}, got ${actualCheckDigit}`,
    };
  }
  const categoryMap = {
    U: 'FREIGHT_CONTAINER',
    J: 'DETACHABLE_EQUIPMENT',
    Z: 'TRAILER_CHASSIS',
    R: 'REEFER_CONTAINER',
  };
  return {
    valid: true,
    normalized: cleaned,
    formatted: `${cleaned.slice(0, 4)} ${cleaned.slice(4, 10)}-${cleaned[10]}`,
    ownerCode: cleaned.slice(0, 3),
    categoryCode: cleaned[3],
    categoryName: categoryMap[cleaned[3]],
    serialNumber: cleaned.slice(4, 10),
    checkDigit: actualCheckDigit,
  };
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dollarStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dollarStr}.${cents.toString().padStart(2, '0')}`;
}

function classifyPortTerminalScope(input = {}) {
  const annualTeu = Math.max(0, Number(input.annualTeu || 0));
  const stsCraneCount = Math.max(0, Number(input.stsCraneCount || 0));
  const handlesHazmatLng = Boolean(input.handlesHazmatLng);
  const portRegion = String(input.portRegion || 'USCG_MTSA_PACIFIC').toUpperCase();
  const isUsPort = portRegion.startsWith('USCG_MTSA');
  const isEuPort = portRegion === 'EU_NIS2_TENT_PORT';

  let tier = 'ISPS_STANDARD_PORT_FACILITY';
  if (annualTeu >= 500000 || stsCraneCount >= 6 || handlesHazmatLng) {
    tier = 'MTSA_TIER1_STRATEGIC_CONTAINER';
  } else if (annualTeu >= 100000 || stsCraneCount >= 2) {
    tier = 'MTSA_TIER2_REGIONAL_TERMINAL';
  }

  const requiredRegimes = ['ISPS_CODE_SOLAS_XI_2'];
  if (isUsPort) {
    requiredRegimes.unshift('USCG_MTSA_33CFR101_SUBPART_F');
    if (stsCraneCount > 0) requiredRegimes.push('USCG_MARSEC_DIRECTIVE_105_4');
    requiredRegimes.push('CISA_CIRCIA_24H');
  } else if (isEuPort) {
    requiredRegimes.unshift('EU_NIS2_ESSENTIAL_MARITIME_PORT');
    requiredRegimes.push('EU_CER_DIRECTIVE_2022_2557');
  } else if (portRegion === 'UK_DFT_ISPS_PORT') {
    requiredRegimes.unshift('UK_NIS_MARITIME_PORT');
  } else if (portRegion === 'APAC_MPA_ISPS_PORT') {
    requiredRegimes.unshift('APAC_PORT_OT_CYBER_CODE');
  }

  // Exact BigInt USD-cent exposure calculation
  const dailyBerthLossUsd = Math.max(10000, Number(input.dailyBerthLossUsd || (tier === 'MTSA_TIER1_STRATEGIC_CONTAINER' ? 850000 : 250000)));
  const projectedOutageDays = Math.max(1, Number(input.projectedOutageDays || 4));
  const statutoryPenaltyDays = Math.max(1, Number(input.statutoryPenaltyDays || 10));

  const berthDemurrageExposureUsdCents = BigInt(Math.round(dailyBerthLossUsd)) * 100n * BigInt(projectedOutageDays);
  // 46 U.S.C. §70119 MTSA civil penalty (~$41,812/day per violation)
  const uscgPenaltyPerDayCents = 4181200n;
  const uscgCivilPenaltyUsdCents = isUsPort ? uscgPenaltyPerDayCents * BigInt(statutoryPenaltyDays) : 0n;
  // EU NIS2 Essential Maritime Entity penalty floor (~$10,800,000 USD equivalent for EUR 10M)
  const nis2StatutoryExposureUsdCents = isEuPort ? 1080000000n : 0n;
  const totalExposureUsdCents =
    berthDemurrageExposureUsdCents + uscgCivilPenaltyUsdCents + nis2StatutoryExposureUsdCents;

  return {
    tier,
    requiredRegimes,
    marsecBaseline: tier === 'MTSA_TIER1_STRATEGIC_CONTAINER' ? 'MARSEC_1_ELEVATED_OT' : 'MARSEC_1',
    financialExposure: {
      berthDemurrageExposureUsdCents: berthDemurrageExposureUsdCents.toString(),
      uscgCivilPenaltyUsdCents: uscgCivilPenaltyUsdCents.toString(),
      nis2StatutoryExposureUsdCents: nis2StatutoryExposureUsdCents.toString(),
      totalExposureUsdCents: totalExposureUsdCents.toString(),
      totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
    },
  };
}

function evaluateOtAsset(asset) {
  const issues = [];
  const assetClass = String(asset.assetClass || 'STS_CRANE_PLC').toUpperCase();
  const isCrane = assetClass === 'STS_CRANE_PLC' || assetClass === 'RTG_ASC_CRANE';
  const restrictedOem = Boolean(asset.restrictedOemCrane);

  if (restrictedOem && !asset.externalModemDisabled) {
    issues.push({
      code: 'MARSEC_105_4_CRANE_MODEM_ACTIVE',
      message: 'MARSEC Directive 105-4 violation: restricted OEM STS/RTG crane has active external/cellular telemetry modem',
    });
  }
  if (restrictedOem && !asset.remoteOemAccessAirGapped) {
    issues.push({
      code: 'MARSEC_105_4_OEM_REMOTE_OPEN',
      message: 'MARSEC Directive 105-4 violation: unsupervised OEM remote access must be physically air-gapped or disabled',
    });
  }
  if (!asset.itOtDmzSegmented) {
    issues.push({
      code: 'MTSA_IT_OT_FLAT_NETWORK',
      message: '33 CFR §101.650(c) violation: OT crane/TOS asset lacks firewall/DMZ segmentation from corporate IT',
    });
  }
  if (!asset.mfaEnforced) {
    issues.push({
      code: 'MTSA_NO_PHISHING_RESISTANT_MFA',
      message: '33 CFR §101.650(a) violation: phishing-resistant MFA is required on TOS and OT jump-host accounts',
    });
  }
  if (!asset.defaultVendorCredsRemoved) {
    issues.push({
      code: 'MTSA_DEFAULT_VENDOR_CREDS',
      message: '33 CFR §101.650(a) violation: default manufacturer credentials have not been rotated/removed',
    });
  }
  if (!isValidSha256(asset.signedFirmwareSha256)) {
    issues.push({
      code: 'INVALID_FIRMWARE_SHA256',
      message: 'Signed PLC/TOS firmware SHA-256 digest must be a valid 64-hex string',
    });
  }
  if (isCrane && !asset.physicalEmergencyStopIsolated) {
    issues.push({
      code: 'CRANE_ESTOP_NOT_HARDWIRED',
      message: 'STS/RTG crane safety emergency-stop interlock must remain hardwired independent of TOS network',
    });
  }

  return {
    compliant: issues.length === 0,
    issues,
  };
}

function evaluateComplianceAudit(audit) {
  const issues = [];
  if (!audit.cysoDesignated) {
    issues.push({
      code: 'CYSO_NOT_DESIGNATED',
      message: '33 CFR §101.620 requires a designated, named Facility Cybersecurity Officer (CySO)',
    });
  }
  if (!audit.networkDiagramCurrent) {
    issues.push({
      code: 'OT_NETWORK_DIAGRAM_STALE',
      message: '33 CFR §101.650(c) requires an up-to-date IT/OT port & crane network segmentation diagram',
    });
  }
  if (!audit.kevPatchedWithin14Days) {
    issues.push({
      code: 'CISA_KEV_SLA_BREACHED',
      message: '33 CFR §101.650(e) requires CISA KEV vulnerabilities patched or compensated within 14 days',
    });
  }
  if (!audit.offlineImmutableBackupVerified) {
    issues.push({
      code: 'IMMUTABLE_BACKUP_UNVERIFIED',
      message: '33 CFR §101.650(f) requires verified air-gapped/immutable TOS and crane PLC recovery backups',
    });
  }
  const drillDays = Number(audit.daysSinceLastCyberDrill);
  if (!Number.isFinite(drillDays) || drillDays < 0 || drillDays > 180) {
    issues.push({
      code: 'SEMI_ANNUAL_CYBER_DRILL_OVERDUE',
      message: `33 CFR §101.635 requires semi-annual maritime cyber drills (<=180 days; reported ${audit.daysSinceLastCyberDrill}d)`,
    });
  }
  const openFindings = Number(audit.unmitigatedCriticalCotpFindings || 0);
  if (openFindings > 0) {
    issues.push({
      code: 'CRITICAL_COTP_FINDINGS_OPEN',
      message: `${openFindings} unmitigated critical USCG COTP / NIS2 audit finding(s) remain open`,
    });
  }
  if (!isValidSha256(audit.goldenTosRecoverySha256)) {
    issues.push({
      code: 'INVALID_GOLDEN_RECOVERY_DIGEST',
      message: 'Air-gapped golden TOS recovery snapshot SHA-256 digest must be a valid 64-hex string',
    });
  }
  return {
    compliant: issues.length === 0,
    issues,
  };
}

function evaluateChangePatch(item) {
  const issues = [];
  if (!item.cysoAuthorized) {
    issues.push({
      code: 'CYSO_CHANGE_AUTH_MISSING',
      message: 'TOS/Crane firmware change or KEV patch requires CySO authorization',
    });
  }
  if (!item.cotpChangeTicketValid) {
    issues.push({
      code: 'CHANGE_TICKET_MISSING',
      message: 'Auditable change-management / CAB ticket reference is required',
    });
  }
  if (!item.mfaJumpHostRecorded) {
    issues.push({
      code: 'JUMP_HOST_MFA_UNRECORDED',
      message: 'OT maintenance session must run via MFA jump host with session recording',
    });
  }
  if (!item.plcRollbackPlanVerified) {
    issues.push({
      code: 'ROLLBACK_PLAN_UNVERIFIED',
      message: 'Verified crane PLC / TOS rollback image is required prior to maintenance window',
    });
  }
  const patchType = String(item.changeType || 'TOS_FIRMWARE_CHANGE').toUpperCase();
  const ageDays = Number(item.patchAgeDays || 0);
  if (patchType === 'CISA_KEV_PATCH' && ageDays > 14 && !item.compensatingControlDocumented) {
    issues.push({
      code: 'KEV_14D_SLA_BREACHED',
      message: `CISA KEV patch age ${ageDays}d exceeds 14-day MTSA SLA without documented compensating control`,
    });
  }
  if (item.sampleContainerBic) {
    const bic = validateIso6346Container(item.sampleContainerBic);
    if (!bic.valid) {
      issues.push({
        code: 'TOS_CONTAINER_BIC_INVALID',
        message: `TOS gate verification container BIC invalid: ${bic.reason}`,
      });
    }
  }
  return {
    compliant: issues.length === 0,
    issues,
  };
}

function computeIncidentClocks(incident, nowMs = Date.now()) {
  const detectedMs = new Date(incident.detectedAt || incident.createdAt || nowMs).getTime();
  const elapsedHours = Math.max(0, (nowMs - detectedMs) / (3600 * 1000));
  const nrcImmediateDeadlineIso = new Date(detectedMs + 4 * 3600 * 1000).toISOString();
  const cisaNis24hDeadlineIso = new Date(detectedMs + 24 * 3600 * 1000).toISOString();
  const full72hDeadlineIso = new Date(detectedMs + 72 * 3600 * 1000).toISOString();

  const nrcOverdue = !incident.nrcNotifiedAt && elapsedHours > 4;
  const cisaNis24hOverdue = !incident.cisaNis2NotifiedAt && elapsedHours > 24;
  const full72hOverdue = !incident.fullReportSubmittedAt && elapsedHours > 72;

  return {
    elapsedHours: Number(elapsedHours.toFixed(2)),
    nrcImmediateDeadlineIso,
    cisaNis24hDeadlineIso,
    full72hDeadlineIso,
    nrcStatus: incident.nrcNotifiedAt ? 'NOTIFIED' : nrcOverdue ? 'OVERDUE' : 'PENDING',
    cisaNis24hStatus: incident.cisaNis2NotifiedAt ? 'NOTIFIED' : cisaNis24hOverdue ? 'OVERDUE' : 'PENDING',
    full72hStatus: incident.fullReportSubmittedAt ? 'SUBMITTED' : full72hOverdue ? 'OVERDUE' : 'PENDING',
    anyOverdue: nrcOverdue || cisaNis24hOverdue || full72hOverdue,
  };
}

module.exports = {
  PORT_REGIONS,
  MARITIME_COUNTRIES,
  PORT_CONTROLS_TEMPLATE,
  NON_WAIVABLE_CONTROLS,
  isValidSha256,
  validateUnLocode,
  validateMtsaFacilityId,
  validateIso6346Container,
  formatUsdCents,
  classifyPortTerminalScope,
  evaluateOtAsset,
  evaluateComplianceAudit,
  evaluateChangePatch,
  computeIncidentClocks,
};
