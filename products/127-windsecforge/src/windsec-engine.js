'use strict';

const EIC_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-';

const VALID_GRID_ZONES = new Set([
  'NORTH_SEA_OFFSHORE',
  'BALTIC_OFFSHORE',
  'UK_DOGGR_OFFSHORE',
  'US_ATLANTIC_OFFSHORE',
  'US_ERCOT_ONSHORE',
  'US_MISO_ONSHORE',
  'APAC_TAIWAN_OFFSHORE',
  'IBERIA_ONSHORE',
]);

const VALID_FARM_TYPES = new Set([
  'OFFSHORE_FIXED_BOTTOM',
  'OFFSHORE_FLOATING',
  'ONSHORE_UTILITY_SCALE',
  'HYBRID_WIND_HVDC_HUB',
]);

const VALID_NODE_ROLES = new Set([
  'PITCH_SAFETY_PLC',
  'YAW_SAFETY_PLC',
  'ROTOR_CONTROLLER',
  'NACELLE_SCADA_RTU',
  'HVDC_CONVERTER_PLC',
  'OFFSHORE_SUBSTATION_IED',
  'PARK_PILOT_SCADA_GW',
  'MET_MAST_TELEMETRY',
]);

const SAFETY_CRITICAL_NODE_ROLES = new Set([
  'PITCH_SAFETY_PLC',
  'YAW_SAFETY_PLC',
  'ROTOR_CONTROLLER',
  'HVDC_CONVERTER_PLC',
  'OFFSHORE_SUBSTATION_IED',
]);

const VALID_IEC61400_LOGICAL_NODES = new Set([
  'WTUR',
  'WROT',
  'WTRM',
  'WGEN',
  'WCNV',
  'WNAC',
  'WYAW',
  'WTOW',
  'WMET',
  'WAPC',
  'WRPC',
  'WPSL',
  'XCBR',
  'MMXU',
]);

const VALID_PROTOCOLS = new Set([
  'IEC_61400_25_MMS',
  'IEC_61850_GOOSE',
  'IEC_61850_SV',
  'IEC_60870_5_104',
  'DNP3_SA_V5',
  'OPC_UA_SIGN_ENCRYPT',
  'MODBUS_TCP_ISOLATED',
  'HARDWIRED_SIL2_LOOP',
]);

const VALID_SIGNATURE_ALGS = new Set([
  'Ed25519',
  'RSA-PSS-3072',
  'ECDSA-P384',
]);

const VALID_INCIDENT_CATEGORIES = new Set([
  'HVDC_TRIP',
  'PITCH_YAW_SAFETY_TAMPER',
  'SCADA_HIJACK',
  'SUBSTATION_COMMS_LOSS',
  'UNSIGNED_FIRMWARE_ATTEMPT',
  'OEM_VPN_COMPROMISE',
  'RANSOMWARE_PARK_NETWORK',
  'SUBSEA_CABLE_PHYSICAL_CER',
]);

const CRITICAL_1H_INCIDENT_CATEGORIES = new Set([
  'HVDC_TRIP',
  'PITCH_YAW_SAFETY_TAMPER',
  'SCADA_HIJACK',
  'SUBSTATION_COMMS_LOSS',
]);

function makeValidationError(message, code = 'VALIDATION_ERROR', status = 400) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function assertStrictNumber(value, fieldName, { min = -Infinity, max = Infinity, integer = false } = {}) {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw makeValidationError(`Field "${fieldName}" must be a finite number`, 'INVALID_NUMBER');
  }
  if (integer && !Number.isInteger(value)) {
    throw makeValidationError(`Field "${fieldName}" must be an integer`, 'INVALID_INTEGER');
  }
  if (value < min || value > max) {
    throw makeValidationError(`Field "${fieldName}" must be between ${min} and ${max}`, 'OUT_OF_RANGE');
  }
  return value;
}

function assertStrictBoolean(value, fieldName) {
  if (typeof value !== 'boolean') {
    throw makeValidationError(`Field "${fieldName}" must be a strict boolean`, 'INVALID_BOOLEAN');
  }
  return value;
}

function assertNonEmptyString(value, fieldName, maxLen = 256) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw makeValidationError(`Field "${fieldName}" must be a non-empty string`, 'INVALID_STRING');
  }
  const trimmed = value.trim();
  if (trimmed.length > maxLen) {
    throw makeValidationError(`Field "${fieldName}" exceeds max length ${maxLen}`, 'STRING_TOO_LONG');
  }
  return trimmed;
}

function assertSha256Hex(value, fieldName) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/i.test(value.trim())) {
    throw makeValidationError(`Field "${fieldName}" must be a 64-character hex SHA-256 digest`, 'INVALID_SHA256');
  }
  return value.trim().toLowerCase();
}

/**
 * Official ENTSO-E EIC Reference Manual check-character algorithm (ISO 7064 Mod-37-like):
 * Characters: 0-9 -> 0..9, A-Z -> 10..35, '-' -> 36
 * Weights: 16 down to 2 for positions 0..14
 * Check value: 36 - ((sum - 1) % 37). Note: 36 ('-') is forbidden by ENTSO-E EIC spec.
 */
function computeEicCheckChar(prefix15) {
  const s = String(prefix15 || '').trim().toUpperCase();
  if (s.length !== 15) {
    throw makeValidationError('EIC prefix must be exactly 15 characters', 'INVALID_EIC');
  }
  let sum = 0;
  for (let i = 0; i < 15; i += 1) {
    const idx = EIC_ALPHABET.indexOf(s[i]);
    if (idx < 0) {
      throw makeValidationError(`Invalid EIC character "${s[i]}" at position ${i}`, 'INVALID_EIC');
    }
    sum += idx * (16 - i);
  }
  const checkVal = 36 - ((sum - 1) % 37);
  if (checkVal === 36) {
    return null; // Forbidden hyphen check character per ENTSO-E specification
  }
  return EIC_ALPHABET[checkVal];
}

function validateEntsoEic(code) {
  const raw = String(code || '').trim().toUpperCase();
  if (!/^\d{2}[XYZWTVA][0-9A-Z-]{12}[0-9A-Z]$/.test(raw)) {
    return {
      valid: false,
      code: raw,
      reason: 'EIC must match 16-char ENTSO-E format: 2-digit LIO + type [XYZWTVA] + 12 chars + check char',
    };
  }
  const expected = computeEicCheckChar(raw.slice(0, 15));
  if (!expected) {
    return {
      valid: false,
      code: raw,
      reason: 'EIC prefix yields forbidden hyphen check character per ENTSO-E spec',
    };
  }
  if (raw[15] !== expected) {
    return {
      valid: false,
      code: raw,
      expectedCheckChar: expected,
      reason: `EIC check character mismatch (got "${raw[15]}", expected "${expected}")`,
    };
  }
  const typeMap = {
    X: 'PARTY',
    Y: 'AREA',
    Z: 'MEASUREMENT_POINT',
    W: 'RESOURCE_OBJECT_WIND_FARM',
    T: 'TIE_LINE_HVDC',
    V: 'LOCATION',
    A: 'SUBSTATION',
  };
  return {
    valid: true,
    code: raw,
    issuingOffice: raw.slice(0, 2),
    objectType: raw[2],
    objectTypeName: typeMap[raw[2]] || 'UNKNOWN',
  };
}

function validateIec61400Id(id) {
  const raw = String(id || '').trim().toUpperCase();
  const match = raw.match(/^WPP-([A-Z]{2})-([A-Z0-9]{3,10})(?:-(WTG|OSS|HVD|SCADA)-(\d{3}))?$/);
  if (!match) {
    return {
      valid: false,
      id: raw,
      reason: 'Must match IEC 61400-25 format WPP-<ISO2>-<SITE3_10>[-WTG|OSS|HVD|SCADA-<001..999>]',
    };
  }
  return {
    valid: true,
    id: raw,
    countryCode: match[1],
    siteCode: match[2],
    unitType: match[3] || 'PLANT',
    unitNumber: match[4] || null,
  };
}

function validateEiaPlantCode(code) {
  if (code === null || code === undefined || code === '') {
    return { valid: true, optional: true, code: null };
  }
  const raw = String(code).trim();
  if (!/^\d{1,6}$/.test(raw) || Number(raw) <= 0) {
    return {
      valid: false,
      code: raw,
      reason: 'US EIA-860 Plant Code must be a 1-6 digit positive integer',
    };
  }
  return { valid: true, code: raw };
}

function classifyNercCipImpact(installedMw, hasHvdcInterconnect = false, blackStartCapable = false) {
  const mw = Number(installedMw) || 0;
  if (mw >= 1500 || (hasHvdcInterconnect && mw >= 750) || blackStartCapable) {
    return {
      tier: 'HIGH',
      besBrightLineApplicable: true,
      rationale: 'Meets NERC CIP-002-5.1a High/Medium+ aggregate generation or HVDC/Black-Start BES threshold',
    };
  }
  if (mw >= 75) {
    return {
      tier: 'MEDIUM',
      besBrightLineApplicable: true,
      rationale: 'Dispersed generation >= 75 MVA aggregate BES Bright-Line (FERC Order 901 / CIP-002)',
    };
  }
  return {
    tier: 'LOW',
    besBrightLineApplicable: mw >= 20,
    rationale: 'Below 75 MVA Medium threshold; NERC CIP-003 Low-Impact electronic access controls apply',
  };
}

function classifyNis2EntityTier(installedMw, offshore = false) {
  const mw = Number(installedMw) || 0;
  if (offshore || mw >= 50) {
    return {
      tier: 'ESSENTIAL_ENTITY',
      cerCritical: offshore || mw >= 250,
      entsoENccsApplicable: mw >= 50,
      penaltyCapEur: 10000000,
      penaltyTurnoverPct: 2,
    };
  }
  return {
    tier: 'IMPORTANT_ENTITY',
    cerCritical: false,
    entsoENccsApplicable: mw >= 10,
    penaltyCapEur: 7000000,
    penaltyTurnoverPct: 1.4,
  };
}

function evaluateTurbineNodeGate(node) {
  const hardBlocks = [];
  const warnings = [];
  const role = String(node.nodeRole || '').toUpperCase();
  const isPitchYawSafety = role === 'PITCH_SAFETY_PLC' || role === 'YAW_SAFETY_PLC' || role === 'ROTOR_CONTROLLER';
  const isHvdcOrSubstation = role === 'HVDC_CONVERTER_PLC' || role === 'OFFSHORE_SUBSTATION_IED';
  const protocol = String(node.protocol || '').toUpperCase();

  // Hard Block 1: Direct internet/cellular modem or missing air-gap/data diode on pitch/yaw safety PLC
  if (isPitchYawSafety && (node.directInternetOrCellular === true || node.safetyPlcAirGapped !== true)) {
    hardBlocks.push({
      code: 'PITCH_YAW_SAFETY_PLC_DIRECT_INTERNET',
      standard: 'IEC 61400-25-4 / IEC 62443-3-3 SL-3 / EU NIS2 Art. 21',
      message: 'Pitch/Yaw/Rotor Safety-PLC must be air-gapped behind a unidirectional data diode or hardware zone firewall with zero direct cellular/internet exposure.',
    });
  }

  // Hard Block 2: Mechanical/hardware overspeed brake bypassable via SCADA software
  if (isPitchYawSafety && node.hardwareOverspeedInterlockIsolated !== true) {
    hardBlocks.push({
      code: 'HARDWARE_OVERSPEED_INTERLOCK_BYPASSED',
      standard: 'IEC 61400-1 / ISO 13849 PL-d / EU CER Directive',
      message: 'Independent mechanical pitch-feathering overspeed brake interlock must not be bypassable over the SCADA network.',
    });
  }

  // Hard Block 3: Unencrypted/unauthenticated substation or HVDC protocol
  const requiresIec62351 =
    isHvdcOrSubstation ||
    protocol === 'IEC_61850_GOOSE' ||
    protocol === 'IEC_61850_SV' ||
    protocol === 'IEC_60870_5_104' ||
    protocol === 'DNP3_SA_V5';
  if (requiresIec62351 && node.iec62351TlsOrHmacEnabled !== true) {
    hardBlocks.push({
      code: 'HVDC_SUBSTATION_UNENCRYPTED_PROTO',
      standard: 'IEC 62351 / ENTSO-E NCCS (EU 2024/1366) / NERC CIP-005',
      message: `Substation/HVDC protocol "${protocol}" requires IEC 62351 TLS/HMAC authentication or hardware IPsec tunnel.`,
    });
  }

  // Hard Block 4: Shared/default turbine OEM vendor credentials
  if (node.sharedOemCredentialsDisabled !== true) {
    hardBlocks.push({
      code: 'SHARED_OEM_VENDOR_CREDENTIALS',
      standard: 'NERC CIP-007 R5 / IEC 62443-3-3 SR 1.1',
      message: 'Default or fleet-wide shared Turbine OEM maintenance credentials must be disabled in favor of per-engineer MFA credentials.',
    });
  }

  // Hard Block 5: Overdue CISA KEV on OT asset
  const openKevCount = Number(node.openCisaKevCount) || 0;
  const maxKevAgeDays = Number(node.maxKevAgeDays) || 0;
  if (openKevCount > 0 && maxKevAgeDays > 15 && node.safetyPlcAirGapped !== true) {
    hardBlocks.push({
      code: 'UNPATCHED_CISA_KEV_OVERDUE',
      standard: 'EU NIS2 Art. 21(2)(e) / NERC CIP-007 R2 / CISA BOD 22-01',
      message: `${openKevCount} unpatched CISA KEV(s) overdue (${maxKevAgeDays} days > 15-day OT SLA) without physical air-gap containment.`,
    });
  } else if (openKevCount > 0) {
    warnings.push({
      code: 'OPEN_CISA_KEV_TRACKED',
      message: `${openKevCount} CISA KEV(s) present (age ${maxKevAgeDays}d); remediate within 15-day critical OT window.`,
    });
  }

  // Warnings
  const targetSl = SAFETY_CRITICAL_NODE_ROLES.has(role) ? 3 : 2;
  const actualSl = Number(node.iec62443SlAchieved) || 1;
  if (actualSl < targetSl) {
    warnings.push({
      code: 'IEC62443_SL_BELOW_TARGET',
      message: `Achieved IEC 62443-3-3 SL-${actualSl} is below target SL-${targetSl} for ${role}.`,
    });
  }
  if (node.oemRemoteVpnJitOnly !== true) {
    warnings.push({
      code: 'REMOTE_OEM_VPN_ALWAYS_ON',
      message: 'OEM remote maintenance VPN should be time-boxed Just-In-Time (JIT) with operator approval.',
    });
  }
  if (node.mfaEnforced !== true) {
    warnings.push({
      code: 'MFA_MISSING_ON_SCADA_HMI',
      message: 'Phishing-resistant MFA is recommended for all nacelle/substation engineering access.',
    });
  }

  const riskScore = Math.min(100, hardBlocks.length * 28 + warnings.length * 9 + (openKevCount > 0 ? 10 : 0));
  const gateStatus = hardBlocks.length > 0 ? 'BLOCKED' : warnings.length > 0 ? 'PASS_WITH_WARNINGS' : 'PASS';
  return {
    gateStatus,
    riskScore,
    hardBlocks,
    warnings,
    safetyCritical: SAFETY_CRITICAL_NODE_ROLES.has(role),
  };
}

function evaluateFirmwareOtaGate(ota) {
  const hardBlocks = [];
  const warnings = [];
  const targetRole = String(ota.targetNodeRole || '').toUpperCase();
  const safetyCritical = SAFETY_CRITICAL_NODE_ROLES.has(targetRole);

  if (ota.signatureVerified !== true || !VALID_SIGNATURE_ALGS.has(ota.signatureAlg)) {
    hardBlocks.push({
      code: 'UNSIGNED_OR_WEAK_FIRMWARE',
      standard: 'IEC 62443-4-2 CR 3.4 / EU CRA / ENTSO-E NCCS',
      message: 'Firmware OTA package must carry a verified Ed25519, RSA-PSS-3072, or ECDSA-P384 cryptographic signature.',
    });
  }

  if (!ota.firmwareSha256 || !/^[0-9a-f]{64}$/i.test(ota.firmwareSha256)) {
    hardBlocks.push({
      code: 'MISSING_FIRMWARE_DIGEST',
      standard: 'IEC 62443-4-2 CR 3.4',
      message: '64-hex SHA-256 firmware binary digest is mandatory.',
    });
  }

  if (!ota.sbomSha256 || !/^[0-9a-f]{64}$/i.test(ota.sbomSha256)) {
    hardBlocks.push({
      code: 'MISSING_CYCLONEDX_SBOM',
      standard: 'EU NIS2 Supply Chain / EU CRA Annex I',
      message: 'Verified CycloneDX/SPDX SBOM SHA-256 digest is mandatory before turbine OTA staging.',
    });
  }

  if (ota.hilBenchPassed !== true) {
    hardBlocks.push({
      code: 'HIL_BENCH_NOT_PASSED',
      standard: 'IEC 61400-25 / Turbine OEM Safety Lifecycle',
      message: 'Hardware-in-the-Loop (HIL) pitch/yaw/converter bench verification must pass before fleet rollout.',
    });
  }

  if (!ota.rollbackSha256 || !/^[0-9a-f]{64}$/i.test(ota.rollbackSha256)) {
    hardBlocks.push({
      code: 'MISSING_ROLLBACK_IMAGE',
      standard: 'NERC CIP-010 R1 / ENTSO-E NCCS',
      message: 'Verified known-good rollback firmware SHA-256 image must be staged prior to deployment.',
    });
  }

  const canaryPct = Number(ota.canaryTurbinePercent);
  if (safetyCritical && (!Number.isFinite(canaryPct) || canaryPct <= 0 || canaryPct > 10)) {
    hardBlocks.push({
      code: 'CANARY_BLAST_RADIUS_EXCEEDED',
      standard: 'ENTSO-E NCCS / Wind Fleet Change Control',
      message: `Safety-critical ${targetRole} OTA must stage on 1%-10% canary turbines first (got ${canaryPct}%).`,
    });
  } else if (canaryPct > 5) {
    warnings.push({
      code: 'CANARY_ABOVE_RECOMMENDED_5PCT',
      message: `Canary cohort ${canaryPct}% exceeds recommended <=5% first wave.`,
    });
  }

  const windSpeedMs = Number(ota.windSpeedMs);
  if (safetyCritical && (!Number.isFinite(windSpeedMs) || windSpeedMs > 12 || ota.turbinesFeathered !== true)) {
    hardBlocks.push({
      code: 'UNSAFE_WIND_ENVELOPE_FOR_FLASH',
      standard: 'IEC 61400-1 / Turbine Maintenance Safety Interlock',
      message: `Cannot flash ${targetRole} unless blades are feathered and wind speed <= 12 m/s (got ${windSpeedMs} m/s, feathered=${ota.turbinesFeathered}).`,
    });
  }

  const gateStatus = hardBlocks.length > 0 ? 'BLOCKED' : warnings.length > 0 ? 'PASS_WITH_WARNINGS' : 'PASS';
  return { gateStatus, hardBlocks, warnings, safetyCritical };
}

function evaluateWindIncidentClock(incident, nowMs = Date.now()) {
  const detectedMs = new Date(incident.detectedAt || incident.createdAt).getTime();
  const baseMs = Number.isFinite(detectedMs) ? detectedMs : nowMs;
  const category = String(incident.category || '').toUpperCase();
  const isCritical1h = CRITICAL_1H_INCIDENT_CATEGORIES.has(category) || incident.severity === 'CRITICAL';

  const tso1hDueAt = new Date(baseMs + 1 * 3600 * 1000).toISOString();
  const nis2Early24hDueAt = new Date(baseMs + 24 * 3600 * 1000).toISOString();
  const nis2Notify72hDueAt = new Date(baseMs + 72 * 3600 * 1000).toISOString();
  const nis2Final30dDueAt = new Date(baseMs + 30 * 24 * 3600 * 1000).toISOString();

  const isClosed = incident.status === 'CLOSED';
  const tsoOverdue = !isClosed && isCritical1h && !incident.tsoNotifiedAt && nowMs > baseMs + 1 * 3600 * 1000;
  const early24hOverdue = !isClosed && !incident.nis2EarlyWarningAt && nowMs > baseMs + 24 * 3600 * 1000;
  const notify72hOverdue = !isClosed && !incident.nis2NotificationAt && nowMs > baseMs + 72 * 3600 * 1000;

  return {
    isCritical1h,
    tso1hDueAt,
    nis2Early24hDueAt,
    nis2Notify72hDueAt,
    nis2Final30dDueAt,
    tsoOverdue,
    early24hOverdue,
    notify72hOverdue,
    anyOverdue: tsoOverdue || early24hOverdue || notify72hOverdue,
  };
}

function formatCents(centsBigInt, symbol = '€') {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const whole = abs / 100n;
  const frac = (abs % 100n).toString().padStart(2, '0');
  const withCommas = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}${symbol}${withCommas}.${frac}`;
}

/**
 * Exact BigInt integer-cent financial & statutory exposure math.
 * - EU NIS2 Art. 34 Essential Entity: max(€10,000,000, 2% annual turnover)
 * - US FERC / NERC CIP 16 U.S.C. § 825o-1: $1,544,521/day (154,452,100 cents/day)
 * - Wind Farm Curtailment Loss: installedMw * capacityFactorBps * wholesalePriceCentsPerMwh * outageHours / 10,000
 * - Offshore Jack-Up/SOV & Overspeed Blade Reserve: €1,850,000 per unisolated pitch/yaw safety PLC
 */
function calculateWindExposure({
  installedMw = 0,
  annualTurnoverCents = 0n,
  capacityFactorBps = 4500,
  wholesalePriceCentsPerMwh = 8500,
  outageHours = 24,
  nercViolationDays = 0,
  unisolatedSafetyPlcCount = 0,
  nis2Tier = 'ESSENTIAL_ENTITY',
  usNercApplicable = false,
}) {
  const mw = BigInt(Math.max(0, Math.round(Number(installedMw) || 0)));
  const turnover = BigInt(annualTurnoverCents || 0);
  const cfBps = BigInt(Math.max(0, Math.min(10000, Math.round(Number(capacityFactorBps) || 4500))));
  const priceCents = BigInt(Math.max(0, Math.round(Number(wholesalePriceCentsPerMwh) || 8500)));
  const hours = BigInt(Math.max(0, Math.round(Number(outageHours) || 0)));
  const nercDays = BigInt(Math.max(0, Math.round(Number(nercViolationDays) || 0)));
  const badPlcs = BigInt(Math.max(0, Math.round(Number(unisolatedSafetyPlcCount) || 0)));

  const nis2Floor = nis2Tier === 'ESSENTIAL_ENTITY' ? 1000000000n : 700000000n; // €10M or €7M in cents
  const nis2PctBps = nis2Tier === 'ESSENTIAL_ENTITY' ? 200n : 140n; // 2.0% or 1.4%
  const nis2TurnoverCalc = (turnover * nis2PctBps) / 10000n;
  const nis2PenaltyCapCents = nis2TurnoverCalc > nis2Floor ? nis2TurnoverCalc : nis2Floor;

  const FERC_DAILY_MAX_CENTS = 154452100n; // $1,544,521.00/day statutory FERC NERC CIP ceiling
  const nercPenaltyCents = usNercApplicable ? FERC_DAILY_MAX_CENTS * nercDays : 0n;

  const curtailmentLossCents = (mw * cfBps * priceCents * hours) / 10000n;

  const SOV_OVERSPEED_RESERVE_PER_PLC_CENTS = 185000000n; // €1,850,000 per unisolated pitch/yaw safety PLC
  const safetyPlcOverspeedReserveCents = badPlcs * SOV_OVERSPEED_RESERVE_PER_PLC_CENTS;

  const totalExposureCents =
    nis2PenaltyCapCents + nercPenaltyCents + curtailmentLossCents + safetyPlcOverspeedReserveCents;

  return {
    nis2PenaltyCapCents: nis2PenaltyCapCents.toString(),
    nis2PenaltyCapFormatted: formatCents(nis2PenaltyCapCents, '€'),
    nercPenaltyCents: nercPenaltyCents.toString(),
    nercPenaltyFormatted: formatCents(nercPenaltyCents, '$'),
    curtailmentLossCents: curtailmentLossCents.toString(),
    curtailmentLossFormatted: formatCents(curtailmentLossCents, '€'),
    safetyPlcOverspeedReserveCents: safetyPlcOverspeedReserveCents.toString(),
    safetyPlcOverspeedReserveFormatted: formatCents(safetyPlcOverspeedReserveCents, '€'),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureFormatted: formatCents(totalExposureCents, '€'),
  };
}

const WIND_CONTROL_CATALOG = [
  { code: 'IEC61400-25-01', framework: 'IEC 61400-25', domain: 'SCADA_MODEL', title: 'WPP/WTG Logical Node Data Model & Access Control (WTUR/WROT/WYAW)', critical: true },
  { code: 'IEC61400-25-02', framework: 'IEC 61400-25', domain: 'SAFETY_PLC', title: 'Pitch & Yaw Safety-PLC Hardware Air-Gap & Unidirectional Data Diode', critical: true },
  { code: 'IEC61400-25-03', framework: 'IEC 61400-25', domain: 'OVERSPEED', title: 'Independent Mechanical Overspeed Feathering Brake Non-Bypassability', critical: true },
  { code: 'IEC62351-01', framework: 'IEC 62351', domain: 'SUBSTATION', title: 'IEC 61850 GOOSE/SV & IEC 60870-5-104 TLS 1.3 / HMAC Message Auth', critical: true },
  { code: 'IEC62351-02', framework: 'IEC 62351', domain: 'PKI', title: 'Automated X.509 / Ed25519 Certificate Lifecycle for Nacelle & OSS IEDs', critical: false },
  { code: 'IEC62443-3-3-01', framework: 'IEC 62443-3-3', domain: 'ZONES', title: 'Purdue Level 0-3 Turbine Array, OSS & Control-Center Conduit Segmentation', critical: true },
  { code: 'IEC62443-3-3-02', framework: 'IEC 62443-3-3', domain: 'IAM', title: 'Elimination of Shared OEM Maintenance Accounts & Hardware MFA Enforcement', critical: true },
  { code: 'NIS2-ART21-01', framework: 'EU NIS2', domain: 'RISK_MGMT', title: 'Art. 21(2)(a) All-Hazards Wind Farm OT Cybersecurity Risk Assessment', critical: true },
  { code: 'NIS2-ART21-02', framework: 'EU NIS2', domain: 'SUPPLY_CHAIN', title: 'Art. 21(2)(d) Turbine OEM & HVDC Converter Vendor Supply-Chain Vetting', critical: true },
  { code: 'NIS2-ART21-03', framework: 'EU NIS2', domain: 'VULN_MGMT', title: 'Art. 21(2)(e) 15-Day CISA KEV / CVE Triage & Compensating Containment', critical: true },
  { code: 'NIS2-ART23-01', framework: 'EU NIS2', domain: 'INCIDENT', title: 'Art. 23 24h Early Warning & 72h CSIRT Grid Cyber-Incident Readiness', critical: true },
  { code: 'NCCS-2024-01', framework: 'ENTSO-E NCCS', domain: 'GRID_CODE', title: 'EU 2024/1366 Cross-Border Electricity Flow Cyber Risk & EIC Registration', critical: true },
  { code: 'NCCS-2024-02', framework: 'ENTSO-E NCCS', domain: 'TSO_LINK', title: '1-Hour TSO Dispatch Interconnect Alerting & Telemetry Integrity Verification', critical: true },
  { code: 'CER-2022-01', framework: 'EU CER', domain: 'PHYSICAL', title: 'Subsea Export Cable, Offshore Substation & Heli-Deck Physical-Cyber Correlation', critical: false },
  { code: 'NERC-CIP002-01', framework: 'NERC CIP', domain: 'BES_CLASS', title: 'CIP-002-5.1a BES Cyber System & 75 MVA Dispersed Generation Classification', critical: true },
  { code: 'NERC-CIP005-01', framework: 'NERC CIP', domain: 'ESP', title: 'CIP-005 Electronic Security Perimeter (ESP) & Interactive Remote Access Jump Host', critical: true },
  { code: 'NERC-CIP010-01', framework: 'NERC CIP', domain: 'OTA_CONFIG', title: 'CIP-010 Signed Rotor-Controller Firmware Baseline, SBOM & Canary Rollback Gate', critical: true },
  { code: 'NERC-CIP013-01', framework: 'NERC CIP', domain: 'VENDOR_SCRM', title: 'CIP-013 Bulk Electric System Supply-Chain Risk Management & Remote VPN Kill-Switch', critical: false },
];

module.exports = {
  VALID_GRID_ZONES,
  VALID_FARM_TYPES,
  VALID_NODE_ROLES,
  SAFETY_CRITICAL_NODE_ROLES,
  VALID_IEC61400_LOGICAL_NODES,
  VALID_PROTOCOLS,
  VALID_SIGNATURE_ALGS,
  VALID_INCIDENT_CATEGORIES,
  CRITICAL_1H_INCIDENT_CATEGORIES,
  WIND_CONTROL_CATALOG,
  makeValidationError,
  assertStrictNumber,
  assertStrictBoolean,
  assertNonEmptyString,
  assertSha256Hex,
  computeEicCheckChar,
  validateEntsoEic,
  validateIec61400Id,
  validateEiaPlantCode,
  classifyNercCipImpact,
  classifyNis2EntityTier,
  evaluateTurbineNodeGate,
  evaluateFirmwareOtaGate,
  evaluateWindIncidentClock,
  formatCents,
  calculateWindExposure,
};
