'use strict';

/**
 * SolarSecForge Domain Engine
 * Authentic Solar PV / IBR / DER Aggregator Validators, Regulatory Classifiers,
 * IEEE 2030.5 LFDI->SFDI Crypto Checksum, SunSpec Model Inspection,
 * Inverter/PPC Isolation & Rogue-Comms Gate (HB-PV-01..HB-PV-05),
 * Signed Inverter Firmware OTA Gate, and Grid-Impact Incident BigInt Exposure Engine.
 */

const EIC_CHARSET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-';
const EIC_VALID_TYPES = new Set(['W', 'Y', 'Z', 'V', 'X', 'T', 'A']);

const SUNSPEC_KNOWN_MODELS = {
  1: { name: 'Common', risk: 'INFO', writableControl: false },
  101: { name: 'Single Phase Inverter', risk: 'LOW', writableControl: false },
  102: { name: 'Split Phase Inverter', risk: 'LOW', writableControl: false },
  103: { name: 'Three Phase Inverter', risk: 'LOW', writableControl: false },
  120: { name: 'Nameplate Ratings', risk: 'LOW', writableControl: false },
  121: { name: 'Basic Settings', risk: 'MEDIUM', writableControl: true },
  122: { name: 'Measurements Status', risk: 'LOW', writableControl: false },
  123: { name: 'Immediate Controls (Disconnect / Curtailment)', risk: 'CRITICAL', writableControl: true },
  124: { name: 'Basic Storage Control', risk: 'HIGH', writableControl: true },
  126: { name: 'Static Volt-VAR Curve', risk: 'HIGH', writableControl: true },
  132: { name: 'Volt-Watt Curve', risk: 'HIGH', writableControl: true },
  701: { name: 'DER AC Measurement (IEEE 1547)', risk: 'LOW', writableControl: false },
  702: { name: 'DER Capacity', risk: 'LOW', writableControl: false },
  703: { name: 'DER Enter Service', risk: 'HIGH', writableControl: true },
  704: { name: 'DER AC Controls (Trip / Active Power Limit)', risk: 'CRITICAL', writableControl: true },
  705: { name: 'DER Volt-VAR (IEEE 1547)', risk: 'HIGH', writableControl: true },
  706: { name: 'DER Volt-Watt (IEEE 1547)', risk: 'HIGH', writableControl: true },
  707: { name: 'DER Trip/Ride-Through LV Curves', risk: 'CRITICAL', writableControl: true },
  708: { name: 'DER Trip/Ride-Through HV Curves', risk: 'CRITICAL', writableControl: true },
  709: { name: 'DER Trip/Ride-Through LF Curves', risk: 'CRITICAL', writableControl: true },
  710: { name: 'DER Trip/Ride-Through HF Curves', risk: 'CRITICAL', writableControl: true },
  711: { name: 'DER Frequency-Droop', risk: 'HIGH', writableControl: true },
  712: { name: 'DER Watt-VAR', risk: 'MEDIUM', writableControl: true },
  713: { name: 'DER Storage Capacity', risk: 'LOW', writableControl: false },
  714: { name: 'DER DC Measurement', risk: 'LOW', writableControl: false },
  715: { name: 'DER Control Dispatch', risk: 'CRITICAL', writableControl: true },
  802: { name: 'Battery Base Model', risk: 'MEDIUM', writableControl: false },
};

const APPROVED_OTA_SIG_ALGS = new Set([
  'Ed25519',
  'ECDSA-P256',
  'ECDSA-P384',
  'RSA-PSS-2048',
  'RSA-PSS-4096',
]);

const APPROVED_2030_5_CIPHERS = new Set([
  'TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8',
  'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  'TLS_AES_128_GCM_SHA256',
  'TLS_AES_256_GCM_SHA384',
]);

function validateEiaPlantCode(code) {
  const s = String(code || '').trim().toUpperCase();
  const match = /^(?:EIA-)?(\d{4,6})$/.exec(s);
  if (!match) {
    return { valid: false, normalized: null, error: 'EIA-860 Plant Code must be 4-6 digits (e.g., EIA-64821)' };
  }
  const num = Number(match[1]);
  if (num < 1000 || num > 999999) {
    return { valid: false, normalized: null, error: 'EIA-860 Plant Code out of valid range' };
  }
  return { valid: true, normalized: `EIA-${match[1]}`, numericId: num };
}

function validateNercNcrId(ncrId) {
  const s = String(ncrId || '').trim().toUpperCase();
  const match = /^NCR-?(\d{5})$/.exec(s);
  if (!match) {
    return { valid: false, normalized: null, error: 'NERC Compliance Registry ID must match NCR-NNNNN (5 digits)' };
  }
  return { valid: true, normalized: `NCR-${match[1]}` };
}

function computeEntsoeEicCheckChar(base15) {
  const s = String(base15 || '').trim().toUpperCase();
  if (s.length !== 15) {
    throw new Error('EIC base must be exactly 15 characters');
  }
  let sum = 0;
  for (let i = 0; i < 15; i += 1) {
    const val = EIC_CHARSET.indexOf(s[i]);
    if (val < 0) throw new Error(`Invalid EIC character '${s[i]}' at position ${i + 1}`);
    const weight = 16 - i;
    sum += val * weight;
  }
  const rem = sum % 37;
  if (rem === 0) return '0';
  const checkVal = 37 - rem;
  if (checkVal === 36) {
    // '-' is never a valid EIC check character per ENTSO-E EIC Reference Manual
    return null;
  }
  return EIC_CHARSET[checkVal];
}

function validateEntsoeEicCode(code) {
  const s = String(code || '').trim().toUpperCase();
  if (!/^\d{2}[A-Z][0-9A-Z-]{12}[0-9A-Z]$/.test(s)) {
    return { valid: false, normalized: null, error: 'ENTSO-E EIC must be 16 chars: 2 digits LIO + Type + 12 body + 1 check char' };
  }
  const objectType = s[2];
  if (!EIC_VALID_TYPES.has(objectType)) {
    return { valid: false, normalized: null, error: `Unsupported EIC object type '${objectType}'` };
  }
  const expected = computeEntsoeEicCheckChar(s.slice(0, 15));
  if (!expected || expected !== s[15]) {
    return {
      valid: false,
      normalized: null,
      expectedCheckChar: expected,
      error: `ENTSO-E EIC Mod-37 check character mismatch (expected '${expected || 'NONE'}', got '${s[15]}')`,
    };
  }
  return {
    valid: true,
    normalized: s,
    lio: s.slice(0, 2),
    objectType,
    checkChar: s[15],
  };
}

/**
 * IEEE 2030.5-2018 Section 6.3.3 LFDI & SFDI Validation and Exact Derivation:
 * - LFDI: 40 hex chars (160-bit leftmost SHA-256 of X.509 device cert)
 * - SFDI: Leftmost 36 bits (9 hex chars) of LFDI -> decimal integer (11 digits) + sum-of-digits Mod-10 check digit = 12 digits
 */
function validateLfdi(lfdi) {
  const cleaned = String(lfdi || '').replace(/[\s:-]/g, '').toUpperCase();
  if (!/^[0-9A-F]{40}$/.test(cleaned)) {
    return {
      valid: false,
      normalized: null,
      error: 'IEEE 2030.5 LFDI must be 40 hexadecimal characters (160-bit device cert fingerprint)',
    };
  }
  const formatted = cleaned.match(/.{1,4}/g).join('-');
  return { valid: true, hex: cleaned, normalized: formatted };
}

function deriveSfdiFromLfdi(lfdi) {
  const parsed = validateLfdi(lfdi);
  if (!parsed.valid) {
    throw new Error(parsed.error);
  }
  const top36Bits = BigInt(`0x${parsed.hex.slice(0, 9)}`);
  const base11 = top36Bits.toString(10).padStart(11, '0');
  let digitSum = 0;
  for (const ch of base11) {
    digitSum += Number(ch);
  }
  const checkDigit = (10 - (digitSum % 10)) % 10;
  const digits12 = `${base11}${checkDigit}`;
  return {
    digits: digits12,
    formatted: `${digits12.slice(0, 4)}-${digits12.slice(4, 8)}-${digits12.slice(8, 12)}`,
    checkDigit,
    top36Hex: parsed.hex.slice(0, 9),
  };
}

function validateSfdi(sfdi, expectedLfdi = null) {
  const digits = String(sfdi || '').replace(/[\s-]/g, '');
  if (!/^\d{12}$/.test(digits)) {
    return { valid: false, normalized: null, error: 'IEEE 2030.5 SFDI must be 12 decimal digits' };
  }
  let sum = 0;
  for (const ch of digits) sum += Number(ch);
  if (sum % 10 !== 0) {
    return {
      valid: false,
      normalized: null,
      error: `IEEE 2030.5 SFDI Mod-10 sum-of-digits check failed (digit sum=${sum}, remainder=${sum % 10})`,
    };
  }
  const formatted = `${digits.slice(0, 4)}-${digits.slice(4, 8)}-${digits.slice(8, 12)}`;
  if (expectedLfdi) {
    const lfdiCheck = validateLfdi(expectedLfdi);
    if (!lfdiCheck.valid) {
      return { valid: false, normalized: null, error: lfdiCheck.error };
    }
    const derived = deriveSfdiFromLfdi(lfdiCheck.hex);
    if (derived.digits !== digits) {
      return {
        valid: false,
        normalized: null,
        expectedSfdi: derived.formatted,
        error: `SFDI ${formatted} does not match derived SFDI ${derived.formatted} for provided LFDI`,
      };
    }
  }
  return { valid: true, digits, normalized: formatted, lfdiBound: Boolean(expectedLfdi) };
}

function validateSunSpecModels(modelIds) {
  if (!Array.isArray(modelIds) || modelIds.length === 0) {
    return { valid: false, models: [], criticalControlModels: [], error: 'At least one SunSpec Modbus model ID is required' };
  }
  const models = [];
  const criticalControlModels = [];
  const unknownModels = [];
  for (const raw of modelIds) {
    const id = Number(raw);
    if (!Number.isInteger(id) || id < 1 || id > 65535) {
      return { valid: false, models: [], criticalControlModels: [], error: `Invalid SunSpec model ID: ${raw}` };
    }
    const meta = SUNSPEC_KNOWN_MODELS[id];
    if (meta) {
      models.push({ id, ...meta });
      if (meta.risk === 'CRITICAL') criticalControlModels.push(id);
    } else {
      unknownModels.push(id);
      models.push({ id, name: `Custom/Extended Model ${id}`, risk: 'MEDIUM', writableControl: false });
    }
  }
  return {
    valid: true,
    models,
    criticalControlModels,
    unknownModels,
    hasImmediateControls: criticalControlModels.includes(123) || criticalControlModels.includes(704) || criticalControlModels.includes(715),
    hasRideThroughCurves: [707, 708, 709, 710].some((m) => criticalControlModels.includes(m)),
  };
}

/**
 * Regulatory Scope Classifier:
 * - NERC Category 2 IBR GO/GOP (>= 20 MVA aggregate at >= 60 kV interconnection)
 * - NERC BES Medium Impact (>= 1,500 MW aggregate control center or >= 75 MVA BES criteria)
 * - EU NCCS (Commission Delegated Regulation (EU) 2024/1366) & EU NIS2 Essential Energy Entity (>= 50 MW single or >= 100 MW VPP)
 * - IEEE 1547-2018 / IEEE 1547.3-2023 / UL 2941 / FERC Order 2222 / CA Rule 21 CSIP
 */
function classifySolarRegulatoryScope(plant) {
  const acMw = Number(plant.acCapacityMw || 0);
  const aggregateFleetMw = Number(plant.aggregateVppMw || acMw);
  const interconnKv = Number(plant.interconnectionKv || 0);
  const jurisdiction = String(plant.jurisdiction || 'US_NERC').toUpperCase();
  const isDerAggregator = Boolean(plant.isDerAggregator || plant.architectureType === 'VPP_DER_AGGREGATOR');

  const nercCat2Ibr = (jurisdiction.includes('US') || jurisdiction.includes('NERC')) && acMw >= 20 && interconnKv >= 60;
  const nercBesHighThreshold = (jurisdiction.includes('US') || jurisdiction.includes('NERC')) && (acMw >= 75 || aggregateFleetMw >= 1500);
  const euNccsHighImpact = (jurisdiction.includes('EU') || jurisdiction.includes('ENTSOE')) && (acMw >= 50 || aggregateFleetMw >= 100);
  const euNis2Essential = jurisdiction.includes('EU') && (acMw >= 20 || aggregateFleetMw >= 50);
  const csip2030Required = isDerAggregator || jurisdiction.includes('CA_RULE21') || Boolean(plant.ieee2030_5Enabled);

  const applicableFrameworks = ['IEEE 1547-2018 (Cat III)', 'IEEE 1547.3-2023', 'UL 2941', 'IEC 62443-3-3'];
  if (nercCat2Ibr) applicableFrameworks.push('NERC Category 2 IBR GO/GOP (CIP-003-9 / CIP-015)');
  if (nercBesHighThreshold) applicableFrameworks.push('NERC BES Medium/Low Impact CIP');
  if (euNccsHighImpact) applicableFrameworks.push('EU NCCS (Reg. EU 2024/1366) High-Impact Grid Entity');
  if (euNis2Essential) applicableFrameworks.push('EU NIS2 Directive (Annex I Energy — Essential)');
  if (csip2030Required) applicableFrameworks.push('IEEE 2030.5 / SunSpec CSIP PKI (FERC 2222 / Rule 21)');

  let criticalityTier = 'STANDARD_COMMERCIAL_DER';
  if (nercBesHighThreshold || euNccsHighImpact) {
    criticalityTier = 'CRITICAL_BULK_IBR_HIGH_IMPACT';
  } else if (nercCat2Ibr || euNis2Essential || aggregateFleetMw >= 50) {
    criticalityTier = 'NERC_CAT2_IBR_OR_NIS2_ESSENTIAL';
  }

  return {
    criticalityTier,
    nercCat2Ibr,
    nercBesHighThreshold,
    euNccsHighImpact,
    euNis2Essential,
    csip2030Required,
    applicableFrameworks,
    mandatoryIncidentClocks: {
      tsoControlRoomHours: 1,
      doeOe417OrEisacHours: nercCat2Ibr || nercBesHighThreshold ? 4 : 24,
      euNccsEarlyWarningHours: euNis2Essential || euNccsHighImpact ? 24 : 24,
      csirtFullNotificationHours: 72,
    },
  };
}

/**
 * Exact integer/BigInt IEEE 2030.5 PKI & Fleet Blast-Radius Evaluator
 */
function evaluatePkiAndFleetMetrics(plant, pkiEndpoints = []) {
  const dcKw = Math.round(Number(plant.dcCapacityMw || 0) * 1000);
  const acKw = Math.round(Number(plant.acCapacityMw || 0) * 1000);
  const dcAcRatioBps = acKw > 0 ? Math.round((dcKw * 10000) / acKw) : 0; // e.g. 12500 = 1.2500

  const nowMs = Date.now();
  let validEndpoints = 0;
  let expiredCerts = 0;
  let expiringSoon30d = 0;
  let sfdiMismatches = 0;
  let weakCiphers = 0;
  let maxSingleCredentialMw = 0;

  const endpointFindings = pkiEndpoints.map((ep) => {
    const issues = [];
    const lfdiCheck = validateLfdi(ep.lfdi);
    if (!lfdiCheck.valid) issues.push(`Invalid LFDI: ${lfdiCheck.error}`);
    const sfdiCheck = lfdiCheck.valid
      ? validateSfdi(ep.sfdi, lfdiCheck.hex)
      : validateSfdi(ep.sfdi);
    if (!sfdiCheck.valid) {
      sfdiMismatches += 1;
      issues.push(sfdiCheck.error);
    }
    const expMs = Date.parse(ep.certExpiresAt || '');
    const daysRemaining = Number.isFinite(expMs) ? Math.floor((expMs - nowMs) / 86400000) : -1;
    if (ep.revoked || daysRemaining < 0) {
      expiredCerts += 1;
      issues.push(ep.revoked ? 'Certificate REVOKED' : `Certificate EXPIRED (${daysRemaining}d)`);
    } else if (daysRemaining <= 30) {
      expiringSoon30d += 1;
      issues.push(`Certificate expiring within 30 days (${daysRemaining}d)`);
    }
    if (!APPROVED_2030_5_CIPHERS.has(ep.tlsCipherSuite)) {
      weakCiphers += 1;
      issues.push(`Unapproved IEEE 2030.5 TLS cipher: ${ep.tlsCipherSuite || 'NONE'}`);
    }
    const credMw = Number(ep.controlledCapacityMw || 0);
    if (credMw > maxSingleCredentialMw) maxSingleCredentialMw = credMw;
    if (issues.length === 0) validEndpoints += 1;
    return {
      endpointId: ep.id,
      deviceName: ep.deviceName,
      lfdi: lfdiCheck.valid ? lfdiCheck.normalized : ep.lfdi,
      sfdi: sfdiCheck.valid ? sfdiCheck.normalized : ep.sfdi,
      daysRemaining,
      controlledCapacityMw: credMw,
      compliant: issues.length === 0,
      issues,
    };
  });

  const compliancePctBps = pkiEndpoints.length > 0
    ? Math.round((validEndpoints * 10000) / pkiEndpoints.length)
    : 10000;

  return {
    dcCapacityKw: dcKw,
    acCapacityKw: acKw,
    dcAcRatio: (dcAcRatioBps / 10000).toFixed(2),
    dcAcRatioBps,
    totalEndpoints: pkiEndpoints.length,
    validEndpoints,
    expiredCerts,
    expiringSoon30d,
    sfdiMismatches,
    weakCiphers,
    compliancePct: (compliancePctBps / 100).toFixed(2),
    maxSingleCredentialMw,
    blastRadiusExceeds50Mw: maxSingleCredentialMw >= 50,
    endpointFindings,
  };
}

/**
 * Inverter / PPC / Fleet Gateway OT Isolation & Rogue-Comms Gate
 * 5 Hard Blocks:
 *   HB-PV-01: Undocumented or active direct-to-vendor cellular/RF modem bypassing plant DMZ
 *   HB-PV-02: Unauthenticated SunSpec Modbus/TCP (502), DNP3, or IEC-104 control writes (or public exposure)
 *   HB-PV-03: IEEE 2030.5 / SunSpec CSIP PKI non-compliance (expired/revoked cert, weak cipher, LFDI/SFDI mismatch)
 *   HB-PV-04: Single-credential/gateway mass-trip blast radius >= 50 MW without dual-control ramp-rate/breaker interlock
 *   HB-PV-05: IEEE 1547-2018 Cat III ride-through or anti-islanding relay writable from corporate VLAN without physical local lockout
 */
function evaluateInverterOtGate(asset) {
  const hardBlocks = [];
  const warnings = [];

  // HB-PV-01: Rogue / undocumented cellular or RF modem
  if (asset.hasUndocumentedCellularModem || asset.directVendorCloudCellularEnabled) {
    hardBlocks.push({
      code: 'HB-PV-01',
      severity: 'CRITICAL',
      title: 'Undocumented / Direct-to-Vendor Cellular or RF Backdoor Detected',
      remediation: 'Physically disconnect or hardware-disable unauthorized cellular/4G/5G/RF telemetry modems; route all vendor diagnostics strictly through DMZ jump host with unidirectional telemetry diode.',
    });
  }

  // HB-PV-02: Unauthenticated SunSpec Modbus / DNP3 / IEC-104 control plane
  const sunspecCheck = Array.isArray(asset.sunspecModels) && asset.sunspecModels.length > 0
    ? validateSunSpecModels(asset.sunspecModels)
    : { valid: true, hasImmediateControls: false, hasRideThroughCurves: false, criticalControlModels: [] };

  const exposesCriticalControls = sunspecCheck.hasImmediateControls || Boolean(asset.dnp3OrIec104TripEnabled);
  const authenticatedControlPlane = Boolean(asset.dnp3SaV5OrIec62351Enabled || asset.tls13MtlsEnforced);
  if (asset.publicInternetExposed || (exposesCriticalControls && !authenticatedControlPlane)) {
    hardBlocks.push({
      code: 'HB-PV-02',
      severity: 'CRITICAL',
      title: 'Unauthenticated SunSpec/DNP3/IEC-104 Control Plane or Public Exposure',
      remediation: 'Block public internet access to Modbus/TCP 502, DNP3 20000, and IEC-104 2404; enforce DNP3-SAv5, IEC 62351, or TLS 1.3 mTLS for all Model 123/704 curtailment and trip commands.',
    });
  }

  // HB-PV-03: IEEE 2030.5 / SunSpec CSIP PKI
  if (asset.ieee2030_5Enabled) {
    const lfdiRes = validateLfdi(asset.lfdi);
    const sfdiRes = lfdiRes.valid ? validateSfdi(asset.sfdi, lfdiRes.hex) : validateSfdi(asset.sfdi);
    const certExpMs = Date.parse(asset.certExpiresAt || '');
    const certExpired = !Number.isFinite(certExpMs) || certExpMs <= Date.now() || Boolean(asset.certRevoked);
    const cipherOk = APPROVED_2030_5_CIPHERS.has(asset.tlsCipherSuite);
    if (!lfdiRes.valid || !sfdiRes.valid || certExpired || !cipherOk) {
      hardBlocks.push({
        code: 'HB-PV-03',
        severity: 'CRITICAL',
        title: 'IEEE 2030.5 / SunSpec CSIP PKI Attestation Failure',
        remediation: 'Provision a valid SunSpec/CSIP ECDSA device certificate with matching LFDI->SFDI (IEEE 2030.5 §6.3.3) and approved TLS ECDHE-ECDSA cipher suite.',
      });
    }
  }

  // HB-PV-04: Mass-Trip Fleet Blast-Radius Interlock (>= 50 MW)
  const blastMw = Number(asset.singleCredentialBlastRadiusMw || 0);
  if (blastMw >= 50 && !asset.dualControlRampRateInterlock) {
    hardBlocks.push({
      code: 'HB-PV-04',
      severity: 'CRITICAL',
      title: `Mass-Trip Blast Radius (${blastMw} MW >= 50 MW) Lacks Dual-Control Interlock`,
      remediation: 'Partition inverter fleet credentials to < 50 MW per zone or enforce hardware dual-control ramp-rate / breaker trip interlock at the Power Plant Controller (PPC).',
    });
  }

  // HB-PV-05: IEEE 1547-2018 Ride-Through / Anti-Islanding Physical Lockout
  if (asset.corporateVlanWritable || (asset.rideThroughSettingsRemoteWritable && !asset.physicalLocalLockoutSwitch)) {
    hardBlocks.push({
      code: 'HB-PV-05',
      severity: 'CRITICAL',
      title: 'IEEE 1547-2018 Ride-Through / Anti-Islanding Protection Lacks Physical Lockout',
      remediation: 'Isolate protection relays and SunSpec Models 707-710 from corporate/IT VLANs and require a physical key/local-lockout switch for ride-through or anti-islanding curve changes.',
    });
  }

  // Non-blocking operational warnings
  if (!asset.ul2941Certified) {
    warnings.push('Inverter/PPC hardware does not yet carry UL 2941 cybersecurity listing — schedule OEM reassessment.');
  }
  if (!asset.unidirectionalTelemetryDiode) {
    warnings.push('Consider deploying an IEC 62443 Level 2/3 unidirectional telemetry diode for historian export.');
  }

  let riskScore = 15;
  riskScore += hardBlocks.length * 20;
  riskScore += warnings.length * 5;
  riskScore = Math.min(100, riskScore);

  return {
    decision: hardBlocks.length === 0 ? 'ALLOW' : 'BLOCK',
    riskScore,
    hardBlockCount: hardBlocks.length,
    hardBlocks,
    warnings,
    sunspecAnalysis: sunspecCheck,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * Signed Inverter & PPC Firmware / Grid-Code Profile OTA Gate
 */
function evaluateFirmwareOtaGate(pkg, { emergencyGridFreeze = false } = {}) {
  const blockers = [];
  const warnings = [];

  if (emergencyGridFreeze) {
    blockers.push({
      code: 'OTA-FREEZE-GLOBAL',
      message: 'Global Emergency Grid Freeze Kill-Switch is ACTIVE — all inverter/PPC firmware OTA deployments are halted.',
    });
  }

  if (!APPROVED_OTA_SIG_ALGS.has(pkg.signatureAlgorithm)) {
    blockers.push({
      code: 'OTA-WEAK-SIGNATURE',
      message: `Firmware signature algorithm '${pkg.signatureAlgorithm || 'NONE'}' is not approved (require Ed25519, ECDSA-P256/384, or RSA-PSS).`,
    });
  }
  if (!/^[0-9a-f]{64}$/i.test(String(pkg.sha256Digest || ''))) {
    blockers.push({
      code: 'OTA-MISSING-DIGEST',
      message: 'Valid 64-hex SHA-256 firmware binary digest is required.',
    });
  }
  if (!pkg.sbomFormat || !['CycloneDX', 'SPDX'].includes(pkg.sbomFormat) || !/^[0-9a-f]{64}$/i.test(String(pkg.sbomSha256 || ''))) {
    blockers.push({
      code: 'OTA-MISSING-SBOM',
      message: 'Verified CycloneDX or SPDX SBOM with SHA-256 digest is mandatory.',
    });
  }
  if (Number(pkg.unmitigatedCisaKevCount || 0) > 0 || Number(pkg.unmitigatedCriticalCveCount || 0) > 0) {
    blockers.push({
      code: 'OTA-CRITICAL-VULNS',
      message: `Package contains unmitigated vulnerabilities (CISA KEV=${pkg.unmitigatedCisaKevCount || 0}, Critical CVEs=${pkg.unmitigatedCriticalCveCount || 0}).`,
    });
  }
  if (!pkg.hilRideThroughPassed) {
    blockers.push({
      code: 'OTA-HIL-REQUIRED',
      message: 'Hardware-in-the-Loop (HIL) IEEE 1547-2018 Category III voltage/frequency ride-through & anti-islanding regression test must PASS before OTA.',
    });
  }

  const canaryPct = Number(pkg.canaryInverterPct || 0);
  if (canaryPct <= 0 || canaryPct > 10) {
    blockers.push({
      code: 'OTA-CANARY-BLAST-RADIUS',
      message: `Canary inverter-block blast radius (${canaryPct}%) must be between 1% and 10% of plant AC capacity.`,
    });
  }

  // Solar-Noon Peak Irradiance Freeze Window (> 60% AC output) or ISO/TSO Energy Emergency Alert
  const outputPct = Number(pkg.currentPlantOutputPct || 0);
  const gridAlert = String(pkg.isoGridAlertLevel || 'NORMAL').toUpperCase();
  if (outputPct > 60) {
    blockers.push({
      code: 'OTA-PEAK-IRRADIANCE-FREEZE',
      message: `Solar-Noon Peak Irradiance Freeze: current plant output (${outputPct}%) exceeds 60% AC nameplate — defer OTA to twilight/night maintenance window.`,
    });
  }
  if (['EEA-1', 'EEA-2', 'EEA-3'].includes(gridAlert)) {
    blockers.push({
      code: 'OTA-GRID-EMERGENCY-ALERT',
      message: `ISO/TSO Grid Emergency (${gridAlert}) is active — firmware/grid-code OTA is prohibited during grid stress events.`,
    });
  }

  if (!pkg.rollbackImageVerified) {
    warnings.push('Signed A/B partition rollback image verification flag not set.');
  }

  return {
    decision: blockers.length === 0 ? 'ALLOW' : 'BLOCK',
    blockerCount: blockers.length,
    blockers,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dStr}.${cents.toString().padStart(2, '0')}`;
}

function formatEurCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const euros = abs / 100n;
  const cents = abs % 100n;
  const eStr = euros.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}€${eStr}.${cents.toString().padStart(2, '0')}`;
}

/**
 * Exact BigInt Grid-Impact Cyber Incident Exposure & Statutory Clock Engine
 * - NERC/FERC statutory daily max civil penalty: $1,544,521.00/day = 154,452,100 cents/day (18 CFR § 385.1602)
 * - EU NIS2 / NCCS statutory reserve: max(€10,000,000, 2% annual global turnover)
 * - PPA Curtailed MWh revenue loss + PPA liquidated damages + ISO imbalance penalty
 */
function computeSolarIncidentExposure(incident) {
  const detectedAtMs = Date.parse(incident.detectedAt || new Date().toISOString());
  const detected = Number.isFinite(detectedAtMs) ? detectedAtMs : Date.now();

  const curtailedMw = BigInt(Math.max(0, Math.round(Number(incident.curtailedCapacityMw || 0))));
  const outageHours = BigInt(Math.max(0, Math.round(Number(incident.outageDurationHours || 0))));
  const ppaRateCentsPerMwh = BigInt(Math.max(0, Math.round(Number(incident.ppaRateUsdPerMwh || 55) * 100)));
  const ppaLdCentsPerMwh = BigInt(Math.max(0, Math.round(Number(incident.ppaLiquidatedDamagesUsdPerMwh || 35) * 100)));
  const imbalanceCentsPerMwh = BigInt(Math.max(0, Math.round(Number(incident.imbalancePenaltyUsdPerMwh || 25) * 100)));

  const unservedMwh = curtailedMw * outageHours;
  const ppaRevenueLossCents = unservedMwh * ppaRateCentsPerMwh;
  const ppaLdCents = unservedMwh * ppaLdCentsPerMwh;
  const imbalancePenaltyCents = unservedMwh * imbalanceCentsPerMwh;

  // NERC/FERC statutory max daily penalty: $1,544,521.00/day
  const nercViolationDays = BigInt(Math.max(0, Math.round(Number(incident.nercViolationDays || 0))));
  const nercDailyMaxCents = 154452100n;
  const nercPenaltyCeilingCents = nercViolationDays * nercDailyMaxCents;

  // EU NIS2 / NCCS reserve ceiling in EUR cents: max(€10,000,000, 2% global annual turnover)
  const euApplicable = Boolean(incident.euNis2Applicable);
  const globalTurnoverEurCents = BigInt(Math.max(0, Math.round(Number(incident.globalAnnualTurnoverEur || 0) * 100)));
  const twoPctTurnoverEurCents = (globalTurnoverEurCents * 2n) / 100n;
  const euFloorEurCents = 1000000000n; // €10,000,000.00
  const euNis2ReserveCeilingEurCents = euApplicable
    ? (twoPctTurnoverEurCents > euFloorEurCents ? twoPctTurnoverEurCents : euFloorEurCents)
    : 0n;

  const totalUsdExposureCents = ppaRevenueLossCents + ppaLdCents + imbalancePenaltyCents + nercPenaltyCeilingCents;

  return {
    unservedMwh: unservedMwh.toString(),
    ppaRevenueLossCents: ppaRevenueLossCents.toString(),
    ppaRevenueLossFormatted: formatUsdCents(ppaRevenueLossCents),
    ppaLiquidatedDamagesCents: ppaLdCents.toString(),
    ppaLiquidatedDamagesFormatted: formatUsdCents(ppaLdCents),
    imbalancePenaltyCents: imbalancePenaltyCents.toString(),
    imbalancePenaltyFormatted: formatUsdCents(imbalancePenaltyCents),
    nercPenaltyCeilingCents: nercPenaltyCeilingCents.toString(),
    nercPenaltyCeilingFormatted: formatUsdCents(nercPenaltyCeilingCents),
    totalUsdExposureCents: totalUsdExposureCents.toString(),
    totalUsdExposureFormatted: formatUsdCents(totalUsdExposureCents),
    euNis2ReserveCeilingEurCents: euNis2ReserveCeilingEurCents.toString(),
    euNis2ReserveCeilingFormatted: formatEurCents(euNis2ReserveCeilingEurCents),
    statutoryDeadlines: {
      tsoControlRoom1h: new Date(detected + 1 * 3600 * 1000).toISOString(),
      doeOe417AndEisac4h: new Date(detected + 4 * 3600 * 1000).toISOString(),
      euNccsEarlyWarning24h: new Date(detected + 24 * 3600 * 1000).toISOString(),
      csirtFullReport72h: new Date(detected + 72 * 3600 * 1000).toISOString(),
    },
  };
}

module.exports = {
  SUNSPEC_KNOWN_MODELS,
  APPROVED_OTA_SIG_ALGS,
  APPROVED_2030_5_CIPHERS,
  validateEiaPlantCode,
  validateNercNcrId,
  computeEntsoeEicCheckChar,
  validateEntsoeEicCode,
  validateLfdi,
  deriveSfdiFromLfdi,
  validateSfdi,
  validateSunSpecModels,
  classifySolarRegulatoryScope,
  evaluatePkiAndFleetMetrics,
  evaluateInverterOtGate,
  evaluateFirmwareOtaGate,
  computeSolarIncidentExposure,
  formatUsdCents,
  formatEurCents,
};
