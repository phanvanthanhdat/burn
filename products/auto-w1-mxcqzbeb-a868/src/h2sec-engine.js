import { generateId, sha256Hex, canonicalJson, verifyTotpCode } from './security.js';

/**
 * H2SecForge Core Hydrogen OT Domain Engine.
 * Covers EU NIS2 Annex I Sector 1(e) Hydrogen, ISO 22734:2025 (Electrolyzers),
 * NFPA 2 (Hydrogen Technologies Code), ISO 19880-1 & SAE J2601 (H35/H70 Fueling),
 * ATEX 2014/34/EU (Group IIC T1), IEC 61511 SIS / IEC 62443-3-3,
 * EU Seveso III (5t/50t), US OSHA PSM / EPA RMP (10,000 lb / 4,536 kg),
 * EU RED III RFNBO (2023/1184) & US IRA §45V Telemetry Integrity.
 */

// ---------------------------------------------------------------------------
// 1. Authentic Domain Identifier Validators & Generators
// ---------------------------------------------------------------------------

const EIC_CHARS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-';

function eicCharVal(ch) {
  const idx = EIC_CHARS.indexOf(ch);
  return idx >= 0 ? idx : -1;
}

export function computeEicCheckChar(prefix15) {
  const up = String(prefix15 || '').toUpperCase();
  if (up.length !== 15) return null;
  let sum = 0;
  for (let i = 0; i < 15; i += 1) {
    const v = eicCharVal(up[i]);
    if (v < 0) return null;
    sum += (16 - i) * v;
  }
  const rem = (sum - 1) % 37;
  const checkVal = 36 - (rem < 0 ? rem + 37 : rem);
  if (checkVal === 36) return null; // Official ENTSO-E/G rule: '-' is invalid check char
  return EIC_CHARS[checkVal];
}

export function generateEicCode(prefix15) {
  const up = String(prefix15 || '').toUpperCase();
  const check = computeEicCheckChar(up);
  if (!check) {
    throw new Error('Cannot generate valid EIC: prefix15 must be 15 valid EIC chars and not yield "-" check digit');
  }
  return `${up}${check}`;
}

export function validateEicCode(eic) {
  const up = String(eic || '').trim().toUpperCase();
  if (!/^\d{2}[XYZWTAV][A-Z0-9-]{12}[A-Z0-9]$/.test(up)) {
    return { valid: false, error: 'EIC must match 16-char ENTSO-E/ENTSO-G format (e.g. 21W000000000142X)' };
  }
  const expected = computeEicCheckChar(up.slice(0, 15));
  if (!expected || up[15] !== expected) {
    return {
      valid: false,
      error: `Invalid EIC Mod-37 check character: expected '${expected || 'INVALID'}', got '${up[15]}'`,
      expectedCheckChar: expected,
    };
  }
  const typeMap = {
    X: 'Party / Operator',
    Y: 'Area / Market Balance',
    Z: 'Measurement / Metering Point',
    W: 'Resource Object (Electrolyzer / Storage)',
    T: 'Tie-Line / Interconnector',
    A: 'Substation / Grid Node',
    V: 'Location / Terminal',
  };
  return {
    valid: true,
    normalized: up,
    issuingOffice: up.slice(0, 2),
    objectType: up[2],
    objectTypeName: typeMap[up[2]] || 'Unknown',
    checkChar: up[15],
  };
}

export function validateHrsStationId(hrsId) {
  const up = String(hrsId || '').trim().toUpperCase();
  if (!/^[A-Z]{2}\*[A-Z0-9]{3}\*H\d{5}$/.test(up)) {
    return { valid: false, error: 'EU AFIR / eMI3 HRS ID must match CC*OPR*HNNNNN (e.g. DE*H2M*H00412)' };
  }
  const [country, operatorCode, stationSeq] = up.split('*');
  return { valid: true, normalized: up, country, operatorCode, stationSeq };
}

export function validateDoeH2HubOrFrsId(id) {
  const up = String(id || '').trim().toUpperCase();
  if (/^H2H-US-[A-Z]{2}-\d{5}$/.test(up)) {
    return { valid: true, format: 'DOE_H2HUB', normalized: up, state: up.slice(7, 9) };
  }
  if (/^1100\d{8}$/.test(up)) {
    return { valid: true, format: 'EPA_FRS', normalized: up };
  }
  return {
    valid: false,
    error: 'US Facility ID must match DOE H2Hub (H2H-US-XX-NNNNN) or 12-digit EPA FRS (1100NNNNNNNN)',
  };
}

export function validateElectrolyzerAssetId(assetId) {
  const up = String(assetId || '').trim().toUpperCase();
  const match = /^ELZ-(PEM|ALK|SOEC|AEM)-([A-Z0-9]{2,8})-(\d{4})$/.exec(up);
  if (!match) {
    return {
      valid: false,
      error: 'Electrolyzer Asset ID must match ELZ-(PEM|ALK|SOEC|AEM)-<STACK>-NNNN (e.g. ELZ-PEM-STK01-0001)',
    };
  }
  return { valid: true, normalized: up, technology: match[1], stackGroup: match[2], unitNumber: match[3] };
}

export function validateAtexCertificate(certId, gasGroup = 'IIC', tempClass = 'T1') {
  const trimmed = String(certId || '').trim();
  const isIecex = /^IECEx\s+[A-Z]{2,6}\s+\d{2}\.\d{4}[XU]?$/i.test(trimmed);
  const isAtex = /^[A-Z0-9]{2,12}\s+\d{2}ATEX\d{4}\s?[XU]?$/i.test(trimmed);
  if (!isIecex && !isAtex) {
    return {
      valid: false,
      hydrogenSafe: false,
      error: 'Certificate must match IECEx (e.g. "IECEx PTB 24.0018X") or EU ATEX (e.g. "DEKRA 24ATEX0142X")',
    };
  }
  const normalizedGroup = String(gasGroup || '').trim().toUpperCase();
  const normalizedTemp = String(tempClass || '').trim().toUpperCase();
  const validTemp = /^T[1-6]$/.test(normalizedTemp);
  const hydrogenSafe = normalizedGroup === 'IIC' && validTemp;
  return {
    valid: true,
    scheme: isIecex ? 'IECEx' : 'EU_ATEX',
    certificate: trimmed,
    gasGroup: normalizedGroup,
    tempClass: normalizedTemp,
    hydrogenSafe,
    reason: hydrogenSafe
      ? 'Certified for Explosive Hydrogen Atmosphere (Gas Group IIC, auto-ignition 560°C <= T1)'
      : `UNSAFE FOR HYDROGEN: Requires Gas Group IIC (0.017 mJ MIE) and T1-T6, received ${normalizedGroup} / ${normalizedTemp}`,
  };
}

const SAE_J2601_PROFILES = {
  'H70-T40': { nominalMpa: 70, mawpMpa: 87.5, preCoolMinC: -40, preCoolMaxC: -33, maxTankTempC: 85, maxFlowGps: 60 },
  'H70-T30': { nominalMpa: 70, mawpMpa: 87.5, preCoolMinC: -33, preCoolMaxC: -26, maxTankTempC: 85, maxFlowGps: 60 },
  'H35-T40': { nominalMpa: 35, mawpMpa: 43.75, preCoolMinC: -40, preCoolMaxC: -33, maxTankTempC: 85, maxFlowGps: 60 },
  'H35-T20': { nominalMpa: 35, mawpMpa: 43.75, preCoolMinC: -26, preCoolMaxC: -17.5, maxTankTempC: 85, maxFlowGps: 60 },
  'H70-HD': { nominalMpa: 70, mawpMpa: 87.5, preCoolMinC: -40, preCoolMaxC: -33, maxTankTempC: 85, maxFlowGps: 120 },
};

export function validateSaeJ2601Profile(profileCode, telemetry = {}) {
  const up = String(profileCode || '').trim().toUpperCase();
  const spec = SAE_J2601_PROFILES[up];
  if (!spec) {
    return {
      valid: false,
      error: `Unknown SAE J2601 / ISO 19880-1 dispenser profile '${up}'. Supported: ${Object.keys(SAE_J2601_PROFILES).join(', ')}`,
    };
  }
  const violations = [];
  if (telemetry.measuredMpa !== undefined && Number(telemetry.measuredMpa) > spec.mawpMpa) {
    violations.push(`Pressure ${telemetry.measuredMpa} MPa exceeds MAWP ${spec.mawpMpa} MPa`);
  }
  if (telemetry.preCoolTempC !== undefined) {
    const t = Number(telemetry.preCoolTempC);
    if (t < spec.preCoolMinC || t > spec.preCoolMaxC) {
      violations.push(`Pre-cool temperature ${t}°C outside [${spec.preCoolMinC}°C, ${spec.preCoolMaxC}°C]`);
    }
  }
  if (telemetry.tankTempC !== undefined && Number(telemetry.tankTempC) > spec.maxTankTempC) {
    violations.push(`Vehicle tank temperature ${telemetry.tankTempC}°C exceeds hard limit ${spec.maxTankTempC}°C`);
  }
  if (telemetry.flowRateGps !== undefined && Number(telemetry.flowRateGps) > spec.maxFlowGps) {
    violations.push(`Mass flow rate ${telemetry.flowRateGps} g/s exceeds profile cap ${spec.maxFlowGps} g/s`);
  }
  return {
    valid: violations.length === 0,
    profile: up,
    spec,
    violations,
  };
}

// ---------------------------------------------------------------------------
// 2. Deterministic Regulatory Scope & Hazard Classifier
// ---------------------------------------------------------------------------

export function classifyFacilityScope(facility) {
  const jurisdiction = String(facility.jurisdiction || 'EU').toUpperCase();
  const facilityType = String(facility.facilityType || 'ELECTROLYZER_PLANT').toUpperCase();
  const capacityMw = Number(facility.electrolyzerCapacityMw || 0);
  const storageKg = Number(facility.onSiteStorageKg || 0);
  const dailyOutputKg = Number(facility.dailyOutputKg || 0);
  const employees = Number(facility.employeeCount || 0);
  const annualTurnoverEur = Number(facility.annualTurnoverEur || 0);

  // EU NIS2 Annex I Sector 1(e) Hydrogen (production, storage, transmission)
  const nis2Applicable = jurisdiction === 'EU' || jurisdiction === 'EU_US_DUAL' || jurisdiction === 'UK';
  let nis2Class = 'OUT_OF_SCOPE';
  if (nis2Applicable) {
    const isLarge = employees >= 250 || annualTurnoverEur >= 50_000_000 || capacityMw >= 20 || storageKg >= 50_000;
    const isMedium = employees >= 50 || annualTurnoverEur >= 10_000_000 || capacityMw >= 5 || storageKg >= 5_000;
    if (isLarge) nis2Class = 'ESSENTIAL_ENTITY_ANNEX_I_1E';
    else if (isMedium) nis2Class = 'IMPORTANT_ENTITY_ANNEX_I_1E';
    else nis2Class = 'BASELINE_SECTOR_MONITORED';
  }

  // EU Seveso III (Directive 2012/18/EU Annex I Part 2 Entry 15: Hydrogen)
  let sevesoTier = 'BELOW_THRESHOLD';
  if (storageKg >= 50_000) sevesoTier = 'UPPER_TIER_50T';
  else if (storageKg >= 5_000) sevesoTier = 'LOWER_TIER_5T';

  // US OSHA PSM (29 CFR 1910.119) & EPA RMP (40 CFR Part 68) — 10,000 lb = 4,536 kg flammable H2
  const usJurisdiction = jurisdiction === 'US' || jurisdiction === 'EU_US_DUAL';
  const oshaPsmTriggered = usJurisdiction && storageKg >= 4_536;
  const epaRmpTriggered = usJurisdiction && storageKg >= 4_536;

  // EU AFIR (EU 2023/1804) Art. 6 TEN-T H2 Refueling obligation
  const afirTriggered =
    (facilityType === 'HRS_REFUELING' || facilityType === 'HYBRID_ELECTROLYZER_HRS') &&
    (jurisdiction === 'EU' || jurisdiction === 'EU_US_DUAL');

  // Statutory standards set
  const frameworks = ['IEC 62443-3-3', 'IEC 61511 SIS', 'ATEX 2014/34/EU (Group IIC T1)'];
  if (facilityType !== 'HRS_REFUELING') frameworks.push('ISO 22734:2025 (Electrolyzers)');
  if (facilityType === 'HRS_REFUELING' || facilityType === 'HYBRID_ELECTROLYZER_HRS') {
    frameworks.push('ISO 19880-1', 'SAE J2601');
  }
  if (usJurisdiction) frameworks.push('NFPA 2 (Hydrogen Technologies Code)');
  if (nis2Class !== 'OUT_OF_SCOPE') frameworks.push('EU NIS2 Annex I Sector 1(e) Hydrogen');
  if (sevesoTier !== 'BELOW_THRESHOLD' && nis2Applicable) frameworks.push(`EU Seveso III (${sevesoTier})`);
  if (oshaPsmTriggered) frameworks.push('US OSHA PSM 29 CFR 1910.119', 'US EPA RMP 40 CFR Part 68');
  if (afirTriggered) frameworks.push('EU AFIR (EU 2023/1804 Art. 6)');
  if (facility.rfnboEligible) frameworks.push('EU RED III RFNBO (2023/1184)');
  if (facility.ira45vClaimed) frameworks.push('US IRA §45V Clean Hydrogen Tax Credit');

  // Hazard tier
  let hazardTier = 'TIER_3_STANDARD';
  if (sevesoTier === 'UPPER_TIER_50T' || capacityMw >= 50 || storageKg >= 50_000) {
    hazardTier = 'TIER_1_CATASTROPHIC_UPPER';
  } else if (sevesoTier === 'LOWER_TIER_5T' || oshaPsmTriggered || capacityMw >= 10 || dailyOutputKg >= 1_000) {
    hazardTier = 'TIER_2_HIGH_HAZARD';
  }

  return {
    facilityId: facility.id,
    jurisdiction,
    facilityType,
    hazardTier,
    nis2Class,
    sevesoTier,
    oshaPsmTriggered,
    epaRmpTriggered,
    afirTriggered,
    storageKg,
    capacityMw,
    dailyOutputKg,
    frameworks,
    mandatoryRetentionDays: 3652, // 10 years
    evaluatedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 3. Gate #1: Electrolyzer, Compressor & Dispenser Safety-PLC Air-Gap & ATEX Gate
//    5 Deterministic Hard Blocks (HB-H2-01 .. HB-H2-05)
// ---------------------------------------------------------------------------

export function evaluateSafetyGate(facility, input = {}) {
  const hardBlocks = [];
  const warnings = [];
  const checks = [];

  // HB-H2-01: H2-in-O2 / O2-in-H2 Gas-Crossover Analyzer & Hard-Wired SIS Trip
  const h2InO2TripPct = Number(input.h2InO2TripPct ?? 1.5);
  const o2InH2TripPct = Number(input.o2InH2TripPct ?? 1.5);
  const gasCrossoverHardwiredSis = Boolean(input.gasCrossoverHardwiredSis);
  const gasSisSil = Number(input.gasSisSil ?? 2);
  if (h2InO2TripPct > 2.0 || o2InH2TripPct > 2.0 || !gasCrossoverHardwiredSis || gasSisSil < 2) {
    hardBlocks.push({
      code: 'HB-H2-01',
      title: 'H2-in-O2 / O2-in-H2 Cross-Over Gas-Analyzer Hard-Wired SIS Bypass',
      standard: 'ISO 22734:2025 §4.5 / IEC 61511 SIL-2+',
      detail: `Explosive crossover protection failed: H2-in-O2 trip=${h2InO2TripPct}% (max 2.0% / 50% LFL), O2-in-H2 trip=${o2InH2TripPct}% (max 2.0%), hardwiredSIS=${gasCrossoverHardwiredSis}, SIL=${gasSisSil} (min SIL-2).`,
      remediation: 'Enforce <=2.0% vol (50% LFL) ESD trip on hard-wired SIL-2/SIL-3 Safety-PLC isolated from BPCS/IT.',
    });
  } else {
    checks.push({ code: 'HB-H2-01', status: 'PASS', detail: `Hard-wired SIL-${gasSisSil} crossover ESD at ${h2InO2TripPct}%/${o2InH2TripPct}% vol` });
  }

  // HB-H2-02: BPCS / Safety-PLC Air-Gap, Physical Key-Switch & Control-Plane Auth
  const safetyPlcAirGapped = Boolean(input.safetyPlcAirGapped);
  const keySwitchLockedRun = Boolean(input.keySwitchLockedRun);
  const controlPlaneAuthenticated = Boolean(input.controlPlaneAuthenticated);
  const rogueCellularModemPresent = Boolean(input.rogueCellularModemPresent);
  if (!safetyPlcAirGapped || !keySwitchLockedRun || !controlPlaneAuthenticated || rogueCellularModemPresent) {
    hardBlocks.push({
      code: 'HB-H2-02',
      title: 'Safety-PLC Air-Gap Violation / Unauthenticated OT Control Plane',
      standard: 'IEC 62443-3-3 SL-3 / EU NIS2 Annex I Sector 1(e)',
      detail: `OT boundary compromised: airGapped=${safetyPlcAirGapped}, keySwitchRun=${keySwitchLockedRun}, authControlPlane=${controlPlaneAuthenticated}, rogueCellularModem=${rogueCellularModemPresent}.`,
      remediation: 'Physically isolate Safety-PLC from IT/cloud, lock hardware RUN key-switch, enforce mTLS/OPC-UA SignAndEncrypt, remove cellular modems.',
    });
  } else {
    checks.push({ code: 'HB-H2-02', status: 'PASS', detail: 'Safety-PLC air-gapped, key-switch locked RUN, authenticated OT control plane' });
  }

  // HB-H2-03: ATEX Group IIC T1 Equipment & Explosive Zone 0/1 Leak Detection
  const atexZone = String(input.atexZone || 'ZONE_1').toUpperCase();
  const atexCheck = validateAtexCertificate(input.atexCertificateId, input.atexGasGroup || 'IIC', input.atexTempClass || 'T1');
  const h2LeakTripPct = Number(input.h2LeakTripPct ?? 1.0);
  const ventilationInterlocked = Boolean(input.ventilationInterlocked);
  const requiresAtex = atexZone === 'ZONE_0' || atexZone === 'ZONE_1' || atexZone === 'CLASS_I_DIV_1';
  if ((requiresAtex && (!atexCheck.valid || !atexCheck.hydrogenSafe)) || h2LeakTripPct > 2.0 || !ventilationInterlocked) {
    hardBlocks.push({
      code: 'HB-H2-03',
      title: 'ATEX Group IIC T1 Non-Compliance or Missing H2 Enclosure Leak-Detection Interlock',
      standard: 'ATEX 2014/34/EU / NFPA 2 §6.13 / IEC 60079-10-1',
      detail: `Zone=${atexZone}, ATEX valid=${atexCheck.valid}, IIC-safe=${atexCheck.hydrogenSafe} (${atexCheck.reason || atexCheck.error}), leakTrip=${h2LeakTripPct}% (max 2.0%), ventInterlock=${ventilationInterlocked}.`,
      remediation: 'Install IECEx/ATEX Group IIC T1+ certified instruments in Zone 0/1 with <=1% alarm / <=2% ESD trip interlocked to forced ventilation.',
    });
  } else {
    checks.push({ code: 'HB-H2-03', status: 'PASS', detail: `ATEX Group IIC (${atexCheck.certificate}) + ventilation & ${h2LeakTripPct}% LEL leak trip` });
  }

  // HB-H2-04: High-Pressure H35/H70 Dispenser / Fill-Bay Over-Pressurization & Thermal Guard
  const hasHighPressureDispensing = Boolean(
    input.hasHighPressureDispensing ??
      (facility.facilityType === 'HRS_REFUELING' || facility.facilityType === 'HYBRID_ELECTROLYZER_HRS' || Number(input.operatingPressureMpa || 0) >= 35)
  );
  if (hasHighPressureDispensing) {
    const profileCheck = validateSaeJ2601Profile(input.saeProfile || 'H70-T40', {
      measuredMpa: input.maxConfiguredMpa,
      preCoolTempC: input.preCoolTempC,
      tankTempC: input.maxTankTempCutoffC,
      flowRateGps: input.maxFlowRateGps,
    });
    const mechanicalPrvVerified = Boolean(input.mechanicalPrvVerified);
    const irdaTamperAbortEnabled = Boolean(input.irdaTamperAbortEnabled);
    if (!profileCheck.valid || !mechanicalPrvVerified || !irdaTamperAbortEnabled) {
      hardBlocks.push({
        code: 'HB-H2-04',
        title: 'SAE J2601 / ISO 19880-1 High-Pressure Dispenser Over-Pressurization or Thermal-Runaway Guard Missing',
        standard: 'ISO 19880-1 / SAE J2601 / NFPA 2 Ch. 10',
        detail: `Profile=${input.saeProfile || 'H70-T40'}, valid=${profileCheck.valid} (${(profileCheck.violations || [profileCheck.error]).filter(Boolean).join('; ')}), mechPRV=${mechanicalPrvVerified}, IrDA-abort=${irdaTamperAbortEnabled}.`,
        remediation: 'Verify mechanical PRV/TPRD, enforce SAE J2601 pressure/pre-cool/85°C caps, and abort fill immediately on IrDA/CAN signal tamper.',
      });
    } else {
      checks.push({ code: 'HB-H2-04', status: 'PASS', detail: `SAE J2601 ${profileCheck.profile} + mechanical PRV + IrDA tamper abort verified` });
    }
  } else {
    checks.push({ code: 'HB-H2-04', status: 'NOT_APPLICABLE', detail: 'Low-pressure electrolysis without >=35 MPa dispensing bay' });
  }

  // HB-H2-05: Electrolyzer Stack Differential-Pressure (ΔP), N2 Inert-Purge & Rectifier DC-Arc Disconnect
  const isElectrolyzer = Boolean(
    input.isElectrolyzer ??
      (facility.facilityType === 'ELECTROLYZER_PLANT' || facility.facilityType === 'HYBRID_ELECTROLYZER_HRS')
  );
  if (isElectrolyzer) {
    const stackDpInterlock = Boolean(input.stackDpInterlock);
    const autoN2PurgeVerified = Boolean(input.autoN2PurgeVerified);
    const rectifierEmergencyDcDisconnect = Boolean(input.rectifierEmergencyDcDisconnect);
    const remoteBypassDisabled = Boolean(input.remoteBypassDisabled);
    if (!stackDpInterlock || !autoN2PurgeVerified || !rectifierEmergencyDcDisconnect || !remoteBypassDisabled) {
      hardBlocks.push({
        code: 'HB-H2-05',
        title: 'Electrolyzer Stack ΔP, Emergency N2 Inert-Purge or Rectifier DC-Arc Interlock Missing',
        standard: 'ISO 22734:2025 §4.4-4.7 / NFPA 2',
        detail: `stackDP=${stackDpInterlock}, autoN2Purge=${autoN2PurgeVerified}, rectifierDCDisconnect=${rectifierEmergencyDcDisconnect}, remoteBypassDisabled=${remoteBypassDisabled}.`,
        remediation: 'Enable hardware stack anode-cathode ΔP interlock, automated emergency N2 purge sequence, hard-wired DC disconnect, and disable remote interlock bypass.',
      });
    } else {
      checks.push({ code: 'HB-H2-05', status: 'PASS', detail: 'Stack ΔP, automatic N2 inert-purge, rectifier DC disconnect & remote-bypass lockout verified' });
    }
  } else {
    checks.push({ code: 'HB-H2-05', status: 'NOT_APPLICABLE', detail: 'Standalone HRS / storage facility without electrolyzer stack' });
  }

  // Non-blocking advisories
  if (Number(input.h2InO2TripPct ?? 1.5) > 1.0 && Number(input.h2InO2TripPct ?? 1.5) <= 2.0) {
    warnings.push('H2-in-O2 ESD trip is between 1.0% and 2.0% vol; best practice recommends <=1.0% alarm and <=1.5% trip.');
  }
  if (!input.opticalFlameDetectorPresent) {
    warnings.push('Hydrogen burns with a nearly invisible UV/IR flame; UV/IR optical flame detection is strongly recommended.');
  }

  const decision = hardBlocks.length === 0 ? 'APPROVED' : 'BLOCKED';
  const riskScore = Math.min(100, hardBlocks.length * 25 + warnings.length * 5);

  return {
    id: generateId('sgt'),
    facilityId: facility.id,
    decision,
    httpStatus: decision === 'APPROVED' ? 200 : 423,
    hardBlockCount: hardBlocks.length,
    hardBlocks,
    warnings,
    checks,
    riskScore,
    evaluatedBy: input.evaluatedBy || 'operator',
    evaluatedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 4. Gate #2: Signed Electrolyzer / Safety-PLC / Dispenser Firmware OTA Gate
// ---------------------------------------------------------------------------

const ALLOWED_SIG_ALGS = new Set(['ED25519', 'ECDSA-P256', 'ECDSA-P384', 'RSA-PSS-2048', 'RSA-PSS-4096']);
const ALLOWED_SBOM_FORMATS = new Set(['CYCLONEDX-1.5', 'CYCLONEDX-1.6', 'SPDX-2.3', 'SPDX-3.0']);

export function evaluateFirmwareGate(state, facility, input = {}) {
  const blocks = [];
  const emergencyFreeze = Boolean(state.meta.emergencyFreeze?.active);

  if (emergencyFreeze) {
    blocks.push({
      code: 'FW-FREEZE',
      detail: `Global Emergency Plant Change Freeze active: ${state.meta.emergencyFreeze.reason || 'Unspecified emergency'}`,
    });
  }

  const sigAlg = String(input.signatureAlgorithm || '').toUpperCase();
  if (!ALLOWED_SIG_ALGS.has(sigAlg)) {
    blocks.push({ code: 'FW-SIG-ALG', detail: `Unsupported firmware signature algorithm '${sigAlg}'. Must be Ed25519/ECDSA/RSA-PSS.` });
  }
  if (!input.signatureVerified) {
    blocks.push({ code: 'FW-SIG-VERIFY', detail: 'Cryptographic firmware signature has not been verified.' });
  }
  if (!/^[a-f0-9]{64}$/i.test(String(input.sha256Digest || ''))) {
    blocks.push({ code: 'FW-SHA256', detail: 'Valid 64-hex SHA-256 binary digest is mandatory.' });
  }

  const sbomFmt = String(input.sbomFormat || '').toUpperCase();
  if (!ALLOWED_SBOM_FORMATS.has(sbomFmt) || !input.sbomDigest) {
    blocks.push({ code: 'FW-SBOM', detail: 'Signed CycloneDX (1.5/1.6) or SPDX (2.3/3.0) SBOM with digest is required.' });
  }

  if (Number(input.cisaKevCount || 0) > 0 || Number(input.criticalCveCount || 0) > 0) {
    blocks.push({
      code: 'FW-VULN',
      detail: `Firmware has unmitigated vulnerabilities: CISA KEV=${input.cisaKevCount || 0}, Critical CVE=${input.criticalCveCount || 0}.`,
    });
  }

  const hilEsdMs = Number(input.hilEsdTripMs ?? 9999);
  if (!input.hilTestPassed || hilEsdMs > 500) {
    blocks.push({
      code: 'FW-HIL-ESD',
      detail: `HIL/FAT Safety-PLC ESD trip regression failed: hilPassed=${Boolean(input.hilTestPassed)}, responseTime=${hilEsdMs}ms (max 500ms).`,
    });
  }

  const canaryPct = Number(input.canaryPercent ?? 100);
  if (canaryPct <= 0 || canaryPct > 10) {
    blocks.push({
      code: 'FW-CANARY',
      detail: `Canary blast radius ${canaryPct}% exceeds mandatory 10% cap (must be 1..10%).`,
    });
  }

  // Active Pressurized Operation / Fueling Hard Block (Hydrogen-specific physics!)
  const stackPressureBarG = Number(input.stackPressureBarG ?? 0);
  const activeFuelingInProgress = Boolean(input.activeFuelingInProgress);
  const n2InertedMaintenanceState = Boolean(input.n2InertedMaintenanceState);
  if (stackPressureBarG > 1.0 || activeFuelingInProgress || !n2InertedMaintenanceState) {
    blocks.push({
      code: 'FW-PRESSURIZED-OP',
      detail: `Active pressurized/fueling OTA blocked: stackPressure=${stackPressureBarG} bar(g) (must be <=1.0), activeFueling=${activeFuelingInProgress}, n2Inerted=${n2InertedMaintenanceState}.`,
    });
  }

  // Dual-Control 2FA e-Signature Approval
  const requestedBy = String(input.requestedBy || '').trim();
  const approvedBy = String(input.approvedBy || '').trim();
  if (!requestedBy || !approvedBy || requestedBy.toLowerCase() === approvedBy.toLowerCase()) {
    blocks.push({
      code: 'FW-DUAL-CONTROL',
      detail: 'Dual-control approval required: requestedBy and approvedBy must be distinct named individuals.',
    });
  }
  if (!verifyTotpCode(state.auth.totpSecret, input.approverTotpCode)) {
    blocks.push({
      code: 'FW-2FA',
      detail: 'Valid 6-digit 2FA TOTP e-Signature from safety approver is required.',
    });
  }

  const decision = blocks.length === 0 ? 'APPROVED' : 'BLOCKED';
  return {
    id: generateId('fwg'),
    facilityId: facility.id,
    targetAssetId: input.targetAssetId || 'unknown-asset',
    firmwareVersion: input.firmwareVersion || '0.0.0',
    signatureAlgorithm: sigAlg,
    sha256Digest: input.sha256Digest || null,
    sbomFormat: sbomFmt,
    canaryPercent: canaryPct,
    hilEsdTripMs: hilEsdMs,
    requestedBy,
    approvedBy,
    decision,
    httpStatus: decision === 'APPROVED' ? 200 : emergencyFreeze ? 451 : 423,
    blockCount: blocks.length,
    blocks,
    evaluatedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 5. Engine #3: EU RED III RFNBO & US IRA §45V Telemetry Integrity Engine
//    100% Exact BigInt Integer Math (Zero Floating-Point Drift)
// ---------------------------------------------------------------------------

export const EU_RFNBO_MAX_G_CO2E_PER_KG = 3380n; // 3.38 kg CO2e / kg H2 (70% GHG savings vs 94 g/MJ fossil)

export function evaluateRfnboBatch(facility, input = {}) {
  // Parse inputs cleanly into exact integer micro-units
  const hydrogenGrams = BigInt(Math.round(Number(input.hydrogenKg || 0) * 1000));
  const electricityWh = BigInt(Math.round(Number(input.electricityKwh || 0) * 1000));
  const renewablePctBps = BigInt(Math.round(Number(input.renewableSharePct ?? 100) * 100)); // 100.00% = 10000 bps
  const gridFactorGPerKwh = BigInt(Math.round(Number(input.gridEmissionFactorGPerKwh ?? 0)));
  const embodiedGPerKg = BigInt(Math.round(Number(input.embodiedGPerKg ?? 180)));

  if (hydrogenGrams <= 0n || electricityWh <= 0n) {
    const err = new Error('hydrogenKg and electricityKwh must be positive numbers');
    err.statusCode = 400;
    throw err;
  }

  // Specific Electricity Consumption in Wh per kg H2 = (electricityWh * 1000) / hydrogenGrams
  const specificEnergyWhPerKg = (electricityWh * 1000n) / hydrogenGrams;

  // Non-renewable fraction in bps (0..10000)
  const clampedRenewBps = renewablePctBps > 10000n ? 10000n : renewablePctBps < 0n ? 0n : renewablePctBps;
  const gridShareBps = 10000n - clampedRenewBps;

  // Grid carbon intensity per kg H2 (g CO2e / kg H2):
  // (specificEnergyWhPerKg * gridShareBps * gridFactorGPerKwh) / (1000 Wh/kWh * 10000 bps)
  const gridCarbonGPerKg = (specificEnergyWhPerKg * gridShareBps * gridFactorGPerKwh) / 10_000_000n;
  const totalCarbonIntensityGPerKg = gridCarbonGPerKg + embodiedGPerKg;

  const hourlyCorrelationVerified = Boolean(input.hourlyCorrelationVerified);
  const biddingZoneMatched = Boolean(input.biddingZoneMatched);
  const meterCalibrationValid = Boolean(input.meterCalibrationValid);
  const meterSignatureVerified = Boolean(input.meterSignatureVerified);

  const integrityFailures = [];
  if (!hourlyCorrelationVerified) integrityFailures.push('Hourly temporal correlation with renewable PPA not verified (EU 2023/1184 Art. 6 / IRS §45V)');
  if (!biddingZoneMatched) integrityFailures.push('Electrolyzer and renewable generator not in matched bidding zone (geographical correlation)');
  if (!meterCalibrationValid) integrityFailures.push('Revenue-grade MID/ANSI C12.20 meter calibration expired or tampered');
  if (!meterSignatureVerified) integrityFailures.push('Signed meter telemetry digest failed cryptographic verification');
  // Physical thermodynamics sanity check: LHV of H2 is 33.33 kWh/kg; real electrolyzers cannot produce H2 below 35 kWh/kg!
  if (specificEnergyWhPerKg < 35_000n) {
    integrityFailures.push(`Thermodynamic meter-tamper anomaly: ${specificEnergyWhPerKg} Wh/kg is below physical LHV floor (35,000 Wh/kg)`);
  }

  const rfnboQualified = integrityFailures.length === 0 && totalCarbonIntensityGPerKg <= EU_RFNBO_MAX_G_CO2E_PER_KG;

  // US IRA §45V 4-Tier Credit Schedule (cents per kg H2, assuming prevailing wage & apprenticeship met)
  let ira45vTier = 'INELIGIBLE';
  let ira45vRateCentsPerKg = 0n;
  if (integrityFailures.length === 0) {
    if (totalCarbonIntensityGPerKg <= 450n) {
      ira45vTier = 'TIER_1_300C';
      ira45vRateCentsPerKg = 300n; // $3.00 / kg
    } else if (totalCarbonIntensityGPerKg <= 1500n) {
      ira45vTier = 'TIER_2_100C';
      ira45vRateCentsPerKg = 100n; // $1.00 / kg
    } else if (totalCarbonIntensityGPerKg <= 2500n) {
      ira45vTier = 'TIER_3_75C';
      ira45vRateCentsPerKg = 75n; // $0.75 / kg
    } else if (totalCarbonIntensityGPerKg <= 4000n) {
      ira45vTier = 'TIER_4_60C';
      ira45vRateCentsPerKg = 60n; // $0.60 / kg
    }
  }

  // Total 45V tax credit in exact USD cents = (hydrogenGrams * ira45vRateCentsPerKg) / 1000
  const total45vCreditUsdCents = (hydrogenGrams * ira45vRateCentsPerKg) / 1000n;

  const batchCore = {
    batchId: generateId('rfn'),
    facilityId: facility.id,
    periodStart: input.periodStart || new Date(Date.now() - 3600_000).toISOString(),
    periodEnd: input.periodEnd || new Date().toISOString(),
    biddingZone: input.biddingZone || 'DE-LU',
    hydrogenGrams: hydrogenGrams.toString(),
    electricityWh: electricityWh.toString(),
    specificEnergyWhPerKg: specificEnergyWhPerKg.toString(),
    renewableShareBps: clampedRenewBps.toString(),
    gridCarbonGPerKg: gridCarbonGPerKg.toString(),
    embodiedGPerKg: embodiedGPerKg.toString(),
    totalCarbonIntensityGPerKg: totalCarbonIntensityGPerKg.toString(),
    euRfnboCeilingGPerKg: EU_RFNBO_MAX_G_CO2E_PER_KG.toString(),
    rfnboQualified,
    ira45vTier,
    ira45vRateCentsPerKg: ira45vRateCentsPerKg.toString(),
    total45vCreditUsdCents: total45vCreditUsdCents.toString(),
    integrityFailures,
    verifiedAt: new Date().toISOString(),
  };

  return {
    ...batchCore,
    commitmentHash: sha256Hex(canonicalJson(batchCore)),
  };
}

// ---------------------------------------------------------------------------
// 6. Engine #4: Hydrogen Cyber-Physical Incident Studio & BigInt Exposure Engine
// ---------------------------------------------------------------------------

export function calculateIncidentExposure(facility, input = {}) {
  const outageHours = BigInt(Math.max(0, Math.round(Number(input.estimatedOutageHours || 0))));
  const hourlyOutputKg = BigInt(Math.max(0, Math.round(Number(facility.dailyOutputKg || 1000) / 24)));
  const h2PriceUsdCentsPerKg = BigInt(Math.round(Number(input.h2PriceUsdPerKg ?? 6.5) * 100));
  const curtailmentUsdCents = outageHours * hourlyOutputKg * h2PriceUsdCentsPerKg;

  // EU NIS2 Essential Hydrogen Entity statutory reserve: max(€10,000,000, 2% global annual turnover)
  const turnoverEurCents = BigInt(Math.round(Number(facility.annualTurnoverEur || 0) * 100));
  const twoPctTurnoverEurCents = (turnoverEurCents * 2n) / 100n;
  const nis2FloorEurCents = 1_000_000_000n; // €10,000,000.00 in cents
  const nis2StatutoryCeilingEurCents =
    facility.jurisdiction === 'US'
      ? 0n
      : twoPctTurnoverEurCents > nis2FloorEurCents
        ? twoPctTurnoverEurCents
        : nis2FloorEurCents;

  // US OSHA PSM Willful ($161,323/violation) + EPA CAA §113(d) ($59,114/day)
  const willfulCount = BigInt(Math.max(0, Math.round(Number(input.willfulViolationCount || 1))));
  const penaltyDays = BigInt(Math.max(1, Math.ceil(Number(input.estimatedOutageHours || 24) / 24)));
  const oshaPsmUsdCents = facility.jurisdiction === 'EU' ? 0n : willfulCount * 16_132_300n;
  const epaRmpUsdCents = facility.jurisdiction === 'EU' ? 0n : penaltyDays * 5_911_400n;

  // Compromised IRA §45V credit recapture exposure
  const compromisedKg = BigInt(Math.max(0, Math.round(Number(input.compromised45vKg || 0))));
  const recapture45vUsdCents = compromisedKg * 300n; // Up to $3.00/kg Tier-1 credit recapture

  const totalUsdCents = curtailmentUsdCents + oshaPsmUsdCents + epaRmpUsdCents + recapture45vUsdCents;

  return {
    curtailmentUsdCents: curtailmentUsdCents.toString(),
    oshaPsmUsdCents: oshaPsmUsdCents.toString(),
    epaRmpUsdCents: epaRmpUsdCents.toString(),
    recapture45vUsdCents: recapture45vUsdCents.toString(),
    totalUsdCents: totalUsdCents.toString(),
    nis2StatutoryCeilingEurCents: nis2StatutoryCeilingEurCents.toString(),
    formatted: {
      totalUsd: `$${(Number(totalUsdCents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
      nis2CeilingEur: `€${(Number(nis2StatutoryCeilingEurCents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
    },
  };
}

export function buildIncidentRecord(facility, input = {}) {
  const detectedAt = input.detectedAt ? new Date(input.detectedAt) : new Date();
  const baseMs = detectedAt.getTime();
  const addHours = (h) => new Date(baseMs + h * 3600_000).toISOString();
  const addMinutes = (m) => new Date(baseMs + m * 60_000).toISOString();

  const severity = String(input.severity || 'CRITICAL').toUpperCase();
  const exposure = calculateIncidentExposure(facility, input);

  return {
    id: generateId('inc'),
    facilityId: facility.id,
    title: input.title || 'Hydrogen OT Safety-PLC / Dispenser Security Incident',
    category: input.category || 'SAFETY_PLC_TAMPER',
    severity,
    status: 'OPEN',
    h2ReleaseDetected: Boolean(input.h2ReleaseDetected),
    esdActivated: Boolean(input.esdActivated),
    detectedAt: detectedAt.toISOString(),
    deadlines: {
      ahjFireDeptImmediate15m: addMinutes(15),
      oshaFatalityOrHospitalization8h: addHours(8),
      euNis2EarlyWarning24h: addHours(24),
      usCisaCircia24h: addHours(24),
      euNis2CsirtNotification72h: addHours(72),
      euNis2FinalReport30d: addHours(720),
    },
    exposure,
    reportedBy: input.reportedBy || 'soc-operator',
    summary: input.summary || '',
    timeline: [
      {
        at: detectedAt.toISOString(),
        event: 'INCIDENT_DECLARED',
        actor: input.reportedBy || 'soc-operator',
        detail: input.summary || 'Incident opened in H2SecForge Incident Studio',
      },
    ],
  };
}
