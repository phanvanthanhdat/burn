/**
 * LNGSecForge Domain Engine
 * Authentic LNG Liquefaction, FSRU Regasification & Cryogenic Marine Terminal
 * Validators, Regulatory Scope Classifier, 5-Hard-Block Safety-PLC/SIGTTO SSL Gate,
 * Signed Firmware OTA Gate, Exact BigInt Cryogenic/Rollover Physics Telemetry Engine,
 * and Statutory Incident & Penalty Exposure Engine.
 *
 * Standards Covered:
 * - US PHMSA 49 CFR Part 193 (Liquefied Natural Gas Facilities: Federal Safety Standards)
 * - USCG 33 CFR Part 127 (Waterfront Facilities Handling LNG & LHG)
 * - US FERC 18 CFR Part 380 / EPAct 2005
 * - NFPA 59A:2023 (Production, Storage, and Handling of LNG)
 * - EN 1473 / ISO 16903 (European LNG Installations)
 * - SIGTTO / OCIMF Ship-Shore Safety Link (SSL) ESD-1/ESD-2 & PERC Interlocks
 * - EU NIS2 Annex I Sector 1(d) Gas/LNG & EU CER Directive (EU 2022/2557)
 * - EU Methane Regulation (EU 2024/1787 Art. 14 LDAR & Venting/Flaring)
 * - IEC 62443-3-3 & IEC 61511 Safety Instrumented Systems (SIS)
 */

// ---------------------------------------------------------------------------
// 1. AUTHENTIC DOMAIN VALIDATORS
// ---------------------------------------------------------------------------

/**
 * US PHMSA 49 CFR Part 193 OPID / LNG Facility Identifier.
 * Accepts 5-digit PHMSA OPID (e.g. "39412") or "PHMSA-LNG-39412" / "PHMSA-LNG-39412-TRN1".
 */
export function validatePhmsaLngId(id) {
  const raw = String(id ?? '').trim().toUpperCase();
  if (/^\d{5}$/.test(raw) && raw !== '00000') {
    return { valid: true, normalized: `PHMSA-LNG-${raw}`, opid: raw, format: 'PHMSA_OPID' };
  }
  const m = raw.match(/^PHMSA-LNG-(\d{5})(?:-([A-Z0-9]{2,8}))?$/);
  if (!m || m[1] === '00000') {
    return {
      valid: false,
      error: 'PHMSA LNG ID must be a non-zero 5-digit OPID or PHMSA-LNG-NNNNN[-UNIT]',
    };
  }
  return {
    valid: true,
    normalized: raw,
    opid: m[1],
    unitCode: m[2] || null,
    format: 'PHMSA_LNG_FACILITY_ID',
  };
}

/**
 * US FERC LNG Docket Number (e.g. CP22-486-000, PF23-4-000, RP24-112-000).
 */
export function validateFercDocket(docket) {
  const raw = String(docket ?? '').trim().toUpperCase();
  const m = raw.match(/^(CP|PF|RP)(\d{2})-(\d{1,4})-(\d{3})$/);
  if (!m || Number(m[3]) === 0) {
    return {
      valid: false,
      error: 'FERC Docket must match CP|PF|RP + YY-NNNN-NNN (e.g. CP22-486-000)',
    };
  }
  return {
    valid: true,
    normalized: raw,
    prefix: m[1],
    fiscalYear: 2000 + Number(m[2]),
    sequence: Number(m[3]),
    subDocket: m[4],
  };
}

/**
 * USCG 33 CFR Part 127 Waterfront LNG Facility ID (e.g. USCG-127-HOUS-4092).
 */
export function validateUscgFacilityId(id) {
  const raw = String(id ?? '').trim().toUpperCase();
  const m = raw.match(/^USCG-127-([A-Z]{2,5})-(\d{4,6})$/);
  if (!m) {
    return {
      valid: false,
      error: 'USCG 33 CFR 127 Facility ID must match USCG-127-<COTP>-<NNNN>',
    };
  }
  return { valid: true, normalized: raw, cotpZone: m[1], facilityNum: m[2] };
}

/**
 * Authentic IMO 7-Digit Mod-10 Vessel Number (LNG Carriers & FSRUs).
 * Check rule: (7*d1 + 6*d2 + 5*d3 + 4*d4 + 3*d5 + 2*d6) % 10 === d7.
 */
export function computeImoCheckDigit(first6) {
  const s = String(first6).replace(/\D/g, '');
  if (s.length !== 6) throw new Error('IMO prefix must be exactly 6 digits');
  let sum = 0;
  for (let i = 0; i < 6; i += 1) {
    sum += Number(s[i]) * (7 - i);
  }
  return sum % 10;
}

export function generateValidImoNumber(first6) {
  const s = String(first6).replace(/\D/g, '');
  const check = computeImoCheckDigit(s);
  return `IMO ${s}${check}`;
}

export function validateImoNumber(imo) {
  const raw = String(imo ?? '').trim().toUpperCase();
  const m = raw.match(/^(?:IMO\s*)?(\d{7})$/);
  if (!m) {
    return { valid: false, error: 'IMO number must contain 7 digits (e.g. IMO 9876548)' };
  }
  const digits = m[1];
  const expected = computeImoCheckDigit(digits.slice(0, 6));
  const actual = Number(digits[6]);
  if (expected !== actual) {
    return {
      valid: false,
      error: `IMO Mod-10 check digit mismatch: expected ${expected}, got ${actual}`,
    };
  }
  return { valid: true, normalized: `IMO ${digits}`, digits };
}

/**
 * Authentic ENTSO-G / ENTSO-E 16-Character Mod-37 EIC Code (ISO 7064 style).
 * LNG terminals typically use 21W (Resource Object) or 21Z (Measurement Point) or 21X (Party).
 */
const EIC_CHARS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-';

export function computeEicCheckChar(prefix15) {
  const s = String(prefix15).toUpperCase();
  if (s.length !== 15) throw new Error('EIC prefix must be 15 characters');
  let sum = 0;
  for (let i = 0; i < 15; i += 1) {
    const val = EIC_CHARS.indexOf(s[i]);
    if (val < 0) throw new Error(`Invalid EIC character '${s[i]}'`);
    sum += val * (16 - i);
  }
  const rem = sum % 37;
  const checkVal = (36 - rem) % 37;
  if (checkVal === 36) return null; // EIC spec forbids '-' as check char (must pick another body)
  return EIC_CHARS[checkVal];
}

export function generateEicCode(prefix15) {
  const s = String(prefix15).toUpperCase();
  const ch = computeEicCheckChar(s);
  if (!ch) throw new Error('Prefix yields forbidden hyphen check digit in EIC Mod-37');
  return `${s}${ch}`;
}

export function validateEicCode(code) {
  const raw = String(code ?? '').trim().toUpperCase();
  if (!/^[0-9A-Z]{2}[WXYZVTY][0-9A-Z-]{12}[0-9A-Z]$/.test(raw)) {
    return {
      valid: false,
      error: 'ENTSO-G EIC code must be 16 chars (2-char LIO + type W/X/Y/Z/V/T + 12 body + check)',
    };
  }
  try {
    const expected = computeEicCheckChar(raw.slice(0, 15));
    if (!expected || expected !== raw[15]) {
      return {
        valid: false,
        error: `ENTSO-G EIC Mod-37 check character mismatch: expected ${expected || 'INVALID'}, got ${raw[15]}`,
      };
    }
    return {
      valid: true,
      normalized: raw,
      issuingOffice: raw.slice(0, 2),
      objectType: raw[2],
    };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

/**
 * NFPA 59A / EN 1473 Cryogenic OT Asset ID (e.g. LNG-SABINE-TANK-0101, LNG-GATE-SSL-0002).
 */
export function validateLngAssetId(id) {
  const raw = String(id ?? '').trim().toUpperCase();
  const m = raw.match(/^LNG-([A-Z0-9]{2,8})-(TRAIN|TANK|JETTY|FSRU|BOG|SIS|ORV|SSL|FLARE)-(\d{3,5})$/);
  if (!m) {
    return {
      valid: false,
      error: 'Asset ID must match LNG-<SITE>-<TRAIN|TANK|JETTY|FSRU|BOG|SIS|ORV|SSL|FLARE>-<NNN>',
    };
  }
  return { valid: true, normalized: raw, siteCode: m[1], subsystem: m[2], sequence: m[3] };
}

// ---------------------------------------------------------------------------
// 2. MULTI-JURISDICTION REGULATORY SCOPE & HAZARD CLASSIFIER
// ---------------------------------------------------------------------------

/**
 * Deterministic classifier for LNG Liquefaction, Regasification, FSRU,
 * Peak-Shaving & Bunkering Facilities.
 * Exact BigInt LNG mass calculation (450 kg/m³ nominal liquid density).
 */
export function classifyLngFacility(input) {
  const facilityType = String(input.facilityType || 'REGAS_IMPORT').toUpperCase();
  const jurisdiction = String(input.jurisdiction || 'US').toUpperCase();
  const storageM3 = Math.max(0, Math.round(Number(input.storageCapacityM3 || 0)));
  const mtpa = Math.max(0, Number(input.throughputMtpa || 0));
  const waterfrontMarine = Boolean(input.waterfrontMarine ?? (facilityType !== 'PEAK_SHAVING'));
  const fsruOffshore = facilityType === 'FSRU_OFFSHORE' || Boolean(input.fsruOffshore);

  // Exact BigInt LNG mass in kg (450 kg per m³ nominal cryogenic LNG at -162°C)
  const lngMassKg = BigInt(storageM3) * 450n;
  const lngMassTonnes = lngMassKg / 1000n;

  // EU Seveso III (2012/18/EU Annex I Part 2 Entry 18: Liquefied flammable gases / Natural Gas)
  // Lower-tier: >= 50 tonnes; Upper-tier: >= 200 tonnes
  let sevesoTier = 'BELOW_THRESHOLD';
  if (lngMassTonnes >= 200n) sevesoTier = 'UPPER_TIER';
  else if (lngMassTonnes >= 50n) sevesoTier = 'LOWER_TIER';

  const frameworks = new Set(['NFPA 59A:2023', 'IEC 62443-3-3', 'IEC 61511 SIS']);
  if (waterfrontMarine) frameworks.add('SIGTTO / OCIMF SSL');
  if (fsruOffshore) frameworks.add('IACS UR E26/E27 (FSRU Marine OT)');

  if (jurisdiction === 'US' || jurisdiction === 'GLOBAL') {
    frameworks.add('US PHMSA 49 CFR Part 193');
    if (waterfrontMarine) frameworks.add('USCG 33 CFR Part 127 (Waterfront LNG)');
    if (facilityType === 'LIQUEFACTION_EXPORT' || facilityType === 'REGAS_IMPORT' || mtpa >= 0.5) {
      frameworks.add('US FERC 18 CFR Part 380');
    }
    frameworks.add('US CISA CIRCIA / TSA Security Directives');
  }

  if (jurisdiction === 'EU' || jurisdiction === 'UK' || jurisdiction === 'GLOBAL') {
    frameworks.add('EN 1473 / ISO 16903');
    frameworks.add('EU NIS2 Annex I Sector 1(d) Gas/LNG (Essential Entity)');
    frameworks.add('EU CER Directive (EU 2022/2557)');
    frameworks.add('EU Methane Regulation (EU 2024/1787 Art. 14 LDAR)');
    if (sevesoTier !== 'BELOW_THRESHOLD') {
      frameworks.add(`EU Seveso III (2012/18/EU) ${sevesoTier}`);
    }
  }

  let riskTier = 'STANDARD_REGULATED';
  let requiredIec62443Sl = 'SL-2';
  let requiredSisSil = 'SIL-2';
  let inspectionIntervalDays = 365;

  if (
    sevesoTier === 'UPPER_TIER' ||
    mtpa >= 2.0 ||
    storageM3 >= 100000 ||
    facilityType === 'LIQUEFACTION_EXPORT' ||
    fsruOffshore
  ) {
    riskTier = 'CRITICAL_UPPER_TIER';
    requiredIec62443Sl = 'SL-3';
    requiredSisSil = 'SIL-3 (Tank LSHH / SSL ESD) / SIL-2 (Process)';
    inspectionIntervalDays = 180;
  } else if (sevesoTier === 'LOWER_TIER' || waterfrontMarine || mtpa >= 0.2) {
    riskTier = 'HIGH_ESSENTIAL';
    requiredIec62443Sl = 'SL-3';
    requiredSisSil = 'SIL-2';
    inspectionIntervalDays = 270;
  }

  return {
    facilityType,
    jurisdiction,
    storageCapacityM3: storageM3,
    throughputMtpa: mtpa,
    waterfrontMarine,
    fsruOffshore,
    lngMassKg: lngMassKg.toString(),
    lngMassTonnes: lngMassTonnes.toString(),
    sevesoTier,
    riskTier,
    requiredIec62443Sl,
    requiredSisSil,
    inspectionIntervalDays,
    applicableFrameworks: Array.from(frameworks),
  };
}

// ---------------------------------------------------------------------------
// 3. FIVE-HARD-BLOCK CRYOGENIC SAFETY-PLC, SIGTTO SSL & TANK ROLLOVER GATE
// ---------------------------------------------------------------------------

export function evaluateSafetyPlcGate(input) {
  const blocks = [];

  // HB-LNG-01: SIGTTO Ship-Shore Safety Link (SSL) ESD-1 / ESD-2 & Loading-Arm PERC Interlock
  const ssl = input.shipShoreLink || {};
  const hb01Issues = [];
  if (ssl.waterfrontActive !== false) {
    if (!ssl.hardwiredFiberOrPneumaticSsl) {
      hb01Issues.push('Missing hard-wired fiber-optic or pneumatic SIGTTO Ship-Shore Safety Link (SSL)');
    }
    if (Number(ssl.esd1LiquidClosureSec ?? 999) > 30) {
      hb01Issues.push(`ESD-1 liquid valve closure (${ssl.esd1LiquidClosureSec ?? 'N/A'}s) exceeds SIGTTO 30s limit`);
    }
    if (Number(ssl.esd1VaporClosureSec ?? 999) > 60) {
      hb01Issues.push(`ESD-1 vapor valve closure (${ssl.esd1VaporClosureSec ?? 'N/A'}s) exceeds SIGTTO 60s limit`);
    }
    if (!ssl.esd2PercDryBreakEnabled || Number(ssl.esd2PercReleaseSec ?? 999) > 5) {
      hb01Issues.push('ESD-2 Marine Loading Arm PERC dry-break release missing or > 5s');
    }
    if (ssl.wanLoadingArmActuationEnabled) {
      hb01Issues.push('Direct WAN/remote actuation of marine loading-arm couplers is strictly forbidden');
    }
  }
  blocks.push({
    code: 'HB-LNG-01',
    name: 'SIGTTO Ship-Shore Safety Link (SSL) ESD-1/ESD-2 & PERC Interlock',
    standard: 'SIGTTO ESD / USCG 33 CFR 127.205 / EN 1474',
    passed: hb01Issues.length === 0,
    issues: hb01Issues,
  });

  // HB-LNG-02: Cryogenic Safety-PLC Air-Gap & Physical RUN Key-Switch
  const plc = input.safetyPlc || {};
  const hb02Issues = [];
  if (String(plc.keySwitchPosition || '').toUpperCase() !== 'RUN') {
    hb02Issues.push(`Safety-PLC physical key-switch is '${plc.keySwitchPosition || 'UNKNOWN'}', must be locked in RUN`);
  }
  if (!plc.hardwareDataDiodeOrSl3Dmz) {
    hb02Issues.push('Missing IEC 62443 SL-3+ hardware data diode or unidirectional DMZ to SIS');
  }
  if (plc.rogueCellularOrVpnModemDetected) {
    hb02Issues.push('Unauthorized cellular/VPN modem detected on cryogenic SIS/BPCS network');
  }
  if (plc.directCorporateItRoute) {
    hb02Issues.push('Direct routable path from Corporate IT to Cryogenic Safety-PLC detected');
  }
  blocks.push({
    code: 'HB-LNG-02',
    name: 'Cryogenic Safety-PLC Air-Gap & Physical RUN Key-Switch',
    standard: 'IEC 61511 SIS / IEC 62443-3-3 SL-3 / PHMSA 49 CFR 193',
    passed: hb02Issues.length === 0,
    issues: hb02Issues,
  });

  // HB-LNG-03: Full-Containment Cryogenic Tank Overfill, Overpressure & Rollover Protection
  const tank = input.cryoTank || {};
  const hb03Issues = [];
  if (!tank.independentSil2Lshh) {
    hb03Issues.push('Missing independent SIL-2+ High-High Level (LSHH) shutdown separate from BPCS/LTG');
  }
  if (!tank.dualPressureTransmittersAndPsv) {
    hb03Issues.push('Dual independent tank pressure transmitters and mechanical PSV relief required');
  }
  if (!tank.ltdStratificationProfilerActive) {
    hb03Issues.push('LTD (Level-Temperature-Density) stratification rollover profiler is offline/disabled');
  }
  if (tank.tankRolloverInterlockBypassed) {
    hb03Issues.push('Tank rollover emergency circulation / BOG flare interlock is bypassed');
  }
  blocks.push({
    code: 'HB-LNG-03',
    name: 'Full-Containment Cryogenic Tank Overfill, Overpressure & Rollover Protection',
    standard: 'NFPA 59A §7.4 / EN 1473 / PHMSA 49 CFR 193.2167',
    passed: hb03Issues.length === 0,
    issues: hb03Issues,
  });

  // HB-LNG-04: Cryogenic Spill, CH4 LEL Gas & Cold-Box Fire/Deluge SIS Interlock
  const gas = input.gasFireSis || {};
  const hb04Issues = [];
  if (!gas.hardwiredCh4LelEsd) {
    hb04Issues.push('IR/Open-Path CH4 LEL gas detection must be hard-wired to SIL-2+ ESD');
  }
  if (Number(gas.ch4AlarmLelPct ?? 100) > 20) {
    hb04Issues.push(`CH4 gas alarm setpoint (${gas.ch4AlarmLelPct ?? 'N/A'}% LEL) exceeds 20% LEL limit`);
  }
  if (Number(gas.ch4TripLelPct ?? 100) > 40) {
    hb04Issues.push(`CH4 ESD trip setpoint (${gas.ch4TripLelPct ?? 'N/A'}% LEL) exceeds 40% LEL limit`);
  }
  if (!gas.cryoSpillTroughRtdActive || Number(gas.cryoSpillTripTempC ?? 0) > -100) {
    hb04Issues.push('Cryogenic liquid spill trough RTD detector inactive or trip setpoint > -100°C');
  }
  if (!gas.delugeHighExpFoamArmed) {
    hb04Issues.push('Water-curtain / high-expansion foam deluge system is disarmed or bypassed');
  }
  blocks.push({
    code: 'HB-LNG-04',
    name: 'Cryogenic Spill, CH4 LEL Gas & Cold-Box Fire/Deluge SIS Interlock',
    standard: 'NFPA 59A Ch. 16 / USCG 33 CFR 127.601 / PHMSA 193.2801',
    passed: hb04Issues.length === 0,
    issues: hb04Issues,
  });

  // HB-LNG-05: MR/BOG Compressor Antisurge, Cold-Box BAHX Thermal-Shock & FSRU Vaporizer Freeze-Trip
  const proc = input.processInterlocks || {};
  const hb05Issues = [];
  if (!proc.compressorAntisurgeOverspeedHardwired) {
    hb05Issues.push('MR/BOG compressor hard-wired antisurge & overspeed trip missing');
  }
  if (Number(proc.bahxCooldownRateCPerMin ?? 99) > 2.0) {
    hb05Issues.push(`Cold-box BAHX cooldown rate (${proc.bahxCooldownRateCPerMin}°C/min) exceeds 2.0°C/min thermal-shock limit`);
  }
  if (Number(proc.bahxMaxStreamDeltaTC ?? 999) > 30) {
    hb05Issues.push(`Cold-box BAHX stream ΔT (${proc.bahxMaxStreamDeltaTC}°C) exceeds 30°C limit`);
  }
  if (proc.hasVaporizer && !proc.vaporizerFreezeProtectionActive) {
    hb05Issues.push('FSRU/ORV/IFV seawater-glycol vaporizer freeze-trip protection is inactive');
  }
  blocks.push({
    code: 'HB-LNG-05',
    name: 'MR/BOG Compressor Antisurge, BAHX Thermal-Shock & Vaporizer Freeze-Trip',
    standard: 'ALPEMA / API 617 / NFPA 59A / IEC 61511',
    passed: hb05Issues.length === 0,
    issues: hb05Issues,
  });

  const failedBlocks = blocks.filter((b) => !b.passed);
  const verdict = failedBlocks.length === 0 ? 'PASS' : 'BLOCKED';
  const passedCount = blocks.length - failedBlocks.length;
  const safetyScorePct = Math.round((passedCount / blocks.length) * 100);

  return {
    verdict,
    passedCount,
    totalBlocks: blocks.length,
    safetyScorePct,
    failedBlockCodes: failedBlocks.map((b) => b.code),
    blocks,
    evaluatedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 4. SIGNED CRYOGENIC PLC / ESD / SSL FIRMWARE OTA GATE
// ---------------------------------------------------------------------------

const ALLOWED_SIG_ALGS = new Set(['ED25519', 'ECDSA-P256', 'ECDSA-P384', 'RSA-PSS-2048', 'RSA-PSS-4096']);
const ALLOWED_SBOM_FORMATS = new Set(['CYCLONEDX-1.5', 'CYCLONEDX-1.6', 'SPDX-2.3', 'SPDX-3.0']);

export function evaluateFirmwareOtaGate(input, options = {}) {
  if (options.globalEmergencyFreeze) {
    return {
      verdict: 'FROZEN',
      httpStatus: 451,
      reasons: ['Global Emergency Freeze Kill-Switch is ACTIVE — all cryogenic OT firmware deployments suspended'],
      evaluatedAt: new Date().toISOString(),
    };
  }

  const reasons = [];
  const sigAlg = String(input.signatureAlgorithm || '').toUpperCase();
  if (!ALLOWED_SIG_ALGS.has(sigAlg)) {
    reasons.push(`Unsupported firmware signature algorithm '${sigAlg || 'NONE'}'; allowed: ${Array.from(ALLOWED_SIG_ALGS).join(', ')}`);
  }
  if (!input.signatureVerified) {
    reasons.push('Cryptographic firmware signature verification failed or missing');
  }
  if (!/^[a-fA-F0-9]{64}$/.test(String(input.sha256Digest || ''))) {
    reasons.push('Invalid SHA-256 firmware binary digest (must be 64 hex chars)');
  }
  const sbomFmt = String(input.sbomFormat || '').toUpperCase();
  if (!ALLOWED_SBOM_FORMATS.has(sbomFmt)) {
    reasons.push(`Valid CycloneDX or SPDX SBOM required (got '${sbomFmt || 'NONE'}')`);
  }
  if (Number(input.cisaKevCount ?? 0) > 0) {
    reasons.push(`Firmware contains ${input.cisaKevCount} CISA KEV known-exploited vulnerabilities (must be 0)`);
  }
  if (Number(input.unmitigatedCriticalCveCount ?? 0) > 0) {
    reasons.push(`Firmware contains ${input.unmitigatedCriticalCveCount} unmitigated Critical CVEs (must be 0)`);
  }
  if (!input.hilEsdPassed || Number(input.hilEsdTripMs ?? 9999) > 500) {
    reasons.push(`Hardware-in-the-Loop (HIL) ESD-1/ESD-2 logic-solver proof failed or exceeded 500ms (${input.hilEsdTripMs ?? 'N/A'}ms)`);
  }
  if (Number(input.canaryPercent ?? 100) > 10) {
    reasons.push(`Canary rollout (${input.canaryPercent}%) exceeds 10% non-critical limit`);
  }

  // Cargo-Free / Inerted-Warm-Up Maintenance Gate (Critical LNG physical precondition)
  const maint = input.maintenanceGate || {};
  if (maint.lngCarrierBerthed) {
    reasons.push('Cargo-Free Maintenance Gate violation: LNG carrier currently berthed at jetty');
  }
  if (!maint.loadingArmsDisconnectedAndN2Purged) {
    reasons.push('Cargo-Free Maintenance Gate violation: Marine loading arms not disconnected & N2-purged');
  }
  if (Number(maint.trainPressureBarG ?? 999) > 0.5) {
    reasons.push(`Train not depressurized (current ${maint.trainPressureBarG ?? 'N/A'} bar(g), must be <= 0.5 bar(g))`);
  }
  if (!maint.mechanicalEsdBypassLockedOut) {
    reasons.push('Mechanical ESD bypass lockout/tagout (LOTO) not confirmed');
  }
  if (!input.dualControlApproved) {
    reasons.push('Dual-control 2FA TOTP approval from independent Safety Officer required');
  }

  return {
    verdict: reasons.length === 0 ? 'APPROVED' : 'BLOCKED',
    httpStatus: reasons.length === 0 ? 200 : 423,
    firmwareVersion: input.firmwareVersion || 'unknown',
    targetAssetId: input.targetAssetId || null,
    signatureAlgorithm: sigAlg,
    sbomFormat: sbomFmt,
    hilEsdTripMs: Number(input.hilEsdTripMs ?? 0),
    reasons,
    evaluatedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 5. EXACT BIGINT CRYOGENIC PHYSICS, TANK ROLLOVER & METHANE TELEMETRY ENGINE
// ---------------------------------------------------------------------------

/**
 * Evaluates cryogenic tank thermodynamics, stratification rollover risk,
 * flatline/replay sensor tampering, pressure/vacuum bounds, EU Methane Reg
 * flare destruction efficiency, and exact BigInt LNG cargo/sendout valuation.
 */
export function evaluateCryogenicTelemetry(input) {
  const anomalies = [];
  let status = 'NOMINAL';

  // Temperatures scaled to milli-Celsius (exact BigInt)
  const tempTopMC = BigInt(Math.round(Number(input.tempTopC ?? -161.5) * 1000));
  const tempBottomMC = BigInt(Math.round(Number(input.tempBottomC ?? -161.2) * 1000));
  const deltaTempMC = tempBottomMC - tempTopMC; // positive means warmer bottom layer!

  // Densities scaled to milli-kg/m³ (exact BigInt; LNG typical 420–475 kg/m³)
  const rhoTopMKg = BigInt(Math.round(Number(input.densityTopKgM3 ?? 448.0) * 1000));
  const rhoBottomMKg = BigInt(Math.round(Number(input.densityBottomKgM3 ?? 453.5) * 1000));
  const deltaRhoMKg = rhoBottomMKg - rhoTopMKg; // stratification margin

  // Pressure in tenths of mbar(g) (exact BigInt)
  const pressureTenthMbar = BigInt(Math.round(Number(input.tankPressureMbarG ?? 110) * 10));
  const mawpTenthMbar = BigInt(Math.round(Number(input.tankMawpMbarG ?? 290) * 10));

  // 1. Cryogenic Thermodynamic Saturation Envelope Physics Spoof Detector
  // Atmospheric LNG saturation boiling point is ~-162°C (-164.5°C to -156.0°C realistic tank envelope)
  if (tempTopMC < -165000n || tempTopMC > -155000n || tempBottomMC < -165000n || tempBottomMC > -155000n) {
    anomalies.push({
      code: 'CRYO_TEMP_PHYSICS_SPOOF',
      severity: 'CRITICAL',
      message: `Cryogenic temperature (${Number(tempTopMC) / 1000}°C / ${Number(tempBottomMC) / 1000}°C) outside physical LNG saturation envelope [-165°C, -155°C]`,
    });
  }
  if (rhoTopMKg < 410000n || rhoTopMKg > 485000n || rhoBottomMKg < 410000n || rhoBottomMKg > 485000n) {
    anomalies.push({
      code: 'LNG_DENSITY_PHYSICS_SPOOF',
      severity: 'CRITICAL',
      message: `LNG density (${Number(rhoTopMKg) / 1000} / ${Number(rhoBottomMKg) / 1000} kg/m³) violates physical hydrocarbon density bounds [410, 485] kg/m³`,
    });
  }

  // 2. Flatline / Replay-Freeze Sensor Tamper Detector
  const recentSamples = Array.isArray(input.recentPressureSamplesMbarG)
    ? input.recentPressureSamplesMbarG
    : [];
  let replayFreezeDetected = false;
  if (recentSamples.length >= 4) {
    const first = Number(recentSamples[0]);
    if (recentSamples.every((v) => Number(v) === first)) {
      replayFreezeDetected = true;
      anomalies.push({
        code: 'SENSOR_REPLAY_FREEZE_TAMPER',
        severity: 'CRITICAL',
        message: `Identical flatline reading (${first} mbar(g)) across ${recentSamples.length} consecutive samples — potential PLC/SCADA sensor replay attack`,
      });
    }
  }

  // 3. Tank Stratification & Rollover Hazard Engine (Exact BigInt)
  // Boil-Off Rate in basis points per day (1 bp = 0.01%/day; typical 5–15 bps = 0.05%–0.15%/day)
  const baselineBorBps = BigInt(Math.max(1, Math.round(Number(input.baselineBorPctPerDay ?? 0.08) * 100)));
  const actualBorBps = BigInt(Math.max(0, Math.round(Number(input.actualBorPctPerDay ?? 0.08) * 100)));
  const bogSurgeRatioBps = (actualBorBps * 10000n) / baselineBorBps; // 15000 = 1.50x

  let rolloverRisk = 'LOW';
  if ((deltaRhoMKg <= 2000n && deltaTempMC >= 500n) || bogSurgeRatioBps >= 15000n) {
    rolloverRisk = 'ROLLOVER_IMMINENT_ESD';
    anomalies.push({
      code: 'TANK_ROLLOVER_IMMINENT',
      severity: 'CRITICAL',
      message: `Imminent LNG tank rollover: Δρ=${Number(deltaRhoMKg) / 1000} kg/m³, ΔT=${Number(deltaTempMC) / 1000}°C, BOG surge=${Number(bogSurgeRatioBps) / 10000}x baseline`,
    });
  } else if (deltaRhoMKg <= 4000n && deltaTempMC >= 300n) {
    rolloverRisk = 'STRATIFIED_WATCH';
    anomalies.push({
      code: 'TANK_STRATIFICATION_WATCH',
      severity: 'HIGH',
      message: `LNG stratification narrowing: Δρ=${Number(deltaRhoMKg) / 1000} kg/m³, ΔT=${Number(deltaTempMC) / 1000}°C — initiate bottom-to-top recirculation`,
    });
  }

  // 4. Tank Pressure & Vacuum Breaker Integrity
  if (pressureTenthMbar < -50n) {
    anomalies.push({
      code: 'TANK_VACUUM_BREACH',
      severity: 'CRITICAL',
      message: `Tank pressure (${Number(pressureTenthMbar) / 10} mbar(g)) below -5.0 mbar(g) vacuum collapse threshold`,
    });
  } else if (pressureTenthMbar >= (mawpTenthMbar * 90n) / 100n) {
    anomalies.push({
      code: 'TANK_OVERPRESSURE_PSV_MARGIN',
      severity: 'CRITICAL',
      message: `Tank pressure (${Number(pressureTenthMbar) / 10} mbar(g)) >= 90% of MAWP (${Number(mawpTenthMbar) / 10} mbar(g))`,
    });
  }

  // 5. EU Methane Regulation (EU 2024/1787) Flare DRE & Fugitive Methane Accounting
  const flareDreBps = BigInt(Math.round(Number(input.flareDrePct ?? 99.5) * 100)); // 9950 = 99.50%
  const bogFlaredKg = BigInt(Math.max(0, Math.round(Number(input.bogFlaredKg ?? 0))));
  const directVentedCh4Kg = BigInt(Math.max(0, Math.round(Number(input.directVentedCh4Kg ?? 0))));
  // Uncombusted methane slip from flare: bogFlaredKg * (10000 - flareDreBps) / 10000
  const flareSlipCh4Kg = (bogFlaredKg * (10000n - flareDreBps)) / 10000n;
  const totalCh4EmittedKg = directVentedCh4Kg + flareSlipCh4Kg;
  // IPCC AR6 GWP-100 for fossil CH4 = 29.8 (scaled x10 = 298 -> divide by 10 for kg CO2e)
  const co2eGwp100Kg = (totalCh4EmittedKg * 298n) / 10n;
  // IPCC AR6 GWP-20 for fossil CH4 = 82.5 (scaled x10 = 825 -> divide by 10 for kg CO2e)
  const co2eGwp20Kg = (totalCh4EmittedKg * 825n) / 10n;

  if (flareDreBps < 9800n && bogFlaredKg > 0n) {
    anomalies.push({
      code: 'EU_METHANE_FLARE_DRE_BREACH',
      severity: 'HIGH',
      message: `Flare destruction efficiency (${Number(flareDreBps) / 100}%) below EU 2024/1787 98.0% mandatory floor`,
    });
  }
  if (directVentedCh4Kg > 500n) {
    anomalies.push({
      code: 'UNPLANNED_METHANE_VENTING',
      severity: 'HIGH',
      message: `Direct methane venting (${directVentedCh4Kg} kg) triggers EU 2024/1787 Art. 15/16 emergency notification`,
    });
  }

  // 6. Exact BigInt Cargo & Sendout Valuation
  // 1 m³ LNG ≈ 22.30 MMBtu (2230 centi-MMBtu)
  const volumeM3 = BigInt(Math.max(0, Math.round(Number(input.cargoOrSendoutVolumeM3 ?? 0))));
  const energyCentiMmbtu = volumeM3 * 2230n;
  const energyMmbtu = energyCentiMmbtu / 100n;
  const priceUsdCentsPerMmbtu = BigInt(Math.max(0, Math.round(Number(input.lngPriceUsdPerMmbtu ?? 12.5) * 100)));
  const cargoValueUsdCents = (energyCentiMmbtu * priceUsdCentsPerMmbtu) / 100n;

  if (anomalies.some((a) => a.severity === 'CRITICAL')) status = 'CRITICAL_TRIP';
  else if (anomalies.length > 0) status = 'WARNING';

  return {
    status,
    rolloverRisk,
    replayFreezeDetected,
    thermodynamics: {
      tempTopC: Number(tempTopMC) / 1000,
      tempBottomC: Number(tempBottomMC) / 1000,
      deltaTempC: Number(deltaTempMC) / 1000,
      densityTopKgM3: Number(rhoTopMKg) / 1000,
      densityBottomKgM3: Number(rhoBottomMKg) / 1000,
      deltaDensityKgM3: Number(deltaRhoMKg) / 1000,
      tankPressureMbarG: Number(pressureTenthMbar) / 10,
      tankMawpMbarG: Number(mawpTenthMbar) / 10,
      bogSurgeMultiplier: Number(bogSurgeRatioBps) / 10000,
    },
    methaneCompliance: {
      flareDrePct: Number(flareDreBps) / 100,
      bogFlaredKg: bogFlaredKg.toString(),
      flareSlipCh4Kg: flareSlipCh4Kg.toString(),
      directVentedCh4Kg: directVentedCh4Kg.toString(),
      totalCh4EmittedKg: totalCh4EmittedKg.toString(),
      co2eGwp100Kg: co2eGwp100Kg.toString(),
      co2eGwp20Kg: co2eGwp20Kg.toString(),
    },
    valuation: {
      volumeM3: volumeM3.toString(),
      energyMmbtu: energyMmbtu.toString(),
      priceUsdPerMmbtu: Number(priceUsdCentsPerMmbtu) / 100,
      cargoValueUsdCents: cargoValueUsdCents.toString(),
      cargoValueUsdFormatted: `$${(Number(cargoValueUsdCents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
    },
    anomalies,
    evaluatedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 6. CYBER-PHYSICAL & LNG RELEASE INCIDENT STUDIO (STATUTORY CLOCKS + BIGINT FINES)
// ---------------------------------------------------------------------------

export function evaluateLngIncident(input) {
  const detectedMs = input.detectedAt ? Date.parse(input.detectedAt) : Date.now();
  const safeDetectedMs = Number.isFinite(detectedMs) ? detectedMs : Date.now();
  const severity = String(input.severity || 'MAJOR').toUpperCase();
  const jurisdiction = String(input.jurisdiction || 'GLOBAL').toUpperCase();
  const outageDays = BigInt(Math.max(1, Math.round(Number(input.outageDays ?? 1))));
  const delayedVessels = BigInt(Math.max(0, Math.round(Number(input.delayedLngCarriers ?? 0))));
  const demurrageUsdPerDayCents = BigInt(Math.max(0, Math.round(Number(input.vesselDemurrageUsdPerDay ?? 110000) * 100)));
  const curtailedMmbtuPerDay = BigInt(Math.max(0, Math.round(Number(input.curtailedMmbtuPerDay ?? 0))));
  const marginUsdPerMmbtuCents = BigInt(Math.max(0, Math.round(Number(input.marginUsdPerMmbtu ?? 3.5) * 100)));
  const globalTurnoverEur = BigInt(Math.max(0, Math.round(Number(input.globalTurnoverEur ?? 0))));
  const ventedCh4Kg = BigInt(Math.max(0, Math.round(Number(input.ventedCh4Kg ?? 0))));

  const addMinutes = (min) => new Date(safeDetectedMs + min * 60000).toISOString();

  const statutoryClocks = [
    {
      clock: 'AHJ_COTP_15M',
      authority: 'Local Fire / AHJ & USCG Captain of the Port (COTP)',
      deadlineAt: addMinutes(15),
      mandatory: true,
    },
    {
      clock: 'PHMSA_USCG_NRC_1H',
      authority: 'USCG NRC (33 CFR 127.015) & PHMSA NRC (49 CFR 191.5 / 193)',
      deadlineAt: addMinutes(60),
      mandatory: jurisdiction === 'US' || jurisdiction === 'GLOBAL',
    },
    {
      clock: 'NIS2_CISA_24H',
      authority: 'EU NIS2 Early Warning & US CISA CIRCIA Cyber Notification',
      deadlineAt: addMinutes(24 * 60),
      mandatory: true,
    },
    {
      clock: 'NIS2_FERC_72H',
      authority: 'EU NIS2 CSIRT Assessment & FERC Significant Incident Filing',
      deadlineAt: addMinutes(72 * 60),
      mandatory: true,
    },
    {
      clock: 'PHMSA_NIS2_30D',
      authority: 'PHMSA Form F 7100.3 Written Report & EU NIS2 Final Root-Cause Report',
      deadlineAt: addMinutes(30 * 24 * 60),
      mandatory: true,
    },
  ];

  // Exact BigInt Statutory Penalties
  // US PHMSA 49 U.S.C. § 60122: $266,015/day capped at $2,660,135
  const phmsaDailyCents = 26601500n;
  const phmsaCapCents = 266013500n;
  let phmsaPenaltyUsdCents = 0n;
  if (jurisdiction === 'US' || jurisdiction === 'GLOBAL') {
    const rawPhmsa = phmsaDailyCents * outageDays;
    phmsaPenaltyUsdCents = rawPhmsa > phmsaCapCents ? phmsaCapCents : rawPhmsa;
  }

  // USCG 33 CFR Part 127 / 46 U.S.C. § 70036: $117,608/day waterfront LNG civil penalty
  const uscgDailyCents = 11760800n;
  const uscgPenaltyUsdCents =
    (jurisdiction === 'US' || jurisdiction === 'GLOBAL') && input.waterfrontMarine !== false
      ? uscgDailyCents * outageDays
      : 0n;

  // LNG Carrier Demurrage + Sendout/Liquefaction Curtailment Loss
  const demurrageLossUsdCents = delayedVessels * demurrageUsdPerDayCents * outageDays;
  const curtailmentLossUsdCents = curtailedMmbtuPerDay * marginUsdPerMmbtuCents * outageDays;

  // EU NIS2 Essential Entity Ceiling: max(€10,000,000, 2% global turnover)
  let nis2MaxFineEur = 0n;
  if (jurisdiction === 'EU' || jurisdiction === 'GLOBAL') {
    const twoPct = (globalTurnoverEur * 2n) / 100n;
    nis2MaxFineEur = twoPct > 10000000n ? twoPct : 10000000n;
  }

  // EU Methane Regulation (EU 2024/1787) Penalty Estimate (€850/tonne CH4 vented proxy)
  const methanePenaltyEur =
    jurisdiction === 'EU' || jurisdiction === 'GLOBAL' ? (ventedCh4Kg * 850n) / 1000n : 0n;

  const totalUsdExposureCents =
    phmsaPenaltyUsdCents + uscgPenaltyUsdCents + demurrageLossUsdCents + curtailmentLossUsdCents;
  const totalEurExposure = nis2MaxFineEur + methanePenaltyEur;

  return {
    severity,
    jurisdiction,
    detectedAt: new Date(safeDetectedMs).toISOString(),
    statutoryClocks,
    financialExposure: {
      phmsaPenaltyUsdCents: phmsaPenaltyUsdCents.toString(),
      uscgPenaltyUsdCents: uscgPenaltyUsdCents.toString(),
      demurrageLossUsdCents: demurrageLossUsdCents.toString(),
      curtailmentLossUsdCents: curtailmentLossUsdCents.toString(),
      totalUsdExposureCents: totalUsdExposureCents.toString(),
      totalUsdFormatted: `$${(Number(totalUsdExposureCents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
      nis2MaxFineEur: nis2MaxFineEur.toString(),
      methanePenaltyEur: methanePenaltyEur.toString(),
      totalEurExposure: totalEurExposure.toString(),
      totalEurFormatted: `€${Number(totalEurExposure).toLocaleString('en-US')}`,
    },
  };
}
