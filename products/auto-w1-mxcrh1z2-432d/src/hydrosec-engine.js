/**
 * HydroSecForge Domain Compliance, Hydraulics Physics, Safety-PLC Air-Gap & Incident Engine
 * Covers:
 *  - US FERC 18 CFR Part 12 Subpart D (Part 12D: ODSP, 5-yr PI, 10-yr CA, PFMA, EAP)
 *  - USACE National Inventory of Dams (NID / ER 1110-2-1156) & FEMA Hazard Classification
 *  - NERC CIP-002-5.1a / CIP-007 / CIP-008 / CIP-010 Bulk Electric System (BES) Hydro Assets
 *  - ICOLD Bulletin 154 & 194 (Large Dam Safety & Cyber-Physical Instrumentation)
 *  - EU NIS2 Directive Annex I Sector 1(a) Electricity & EU CER Directive (EU 2022/2557)
 *  - IEC 62443-3-3 / IEC 61511 SIS / IEEE C37.102 Hydroelectric Generator & Spillway Controls
 *
 * Zero external dependencies — deterministic pure JS + exact BigInt integer arithmetic.
 */

const US_POSTAL_CODES = new Set([
  'AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'FL', 'GA',
  'HI', 'ID', 'IL', 'IN', 'IA', 'KS', 'KY', 'LA', 'ME', 'MD',
  'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH', 'NJ',
  'NM', 'NY', 'NC', 'ND', 'OH', 'OK', 'OR', 'PA', 'RI', 'SC',
  'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA', 'WV', 'WI', 'WY',
  'DC', 'PR', 'VI', 'GU', 'AS', 'MP',
]);

const EIC_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-';
const EIC_OBJECT_TYPES = new Set(['X', 'Y', 'Z', 'W', 'T', 'A', 'V']);

/**
 * Compute ENTSO-E 16-char EIC Mod-37 check character for a 15-char prefix.
 */
export function computeEicCheckChar(prefix15) {
  const clean = String(prefix15).toUpperCase();
  if (clean.length !== 15) return null;
  let sum = 0;
  for (let i = 0; i < 15; i += 1) {
    const val = EIC_ALPHABET.indexOf(clean[i]);
    if (val === -1) return null;
    sum += (16 - i) * val;
  }
  const checkVal = 36 - ((sum - 1) % 37);
  if (checkVal === 36) return null; // '-' is invalid as check character per ENTSO-E EIC spec
  return EIC_ALPHABET[checkVal];
}

export function generateValidEic(lioPrefix = '10', objectType = 'W', body12 = 'HYDRO0000001') {
  const lio = String(lioPrefix).toUpperCase().slice(0, 2).padStart(2, '0');
  const obj = EIC_OBJECT_TYPES.has(String(objectType).toUpperCase()) ? String(objectType).toUpperCase() : 'W';
  const baseBody = String(body12).toUpperCase().replace(/[^0-9A-Z-]/g, '0').slice(0, 12).padEnd(12, '0');
  // If check char lands on invalid '-', bump last character deterministically
  for (let attempt = 0; attempt < 36; attempt += 1) {
    const candidateBody =
      attempt === 0 ? baseBody : `${baseBody.slice(0, 11)}${EIC_ALPHABET[attempt]}`;
    const prefix15 = `${lio}${obj}${candidateBody}`;
    const check = computeEicCheckChar(prefix15);
    if (check) return `${prefix15}${check}`;
  }
  throw new Error('Unable to generate valid EIC');
}

export function validateEic(code) {
  if (typeof code !== 'string') return { valid: false, reason: 'EIC must be a string' };
  const clean = code.trim().toUpperCase();
  if (clean.length !== 16) return { valid: false, reason: 'ENTSO-E EIC must be exactly 16 characters' };
  if (!/^[0-9A-Z]{2}[XYZWTAV][0-9A-Z-]{12}[0-9A-Z]$/.test(clean)) {
    return { valid: false, reason: 'Invalid EIC structure (LL + ObjectType + 12 body + CheckChar)' };
  }
  const expected = computeEicCheckChar(clean.slice(0, 15));
  if (!expected || expected !== clean[15]) {
    return { valid: false, reason: `Invalid ENTSO-E Mod-37 check character (expected ${expected || 'none'})` };
  }
  return {
    valid: true,
    normalized: clean,
    lio: clean.slice(0, 2),
    objectType: clean[2],
    checkChar: clean[15],
  };
}

/**
 * Validate USACE National Inventory of Dams ID (NIDID): 2-letter US postal code + 5 digits (e.g. WA00263)
 */
export function validateNidId(nidId) {
  if (typeof nidId !== 'string') return { valid: false, reason: 'NIDID must be a string' };
  const clean = nidId.trim().toUpperCase();
  const match = clean.match(/^([A-Z]{2})(\d{5})$/);
  if (!match) return { valid: false, reason: 'NIDID must match <US_STATE><5_DIGITS> (e.g. WA00263)' };
  const [, state, serial] = match;
  if (!US_POSTAL_CODES.has(state)) {
    return { valid: false, reason: `Unknown US state/territory code in NIDID: ${state}` };
  }
  if (serial === '00000') {
    return { valid: false, reason: 'NIDID serial cannot be 00000' };
  }
  return { valid: true, normalized: clean, state, serial };
}

/**
 * Validate FERC Hydroelectric Project Number: P-NNNN or P-NNNNN with optional -NNN sub-docket
 */
export function validateFercProjectNumber(fercNo) {
  if (typeof fercNo !== 'string') return { valid: false, reason: 'FERC Project Number must be a string' };
  const clean = fercNo.trim().toUpperCase();
  const match = clean.match(/^P-(\d{3,5})(?:-(\d{3}))?$/);
  if (!match) return { valid: false, reason: 'FERC Project Number must match P-NNNNN or P-NNNNN-NNN' };
  const num = parseInt(match[1], 10);
  if (num <= 0) return { valid: false, reason: 'FERC Project Number must be positive' };
  return { valid: true, normalized: clean, projectNumber: num, subDocket: match[2] || null };
}

/**
 * Validate ICOLD World Register of Dams ID: <ISO2>-<5 digits> (e.g. CH-00142, US-04821)
 */
export function validateIcoldId(icoldId) {
  if (typeof icoldId !== 'string') return { valid: false, reason: 'ICOLD ID must be a string' };
  const clean = icoldId.trim().toUpperCase();
  const match = clean.match(/^([A-Z]{2})-(\d{5})$/);
  if (!match) return { valid: false, reason: 'ICOLD ID must match <ISO2>-<5_DIGITS> (e.g. CH-00142)' };
  if (match[2] === '00000') return { valid: false, reason: 'ICOLD serial cannot be 00000' };
  return { valid: true, normalized: clean, country: match[1], serial: match[2] };
}

/**
 * Validate EIA Plant Code (1-6 digit positive integer)
 */
export function validateEiaPlantCode(code) {
  const s = String(code ?? '').trim();
  if (!/^\d{1,6}$/.test(s) || parseInt(s, 10) <= 0) {
    return { valid: false, reason: 'EIA Plant Code must be a 1-6 digit positive integer' };
  }
  return { valid: true, normalized: s, numeric: parseInt(s, 10) };
}

/**
 * Validate Hydroelectric OT Asset ID:
 * Format: <SITE_2_4>-<TYPE>-<UNIT_2_8>
 * Allowed types: TURB, PSH, GATE, PEN, PIEZO, PLC, GOV, MIV, SUB
 */
export function validateHydroAssetId(assetId) {
  if (typeof assetId !== 'string') return { valid: false, reason: 'Hydro Asset ID must be a string' };
  const clean = assetId.trim().toUpperCase();
  const match = clean.match(/^([A-Z0-9]{2,4})-(TURB|PSH|GATE|PEN|PIEZO|PLC|GOV|MIV|SUB)-([A-Z0-9]{2,8})$/);
  if (!match) {
    return {
      valid: false,
      reason: 'Hydro Asset ID must match <SITE>-<TURB|PSH|GATE|PEN|PIEZO|PLC|GOV|MIV|SUB>-<CODE>',
    };
  }
  return { valid: true, normalized: clean, siteCode: match[1], assetType: match[2], unitCode: match[3] };
}

/**
 * Deterministic Multi-Jurisdiction Hydro Dam Regulatory Scope & Hazard Classifier
 */
export function classifyDamRegulatoryScope(dam) {
  const heightM = Number(dam.damHeightMeters || 0);
  const storageMm3 = Number(dam.reservoirCapacityMillionM3 || 0);
  const capacityMw = Number(dam.installedCapacityMw || 0);
  const hazard = String(dam.hazardPotential || 'HIGH').toUpperCase();
  const jurisdiction = String(dam.jurisdiction || 'US_FERC').toUpperCase();
  const isPumpedStorage = Boolean(dam.isPumpedStorage);
  const isBlackstart = Boolean(dam.isBlackstartResource);
  const populationAtRisk = Number(dam.downstreamPopulationAtRisk || 0);

  // ICOLD Large Dam definition: height >= 15m, OR (height 5-15m AND storage > 3.0 million m3)
  const icoldLargeDam = heightM >= 15 || (heightM >= 5 && storageMm3 > 3.0);

  // FERC 18 CFR Part 12 Subpart D applicability:
  // Height > 32.8 ft (10 m), OR storage > 2,000 acre-ft (~2.467 million m3), OR High Hazard Potential
  const fercPart12DApplicable =
    jurisdiction.includes('US') || jurisdiction.includes('FERC')
      ? heightM > 10 || storageMm3 > 2.467 || hazard === 'HIGH'
      : false;

  // NERC CIP-002-5.1a BES Hydro Bright-Line Impact Rating
  let nercBesImpact = 'NOT_APPLICABLE';
  if (jurisdiction.includes('US') || jurisdiction.includes('FERC') || jurisdiction.includes('NERC')) {
    if (capacityMw >= 1500) {
      nercBesImpact = 'HIGH_BES';
    } else if (capacityMw >= 75 || isBlackstart) {
      nercBesImpact = 'MEDIUM_BES';
    } else if (capacityMw >= 20) {
      nercBesImpact = 'LOW_BES';
    } else {
      nercBesImpact = 'NON_BES_DISTRIBUTED';
    }
  }

  // EU NIS2 Annex I Sector 1(a) Electricity + EU CER Directive (2022/2557) Critical Dam Scope
  const euNis2Essential =
    jurisdiction.includes('EU') || jurisdiction.includes('GLOBAL')
      ? capacityMw >= 10 || hazard === 'HIGH' || isPumpedStorage
      : false;
  const euCerCriticalDam =
    (jurisdiction.includes('EU') || jurisdiction.includes('GLOBAL')) &&
    (icoldLargeDam || hazard === 'HIGH' || populationAtRisk >= 100);

  const mandates = [];
  if (fercPart12DApplicable) {
    mandates.push('FERC_18_CFR_PART_12D_CA_PI');
    mandates.push('FERC_ODSP_ANNUAL_REVIEW');
    mandates.push('FERC_PFMA_EAP_FUNCTIONAL_EXERCISE');
  }
  if (nercBesImpact === 'HIGH_BES' || nercBesImpact === 'MEDIUM_BES') {
    mandates.push(`NERC_CIP_002_${nercBesImpact}`);
    mandates.push('NERC_CIP_007_35D_PATCH_SLA');
    mandates.push('NERC_CIP_008_1H_EISAC_REPORTING');
  } else if (nercBesImpact === 'LOW_BES') {
    mandates.push('NERC_CIP_003_LOW_IMPACT_CONTROLS');
  }
  if (icoldLargeDam) mandates.push('ICOLD_BULLETIN_154_194_LARGE_DAM');
  if (euNis2Essential) mandates.push('EU_NIS2_ANNEX_I_ELECTRICITY_ESSENTIAL');
  if (euCerCriticalDam) mandates.push('EU_CER_DIRECTIVE_2022_2557_CRITICAL_DAM');
  mandates.push('IEC_62443_3_3_OT_ZONES_CONDUITS');
  mandates.push('IEEE_C37_102_HYDRO_GENERATOR_PROTECTION');

  let inspectionCadenceYears = 5;
  if (hazard === 'HIGH' && fercPart12DApplicable) inspectionCadenceYears = 5; // 5-yr PI, alternating 10-yr CA
  else if (hazard === 'LOW' && !icoldLargeDam) inspectionCadenceYears = 10;

  let riskTier = 'STANDARD';
  if (hazard === 'HIGH' || populationAtRisk >= 500 || capacityMw >= 500) {
    riskTier = 'CRITICAL_NATIONAL_INFRASTRUCTURE';
  } else if (hazard === 'SIGNIFICANT' || icoldLargeDam || capacityMw >= 75) {
    riskTier = 'HIGH_CONSEQUENCE_HYDRO';
  }

  return {
    hazardPotential: hazard,
    icoldLargeDam,
    fercPart12DApplicable,
    nercBesImpact,
    euNis2Essential,
    euCerCriticalDam,
    isPumpedStorage,
    riskTier,
    part12DCadence: fercPart12DApplicable
      ? { periodicInspectionYears: 5, comprehensiveAssessmentYears: 10, annualOdspReview: true }
      : { periodicInspectionYears: inspectionCadenceYears, comprehensiveAssessmentYears: 10, annualOdspReview: false },
    mandates,
  };
}

/**
 * 5-Hard-Block Spillway Gate, Turbine Governor & Penstock Safety-PLC Air-Gap Gate
 * Hard blocks:
 *  - HB-HY-01: Spillway Tainter/Radial Gate Physical Interlock & Dual-Control Open Guard
 *  - HB-HY-02: Hydro Safety-PLC Air-Gap, RUN Key-Switch Lock & Zero Rogue Cellular/VPN Modem
 *  - HB-HY-03: Turbine Governor Independent Mechanical/SIL-2 Overspeed & Wicket-Gate Runaway Trip
 *  - HB-HY-04: Penstock Water-Hammer Surge & Hard-Wired Emergency Inlet Valve (MIV) Isolation
 *  - HB-HY-05: Pumped-Storage Phase-Reversal Interlock & Downstream Pre-Release Audible Warning Siren
 */
export function evaluateSpillwaySafetyGate(dam, input = {}) {
  const hardBlocks = [];
  const warnings = [];
  const checks = [];

  const isPsh = Boolean(input.isPumpedStorage ?? dam?.isPumpedStorage);
  const grossHeadM = Number(input.grossHeadMeters ?? dam?.grossHeadMeters ?? 45);
  const hazard = String(input.hazardPotential ?? dam?.hazardPotential ?? 'HIGH').toUpperCase();

  // HB-HY-01: Spillway Gate Interlock
  const gateLocalRemoteKeySwitch = Boolean(input.gateLocalRemoteKeySwitch);
  const gateHardwiredDeadmanPermissive = Boolean(input.gateHardwiredDeadmanPermissive);
  const gateMechanicalLimitSwitch = Boolean(input.gateMechanicalLimitSwitch);
  const directWanGateOpenAllowed = Boolean(input.directWanGateOpenAllowed);

  const hb01Pass =
    gateLocalRemoteKeySwitch &&
    gateHardwiredDeadmanPermissive &&
    gateMechanicalLimitSwitch &&
    !directWanGateOpenAllowed;
  checks.push({ id: 'HB-HY-01', name: 'Spillway Gate Physical Interlock & Dual-Control Open Guard', passed: hb01Pass });
  if (!hb01Pass) {
    hardBlocks.push({
      code: 'HB-HY-01',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'Spillway Gate Uncommanded Open Exposure',
      detail:
        'Spillway radial/Tainter gate PLC must enforce hardware LOCAL/REMOTE key-switch, hard-wired dual-channel dead-man permissive, mechanical over-travel limit switch, and zero direct WAN/IT remote open capability.',
    });
  }

  // HB-HY-02: Safety-PLC Air-Gap & Rogue Modem Guard
  const safetyPlcKeySwitchRun = String(input.safetyPlcKeySwitchPosition || '').toUpperCase() === 'RUN';
  const otDataDiodeOrDmz = Boolean(input.otDataDiodeOrDmz);
  const iec62443SlLevel = Number(input.iec62443SlLevel ?? 0);
  const rogueCellularOrVendorModemDetected = Boolean(input.rogueCellularOrVendorModemDetected);

  const hb02Pass =
    safetyPlcKeySwitchRun &&
    otDataDiodeOrDmz &&
    iec62443SlLevel >= 3 &&
    !rogueCellularOrVendorModemDetected;
  checks.push({ id: 'HB-HY-02', name: 'Hydro Safety-PLC Air-Gap, RUN Lock & Rogue Modem Block', passed: hb02Pass });
  if (!hb02Pass) {
    hardBlocks.push({
      code: 'HB-HY-02',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'Hydro Safety-PLC Air-Gap / Modem Isolation Breach',
      detail:
        'Safety-PLC must have physical key-switch locked in RUN, IEC 62443-3-3 SL-3+ segmentation with unidirectional data diode or hardened OT DMZ, and zero unauthorized cellular/Starlink/vendor VPN modems.',
    });
  }

  // HB-HY-03: Turbine Governor Overspeed & Wicket-Gate Trip
  const hardwiredOverspeedTrip = Boolean(input.hardwiredOverspeedTrip);
  const overspeedTripPct = Number(input.overspeedTripPercent ?? 999);
  const emergencyWicketGateCloseIndependent = Boolean(input.emergencyWicketGateCloseIndependent);
  const governorSilLevel = Number(input.governorSilLevel ?? 0);

  const hb03Pass =
    hardwiredOverspeedTrip &&
    overspeedTripPct > 100 &&
    overspeedTripPct <= 140 &&
    emergencyWicketGateCloseIndependent &&
    governorSilLevel >= 2;
  checks.push({ id: 'HB-HY-03', name: 'Turbine Governor Overspeed & Wicket-Gate Runaway Trip', passed: hb03Pass });
  if (!hb03Pass) {
    hardBlocks.push({
      code: 'HB-HY-03',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'Turbine Governor Runaway / Overspeed Protection Missing',
      detail:
        'Hydro unit requires independent hard-wired mechanical or SIL-2+ overspeed trip (101%-140% rated RPM) and SCADA-independent gravity/spring emergency wicket-gate or needle-valve closure.',
    });
  }

  // HB-HY-04: Penstock Water-Hammer & MIV Excess-Velocity Isolation
  const penstockHighHead = grossHeadM > 30;
  const mivHardwiredExcessVelocityTrip = Boolean(input.mivHardwiredExcessVelocityTrip);
  const surgeProtectionVerified = Boolean(input.surgeProtectionVerified);
  const hb04Pass = !penstockHighHead || (mivHardwiredExcessVelocityTrip && surgeProtectionVerified);
  checks.push({ id: 'HB-HY-04', name: 'Penstock Excess-Velocity Inlet Valve (MIV) & Surge Interlock', passed: hb04Pass });
  if (!hb04Pass) {
    hardBlocks.push({
      code: 'HB-HY-04',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'High-Head Penstock Water-Hammer / Rupture Isolation Missing',
      detail: `Gross head (${grossHeadM} m > 30 m) requires hard-wired main inlet valve (MIV) automatic excess-velocity rupture trip and verified surge-tank / pressure-relief protection independent of HMI.`,
    });
  }

  // HB-HY-05: Pumped-Storage Mode Interlock & Downstream Pre-Release Siren
  const pshHardwareModeInterlock = !isPsh || Boolean(input.pshHardwareModeInterlock);
  const downstreamWarningSirenHardwired =
    hazard === 'LOW' || Boolean(input.downstreamWarningSirenHardwired);
  const hb05Pass = pshHardwareModeInterlock && downstreamWarningSirenHardwired;
  checks.push({ id: 'HB-HY-05', name: 'PSH Mode-Reversal Interlock & Downstream Release Warning Siren', passed: hb05Pass });
  if (!hb05Pass) {
    hardBlocks.push({
      code: 'HB-HY-05',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'PSH Mode Interlock or Downstream Public-Warning Siren Missing',
      detail:
        'Pumped-storage units require hardware pump-to-generate phase-reversal interlock, and High/Significant hazard dams require hard-wired pre-release audible warning sirens prior to spillway discharge.',
    });
  }

  if (input.lastGateExerciseDaysAgo !== undefined && Number(input.lastGateExerciseDaysAgo) > 365) {
    warnings.push(`Spillway gate full-stroke physical exercise overdue (${input.lastGateExerciseDaysAgo} days > 365 days FERC guideline).`);
  }
  if (input.backupGeneratorTestedDaysAgo !== undefined && Number(input.backupGeneratorTestedDaysAgo) > 30) {
    warnings.push(`Spillway emergency diesel/battery hoist backup test overdue (${input.backupGeneratorTestedDaysAgo} days > 30 days).`);
  }

  const passed = hardBlocks.length === 0;
  const safetyScore = Math.max(0, 100 - hardBlocks.length * 20 - warnings.length * 5);

  return {
    passed,
    verdict: passed ? 'SAFE_TO_OPERATE' : 'HARD_BLOCKED',
    safetyScore,
    checks,
    hardBlocks,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * Signed Hydro PLC / Governor / RTU Firmware & Ladder-Logic OTA Release Gate
 */
const ALLOWED_SIG_ALGS = new Set(['ED25519', 'ECDSA-P256', 'ECDSA-P384', 'RSA-PSS']);
const ALLOWED_SBOM_FORMATS = new Set(['CYCLONEDX', 'SPDX']);

export function evaluateFirmwareRelease(payload, { emergencyFreeze, verifyTotpFn } = {}) {
  if (emergencyFreeze?.active) {
    return {
      httpStatus: 451,
      approved: false,
      verdict: 'BLOCKED_EMERGENCY_FREEZE',
      reasons: [`Global Hydro OT Emergency Freeze is active: ${emergencyFreeze.reason || 'Dam Safety Freeze'}`],
    };
  }

  const reasons = [];
  const sigAlg = String(payload.signatureAlgorithm || '').toUpperCase();
  if (!ALLOWED_SIG_ALGS.has(sigAlg)) {
    reasons.push(`Unsupported firmware signature algorithm '${payload.signatureAlgorithm}' (require Ed25519/ECDSA-P256/ECDSA-P384/RSA-PSS).`);
  }
  if (!/^[a-fA-F0-9]{64}$/.test(String(payload.sha256Digest || ''))) {
    reasons.push('Valid 64-character hex SHA-256 firmware/PLC-logic digest is required.');
  }
  const sbomFormat = String(payload.sbomFormat || '').toUpperCase();
  if (!ALLOWED_SBOM_FORMATS.has(sbomFormat)) {
    reasons.push('CycloneDX or SPDX SBOM attestation is required.');
  }
  if (Number(payload.cisaKevCount ?? 1) > 0) {
    reasons.push(`Zero CISA KEV vulnerabilities permitted (found ${payload.cisaKevCount}).`);
  }
  if (Number(payload.criticalCveCount ?? 1) > 0) {
    reasons.push(`Zero unmitigated Critical CVEs (CVSS >= 9.0) permitted (found ${payload.criticalCveCount}).`);
  }
  const hilMs = Number(payload.hilEsdResponseMs ?? 9999);
  if (Number.isNaN(hilMs) || hilMs <= 0 || hilMs > 500) {
    reasons.push(`HIL governor/spillway ESD response time (${hilMs} ms) exceeds <= 500 ms limit.`);
  }
  const canaryPct = Number(payload.canaryPercent ?? 100);
  if (Number.isNaN(canaryPct) || canaryPct <= 0 || canaryPct > 10) {
    reasons.push(`Canary rollout scope (${canaryPct}%) exceeds <= 10% single-unit hydro limit.`);
  }
  // Hydro mechanical isolation maintenance gate: unit MUST be de-watered/stoplogged & braked
  if (!payload.unitDewateredOrStoplogIsolated || !payload.mechanicalBrakeApplied) {
    reasons.push('Unit must be de-watered / headgate-stoplog isolated with mechanical brake applied before PLC/governor flash.');
  }

  // Dual-control approval + 2FA TOTP verification
  const controlsLead = String(payload.leadControlsEngineer || '').trim();
  const damSafetyOfficer = String(payload.damSafetyOfficer || '').trim();
  if (!controlsLead || !damSafetyOfficer) {
    reasons.push('Dual-control e-signature requires both Lead Controls Engineer and Dam Safety Officer (DSO/CDSE).');
  } else if (controlsLead.toLowerCase() === damSafetyOfficer.toLowerCase()) {
    reasons.push('Dual-control separation of duties violation: Lead Controls Engineer and Dam Safety Officer must be distinct individuals.');
  }
  if (typeof verifyTotpFn === 'function') {
    if (!verifyTotpFn(payload.totpCode)) {
      reasons.push('Invalid or missing 2FA TOTP code for dual-control firmware release e-signature.');
    }
  }

  const approved = reasons.length === 0;
  return {
    httpStatus: approved ? 201 : 423,
    approved,
    verdict: approved ? 'APPROVED_FOR_CANARY_FLASH' : 'BLOCKED_FIRMWARE_GATE',
    reasons,
  };
}

/**
 * Exact BigInt Dam Structural Instrumentation (DSI) & Hydraulic Telemetry Integrity Engine
 *
 * Physics ceiling for hydroelectric power generation:
 *   P_max_W = rho * g * Q * H * eta_max
 *   Using exact integer arithmetic (scaled):
 *   - flowLitersPerSec (Q_Lps): 1 m³/s = 1000 L/s
 *   - grossHeadMm (H_mm): 1 m = 1000 mm
 *   - rho = 1000 kg/m³ -> (Q_Lps / 1000) * 1000 = Q_Lps (kg/s)
 *   - g = 9.80665 m/s² -> scaled by 100,000 = 980,665
 *   - eta_max = 96% (0.96) -> scaled by 100 = 96
 *   So P_max_kW = (Q_Lps * 980665 * H_mm * 96) / (100000 * 1000 * 100 * 1000)
 *               = (Q_Lps * 980665n * H_mm * 96n) / 10_000_000_000_000n
 */
export function evaluateTelemetryBatch(dam, batch = {}) {
  const anomalies = [];
  const flowLps = BigInt(Math.max(0, Math.round(Number(batch.turbineFlowM3s || 0) * 1000)));
  const grossHeadMm = BigInt(Math.max(0, Math.round(Number(batch.grossHeadMeters ?? dam?.grossHeadMeters ?? 0) * 1000)));
  const reportedPowerKw = BigInt(Math.max(0, Math.round(Number(batch.reportedPowerKw || 0))));

  const numerator = flowLps * 980665n * grossHeadMm * 96n;
  const divisor = 10000000000000n;
  // Ceiling division to allow integer rounding margin (+1 kW)
  const theoreticalMaxKw = (numerator + divisor - 1n) / divisor;

  // Compute implied efficiency basis points (10000 bps = 100.00%)
  // P_100_kW = (flowLps * 980665n * grossHeadMm) / 100_000_000_000n
  const ideal100Kw = (flowLps * 980665n * grossHeadMm) / 100000000000n;
  let impliedEfficiencyBps = 0n;
  if (ideal100Kw > 0n) {
    impliedEfficiencyBps = (reportedPowerKw * 10000n) / ideal100Kw;
  }

  if (reportedPowerKw > 0n && reportedPowerKw > theoreticalMaxKw + 5n) {
    anomalies.push({
      code: 'IMPOSSIBLE_HYDRAULIC_EFFICIENCY',
      severity: 'CRITICAL',
      detail: `Reported generation (${reportedPowerKw} kW) exceeds thermodynamic/hydraulic maximum (${theoreticalMaxKw} kW at 96% ceiling) — indicates revenue-meter or SCADA flow/head spoofing.`,
    });
  }

  // Piezometer / Uplift Pressure Ratio Check (uplift head / reservoir headwater)
  const upliftKpa = BigInt(Math.max(0, Math.round(Number(batch.piezometerUpliftKpa || 0))));
  const designUpliftLimitKpa = BigInt(Math.max(1, Math.round(Number(batch.designUpliftLimitKpa || 500))));
  if (upliftKpa > designUpliftLimitKpa) {
    anomalies.push({
      code: 'UPLIFT_THRESHOLD_EXCEEDED',
      severity: 'HIGH',
      eapCondition: 'EAP_CONDITION_B',
      detail: `Foundation piezometer uplift (${upliftKpa} kPa) exceeds design limit (${designUpliftLimitKpa} kPa) — triggers FERC EAP Condition B non-failure structural evaluation.`,
    });
  }

  // Piezometer Freeze / Flatline Tamper Detection
  const headwaterDeltaMm = BigInt(Math.abs(Math.round(Number(batch.headwaterChangeMeters || 0) * 1000)));
  const piezometerSamples = Array.isArray(batch.piezometerSeriesKpa) ? batch.piezometerSeriesKpa : [];
  if (headwaterDeltaMm >= 500n && piezometerSamples.length >= 4) {
    const first = Number(piezometerSamples[0]);
    const allIdentical = piezometerSamples.every((v) => Number(v) === first);
    if (allIdentical) {
      anomalies.push({
        code: 'PIEZOMETER_FLATLINE_SPOOF',
        severity: 'CRITICAL',
        detail: `Piezometer series remained frozen at ${first} kPa across ${piezometerSamples.length} readings despite ${Number(headwaterDeltaMm) / 1000} m reservoir headwater shift — sensor freeze/replay tamper suspected.`,
      });
    }
  }

  // Weir Seepage & Turbidity Piping Alert (EAP Condition A trigger!)
  const seepageLps = Number(batch.weirSeepageLps || 0);
  const baselineSeepageLps = Number(batch.baselineSeepageLps || 10);
  const seepageTurbid = Boolean(batch.seepageTurbid);
  if (seepageTurbid && seepageLps > baselineSeepageLps * 2) {
    anomalies.push({
      code: 'SEEPAGE_PIPING_ALERT',
      severity: 'CRITICAL',
      eapCondition: 'EAP_CONDITION_A',
      detail: `Turbid seepage (${seepageLps} L/s > 2x baseline ${baselineSeepageLps} L/s) indicates potential internal erosion/piping — IMMEDIATE EAP Condition A notification required!`,
    });
  }

  // Uncommanded Spillway Release Check (Gate Commanded 0% vs Tailrace Surge)
  const commandedGateOpenMm = Number(batch.commandedSpillwayGateMm ?? 0);
  const tailraceSurgeMm = Number(batch.tailraceSurgeMm ?? 0);
  if (commandedGateOpenMm === 0 && tailraceSurgeMm >= 600) {
    anomalies.push({
      code: 'UNCOMMANDED_SPILLWAY_RELEASE_SUSPECTED',
      severity: 'CRITICAL',
      eapCondition: 'EAP_CONDITION_A',
      detail: `Tailrace surged +${tailraceSurgeMm} mm while SCADA reports spillway gate closed (0 mm) — possible HMI deception or uncommanded spillway gate opening.`,
    });
  }

  const integrityVerified = anomalies.length === 0;
  return {
    integrityVerified,
    verdict: integrityVerified ? 'TELEMETRY_INTEGRITY_VERIFIED' : 'ANOMALY_OR_TAMPER_DETECTED',
    physics: {
      flowLitersPerSec: flowLps.toString(),
      grossHeadMm: grossHeadMm.toString(),
      reportedPowerKw: reportedPowerKw.toString(),
      theoreticalMaxKw: theoreticalMaxKw.toString(),
      impliedEfficiencyPct: (Number(impliedEfficiencyBps) / 100).toFixed(2),
    },
    instrumentation: {
      piezometerUpliftKpa: upliftKpa.toString(),
      designUpliftLimitKpa: designUpliftLimitKpa.toString(),
      weirSeepageLps: seepageLps,
      seepageTurbid,
      tailraceSurgeMm,
    },
    anomalies,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * Hydro Cyber-Physical & EAP Incident Statutory Clock & Exact BigInt Financial Exposure Engine
 *
 * Clocks:
 *  - 15 minutes: EAP Condition A Downstream Flood Warning / NWS / County EOC (for IMMINENT_FAILURE / UNCOMMANDED_SPILLWAY)
 *  - 1 hour: FERC Regional Office (18 CFR §12.10(a)) & NERC CIP-008 E-ISAC Reportable Cyber Incident
 *  - 24 hours: EU NIS2 Art. 23(4)(a) Early Warning / CISA CIRCIA / USACE Dam Safety
 *  - 72 hours: EU NIS2 CSIRT Intermediate Notification & FERC Written Incident Follow-Up
 *  - 30 days: Final Root-Cause & Corrective Action Plan (CAP)
 *
 * Exact BigInt Financial Exposure (in USD cents and EUR cents):
 *  - FERC civil penalty: $27,500/day per violation (2750000n cents/day)
 *  - NERC CIP BES civil penalty: up to $1,544,521/day (154452100n cents/day) when High/Medium BES affected
 *  - EU NIS2 Art. 34 Essential Entity ceiling: max(€10,000,000, 2% annual global turnover)
 *  - Generation curtailment loss: curtailedMw * outageHours * wholesalePriceUsdPerMwh
 *  - Emergency evacuation / structural stabilization reserve
 */
export function computeIncidentClocksAndExposure(dam, incidentInput = {}) {
  const detectedAt = incidentInput.detectedAt ? new Date(incidentInput.detectedAt) : new Date();
  const baseMs = detectedAt.getTime();
  const addMinutes = (m) => new Date(baseMs + m * 60000).toISOString();

  const category = String(incidentInput.category || 'SPILLWAY_PLC_INTRUSION').toUpperCase();
  const eapCondition = String(incidentInput.eapCondition || 'EAP_CONDITION_B').toUpperCase();
  const outageHours = BigInt(Math.max(0, Math.round(Number(incidentInput.estimatedOutageHours || 0))));
  const curtailedMw = BigInt(Math.max(0, Math.round(Number(incidentInput.curtailedMw ?? dam?.installedCapacityMw ?? 0))));
  const wholesaleUsdPerMwh = BigInt(Math.max(0, Math.round(Number(incidentInput.wholesaleUsdPerMwh || 85))));
  const violationDays = BigInt(Math.max(1, Math.round(Number(incidentInput.violationDays || 1))));
  const annualTurnoverEur = BigInt(Math.max(0, Math.round(Number(incidentInput.annualGlobalTurnoverEur || 250000000))));
  const evacuationReserveUsd = BigInt(Math.max(0, Math.round(Number(incidentInput.evacuationRemediationReserveUsd || 0))));

  const fercApplicable = Boolean(dam?.regulatoryScope?.fercPart12DApplicable ?? true);
  const nercBes = String(dam?.regulatoryScope?.nercBesImpact || 'MEDIUM_BES');
  const nis2Applicable = Boolean(dam?.regulatoryScope?.euNis2Essential ?? false);

  // USD Cents (1 USD = 100n cents)
  const fercPenaltyUsdCents = fercApplicable ? 2750000n * violationDays : 0n;
  const nercPenaltyUsdCents =
    nercBes === 'HIGH_BES' || nercBes === 'MEDIUM_BES' ? 154452100n * violationDays : 0n;
  const curtailmentLossUsdCents = curtailedMw * outageHours * wholesaleUsdPerMwh * 100n;
  const evacuationReserveUsdCents = evacuationReserveUsd * 100n;
  const totalExposureUsdCents =
    fercPenaltyUsdCents + nercPenaltyUsdCents + curtailmentLossUsdCents + evacuationReserveUsdCents;

  // EUR Cents for NIS2 Art. 34: max(€10,000,000, 2% global turnover)
  const twoPctTurnoverEurCents = annualTurnoverEur * 2n; // (eur * 100) * 2 / 100 = eur * 2
  const tenMillionEurCents = 1000000000n;
  const nis2StatutoryCapEurCents = nis2Applicable
    ? twoPctTurnoverEurCents > tenMillionEurCents
      ? twoPctTurnoverEurCents
      : tenMillionEurCents
    : 0n;

  const clocks = {
    eapConditionA15MinDeadline: eapCondition === 'EAP_CONDITION_A' ? addMinutes(15) : null,
    fercAndEisac1HourDeadline: addMinutes(60),
    nis2AndCisa24HourDeadline: addMinutes(24 * 60),
    csirtAndFercWritten72HourDeadline: addMinutes(72 * 60),
    finalCap30DayDeadline: addMinutes(30 * 24 * 60),
  };

  return {
    category,
    eapCondition,
    detectedAt: detectedAt.toISOString(),
    clocks,
    financialExposure: {
      fercCivilPenaltyUsdCents: fercPenaltyUsdCents.toString(),
      nercBesPenaltyUsdCents: nercPenaltyUsdCents.toString(),
      curtailmentLossUsdCents: curtailmentLossUsdCents.toString(),
      evacuationReserveUsdCents: evacuationReserveUsdCents.toString(),
      totalExposureUsdCents: totalExposureUsdCents.toString(),
      totalExposureUsdFormatted: formatCents(totalExposureUsdCents, '$'),
      nis2StatutoryCapEurCents: nis2StatutoryCapEurCents.toString(),
      nis2StatutoryCapEurFormatted: formatCents(nis2StatutoryCapEurCents, '€'),
    },
  };
}

export function formatCents(centsBigInt, symbol = '$') {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const whole = abs / 100n;
  const frac = abs % 100n;
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}${symbol}${wholeStr}.${frac.toString().padStart(2, '0')}`;
}
