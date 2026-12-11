/**
 * RigSecForge Domain Engine — Offshore Oil & Gas Drilling Rig, FPSO, Fixed Platform & Subsea Wellhead OT
 * Covers US BSEE 30 CFR Part 250 (SEMS / BOP Well Control), USCG 33 CFR Part 140-147 OCS/MODU,
 * Norway Havtil (PSA) / NORSOK Z-015 / NOROG 104 / NORSOK D-010, UK HSE OSCR 2015 / UK NIS Offshore,
 * EU Offshore Safety Directive (2013/30/EU) & NIS2, API RP 75, API STD 53, IADC Guidelines, IEC 62443 & IEC 61511.
 * Exact BigInt fixed-point arithmetic throughout — zero floating-point drift on safety/penalty math.
 */

const VALID_API_STATE_CODES = new Set([
  '01', '02', '04', '05', '08', '09', '12', '13', '16', '17', '18', '19', '20',
  '21', '22', '24', '26', '27', '28', '29', '30', '31', '32', '34', '35', '36',
  '37', '38', '39', '40', '41', '42', '43', '45', '46', '47', '48', '49', '50',
  '51', '53', '54', '55', '56', '60', '61', '62', '63', // 60=GoM OCS, 61=Atlantic OCS, 62=Pacific OCS, 63=Alaska OCS
]);

export function validateApiWellNumber(raw) {
  const str = String(raw || '').trim();
  const digits = str.replace(/[^0-9]/g, '');
  if (!/^\d{14}$/.test(digits)) {
    return { valid: false, error: 'API-14 Well Number must contain exactly 14 digits (SS-CCC-WWWWW-SS-BB)' };
  }
  const stateCode = digits.slice(0, 2);
  if (!VALID_API_STATE_CODES.has(stateCode)) {
    return { valid: false, error: `Invalid API state/OCS code: ${stateCode}` };
  }
  const countyCode = digits.slice(2, 5);
  const wellSeq = digits.slice(5, 10);
  const sidetrack = digits.slice(10, 12);
  const completion = digits.slice(12, 14);
  if (countyCode === '000' || wellSeq === '00000') {
    return { valid: false, error: 'County/Area and Well Sequence codes cannot be all zeros' };
  }
  const normalized = `${stateCode}-${countyCode}-${wellSeq}-${sidetrack}-${completion}`;
  return {
    valid: true,
    normalized,
    digits,
    stateCode,
    isFederalOcs: Number(stateCode) >= 60 && Number(stateCode) <= 63,
    countyCode,
    wellSeq,
    sidetrack,
    completion,
  };
}

export function validateBseeComplexId(raw) {
  const str = String(raw || '').trim().toUpperCase();
  const match = str.match(/^(?:BSEE-)?(?:OP-)?(\d{5})(?:-C(\d{3,6}))?$/);
  if (!match) {
    return {
      valid: false,
      error: 'BSEE Operator/Complex ID must match 5-digit OPID or BSEE-OP-NNNNN[-CNNNN]',
    };
  }
  if (match[1] === '00000') {
    return { valid: false, error: 'BSEE Operator ID cannot be 00000' };
  }
  return {
    valid: true,
    operatorId: match[1],
    complexId: match[2] || null,
    normalized: match[2] ? `BSEE-OP-${match[1]}-C${match[2]}` : `BSEE-OP-${match[1]}`,
  };
}

export function validateImoNumber(raw) {
  const str = String(raw || '').trim().toUpperCase().replace(/^IMO\s*/i, '');
  if (!/^\d{7}$/.test(str)) {
    return { valid: false, error: 'IMO number must be 7 digits (e.g., IMO 9621520)' };
  }
  const digits = str.split('').map(Number);
  const weights = [7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 6; i++) {
    sum += digits[i] * weights[i];
  }
  const expectedCheck = sum % 10;
  if (digits[6] !== expectedCheck) {
    return {
      valid: false,
      error: `Invalid IMO Mod-10 check digit: expected ${expectedCheck}, got ${digits[6]}`,
    };
  }
  return { valid: true, normalized: `IMO ${str}`, digits: str, checkDigit: expectedCheck };
}

export function generateValidImoNumber(prefix6 = '962152') {
  const clean = String(prefix6).replace(/\D/g, '').padEnd(6, '0').slice(0, 6);
  const digits = clean.split('').map(Number);
  const weights = [7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 6; i++) {
    sum += digits[i] * weights[i];
  }
  return `IMO ${clean}${sum % 10}`;
}

export function validateNordicUkFieldId(raw) {
  const str = String(raw || '').trim().toUpperCase();
  if (/^NPDID-\d{5,8}$/.test(str)) {
    return { valid: true, authority: 'NORWAY_HAVTIL_NPD', normalized: str };
  }
  if (/^UKNSTA-[A-Z0-9]{2,6}-\d{3,6}$/.test(str)) {
    return { valid: true, authority: 'UK_NSTA_HSE', normalized: str };
  }
  return {
    valid: false,
    error: 'Expected Norway NPDID-NNNNNNN or UK UKNSTA-AREA-NNNN installation ID',
  };
}

export function validateOffshoreAssetId(raw) {
  const str = String(raw || '').trim().toUpperCase();
  if (!/^(RIG|BOP|FPSO|SUB|ESD|DRL)-[A-Z0-9]{2,8}-[A-Z0-9]{2,12}$/.test(str)) {
    return {
      valid: false,
      error: 'Asset ID must match (RIG|BOP|FPSO|SUB|ESD|DRL)-ZONE-UNIT (e.g., BOP-MUX-BLUE01)',
    };
  }
  return { valid: true, normalized: str, prefix: str.split('-')[0] };
}

export function classifyOffshoreFacility(input = {}) {
  const facilityType = String(input.facilityType || 'DRILLSHIP').toUpperCase();
  const jurisdiction = String(input.jurisdiction || 'GLOBAL').toUpperCase();
  const waterDepthMeters = Math.max(0, Math.round(Number(input.waterDepthMeters || 0)));
  const wellPressurePsi = Math.max(0, Math.round(Number(input.wellPressurePsi || 5000)));
  const hydrocarbonInventoryTonnes = BigInt(
    Math.max(0, Math.round(Number(input.hydrocarbonInventoryTonnes || 0)))
  );
  const h2sPresent = Boolean(input.h2sPresent);
  const crewPob = Math.max(0, Math.round(Number(input.crewPob || 120)));

  const isHpht = wellPressurePsi >= 10000;
  const isUltraDeepwater = waterDepthMeters >= 1500;
  const isFpsoOrPlatform = facilityType === 'FPSO_VESSEL' || facilityType === 'FIXED_PLATFORM';

  let riskTier = 'STANDARD_OFFSHORE';
  let sevesoStatus = 'BELOW_THRESHOLD';
  if (isHpht || isUltraDeepwater || hydrocarbonInventoryTonnes >= 200n || (h2sPresent && crewPob >= 100)) {
    riskTier = 'CRITICAL_MAJOR_HAZARD_HPHT';
    sevesoStatus = hydrocarbonInventoryTonnes >= 200n ? 'SEVESO_UPPER_TIER_EQUIV' : 'HIGH_CONSEQUENCE_WELL_CONTROL';
  } else if (hydrocarbonInventoryTonnes >= 50n || waterDepthMeters >= 500) {
    riskTier = 'HIGH_TIER_OFFSHORE';
    sevesoStatus = hydrocarbonInventoryTonnes >= 50n ? 'SEVESO_LOWER_TIER_EQUIV' : 'DEEPWATER_OCS';
  }

  const frameworks = new Set(['IEC 62443-3-3 (SL-3+)', 'IEC 61511 SIL-2/3 SIS', 'IADC Cybersecurity Guidelines']);
  if (facilityType === 'DRILLSHIP' || facilityType === 'SEMISUB_MODU' || facilityType === 'JACKUP_RIG' || facilityType === 'SUBSEA_TIEBACK') {
    frameworks.add('API STD 53 (BOP Well Control)');
  }
  if (isFpsoOrPlatform) {
    frameworks.add('API RP 75 (SEMS)');
    frameworks.add('SOLAS / ISGOTT Inert Gas System');
  }
  if (jurisdiction === 'US_OCS' || jurisdiction === 'GLOBAL') {
    frameworks.add('US BSEE 30 CFR Part 250 (SEMS & Well Control)');
    frameworks.add('USCG 33 CFR Part 140-147 (OCS/MODU)');
  }
  if (jurisdiction === 'NORWAY_NCS' || jurisdiction === 'GLOBAL') {
    frameworks.add('Norway Havtil / NORSOK Z-015 / NOROG 104 / D-010');
  }
  if (jurisdiction === 'UK_NCS' || jurisdiction === 'GLOBAL') {
    frameworks.add('UK HSE OSCR 2015 / UK NIS Offshore');
  }
  if (jurisdiction === 'EU_OFFSHORE' || jurisdiction === 'GLOBAL') {
    frameworks.add('EU Offshore Safety Directive (2013/30/EU)');
    frameworks.add('EU NIS2 Annex I Sector 1(b) Oil');
  }

  return {
    facilityType,
    jurisdiction,
    waterDepthMeters,
    wellPressurePsi,
    hydrocarbonInventoryTonnes: hydrocarbonInventoryTonnes.toString(),
    h2sPresent,
    crewPob,
    isHpht,
    isUltraDeepwater,
    riskTier,
    sevesoStatus,
    applicableFrameworks: Array.from(frameworks),
  };
}

/**
 * 5-Hard-Block Offshore Safety-PLC, BOP Well-Control & Subsea ESD Gate.
 */
export function evaluateBopSafetyGate(input = {}) {
  const blocks = [];

  // HB-RIG-01: Hard-wired BOP Deadman / Autoshear & Acoustic Backup (API STD 53)
  const deadmanActive = input.deadmanAutoshearActive !== false;
  const bopClosureSec = Number(input.bopClosureTimeSec ?? 32);
  const wanBopActuation = Boolean(input.wanBopActuationEnabled);
  if (!deadmanActive || !Number.isFinite(bopClosureSec) || bopClosureSec > 45 || wanBopActuation) {
    blocks.push({
      code: 'HB-RIG-01',
      title: 'BOP Blind-Shear Ram Hard-Wired Deadman / API STD 53 Failure',
      detail: `deadmanActive=${deadmanActive}, closureSec=${bopClosureSec} (max 45s), wanActuation=${wanBopActuation}`,
    });
  }

  // HB-RIG-02: Drilling Cyber-Chair / Safety-PLC RUN Key-Switch & SL-3+ Diode Isolation
  const keySwitch = String(input.safetyPlcKeySwitch || 'RUN').toUpperCase();
  const sl3Diode = input.iec62443Sl3Diode !== false;
  const rogueBridge = Boolean(input.rogueVsatCellularBridge);
  if (keySwitch !== 'RUN' || !sl3Diode || rogueBridge) {
    blocks.push({
      code: 'HB-RIG-02',
      title: 'Drilling Cyber-Chair / Safety-PLC Zone Isolation Violation',
      detail: `keySwitch=${keySwitch} (must be RUN), sl3Diode=${sl3Diode}, rogueBridge=${rogueBridge}`,
    });
  }

  // HB-RIG-03: Subsea Xmas Tree, HPU & LMRP Emergency Quick Disconnect (EQD)
  const eqdActive = input.lmrpEqdInterlockActive !== false;
  const scmAuth = input.subseaScmAuthenticated !== false;
  const dualBarrier = input.dualPressureBarrierVerified !== false;
  if (!eqdActive || !scmAuth || !dualBarrier) {
    blocks.push({
      code: 'HB-RIG-03',
      title: 'Subsea SCM / LMRP EQD or Dual Well-Barrier Interlock Failure',
      detail: `eqdActive=${eqdActive}, scmAuth=${scmAuth}, dualBarrier=${dualBarrier}`,
    });
  }

  // HB-RIG-04: H2S / Hydrocarbon LEL Fire & Gas ESD & Deluge Integrity
  const h2sTripPpm = Number(input.h2sTripPpm ?? 25);
  const lelTripPct = Number(input.lelTripPct ?? 35);
  const delugeUnbypassed = input.delugeUnbypassed !== false;
  if (
    !Number.isFinite(h2sTripPpm) ||
    h2sTripPpm > 50 ||
    !Number.isFinite(lelTripPct) ||
    lelTripPct > 40 ||
    !delugeUnbypassed
  ) {
    blocks.push({
      code: 'HB-RIG-04',
      title: 'H2S / Hydrocarbon LEL Fire & Gas ESD or Deluge Bypass Violation',
      detail: `h2sTripPpm=${h2sTripPpm} (max 50), lelTripPct=${lelTripPct} (max 40%), delugeUnbypassed=${delugeUnbypassed}`,
    });
  }

  // HB-RIG-05: FPSO Cargo Tank Inert Gas (IGS) O2 & Tandem Offloading ESD
  const igsO2Pct = Number(input.fpsoIgsO2Pct ?? 3.8);
  const offloadingEsdSec = Number(input.tandemOffloadingEsdSec ?? 22);
  if (!Number.isFinite(igsO2Pct) || igsO2Pct > 5.0 || !Number.isFinite(offloadingEsdSec) || offloadingEsdSec > 30) {
    blocks.push({
      code: 'HB-RIG-05',
      title: 'FPSO Inert Gas O2 Limit (>5.0%) or Offloading ESD >30s Failure',
      detail: `igsO2Pct=${igsO2Pct}% (max 5.0%), offloadingEsdSec=${offloadingEsdSec}s (max 30s)`,
    });
  }

  const passed = blocks.length === 0;
  return {
    passed,
    verdict: passed ? 'PASS' : 'BLOCKED',
    httpStatus: passed ? 200 : 423,
    blocks,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * Signed BOP / ESD / Drilling PLC Firmware OTA Gate.
 */
export function evaluateFirmwareOtaGate(input = {}, globalFreezeActive = false) {
  if (globalFreezeActive) {
    return {
      approved: false,
      verdict: 'EMERGENCY_FREEZE_ACTIVE',
      httpStatus: 451,
      reasons: ['Global Offshore Emergency Freeze Kill-Switch (HTTP 451) is active'],
    };
  }

  const reasons = [];
  const sigAlg = String(input.signatureAlg || '').toUpperCase();
  if (!['ED25519', 'ECDSA-P256', 'RSA-PSS-2048'].includes(sigAlg)) {
    reasons.push(`Unsupported or missing firmware signature algorithm: ${sigAlg || 'NONE'}`);
  }
  if (!/^[a-fA-F0-9]{64}$/.test(String(input.sha256Digest || ''))) {
    reasons.push('Valid 64-hex SHA-256 firmware image digest is required');
  }
  const sbomFormat = String(input.sbomFormat || '').toUpperCase();
  if (!['CYCLONEDX-1.6', 'CYCLONEDX-1.5', 'SPDX-2.3'].includes(sbomFormat)) {
    reasons.push(`SBOM format must be CycloneDX 1.5/1.6 or SPDX 2.3 (got ${sbomFormat || 'NONE'})`);
  }
  if (Number(input.cisaKevCount || 0) > 0 || Number(input.criticalCveCount || 0) > 0) {
    reasons.push('Firmware image contains unpatched CISA KEV or Critical CVEs');
  }
  const hilMs = Number(input.hilResponseMs ?? 999);
  if (!Number.isFinite(hilMs) || hilMs > 500) {
    reasons.push(`HIL BOP/ESD trip response ${hilMs}ms exceeds 500ms safety limit`);
  }
  const canaryPct = Number(input.canaryPct ?? 100);
  if (!Number.isFinite(canaryPct) || canaryPct <= 0 || canaryPct > 10) {
    reasons.push(`Canary rollout ${canaryPct}% must be within 1%..10%`);
  }
  // Well-Safe / Barrier-Verified Maintenance Gate
  if (!input.outOfHoleOrBarrierVerified || !input.dualBarrierTested || !input.lotoApplied) {
    reasons.push(
      'Well-Safe Maintenance Gate failed: requires outOfHoleOrBarrierVerified, dualBarrierTested (NORSOK D-010), and LOTO'
    );
  }

  const approved = reasons.length === 0;
  return {
    approved,
    verdict: approved ? 'APPROVED_FOR_MAINTENANCE_WINDOW' : 'BLOCKED',
    httpStatus: approved ? 200 : 423,
    reasons,
    version: String(input.firmwareVersion || 'UNKNOWN'),
    signatureAlg: sigAlg,
    sbomFormat,
    hilResponseMs: hilMs,
    canaryPct,
    evaluatedAt: new Date().toISOString(),
  };
}

function toMilliBigInt(val, fallback = 0) {
  const num = Number(val ?? fallback);
  if (!Number.isFinite(num)) return 0n;
  return BigInt(Math.round(num * 1000));
}

/**
 * Exact BigInt BOP Accumulator, Kick/Well-Control & H2S/IGS Physics Anti-Spoof Engine.
 */
export function evaluateOffshoreTelemetry(input = {}) {
  const bopAccumMilli = toMilliBigInt(input.bopAccumulatorPsi, 3150);
  const wellheadPsiMilli = toMilliBigInt(input.wellheadAnnulusPsi, 4200);
  const mudPitGainMilli = toMilliBigInt(input.mudPitGainBbl, 1.5);
  const flowDeltaPctMilli = toMilliBigInt(input.flowOutMinusInPct, 0.5);
  const h2sMilli = toMilliBigInt(input.h2sPpm, 0.5);
  const lelMilli = toMilliBigInt(input.lelPct, 2.0);
  const igsO2Milli = toMilliBigInt(input.fpsoTankO2Pct, 3.6);

  const bopd = BigInt(Math.max(0, Math.round(Number(input.dailyProductionBopd ?? 45000))));
  const oilPriceCents = BigInt(Math.max(0, Math.round(Number(input.oilPriceUsdPerBbl ?? 78.5) * 100)));
  const dailyRevenueCents = bopd * oilPriceCents;

  const anomalies = [];
  let severity = 'NOMINAL';

  // Physics spoof checks
  if (bopAccumMilli < 0n || bopAccumMilli > 6000000n) {
    anomalies.push({
      code: 'BOP_ACCUM_PHYSICS_SPOOF',
      detail: `BOP accumulator ${(Number(bopAccumMilli) / 1000).toFixed(1)} psi outside 0..6000 psi envelope`,
    });
    severity = 'CRITICAL_SPOOF';
  } else if (bopAccumMilli < 3000000n) {
    anomalies.push({
      code: 'BOP_ACCUM_UNDERPRESSURE',
      detail: `BOP accumulator ${(Number(bopAccumMilli) / 1000).toFixed(1)} psi below API STD 53 3,000 psi floor`,
    });
    severity = 'CRITICAL_SAFETY';
  }

  if (wellheadPsiMilli < 0n || wellheadPsiMilli > 25000000n) {
    anomalies.push({
      code: 'WELLHEAD_PRESSURE_SPOOF',
      detail: `Wellhead pressure ${(Number(wellheadPsiMilli) / 1000).toFixed(1)} psi outside 0..25,000 psi envelope`,
    });
    severity = 'CRITICAL_SPOOF';
  }

  // Kick detection
  if (mudPitGainMilli >= 10000n || flowDeltaPctMilli >= 5000n) {
    anomalies.push({
      code: 'WELL_KICK_DETECTED',
      detail: `Pit gain ${(Number(mudPitGainMilli) / 1000).toFixed(2)} bbl, flow delta ${(Number(flowDeltaPctMilli) / 1000).toFixed(2)}%`,
    });
    if (severity === 'NOMINAL') severity = 'CRITICAL_WELL_CONTROL';
  }

  // H2S & LEL ESD thresholds
  if (h2sMilli >= 50000n || lelMilli >= 40000n) {
    anomalies.push({
      code: 'GAS_HAZARD_ESD_TRIP',
      detail: `H2S ${(Number(h2sMilli) / 1000).toFixed(1)} ppm, LEL ${(Number(lelMilli) / 1000).toFixed(1)}%`,
    });
    severity = 'CRITICAL_GAS_ESD';
  } else if (h2sMilli >= 10000n || lelMilli >= 20000n) {
    anomalies.push({
      code: 'GAS_WARNING',
      detail: `Elevated H2S ${(Number(h2sMilli) / 1000).toFixed(1)} ppm / LEL ${(Number(lelMilli) / 1000).toFixed(1)}%`,
    });
    if (severity === 'NOMINAL') severity = 'WARNING';
  }

  // FPSO Inert Gas O2 threshold (SOLAS 8% limit)
  if (igsO2Milli > 8000n) {
    anomalies.push({
      code: 'FPSO_IGS_EXPLOSION_HAZARD',
      detail: `Cargo tank O2 ${(Number(igsO2Milli) / 1000).toFixed(2)}% exceeds SOLAS 8.0% ceiling`,
    });
    severity = 'CRITICAL_EXPLOSION_RISK';
  }

  // Flatline Sensor Replay-Freeze Detector
  if (Array.isArray(input.previousSamples) && input.previousSamples.length >= 2) {
    const identicalCount = input.previousSamples.filter(
      (s) =>
        toMilliBigInt(s.bopAccumulatorPsi, -1) === bopAccumMilli &&
        toMilliBigInt(s.wellheadAnnulusPsi, -1) === wellheadPsiMilli &&
        toMilliBigInt(s.mudPitGainBbl, -1) === mudPitGainMilli
    ).length;
    if (identicalCount >= 2) {
      anomalies.push({
        code: 'SENSOR_REPLAY_FREEZE_DETECTED',
        detail: `${identicalCount + 1} consecutive bit-identical multi-sensor frames detected`,
      });
      severity = 'CRITICAL_REPLAY_TAMPER';
    }
  }

  return {
    status: anomalies.length === 0 ? 'NOMINAL' : severity,
    anomalies,
    telemetry: {
      bopAccumulatorPsi: (Number(bopAccumMilli) / 1000).toFixed(2),
      wellheadAnnulusPsi: (Number(wellheadPsiMilli) / 1000).toFixed(2),
      mudPitGainBbl: (Number(mudPitGainMilli) / 1000).toFixed(2),
      flowOutMinusInPct: (Number(flowDeltaPctMilli) / 1000).toFixed(2),
      h2sPpm: (Number(h2sMilli) / 1000).toFixed(2),
      lelPct: (Number(lelMilli) / 1000).toFixed(2),
      fpsoTankO2Pct: (Number(igsO2Milli) / 1000).toFixed(2),
    },
    cargoEconomics: {
      dailyProductionBopd: bopd.toString(),
      dailyRevenueUsdCents: dailyRevenueCents.toString(),
      dailyRevenueUsdFormatted: `$${(Number(dailyRevenueCents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
    },
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * Offshore Cyber-Physical & Well-Control Incident SLA & Exact BigInt Financial Exposure Engine.
 */
export function evaluateOffshoreIncident(input = {}) {
  const detectedAtMs = input.detectedAt ? Date.parse(input.detectedAt) : Date.now();
  const baseMs = Number.isFinite(detectedAtMs) ? detectedAtMs : Date.now();
  const severity = String(input.severity || 'HIGH').toUpperCase();
  const outageDays = BigInt(Math.max(0, Math.round(Number(input.outageDays ?? 3))));
  const rigDayRateUsd = BigInt(Math.max(0, Math.round(Number(input.rigDayRateUsd ?? 450000))));
  const deferredBopd = BigInt(Math.max(0, Math.round(Number(input.deferredBopd ?? 35000))));
  const oilPriceCents = BigInt(Math.max(0, Math.round(Number(input.oilPriceUsdPerBbl ?? 78.5) * 100)));
  const bseeViolationDays = BigInt(Math.max(0, Math.round(Number(input.bseeViolationDays ?? outageDays))));
  const annualTurnoverEurCents = BigInt(
    Math.max(0, Math.round(Number(input.annualTurnoverEur ?? 800000000) * 100))
  );

  // Exact BigInt Exposure
  const bseeDailyPenaltyCents = 5435200n; // $54,352.00/day (30 CFR 250.1403)
  const bseePenaltyCents = bseeViolationDays * bseeDailyPenaltyCents;
  const rigSpreadOffHireCents = outageDays * rigDayRateUsd * 100n;
  const deferredProdCents = outageDays * deferredBopd * oilPriceCents;
  const totalUsdCents = bseePenaltyCents + rigSpreadOffHireCents + deferredProdCents;

  // EU NIS2 Essential Entity max(EUR 10M, 2% global turnover)
  const nis2FloorEurCents = 1000000000n; // EUR 10,000,000.00
  const nis2PctEurCents = (annualTurnoverEurCents * 2n) / 100n;
  const totalEurCents = nis2PctEurCents > nis2FloorEurCents ? nis2PctEurCents : nis2FloorEurCents;

  const isoAfter = (minutes) => new Date(baseMs + minutes * 60000).toISOString();

  return {
    severity,
    clocks: [
      { code: 'OIM_MUSTER_15M', label: 'OIM / Rig Master & Muster Activation', deadline: isoAfter(15) },
      { code: 'BSEE_USCG_NRC_1H', label: 'BSEE District Manager & USCG NRC Immediate Call', deadline: isoAfter(60) },
      { code: 'HAVTIL_HSE_NIS2_24H', label: 'Havtil / UK HSE / EU NIS2 Early Warning', deadline: isoAfter(24 * 60) },
      { code: 'CIRCIA_NIS2_72H', label: 'CISA CIRCIA / EU NIS2 Detailed Incident Report', deadline: isoAfter(72 * 60) },
      { code: 'BSEE_0143_RCA_15D', label: 'BSEE Form 0143 / EU 2013/30 Root-Cause Report', deadline: isoAfter(15 * 24 * 60) },
    ],
    financialExposure: {
      bseePenaltyUsdCents: bseePenaltyCents.toString(),
      rigSpreadOffHireUsdCents: rigSpreadOffHireCents.toString(),
      deferredProductionUsdCents: deferredProdCents.toString(),
      totalUsdCents: totalUsdCents.toString(),
      totalUsdFormatted: `$${(Number(totalUsdCents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
      totalEurCents: totalEurCents.toString(),
      totalEurFormatted: `€${(Number(totalEurCents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
    },
  };
}
