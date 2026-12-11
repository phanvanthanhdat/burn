import { generateId } from './security.js';

/**
 * CCUSSecForge Core Domain Engine
 * Covers:
 *  - US EPA UIC Class VI (40 CFR Part 146 Subpart H) & GHGRP Subpart RR (40 CFR Part 98)
 *  - US IRS Section 45Q Carbon Oxide Sequestration Credit ($85/$60/$180/$130 per tCO2) & 3-yr Recapture
 *  - US PHMSA Supercritical CO2 Pipeline Safety (49 CFR Part 195)
 *  - EU CCS Directive (2009/31/EC), EU Net-Zero Industry Act (NZIA — EU 2024/1735), EU ETS MRR, EU NIS2
 *  - ISO 27914:2017 (Geological Storage of CO2), IEC 62443-3-3 & IEC 61511 SIS
 *
 * Zero external dependencies. Exact BigInt arithmetic for mass-balance, 45Q/ETS valuation & statutory fines.
 */

// Valid US API 2-digit state/offshore codes (01..50 + 55/56 + 60 Gulf of Mexico + 61 Atlantic OCS)
const VALID_API_STATE_CODES = new Set([
  '01', '02', '04', '05', '06', '08', '09', '10', '11', '12',
  '13', '15', '16', '17', '18', '19', '20', '21', '22', '23',
  '24', '25', '26', '27', '28', '29', '30', '31', '32', '33',
  '34', '35', '36', '37', '38', '39', '40', '41', '42', '44',
  '45', '46', '47', '48', '49', '50', '51', '53', '54', '55',
  '56', '60', '61',
]);

const VALID_US_STATES = new Set([
  'AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'FL', 'GA',
  'HI', 'ID', 'IL', 'IN', 'IA', 'KS', 'KY', 'LA', 'ME', 'MD',
  'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH', 'NJ',
  'NM', 'NY', 'NC', 'ND', 'OH', 'OK', 'OR', 'PA', 'RI', 'SC',
  'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA', 'WV', 'WI', 'WY',
  'GM', // Gulf of Mexico OCS
]);

const VALID_EU_EEA_UK_ISO2 = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR',
  'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL',
  'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE', 'NO', 'IS', 'LI', 'GB', 'UK',
]);

export const STORAGE_FORMATIONS = [
  'SALINE_AQUIFER',
  'DEPLETED_HYDROCARBON',
  'BASALT_MINERALIZATION',
  'UNMINEABLE_COAL',
];

export const CREDIT_PATHWAYS = {
  POINT_SOURCE_STORAGE: { code: 'POINT_SOURCE_STORAGE', label: 'IRS 45Q Point-Source Geological Storage', usdCentsPerTonne: 8500n },
  POINT_SOURCE_UTILIZATION: { code: 'POINT_SOURCE_UTILIZATION', label: 'IRS 45Q Point-Source EOR/Utilization', usdCentsPerTonne: 6000n },
  DAC_STORAGE: { code: 'DAC_STORAGE', label: 'IRS 45Q Direct Air Capture (DAC) Storage', usdCentsPerTonne: 18000n },
  DAC_UTILIZATION: { code: 'DAC_UTILIZATION', label: 'IRS 45Q Direct Air Capture (DAC) Utilization', usdCentsPerTonne: 13000n },
};

// Statutory ceilings (exact integer cents)
export const STATUTORY_FINES = {
  EPA_SDWA_CLASS_VI_USD_CENTS_PER_DAY: 6973300n,      // $69,733/day (40 CFR 19.4 inflation-adjusted)
  PHMSA_195_USD_CENTS_PER_DAY: 26601500n,             // $266,015/day (49 CFR 190.223)
  PHMSA_195_USD_CENTS_SERIES_CAP: 266013500n,         // $2,660,135 cap per related series
  EU_NIS2_FLOOR_EUR_CENTS: 1000000000n,               // €10,000,000 floor
};

/**
 * 1. Authentic Domain Identifier Validators
 */

// US API 14-digit Well Number: SS-CCC-WWWWW-DD-BB (or raw 14 digits)
export function validateApiWellNumber(raw) {
  if (typeof raw !== 'string') return { valid: false, reason: 'API Well Number must be a string' };
  const cleaned = raw.trim().toUpperCase();
  const hyphenMatch = cleaned.match(/^(\d{2})-(\d{3})-(\d{5})-(\d{2})-(\d{2})$/);
  const compactMatch = cleaned.match(/^(\d{2})(\d{3})(\d{5})(\d{2})(\d{2})$/);
  const m = hyphenMatch || compactMatch;
  if (!m) {
    return { valid: false, reason: 'Must match 14-digit API Well Number format SS-CCC-WWWWW-DD-BB' };
  }
  const [, stateCode, countyCode, wellSeq, sidetrack, completion] = m;
  if (!VALID_API_STATE_CODES.has(stateCode)) {
    return { valid: false, reason: `Unknown API state/OCS code: ${stateCode}` };
  }
  if (countyCode === '000' || wellSeq === '00000') {
    return { valid: false, reason: 'County code and well sequence cannot be all zeros' };
  }
  const normalized = `${stateCode}-${countyCode}-${wellSeq}-${sidetrack}-${completion}`;
  return {
    valid: true,
    normalized,
    parts: { stateCode, countyCode, wellSeq, sidetrack, completion },
  };
}

// US EPA GHGRP Facility ID (7-digit 1000001..1999999 for Subpart RR/UU)
export function validateEpaGhgrpId(raw) {
  if (raw === null || raw === undefined) return { valid: false, reason: 'EPA GHGRP ID required' };
  const s = String(raw).trim();
  if (!/^1\d{6}$/.test(s) || s === '1000000') {
    return { valid: false, reason: 'EPA GHGRP Facility ID must be a 7-digit number (1000001–1999999)' };
  }
  return { valid: true, normalized: s };
}

// US EPA UIC Class VI Permit ID: R{1-10}-VI-{STATE}-{NNNN} or {STATE}-UIC-VI-{NNNN}
export function validateEpaClassViPermit(raw) {
  if (typeof raw !== 'string') return { valid: false, reason: 'EPA Class VI Permit ID must be a string' };
  const s = raw.trim().toUpperCase();
  const federal = s.match(/^R(10|[1-9])-VI-([A-Z]{2})-(\d{4,5})$/);
  if (federal) {
    const [, region, st, seq] = federal;
    if (!VALID_US_STATES.has(st)) {
      return { valid: false, reason: `Invalid US state code in Class VI permit: ${st}` };
    }
    return { valid: true, normalized: s, authority: `EPA Region ${region}`, state: st, sequence: seq, primacy: false };
  }
  const primacy = s.match(/^([A-Z]{2})-UIC-VI-(\d{4,5})$/);
  if (primacy) {
    const [, st, seq] = primacy;
    if (!VALID_US_STATES.has(st)) {
      return { valid: false, reason: `Invalid US state code in primacy permit: ${st}` };
    }
    return { valid: true, normalized: s, authority: `${st} State Primacy`, state: st, sequence: seq, primacy: true };
  }
  return { valid: false, reason: 'Must match R{1-10}-VI-{STATE}-{NNNN} or {STATE}-UIC-VI-{NNNN}' };
}

// EU ETS Union Registry Installation ID: {ISO2}-ETS-{NNNNNN}
export function validateEuEtsInstallationId(raw) {
  if (typeof raw !== 'string') return { valid: false, reason: 'EU ETS Installation ID must be a string' };
  const s = raw.trim().toUpperCase();
  const m = s.match(/^([A-Z]{2})-ETS-(\d{6})$/);
  if (!m) {
    return { valid: false, reason: 'Must match EU ETS Union Registry format {ISO2}-ETS-{NNNNNN}' };
  }
  const [, country, regNum] = m;
  if (!VALID_EU_EEA_UK_ISO2.has(country)) {
    return { valid: false, reason: `Invalid EU/EEA/UK country prefix: ${country}` };
  }
  if (regNum === '000000') {
    return { valid: false, reason: 'EU ETS installation sequence cannot be 000000' };
  }
  return { valid: true, normalized: s, country, registryNumber: regNum };
}

// ISO 27914 Storage Complex / Injection OT Asset ID: CCUS-{SITE}-{ROLE}-{NNN}
export function validateCcusAssetId(raw) {
  if (typeof raw !== 'string') return { valid: false, reason: 'CCUS OT Asset ID must be a string' };
  const s = raw.trim().toUpperCase();
  const m = s.match(/^CCUS-([A-Z0-9]{2,8})-(WELL|COMP|PIPE|SIS|PLUME|MON)-(\d{3,4})$/);
  if (!m) {
    return { valid: false, reason: 'Must match CCUS-{SITE}-{WELL|COMP|PIPE|SIS|PLUME|MON}-{NNN}' };
  }
  return { valid: true, normalized: s, siteCode: m[1], assetRole: m[2], sequence: m[3] };
}

export function validateIdentifiersBatch(payload = {}) {
  const results = {};
  if (payload.apiWellNumber !== undefined) results.apiWellNumber = validateApiWellNumber(payload.apiWellNumber);
  if (payload.epaGhgrpId !== undefined) results.epaGhgrpId = validateEpaGhgrpId(payload.epaGhgrpId);
  if (payload.epaClassViPermit !== undefined) results.epaClassViPermit = validateEpaClassViPermit(payload.epaClassViPermit);
  if (payload.euEtsInstallationId !== undefined) results.euEtsInstallationId = validateEuEtsInstallationId(payload.euEtsInstallationId);
  if (payload.ccusAssetId !== undefined) results.ccusAssetId = validateCcusAssetId(payload.ccusAssetId);
  const allValid = Object.values(results).length > 0 && Object.values(results).every((r) => r.valid);
  return { allValid, results };
}

/**
 * 2. Deterministic Multi-Jurisdiction Regulatory Scope & Hazard Classifier
 */
export function classifyCcusScope(facility) {
  const jurisdictions = Array.isArray(facility.jurisdictions)
    ? facility.jurisdictions.map((j) => String(j).toUpperCase())
    : [String(facility.jurisdiction || 'US').toUpperCase()];
  const annualCapacityMt = Number(facility.annualCapacityMt || 0);
  const maxInjectionPressureBar = Number(facility.maxInjectionPressureBar || 0);
  const fracturePressureBar = Number(facility.fracturePressureBar || 1);
  const pipelineLengthKm = Number(facility.pipelineLengthKm || 0);
  const nearUsdw = Boolean(facility.nearUsdw ?? true);
  const pathway = CREDIT_PATHWAYS[facility.creditPathway] || CREDIT_PATHWAYS.POINT_SOURCE_STORAGE;

  const frameworks = new Set(['ISO 27914:2017', 'IEC 62443-3-3', 'IEC 61511 SIS']);
  const triggers = [];

  if (jurisdictions.includes('US')) {
    frameworks.add('US EPA UIC Class VI (40 CFR Part 146 Subpart H)');
    frameworks.add('US EPA GHGRP Subpart RR (40 CFR Part 98)');
    frameworks.add(`US IRS Section 45Q (${pathway.code})`);
    triggers.push('US Class VI geologic sequestration well permitting & 50-year PISC mandate');
    if (pipelineLengthKm > 0 || maxInjectionPressureBar >= 73.8) {
      frameworks.add('US PHMSA 49 CFR Part 195 (Supercritical CO2 Pipeline)');
      triggers.push('Dense-phase supercritical CO2 transport (>73.8 bar) triggers PHMSA Part 195');
    }
  }
  if (jurisdictions.includes('EU') || jurisdictions.includes('EEA') || jurisdictions.includes('NO')) {
    frameworks.add('EU CCS Directive (2009/31/EC)');
    frameworks.add('EU ETS Monitoring & Reporting Regulation (MRR)');
    frameworks.add('EU NIS2 Directive (Annex I Sector 1 Energy)');
    triggers.push('EU CCS storage permit, 20-year transfer-of-responsibility & NIS2 24h/72h reporting');
    if (annualCapacityMt >= 0.5) {
      frameworks.add('EU Net-Zero Industry Act (NZIA — EU 2024/1735)');
      triggers.push(`Annual capacity ${annualCapacityMt} Mt/yr qualifies as EU NZIA strategic CO2 injection hub`);
    }
  }
  if (jurisdictions.includes('UK')) {
    frameworks.add('UK Energy Act 2023 CCUS Licensing & NSTA Storage Permit');
    frameworks.add('UK NIS Regulations (Critical Energy Transport & Storage)');
    triggers.push('UK NSTA geological storage permit & CCUS cluster OT assurance');
  }

  const pressureRatioPct = Number(((maxInjectionPressureBar / Math.max(fracturePressureBar, 1)) * 100).toFixed(2));
  let hazardTier = 'STANDARD_UTILIZATION';
  if (annualCapacityMt >= 1.0 || maxInjectionPressureBar >= 100 || nearUsdw) {
    hazardTier = 'CRITICAL_CLASS_VI_HUB';
  } else if (maxInjectionPressureBar >= 73.8 || pipelineLengthKm >= 10) {
    hazardTier = 'HIGH_PRESSURE_SEQUESTRATION';
  }

  const minimumRetentionYears = jurisdictions.includes('US') ? 20 : 20;

  return {
    facilityId: facility.id,
    facilityName: facility.name,
    jurisdictions,
    hazardTier,
    storageFormation: STORAGE_FORMATIONS.includes(facility.storageFormation)
      ? facility.storageFormation
      : 'SALINE_AQUIFER',
    supercriticalPhase: maxInjectionPressureBar >= 73.8,
    pressureToFractureRatioPct: pressureRatioPct,
    fractureMarginCompliant: pressureRatioPct <= 90.0,
    creditPathway: pathway.code,
    creditUsdPerTonne: Number(pathway.usdCentsPerTonne) / 100,
    minimumRetentionYears,
    frameworks: Array.from(frameworks),
    triggers,
    classifiedAt: new Date().toISOString(),
  };
}

/**
 * 3. Five-Hard-Block Wellhead / Safety-PLC / Supercritical CO2 / Microseismic Gate
 * Enforces HB-CC-01 through HB-CC-05 deterministically.
 */
export function evaluateSafetyPlcGate(input) {
  const hardBlocks = [];
  const warnings = [];

  const fracturePressureBar = Number(input.fracturePressureBar ?? 0);
  const maxInjectionPressureBar = Number(input.maxInjectionPressureBar ?? 0);
  const mipCeilingBar = Number((fracturePressureBar * 0.90).toFixed(2));
  const sisSilLevel = Number(input.sisSilLevel ?? 0);

  // HB-CC-01: 40 CFR 146.88(a) Maximum Injection Pressure <= 90% fracture pressure + hard-wired PSHH & SSSV ESD
  if (
    fracturePressureBar <= 0 ||
    maxInjectionPressureBar > mipCeilingBar ||
    !input.hardWiredPshhEsd ||
    sisSilLevel < 2 ||
    input.sssvHardWiredTrip === false
  ) {
    hardBlocks.push({
      code: 'HB-CC-01',
      title: '40 CFR 146.88(a) MIP <= 90% Fracture Pressure & Hard-Wired PSHH/SSSV ESD Gate',
      regulation: '40 CFR 146.88(a), IEC 61511 SIL-2+',
      reason: `MIP ${maxInjectionPressureBar} bar vs 90% fracture ceiling ${mipCeilingBar} bar; hardWiredPshhEsd=${Boolean(input.hardWiredPshhEsd)}; sisSilLevel=${sisSilLevel}; sssvHardWiredTrip=${input.sssvHardWiredTrip !== false}`,
    });
  }

  // HB-CC-02: Safety-PLC Air-Gap, Physical RUN Key-Switch & Rogue Cellular/Satellite Modem Block
  const keySwitch = String(input.safetyPlcKeySwitch || '').toUpperCase();
  const dataDiodeSl = Number(input.dataDiodeOrDmzSl ?? 0);
  if (
    keySwitch !== 'RUN' ||
    dataDiodeSl < 3 ||
    Boolean(input.rogueCellularOrVpnModemDetected) ||
    Boolean(input.directWanSssvOpenAllowed)
  ) {
    hardBlocks.push({
      code: 'HB-CC-02',
      title: 'Safety-PLC Air-Gap, Physical RUN Key-Switch & Rogue Modem/Direct WAN SSSV Block',
      regulation: 'IEC 62443-3-3 SL-3+, EU NIS2 Art. 21',
      reason: `keySwitch=${keySwitch || 'UNKNOWN'}; dataDiodeOrDmzSl=${dataDiodeSl}; rogueModem=${Boolean(input.rogueCellularOrVpnModemDetected)}; directWanSssvOpen=${Boolean(input.directWanSssvOpenAllowed)}`,
    });
  }

  // HB-CC-03: 40 CFR 146.88(c) Positive Annulus-Tubing Differential Pressure & Annual MIT USDW Integrity Gate
  const annulusPressureBar = Number(input.annulusPressureBar ?? 0);
  const tubingPressureBar = Number(input.tubingPressureBar ?? 0);
  const annulusDeltaPBar = Number((annulusPressureBar - tubingPressureBar).toFixed(2));
  const lastMitAgeDays = Number(input.lastMitAgeDays ?? 9999);
  const usdwMonitoringActive = Boolean(input.usdwMonitoringActive);
  if (
    annulusDeltaPBar < 5 ||
    lastMitAgeDays > 365 ||
    !usdwMonitoringActive
  ) {
    hardBlocks.push({
      code: 'HB-CC-03',
      title: '40 CFR 146.88(c) Positive Annulus ΔP (>=5 bar), Annual MIT (<=365d) & USDW Integrity Gate',
      regulation: '40 CFR 146.88(c), 40 CFR 146.89 MIT',
      reason: `annulusDeltaPBar=${annulusDeltaPBar} bar (min 5 bar); lastMitAgeDays=${lastMitAgeDays}d (max 365d); usdwMonitoringActive=${usdwMonitoringActive}`,
    });
  }

  // HB-CC-04: Supercritical CO2 Asphyxiation IDLH ESD, Moisture <=50 ppmv Corrosion Guard & Block-Valve <=15m
  const co2IdlhTripPpm = Number(input.co2GasDetectorIdlhTripPpm ?? 999999);
  const moisturePpmv = Number(input.moisturePpmv ?? 999);
  const blockValveClosureMinutes = Number(input.blockValveClosureMinutes ?? 999);
  if (
    !input.fixedCo2GasDetectorsActive ||
    co2IdlhTripPpm <= 0 ||
    co2IdlhTripPpm > 30000 ||
    moisturePpmv > 50 ||
    blockValveClosureMinutes > 15
  ) {
    hardBlocks.push({
      code: 'HB-CC-04',
      title: 'Supercritical CO2 IDLH Gas ESD (<=30,000 ppm), Moisture Corrosion Guard (<=50 ppmv) & Block-Valve (<=15m)',
      regulation: 'PHMSA 49 CFR 195.442/452, NIOSH IDLH 40,000 ppm, ISO 27913',
      reason: `fixedCo2Detectors=${Boolean(input.fixedCo2GasDetectorsActive)}; tripPpm=${co2IdlhTripPpm}; moisturePpmv=${moisturePpmv} (max 50); blockValveClosureMinutes=${blockValveClosureMinutes}m (max 15m)`,
    });
  }

  // HB-CC-05: Induced-Seismicity Microseismic Traffic-Light Protocol (TLP) Hard-Wired Pump-Trip Interlock
  const tlpAmberMl = Number(input.tlpAmberMl ?? 99);
  const tlpRedHaltMl = Number(input.tlpRedHaltMl ?? 99);
  if (
    !input.microseismicArrayActive ||
    !input.automatedTlpPumpTripWired ||
    tlpAmberMl > 1.5 ||
    tlpRedHaltMl > 2.5 ||
    tlpAmberMl >= tlpRedHaltMl
  ) {
    hardBlocks.push({
      code: 'HB-CC-05',
      title: 'ISO 27914 Induced-Seismicity Microseismic Traffic-Light Protocol (TLP) Auto-Trip Interlock',
      regulation: 'ISO 27914 §8.5, EPA Class VI AoR/Seismicity Plan',
      reason: `microseismicArrayActive=${Boolean(input.microseismicArrayActive)}; automatedTlpPumpTripWired=${Boolean(input.automatedTlpPumpTripWired)}; amberML=${tlpAmberMl} (max 1.5); redML=${tlpRedHaltMl} (max 2.5)`,
    });
  }

  if (moisturePpmv > 30 && moisturePpmv <= 50) {
    warnings.push('CO2 dehydration moisture approaching 50 ppmv carbonic-acid corrosion ceiling.');
  }
  if (lastMitAgeDays > 300 && lastMitAgeDays <= 365) {
    warnings.push('Annual EPA Class VI Mechanical Integrity Test (MIT) renewal due within 65 days.');
  }

  const passed = hardBlocks.length === 0;
  return {
    id: generateId('sg'),
    facilityId: input.facilityId,
    assetId: input.assetId || null,
    verdict: passed ? 'APPROVED' : 'BLOCKED',
    httpStatus: passed ? 200 : 423,
    passed,
    mipCeilingBar,
    annulusDeltaPBar,
    hardBlocks,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * 4. Signed Wellhead / Compressor / SIS Firmware OTA Gate
 */
const ALLOWED_SIG_ALGS = new Set(['ED25519', 'ECDSA-P256', 'ECDSA-P384', 'RSA-PSS-2048', 'RSA-PSS-4096']);
const ALLOWED_SBOM_FORMATS = new Set(['CYCLONEDX', 'SPDX']);

export function evaluateFirmwareOtaGate(input, { emergencyFreezeActive = false } = {}) {
  if (emergencyFreezeActive) {
    return {
      id: generateId('fw'),
      facilityId: input.facilityId,
      verdict: 'FROZEN_EMERGENCY_KILLSWITCH',
      httpStatus: 451,
      passed: false,
      violations: [
        {
          code: 'OTA-FREEZE-451',
          reason: 'Global Emergency Injection & Firmware Freeze Kill-Switch is ACTIVE. All OTA releases are halted.',
        },
      ],
      evaluatedAt: new Date().toISOString(),
    };
  }

  const violations = [];
  const alg = String(input.signatureAlgorithm || '').toUpperCase();
  if (!ALLOWED_SIG_ALGS.has(alg)) {
    violations.push({ code: 'OTA-SIG-ALG', reason: `Unsupported signature algorithm: ${alg || 'NONE'}` });
  }
  if (!/^[a-fA-F0-9]{64}$/.test(String(input.sha256Digest || ''))) {
    violations.push({ code: 'OTA-SHA256', reason: 'Valid 64-hex SHA-256 firmware digest is mandatory' });
  }
  const sbomFmt = String(input.sbomFormat || '').toUpperCase();
  if (!ALLOWED_SBOM_FORMATS.has(sbomFmt) || !input.sbomAttached) {
    violations.push({ code: 'OTA-SBOM', reason: 'CycloneDX or SPDX SBOM must be attached' });
  }
  if (Number(input.cisaKevCount ?? 1) > 0 || Number(input.criticalCveCount ?? 1) > 0) {
    violations.push({
      code: 'OTA-VULN',
      reason: `Unpatched vulnerabilities blocked (CISA KEV=${input.cisaKevCount}, Critical CVEs=${input.criticalCveCount})`,
    });
  }
  const hilMs = Number(input.hilEsdTripLatencyMs ?? 9999);
  if (hilMs <= 0 || hilMs > 500) {
    violations.push({ code: 'OTA-HIL-ESD', reason: `HIL ESD trip latency ${hilMs}ms exceeds 500ms IEC 61511 limit` });
  }
  const canaryPct = Number(input.canaryBlastRadiusPct ?? 100);
  if (canaryPct <= 0 || canaryPct > 10) {
    violations.push({ code: 'OTA-CANARY', reason: `Canary blast radius ${canaryPct}% exceeds 10% ceiling` });
  }
  const wellPressureBar = Number(input.wellShutInAndBledDownBar ?? 999);
  if (wellPressureBar > 10 || !input.manualSssvLockedClosed) {
    violations.push({
      code: 'OTA-LIVE-INJECTION-LOCKOUT',
      reason: `Cannot flash wellhead/SIS PLC while pressurized (${wellPressureBar} bar > 10 bar bleed-down ceiling) or SSSV not mechanically locked closed`,
    });
  }
  if (!input.requester || !input.approver || String(input.requester).trim().toLowerCase() === String(input.approver).trim().toLowerCase()) {
    violations.push({
      code: 'OTA-DUAL-CONTROL',
      reason: 'Dual-control separation of duties required: requester and approver must be distinct operators',
    });
  }

  const passed = violations.length === 0;
  return {
    id: generateId('fw'),
    facilityId: input.facilityId,
    assetId: input.assetId || null,
    firmwareVersion: String(input.firmwareVersion || '0.0.0'),
    signatureAlgorithm: alg,
    sha256Digest: String(input.sha256Digest || '').toLowerCase(),
    sbomFormat: sbomFmt,
    hilEsdTripLatencyMs: hilMs,
    canaryBlastRadiusPct: canaryPct,
    wellShutInAndBledDownBar: wellPressureBar,
    requester: input.requester || null,
    approver: input.approver || null,
    verdict: passed ? 'APPROVED' : 'BLOCKED',
    httpStatus: passed ? 200 : 423,
    passed,
    violations,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * 5. Exact BigInt Carbon Sequestration MRV, Supercritical CO2 Physics & Microseismic Telemetry Integrity Engine
 * Aligned with US EPA 40 CFR Part 98 Subpart RR, IRS §45Q & EU ETS MRR.
 */
export function evaluateMrvTelemetryBatch(input) {
  const samples = Array.isArray(input.samples) ? input.samples : [];
  const fracturePressureBar = Number(input.fracturePressureBar ?? 200);
  const mipCeilingBar = fracturePressureBar * 0.90;
  const tlpAmberMl = Number(input.tlpAmberMl ?? 1.5);
  const tlpRedHaltMl = Number(input.tlpRedHaltMl ?? 2.5);
  const pathway = CREDIT_PATHWAYS[input.creditPathway] || CREDIT_PATHWAYS.POINT_SOURCE_STORAGE;
  const euEtsEurCentsPerTonne = BigInt(Math.round(Number(input.euEtsPriceEur ?? 85) * 100));

  let totalInjectedKg = 0n;
  let totalVentedKg = 0n;
  let totalFugitiveKg = 0n;
  let totalEquipmentEmissionKg = 0n;
  let totalVerifiedLeakKg = 0n;

  const anomalies = [];
  let maxPressureBar = 0;
  let maxSeismicMl = -99;
  let consecutiveSameFlow = 1;
  let prevFlow = null;

  for (let i = 0; i < samples.length; i += 1) {
    const s = samples[i];
    const injectedKg = BigInt(Math.max(0, Math.round(Number(s.injectedKg ?? 0))));
    const ventedKg = BigInt(Math.max(0, Math.round(Number(s.ventedKg ?? 0))));
    const fugitiveKg = BigInt(Math.max(0, Math.round(Number(s.fugitiveKg ?? 0))));
    const equipKg = BigInt(Math.max(0, Math.round(Number(s.equipmentEmissionKg ?? 0))));
    const leakedKg = BigInt(Math.max(0, Math.round(Number(s.verifiedLeakKg ?? 0))));

    totalInjectedKg += injectedKg;
    totalVentedKg += ventedKg;
    totalFugitiveKg += fugitiveKg;
    totalEquipmentEmissionKg += equipKg;
    totalVerifiedLeakKg += leakedKg;

    const pBar = Number(s.injectionPressureBar ?? 0);
    const tC = Number(s.temperatureC ?? 0);
    const annBar = Number(s.annulusPressureBar ?? (pBar + 10));
    const tubBar = Number(s.tubingPressureBar ?? pBar);
    const massFlowKgHr = Number(s.massFlowKgPerHr ?? 0);
    const volFlowM3Hr = Number(s.volumeFlowM3PerHr ?? 0);
    const seismicMl = Number(s.microseismicMl ?? -5);

    if (pBar > maxPressureBar) maxPressureBar = pBar;
    if (seismicMl > maxSeismicMl) maxSeismicMl = seismicMl;

    // 5a. Supercritical CO2 Thermodynamic Density Physics Spoof Detection
    if (pBar >= 73.8 && tC >= 31.1 && massFlowKgHr > 0 && volFlowM3Hr > 0) {
      const impliedDensity = massFlowKgHr / volFlowM3Hr;
      if (impliedDensity < 150 || impliedDensity > 1150) {
        anomalies.push({
          sampleIndex: i,
          code: 'DENSITY_PHYSICS_SPOOF',
          severity: 'CRITICAL',
          message: `Supercritical CO2 implied density ${impliedDensity.toFixed(1)} kg/m³ outside physical dense-phase envelope (150–1150 kg/m³) at ${pBar} bar / ${tC}°C`,
        });
      }
    }

    // 5b. Coriolis Mass-Flow Meter Replay / Flatline Freeze Detection
    if (massFlowKgHr > 0 && prevFlow !== null && massFlowKgHr === prevFlow) {
      consecutiveSameFlow += 1;
      if (consecutiveSameFlow === 3) {
        anomalies.push({
          sampleIndex: i,
          code: 'METER_REPLAY_FREEZE',
          severity: 'HIGH',
          message: `Coriolis mass-flow meter reported identical non-zero flow (${massFlowKgHr} kg/h) across >=3 consecutive intervals — possible replay/freeze tampering`,
        });
      }
    } else {
      consecutiveSameFlow = 1;
    }
    prevFlow = massFlowKgHr;

    // 5c. 40 CFR 146.88(a) Fracture Pressure Ceiling Breach
    if (pBar > mipCeilingBar) {
      anomalies.push({
        sampleIndex: i,
        code: 'FRACTURE_PRESSURE_BREACH',
        severity: 'CRITICAL',
        message: `Injection pressure ${pBar} bar exceeded 90% fracture ceiling (${mipCeilingBar.toFixed(2)} bar)`,
      });
    }

    // 5d. 40 CFR 146.88(c) Annulus-Tubing Differential Breach (USDW Leak Risk)
    if (annBar - tubBar < 5) {
      anomalies.push({
        sampleIndex: i,
        code: 'ANNULUS_USDW_BREACH',
        severity: 'CRITICAL',
        message: `Annulus-tubing ΔP dropped to ${(annBar - tubBar).toFixed(2)} bar (<5 bar minimum) — potential casing/tubing leak into USDW`,
      });
    }

    // 5e. Microseismic Traffic-Light Protocol (TLP)
    if (seismicMl >= tlpRedHaltMl) {
      anomalies.push({
        sampleIndex: i,
        code: 'TLP_RED_IMMEDIATE_HALT',
        severity: 'CRITICAL',
        message: `Induced seismicity ML ${seismicMl.toFixed(2)} reached RED halt threshold (>=${tlpRedHaltMl}) — immediate well shut-in mandatory`,
      });
    } else if (seismicMl >= tlpAmberMl) {
      anomalies.push({
        sampleIndex: i,
        code: 'TLP_AMBER_THROTTLE',
        severity: 'HIGH',
        message: `Induced seismicity ML ${seismicMl.toFixed(2)} reached AMBER throttle threshold (>=${tlpAmberMl}) — step down injection rate`,
      });
    }
  }

  const grossDeductionsKg = totalVentedKg + totalFugitiveKg + totalEquipmentEmissionKg + totalVerifiedLeakKg;
  const netSequesteredKg = totalInjectedKg > grossDeductionsKg ? totalInjectedKg - grossDeductionsKg : 0n;

  // Exact BigInt IRS §45Q Credit & 3-Year Recapture + EU ETS Allowance Valuation (in integer cents)
  const irs45qCreditUsdCents = (netSequesteredKg * pathway.usdCentsPerTonne) / 1000n;
  const irs45qRecaptureUsdCents = (totalVerifiedLeakKg * pathway.usdCentsPerTonne) / 1000n;
  const euEtsAllowanceEurCents = (netSequesteredKg * euEtsEurCentsPerTonne) / 1000n;

  const hasCritical = anomalies.some((a) => a.severity === 'CRITICAL');
  const integrityStatus = hasCritical
    ? 'COMPROMISED_QUARANTINED'
    : anomalies.length > 0
      ? 'WARNING_REVIEW_REQUIRED'
      : 'VERIFIED_CLEAN';

  return {
    id: generateId('mrv'),
    facilityId: input.facilityId,
    reportingPeriod: String(input.reportingPeriod || new Date().toISOString().slice(0, 7)),
    sampleCount: samples.length,
    creditPathway: pathway.code,
    massBalance: {
      totalInjectedKg: totalInjectedKg.toString(),
      totalVentedKg: totalVentedKg.toString(),
      totalFugitiveKg: totalFugitiveKg.toString(),
      totalEquipmentEmissionKg: totalEquipmentEmissionKg.toString(),
      totalVerifiedLeakKg: totalVerifiedLeakKg.toString(),
      netSequesteredKg: netSequesteredKg.toString(),
      netSequesteredTonnes: Number(netSequesteredKg) / 1000,
    },
    valuation: {
      irs45qRateUsdPerTonne: Number(pathway.usdCentsPerTonne) / 100,
      irs45qCreditUsdCents: irs45qCreditUsdCents.toString(),
      irs45qCreditUsd: (Number(irs45qCreditUsdCents) / 100).toFixed(2),
      irs45qRecaptureUsdCents: irs45qRecaptureUsdCents.toString(),
      irs45qRecaptureUsd: (Number(irs45qRecaptureUsdCents) / 100).toFixed(2),
      euEtsAllowanceEurCents: euEtsAllowanceEurCents.toString(),
      euEtsAllowanceEur: (Number(euEtsAllowanceEurCents) / 100).toFixed(2),
    },
    telemetryPeak: {
      maxPressureBar,
      mipCeilingBar: Number(mipCeilingBar.toFixed(2)),
      maxSeismicMl: samples.length ? maxSeismicMl : null,
    },
    integrityStatus,
    anomalies,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * 6. Cyber-Physical, CO2 Release & Induced-Seismicity Incident Studio
 * Computes statutory clocks + exact BigInt USD/EUR exposure.
 */
export function evaluateIncidentClocksAndExposure(input) {
  const detectedAt = input.detectedAt ? new Date(input.detectedAt) : new Date();
  const detectedMs = detectedAt.getTime();
  const severity = String(input.severity || 'HIGH').toUpperCase();
  const category = String(input.category || 'CO2_PLUME_OR_WELLHEAD_ANOMALY').toUpperCase();

  const clocks = [
    {
      authority: 'Local AHJ / HazMat Dense-Gas Shelter-in-Place',
      windowMinutes: 15,
      deadline: new Date(detectedMs + 15 * 60000).toISOString(),
      mandatory: severity === 'CRITICAL' || category.includes('PLUME') || category.includes('SEISMIC'),
    },
    {
      authority: 'US PHMSA NRC (49 CFR 195.52) & EPA Class VI Emergency Cease-Injection (40 CFR 146.94)',
      windowMinutes: 60,
      deadline: new Date(detectedMs + 60 * 60000).toISOString(),
      mandatory: true,
    },
    {
      authority: 'US EPA UIC Director 24h Notice (40 CFR 146.91(c)) / EU NIS2 Early Warning / CISA CIRCIA',
      windowMinutes: 1440,
      deadline: new Date(detectedMs + 24 * 3600000).toISOString(),
      mandatory: true,
    },
    {
      authority: 'EU NIS2 CSIRT 72h Assessment / EU CCS Competent Authority',
      windowMinutes: 4320,
      deadline: new Date(detectedMs + 72 * 3600000).toISOString(),
      mandatory: true,
    },
    {
      authority: 'PHMSA Form 7000-1 / EPA Subpart RR Leak Recapture & Corrective Action Plan (30d)',
      windowMinutes: 43200,
      deadline: new Date(detectedMs + 30 * 86400000).toISOString(),
      mandatory: true,
    },
  ];

  const violationDays = BigInt(Math.max(1, Math.round(Number(input.violationDays ?? 1))));
  const outageDays = BigInt(Math.max(0, Math.round(Number(input.outageDays ?? 0))));
  const dailyInjectionTonnes = BigInt(Math.max(0, Math.round(Number(input.dailyInjectionTonnes ?? 2500))));
  const leakedTonnes = BigInt(Math.max(0, Math.round(Number(input.leakedTonnes ?? 0))));
  const pathway = CREDIT_PATHWAYS[input.creditPathway] || CREDIT_PATHWAYS.POINT_SOURCE_STORAGE;
  const globalAnnualTurnoverEur = BigInt(Math.max(0, Math.round(Number(input.globalAnnualTurnoverEur ?? 0))));

  const epaClassViPenaltyUsdCents = violationDays * STATUTORY_FINES.EPA_SDWA_CLASS_VI_USD_CENTS_PER_DAY;
  const rawPhmsa = violationDays * STATUTORY_FINES.PHMSA_195_USD_CENTS_PER_DAY;
  const phmsaPenaltyUsdCents = rawPhmsa > STATUTORY_FINES.PHMSA_195_USD_CENTS_SERIES_CAP
    ? STATUTORY_FINES.PHMSA_195_USD_CENTS_SERIES_CAP
    : rawPhmsa;
  const irs45qRecaptureUsdCents = leakedTonnes * pathway.usdCentsPerTonne;
  const curtailmentLossUsdCents = dailyInjectionTonnes * pathway.usdCentsPerTonne * outageDays;
  const totalUsdExposureCents =
    epaClassViPenaltyUsdCents + phmsaPenaltyUsdCents + irs45qRecaptureUsdCents + curtailmentLossUsdCents;

  // EU NIS2: max(€10,000,000, 2% global annual turnover)
  const twoPctTurnoverEurCents = (globalAnnualTurnoverEur * 100n * 2n) / 100n;
  const euNis2ReserveEurCents = twoPctTurnoverEurCents > STATUTORY_FINES.EU_NIS2_FLOOR_EUR_CENTS
    ? twoPctTurnoverEurCents
    : STATUTORY_FINES.EU_NIS2_FLOOR_EUR_CENTS;

  return {
    id: generateId('inc'),
    facilityId: input.facilityId,
    title: String(input.title || 'CCUS Cyber-Physical Incident'),
    category,
    severity,
    status: 'OPEN',
    detectedAt: detectedAt.toISOString(),
    clocks,
    exposure: {
      epaClassViPenaltyUsdCents: epaClassViPenaltyUsdCents.toString(),
      phmsaPenaltyUsdCents: phmsaPenaltyUsdCents.toString(),
      irs45qRecaptureUsdCents: irs45qRecaptureUsdCents.toString(),
      curtailmentLossUsdCents: curtailmentLossUsdCents.toString(),
      totalUsdExposureCents: totalUsdExposureCents.toString(),
      totalUsdExposure: (Number(totalUsdExposureCents) / 100).toFixed(2),
      euNis2ReserveEurCents: euNis2ReserveEurCents.toString(),
      euNis2ReserveEur: (Number(euNis2ReserveEurCents) / 100).toFixed(2),
    },
    createdAt: new Date().toISOString(),
  };
}
