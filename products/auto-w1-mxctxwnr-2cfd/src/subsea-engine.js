import { generateId } from './security.js';

function toBigIntSafe(value, fallback = 0n, min = null) {
  if (typeof value === 'bigint') {
    return min !== null && value < min ? min : value;
  }
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return fallback;
  }
  const bi = BigInt(Math.round(num));
  return min !== null && bi < min ? min : bi;
}

const EIC_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-';

const PROHIBITED_HRV_VENDORS = new Set([
  'HUAWEI-MARINE',
  'HMN-TECH',
  'ZTE-SUBSEA',
  'SANCTIONED-SLTE'
]);

const KNOWN_EU_COUNTRIES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU',
  'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE', 'NO'
]);

export function validateIcpcSystemId(id) {
  const raw = String(id || '').trim().toUpperCase();
  const valid = /^ICPC-[A-Z]{3}-(19|20)\d{2}-\d{3,4}$/.test(raw);
  return {
    valid,
    normalized: raw,
    reason: valid ? 'OK' : 'EXPECTED_FORMAT_ICPC-XXX-YYYY-NNN'
  };
}

export function validateUnLocode(code) {
  const raw = String(code || '').trim().toUpperCase().replace(/\s+/g, '');
  const valid = /^[A-Z]{2}[A-Z2-9]{3}$/.test(raw);
  return {
    valid,
    normalized: raw,
    country: valid ? raw.slice(0, 2) : null,
    location: valid ? raw.slice(2) : null,
    reason: valid ? 'OK' : 'EXPECTED_5CHAR_UNLOCODE_ISO2_PLUS_LOC3'
  };
}

export function validateFccSclFileNumber(fileNo) {
  const raw = String(fileNo || '').trim().toUpperCase();
  const valid = /^SCL-(LIC|MOD|AMD|ASG|TC|STA|RWL)-(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])-\d{5}$/.test(raw);
  return {
    valid,
    normalized: raw,
    reason: valid ? 'OK' : 'EXPECTED_FORMAT_SCL-LIC-YYYYMMDD-NNNNN'
  };
}

export function generateImoVessel(sixDigits) {
  const clean = String(sixDigits || '').replace(/\D/g, '');
  if (clean.length !== 6) {
    throw new Error('IMO generator requires exactly 6 digits');
  }
  let sum = 0;
  for (let i = 0; i < 6; i += 1) {
    sum += Number(clean[i]) * (7 - i);
  }
  const check = sum % 10;
  return `IMO ${clean}${check}`;
}

export function validateImoVessel(imo) {
  const raw = String(imo || '').trim().toUpperCase();
  const m = raw.match(/^(?:IMO\s*)?(\d{7})$/);
  if (!m) {
    return { valid: false, normalized: raw, reason: 'EXPECTED_7_DIGIT_IMO_NUMBER' };
  }
  const digits = m[1];
  let sum = 0;
  for (let i = 0; i < 6; i += 1) {
    sum += Number(digits[i]) * (7 - i);
  }
  const expected = sum % 10;
  const actual = Number(digits[6]);
  const valid = expected === actual;
  return {
    valid,
    normalized: `IMO ${digits}`,
    check_digit_expected: expected,
    check_digit_actual: actual,
    reason: valid ? 'OK' : 'IMO_MOD10_CHECK_DIGIT_FAILED'
  };
}

export function validateMmsi(mmsi) {
  const raw = String(mmsi || '').trim();
  if (!/^\d{9}$/.test(raw)) {
    return { valid: false, normalized: raw, reason: 'EXPECTED_9_DIGIT_MMSI' };
  }
  const mid = Number(raw.slice(0, 3));
  const valid = mid >= 201 && mid <= 775;
  return {
    valid,
    normalized: raw,
    mid,
    reason: valid ? 'OK' : 'INVALID_ITU_MARITIME_IDENTIFICATION_DIGITS'
  };
}

export function generateEicCode(prefix15) {
  const raw = String(prefix15 || '').trim().toUpperCase();
  if (!/^\d{2}[XYWZVAT][A-Z0-9-]{12}$/.test(raw)) {
    throw new Error('EIC prefix must be 15 characters matching ^\\d{2}[XYWZVAT][A-Z0-9-]{12}$');
  }
  let total = 0;
  for (let i = 0; i < 15; i += 1) {
    const val = EIC_ALPHABET.indexOf(raw[i]);
    if (val < 0) throw new Error(`Invalid EIC char: ${raw[i]}`);
    total += val * (16 - i);
  }
  const checkVal = 36 - ((total - 1) % 37);
  if (checkVal === 36) {
    throw new Error('EIC prefix produces disallowed hyphen check character; adjust prefix');
  }
  return `${raw}${EIC_ALPHABET[checkVal]}`;
}

export function validateEicCode(code) {
  const raw = String(code || '').trim().toUpperCase();
  if (!/^\d{2}[XYWZVAT][A-Z0-9-]{12}[A-Z0-9]$/.test(raw)) {
    return { valid: false, normalized: raw, reason: 'EXPECTED_16_CHAR_ENTSOE_EIC_FORMAT' };
  }
  let total = 0;
  for (let i = 0; i < 15; i += 1) {
    const val = EIC_ALPHABET.indexOf(raw[i]);
    if (val < 0) return { valid: false, normalized: raw, reason: 'INVALID_EIC_CHARACTER' };
    total += val * (16 - i);
  }
  const checkVal = 36 - ((total - 1) % 37);
  if (checkVal === 36) {
    return { valid: false, normalized: raw, reason: 'DISALLOWED_HYPHEN_CHECK_CHAR' };
  }
  const expectedChar = EIC_ALPHABET[checkVal];
  const valid = raw[15] === expectedChar;
  return {
    valid,
    normalized: raw,
    expected_check_char: expectedChar,
    actual_check_char: raw[15],
    reason: valid ? 'OK' : 'ISO7064_MOD37_CHECK_CHAR_FAILED'
  };
}

export function validateSubseaAssetId(id) {
  const raw = String(id || '').trim().toUpperCase();
  const valid = /^(CLS-SLTE|CLS-PFE|CLS-BMH|CLS-NMS|HVDC-CONV|HVDC-PROT|SUB-BU|SUB-OTDR|CS-ROV)-[A-Z0-9]{2,8}-\d{3,4}$/.test(raw);
  return {
    valid,
    normalized: raw,
    reason: valid ? 'OK' : 'EXPECTED_SUBSEA_OT_ASSET_ID_FORMAT'
  };
}

export function classifySubseaScope(cable) {
  const landingA = validateUnLocode(cable.landing_station_a);
  const landingB = validateUnLocode(cable.landing_station_b);
  const countries = [landingA.country, landingB.country].filter(Boolean);
  const touchesEu = countries.some((c) => KNOWN_EU_COUNTRIES.has(c));
  const touchesUs = countries.includes('US');
  const touchesUk = countries.includes('GB');
  const isInternational = countries.length === 2 && countries[0] !== countries[1];

  const lengthKm = toBigIntSafe(cable.length_km, 0n, 0n);
  const fiberTbps = toBigIntSafe(cable.capacity_tbps, 0n, 0n);
  const hvdcMw = toBigIntSafe(cable.hvdc_capacity_mw, 0n, 0n);
  const pfeVolts = toBigIntSafe(cable.pfe_voltage_v, 0n, 0n);
  const repeaters = toBigIntSafe(cable.repeater_count, 0n, 0n);

  const cableType = String(cable.cable_type || 'telecom_fiber').toLowerCase();
  const isHvdc = cableType === 'hvdc_power' || cableType === 'hybrid_power_fiber' || hvdcMw > 0n;

  const regimes = ['ICPC_REC_2_4_13_17', 'IEC_62443_3_3'];
  if (isHvdc) regimes.push('IEC_61850_HVDC_PROTECTION');
  if (touchesEu) {
    regimes.push('EU_REC_2024_779_SUBSEA', 'EU_NIS2_ANNEX_I', 'EU_CER_2022_2557');
  }
  if (touchesUs) {
    regimes.push('US_FCC_47_CFR_1_767', 'US_TEAM_TELECOM_EO_13913', 'US_CISA_CIRCIA');
  }
  if (touchesUk) {
    regimes.push('UK_TSA_2021_TIER1_SUBSEA');
  }

  let criticalityTier = 'TIER_3_DOMESTIC_FESTOON';
  if (isInternational && (lengthKm >= 1000n || fiberTbps >= 100n || hvdcMw >= 500n)) {
    criticalityTier = 'TIER_1_STRATEGIC_INTERCONTINENTAL';
  } else if (isInternational || fiberTbps >= 20n || hvdcMw >= 100n) {
    criticalityTier = 'TIER_2_REGIONAL_CRITICAL';
  }

  // Exact BigInt aggregate daily economic criticality index (USD/day at risk if severed)
  // Telecom reroute value ~$18,000/Tbps/day + HVDC power value ~$1,800/MW/day
  const dailyEconomicImpactUsd = fiberTbps * 18000n + hvdcMw * 1800n;

  return {
    cable_system_id: cable.cable_system_id,
    cable_type: cableType,
    is_international: isInternational,
    is_hvdc: isHvdc,
    criticality_tier: criticalityTier,
    applicable_regimes: regimes,
    metrics_bigint: {
      length_km: lengthKm.toString(),
      capacity_tbps: fiberTbps.toString(),
      hvdc_capacity_mw: hvdcMw.toString(),
      pfe_voltage_v: pfeVolts.toString(),
      repeater_count: repeaters.toString(),
      estimated_daily_outage_impact_usd: dailyEconomicImpactUsd.toString()
    }
  };
}

export function evaluateSubseaHardBlockGate(input) {
  const blocks = [];
  const cableType = String(input.cable_type || 'telecom_fiber').toLowerCase();
  const isHvdc = cableType === 'hvdc_power' || cableType === 'hybrid_power_fiber';

  // HB-SUB-01: PFE High-Voltage Interlock & Dual-End Ground-Switch Gate
  const pfeVolts = Number(input.pfe_voltage_v ?? 12000);
  const earthFaultTripMs = Number(input.pfe_earth_fault_trip_ms ?? 999);
  if (
    !input.pfe_kirk_key_interlock ||
    input.pfe_wan_remote_energize_enabled ||
    !input.pfe_dual_end_handshake ||
    earthFaultTripMs > 200 ||
    pfeVolts > 15000
  ) {
    blocks.push({
      code: 'HB-SUB-01',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'PFE High-Voltage Interlock & Dual-End Ground-Switch Gate Failed',
      citation: 'IEC 62443-3-3 SR 1.1 / ICPC Rec. 4 / IEEE C37.2',
      details: {
        pfe_kirk_key_interlock: Boolean(input.pfe_kirk_key_interlock),
        pfe_wan_remote_energize_enabled: Boolean(input.pfe_wan_remote_energize_enabled),
        pfe_dual_end_handshake: Boolean(input.pfe_dual_end_handshake),
        pfe_earth_fault_trip_ms: earthFaultTripMs,
        pfe_voltage_v: pfeVolts
      }
    });
  }

  // HB-SUB-02: SLTE / NMS / WSS Optical Control-Plane Air-Gap Gate
  const slLevel = Number(input.iec_62443_sl ?? 0);
  if (
    !input.slte_hardware_diode_or_jumphost ||
    input.rogue_cellular_or_vpn_modem_detected ||
    !input.bu_wavelength_hardware_mfa ||
    slLevel < 3
  ) {
    blocks.push({
      code: 'HB-SUB-02',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'SLTE / Branching-Unit Optical Control-Plane Air-Gap Failed',
      citation: 'EU Rec. 2024/779 §3.2 / IEC 62443-3-3 SL-3 / UK TSA CoP',
      details: {
        slte_hardware_diode_or_jumphost: Boolean(input.slte_hardware_diode_or_jumphost),
        rogue_cellular_or_vpn_modem_detected: Boolean(input.rogue_cellular_or_vpn_modem_detected),
        bu_wavelength_hardware_mfa: Boolean(input.bu_wavelength_hardware_mfa),
        iec_62443_sl: slLevel
      }
    });
  }

  // HB-SUB-03: OTDR / DAS Optical-Tap & Fiber-Cut Integrity Gate
  const unexplainedLossMdb = Number(input.otdr_unexplained_loss_mdb ?? 9999);
  if (
    !input.otdr_continuous_monitoring ||
    !input.das_acoustic_monitoring ||
    unexplainedLossMdb > 500 ||
    !input.diverse_terrestrial_backhaul
  ) {
    blocks.push({
      code: 'HB-SUB-03',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'OTDR / DAS Optical-Tap & Fiber-Cut Integrity Gate Failed',
      citation: 'EU CER 2022/2557 / FCC 47 CFR §1.767 / ICPC Rec. 17',
      details: {
        otdr_continuous_monitoring: Boolean(input.otdr_continuous_monitoring),
        das_acoustic_monitoring: Boolean(input.das_acoustic_monitoring),
        otdr_unexplained_loss_mdb: unexplainedLossMdb,
        diverse_terrestrial_backhaul: Boolean(input.diverse_terrestrial_backhaul)
      }
    });
  }

  // HB-SUB-04: HVDC Converter Valve-Hall & Protection Relay Isolation Gate
  if (isHvdc) {
    if (
      !input.hvdc_safety_plc_run_keyswitch ||
      !input.hvdc_unidirectional_data_diode ||
      input.unauthenticated_goose_sv_ingress
    ) {
      blocks.push({
        code: 'HB-SUB-04',
        severity: 'CRITICAL_HARD_BLOCK',
        title: 'HVDC Converter Safety-PLC & IEC 61850 Protection Isolation Failed',
        citation: 'IEC 61850-90-5 / IEC 61511 SIS / EU NIS2 Annex I Sector 1(a)',
        details: {
          hvdc_safety_plc_run_keyswitch: Boolean(input.hvdc_safety_plc_run_keyswitch),
          hvdc_unidirectional_data_diode: Boolean(input.hvdc_unidirectional_data_diode),
          unauthenticated_goose_sv_ingress: Boolean(input.unauthenticated_goose_sv_ingress)
        }
      });
    }
  }

  // HB-SUB-05: CLS Physical Vault, Beach Manhole (BMH) & Foreign-Access Team Telecom / EU 2024/779 Gate
  const vendorUpper = String(input.wet_plant_vendor || '').trim().toUpperCase();
  const hrvDetected = Boolean(input.hrv_wet_plant_detected) || PROHIBITED_HRV_VENDORS.has(vendorUpper);
  if (
    !input.bmh_tamper_and_flood_sensors ||
    !input.cls_dual_badge_wet_cage ||
    hrvDetected ||
    !input.vetted_personnel_clearance
  ) {
    blocks.push({
      code: 'HB-SUB-05',
      severity: 'CRITICAL_HARD_BLOCK',
      title: 'CLS Physical Vault, BMH Tamper or HRV/Team-Telecom Clearance Gate Failed',
      citation: 'EU Rec. 2024/779 §4 / US Team Telecom E.O. 13913 / UK TSA HRV Ban',
      details: {
        bmh_tamper_and_flood_sensors: Boolean(input.bmh_tamper_and_flood_sensors),
        cls_dual_badge_wet_cage: Boolean(input.cls_dual_badge_wet_cage),
        hrv_wet_plant_detected: hrvDetected,
        vetted_personnel_clearance: Boolean(input.vetted_personnel_clearance)
      }
    });
  }

  return {
    evaluation_id: generateId('gate'),
    cable_system_id: input.cable_system_id || 'UNSPECIFIED',
    evaluated_at: new Date().toISOString(),
    verdict: blocks.length === 0 ? 'PASS' : 'BLOCKED',
    http_status_recommendation: blocks.length === 0 ? 200 : 423,
    hard_blocks_triggered: blocks.length,
    hard_blocks: blocks
  };
}

export function evaluateFirmwareRelease(input, { emergencyFreezeActive = false, totpValid = false } = {}) {
  const failures = [];
  if (emergencyFreezeActive) {
    return {
      release_id: generateId('fw'),
      cable_system_id: input.cable_system_id || null,
      asset_id: input.asset_id || null,
      firmware_version: input.firmware_version || null,
      evaluated_at: new Date().toISOString(),
      verdict: 'FROZEN',
      http_status: 451,
      failures: [{ code: 'GLOBAL_EMERGENCY_FREEZE', message: 'Global subsea OT emergency freeze kill-switch is active' }]
    };
  }

  const allowedAlgs = new Set(['Ed25519', 'ECDSA-P256', 'ECDSA-P384', 'RSA-PSS-2048']);
  if (!allowedAlgs.has(input.signature_algorithm) || !input.signature_value) {
    failures.push({ code: 'FW-SIG', message: 'Valid cryptographic signature (Ed25519/ECDSA/RSA-PSS) required' });
  }
  if (!/^[a-f0-9]{64}$/i.test(String(input.sha256_digest || ''))) {
    failures.push({ code: 'FW-DIGEST', message: 'Valid 64-hex SHA-256 firmware digest required' });
  }
  const sbomFormats = new Set(['CycloneDX', 'SPDX']);
  if (!sbomFormats.has(input.sbom_format) || !input.sbom_uri) {
    failures.push({ code: 'FW-SBOM', message: 'CycloneDX or SPDX SBOM attestation required' });
  }
  if (Number(input.cisa_kev_count ?? 1) > 0 || Number(input.critical_cve_count ?? 1) > 0) {
    failures.push({ code: 'FW-VULN', message: 'Zero CISA KEV and zero Critical CVEs required for subsea wet/dry plant firmware' });
  }
  if (Number(input.testbed_soak_hours ?? 0) < 24 || Number(input.protection_trip_latency_ms ?? 999) > 200) {
    failures.push({ code: 'FW-TESTBED', message: 'Optical/HVDC lab soak >=24h and protection trip latency <=200ms required' });
  }
  if (Number(input.canary_percent ?? 100) > 10 || Number(input.canary_percent ?? 0) <= 0) {
    failures.push({ code: 'FW-CANARY', message: 'Canary line-card/bay rollout must be between 1% and 10%' });
  }

  // Protected-Path Maintenance Gate
  if (!input.diverse_path_verified) {
    failures.push({ code: 'FW-PATH', message: 'Diverse failover dark-fiber/partner cable or N-1 HVDC bipole must be verified' });
  }
  if (!input.pfe_safe_state_verified) {
    failures.push({ code: 'FW-PFE-SAFE', message: 'Hitless card-swap certification or double-end PFE de-energization/grounding required' });
  }
  if (!input.no_active_marine_repair) {
    failures.push({ code: 'FW-MARINE', message: 'No active cable-ship marine repair operation may be underway on target span' });
  }
  if (!input.loto_permit_id || String(input.loto_permit_id).trim().length < 4) {
    failures.push({ code: 'FW-LOTO', message: 'Active LOTO permit ID required' });
  }

  // Dual-Control 2FA TOTP
  if (!input.submitter_id || !input.approver_id || input.submitter_id === input.approver_id) {
    failures.push({ code: 'FW-DUAL-CONTROL', message: 'Distinct submitter_id and approver_id required (dual-control)' });
  }
  if (!totpValid) {
    failures.push({ code: 'FW-2FA', message: 'Valid RFC 6238 6-digit TOTP required for firmware release sign-off' });
  }

  const passed = failures.length === 0;
  return {
    release_id: generateId('fw'),
    cable_system_id: input.cable_system_id,
    asset_id: input.asset_id,
    firmware_version: input.firmware_version,
    evaluated_at: new Date().toISOString(),
    verdict: passed ? 'APPROVED' : 'BLOCKED',
    http_status: passed ? 201 : 423,
    failures
  };
}

/**
 * Exact BigInt Subsea Optical OTDR & PFE Electrical Physics + Consecutive Flatline Replay-Freeze Detector
 */
export function evaluateTelemetrySample(sample, previousSamples = []) {
  const anomalies = [];

  // Optical inputs in integer milli-dB (mdB) and km
  const spanKm = toBigIntSafe(sample.span_length_km, 100n, 1n);
  const otdrLossMdb = toBigIntSafe(sample.otdr_loss_mdb, 20000n);
  const baselineLossMdb = toBigIntSafe(sample.baseline_otdr_loss_mdb, spanKm * 185n);
  const osnrTenthDb = toBigIntSafe(sample.osnr_tenth_db, 240n); // 24.0 dB = 240

  // Pure-silica-core theoretical lower bound ~140 mdB/km (0.14 dB/km)
  const theoreticalMinLossMdb = spanKm * 140n;
  const maxNormalLossMdb = spanKm * 260n + 2000n;
  const deltaLossMdb = otdrLossMdb - baselineLossMdb;

  if (otdrLossMdb < theoreticalMinLossMdb || osnrTenthDb > 450n) {
    anomalies.push({
      code: 'OPTICAL_PHYSICS_SPOOF',
      severity: 'CRITICAL',
      message: 'Reported OTDR attenuation below pure-silica physical floor (<0.14 dB/km) or impossible OSNR (>45.0 dB)'
    });
  } else if (deltaLossMdb > 500n || otdrLossMdb > maxNormalLossMdb) {
    anomalies.push({
      code: 'OPTICAL_WIRETAP_OR_BEND_ANOMALY',
      severity: 'CRITICAL',
      message: `Unexplained OTDR attenuation increase of ${deltaLossMdb.toString()} mdB (>500 mdB threshold) — potential optical tap, macro-bend, or anchor snag`
    });
  }

  // PFE Electrical Ohm's-law loop check in exact BigInt mV / mA / mOhm
  const pfeVoltageMv = toBigIntSafe(sample.pfe_voltage_mv, 10000000n); // 10,000 V
  const pfeCurrentMa = toBigIntSafe(sample.pfe_current_ma, 1000n); // 1.0 A
  const cableResistanceMohm = toBigIntSafe(sample.cable_resistance_mohm, 6000000n, 1n); // 6,000 Ohm total
  const repeaterCount = toBigIntSafe(sample.repeater_count, 80n, 0n);
  const repeaterDropMv = toBigIntSafe(sample.repeater_drop_mv, 50000n, 0n); // 50 V per repeater

  let estimatedShuntFaultMeters = null;
  if (pfeVoltageMv < 0n || pfeVoltageMv > 18000000n || pfeCurrentMa <= 0n) {
    anomalies.push({
      code: 'PFE_VOLTAGE_SPOOF',
      severity: 'CRITICAL',
      message: 'Reported PFE voltage/current outside physical envelope (0..18,000V DC, >0mA)'
    });
  } else {
    const expectedLoopMv = (pfeCurrentMa * cableResistanceMohm) / 1000n + repeaterCount * repeaterDropMv;
    const diffMv = pfeVoltageMv >= expectedLoopMv ? pfeVoltageMv - expectedLoopMv : expectedLoopMv - pfeVoltageMv;
    const toleranceMv = (expectedLoopMv * 5n) / 100n; // 5% Ohm's-law tolerance
    if (expectedLoopMv > 0n && diffMv > toleranceMv) {
      // Exact integer localization: fraction of total length proportional to measured/expected loop voltage
      const totalMeters = spanKm * 1000n;
      const clampedV = pfeVoltageMv < expectedLoopMv ? pfeVoltageMv : expectedLoopMv;
      estimatedShuntFaultMeters = (clampedV * totalMeters) / expectedLoopMv;
      anomalies.push({
        code: 'PFE_SHUNT_FAULT_DETECTED',
        severity: 'CRITICAL',
        message: `PFE Ohm's-law deviation (${diffMv.toString()} mV > 5% tolerance); estimated cable-sheath shunt fault at ${estimatedShuntFaultMeters.toString()} m from Station A`
      });
    }
  }

  // Consecutive Flatline Telemetry Replay-Freeze Detector (>= 3 identical samples)
  const dasFloorMdb = toBigIntSafe(sample.das_noise_floor_mdb, -82000n);
  const currentFingerprint = `${otdrLossMdb}|${pfeVoltageMv}|${pfeCurrentMa}|${dasFloorMdb}`;
  const recentForCable = previousSamples
    .filter((s) => s.cable_system_id === sample.cable_system_id)
    .slice(-2);

  let flatlineCount = 1;
  for (const prev of recentForCable) {
    if (prev.telemetry_fingerprint === currentFingerprint) {
      flatlineCount += 1;
    }
  }
  if (flatlineCount >= 3) {
    anomalies.push({
      code: 'TELEMETRY_REPLAY_FREEZE_SUSPECTED',
      severity: 'CRITICAL',
      message: '3+ consecutive identical OTDR/PFE/DAS telemetry frames detected — likely MITM replay or frozen sensor feed'
    });
  }

  return {
    sample_id: generateId('tel'),
    cable_system_id: sample.cable_system_id,
    recorded_at: new Date().toISOString(),
    telemetry_fingerprint: currentFingerprint,
    physics_bigint: {
      span_length_km: spanKm.toString(),
      otdr_loss_mdb: otdrLossMdb.toString(),
      baseline_otdr_loss_mdb: baselineLossMdb.toString(),
      delta_loss_mdb: deltaLossMdb.toString(),
      pfe_voltage_mv: pfeVoltageMv.toString(),
      pfe_current_ma: pfeCurrentMa.toString(),
      das_noise_floor_mdb: dasFloorMdb.toString(),
      estimated_shunt_fault_meters: estimatedShuntFaultMeters !== null ? estimatedShuntFaultMeters.toString() : null
    },
    status: anomalies.length === 0 ? 'NOMINAL' : 'ALERT',
    anomalies
  };
}

/**
 * Maritime AIS Anchor-Drag & ICPC Corridor Intrusion Radar (Exact BigInt Blast-Radius)
 */
export function evaluateMaritimeIntrusion(input) {
  const imoCheck = validateImoVessel(input.vessel_imo);
  const mmsiCheck = validateMmsi(input.vessel_mmsi);

  const distanceM = toBigIntSafe(input.distance_to_cable_m, 2000n, 0n);
  const sogTenthsKn = toBigIntSafe(input.sog_tenths_kn, 120n, 0n); // 12.0 kn = 120
  const aisDarkMin = toBigIntSafe(input.ais_dark_minutes, 0n, 0n);
  const crossingDeg = toBigIntSafe(input.crossing_angle_deg, 0n, 0n);
  const loiterMin = toBigIntSafe(input.loiter_minutes, 0n, 0n);

  const indicators = [];
  if (distanceM <= 500n) {
    indicators.push('INSIDE_ICPC_500M_EXCLUSION_ZONE');
  } else if (distanceM <= 1000n) {
    indicators.push('INSIDE_ICPC_1000M_CAUTION_CORRIDOR');
  }

  // Anchor-drag / bottom-trawl speed signature: 0.3 to 4.5 knots (3..45 tenths)
  if (distanceM <= 1000n && sogTenthsKn >= 3n && sogTenthsKn <= 45n) {
    indicators.push('ANCHOR_DRAG_OR_TRAWLING_SPEED_SIGNATURE');
  }
  if (aisDarkMin >= 15n) {
    indicators.push('AIS_TRANSPONDER_DARK_PERIOD_SPOOFING');
  }
  if (distanceM <= 1000n && crossingDeg >= 30n && loiterMin >= 10n) {
    indicators.push('PERSISTENT_CABLE_CORRIDOR_CROSSING');
  }
  if (input.anchor_deployed_confirmed) {
    indicators.push('ANCHOR_DEPLOYED_IN_PROTECTION_ZONE');
  }

  let threatLevel = 'LOW';
  if (
    indicators.includes('ANCHOR_DEPLOYED_IN_PROTECTION_ZONE') ||
    (indicators.includes('INSIDE_ICPC_500M_EXCLUSION_ZONE') &&
      (indicators.includes('ANCHOR_DRAG_OR_TRAWLING_SPEED_SIGNATURE') ||
        indicators.includes('AIS_TRANSPONDER_DARK_PERIOD_SPOOFING')))
  ) {
    threatLevel = 'CRITICAL_SABOTAGE_OR_ANCHOR_DRAG';
  } else if (indicators.length >= 2) {
    threatLevel = 'HIGH_CORRIDOR_INTRUSION';
  } else if (indicators.length === 1) {
    threatLevel = 'ELEVATED_WATCH';
  }

  // Exact BigInt blast-radius if cable is severed
  const repairDays = toBigIntSafe(input.estimated_repair_days, 18n, 1n);
  const shipDayRateUsd = toBigIntSafe(input.cable_ship_day_rate_usd, 125000n, 0n);
  const mobilizationUsd = toBigIntSafe(input.cable_ship_mobilization_usd, 450000n, 0n);
  const impactedTbps = toBigIntSafe(input.impacted_tbps, 120n, 0n);
  const slaUsdPerTbpsDay = toBigIntSafe(input.sla_usd_per_tbps_day, 1500n, 0n);
  const impactedMw = toBigIntSafe(input.impacted_mw, 0n, 0n);
  const eurPerMwh = toBigIntSafe(input.power_price_eur_mwh, 95n, 0n);

  const cableShipRepairUsd = mobilizationUsd + shipDayRateUsd * repairDays;
  const capacitySlaLossUsd = impactedTbps * slaUsdPerTbpsDay * repairDays;
  const hvdcCurtailmentEur = impactedMw * 24n * eurPerMwh * repairDays;
  const totalEstimatedUsdExposure = cableShipRepairUsd + capacitySlaLossUsd;

  return {
    alert_id: generateId('ais'),
    cable_system_id: input.cable_system_id,
    detected_at: new Date().toISOString(),
    vessel: {
      name: String(input.vessel_name || 'UNKNOWN VESSEL'),
      imo: imoCheck.normalized,
      imo_valid: imoCheck.valid,
      mmsi: mmsiCheck.normalized,
      mmsi_valid: mmsiCheck.valid,
      flag_state: String(input.flag_state || 'UNKNOWN').toUpperCase()
    },
    threat_level: threatLevel,
    indicators,
    recommended_action:
      threatLevel === 'CRITICAL_SABOTAGE_OR_ANCHOR_DRAG'
        ? 'DISPATCH_COAST_GUARD_15M_AND_PREEMPTIVE_TRAFFIC_REROUTE'
        : threatLevel === 'HIGH_CORRIDOR_INTRUSION'
          ? 'ISSUE_VHF_WARNING_AND_ACTIVATE_DAS_HIGH_RATE_CAPTURE'
          : 'CONTINUE_AIS_CORRIDOR_MONITORING',
    blast_radius_bigint: {
      distance_to_cable_m: distanceM.toString(),
      sog_tenths_kn: sogTenthsKn.toString(),
      estimated_repair_days: repairDays.toString(),
      cable_ship_repair_usd: cableShipRepairUsd.toString(),
      capacity_sla_loss_usd: capacitySlaLossUsd.toString(),
      hvdc_curtailment_eur: hvdcCurtailmentEur.toString(),
      total_estimated_usd_exposure: totalEstimatedUsdExposure.toString()
    }
  };
}

/**
 * Cyber-Physical & Subsea Sabotage / Cut Incident Studio with Statutory Clocks & Exact BigInt Penalty Math
 */
export function buildIncidentRecord(input) {
  const detectedAt = input.detected_at ? new Date(input.detected_at) : new Date();
  const baseMs = Number.isNaN(detectedAt.getTime()) ? Date.now() : detectedAt.getTime();
  const addMs = (ms) => new Date(baseMs + ms).toISOString();

  const outageDays = toBigIntSafe(input.estimated_outage_days, 14n, 1n);
  const fccDailyUsd = 244958n;
  const fccCapUsd = 2449575n;
  const fccRaw = fccDailyUsd * outageDays;
  const fccStatutoryExposureUsd = fccRaw > fccCapUsd ? fccCapUsd : fccRaw;

  const annualTurnoverEur = toBigIntSafe(input.global_annual_turnover_eur, 800000000n, 0n);
  const nis2TwoPercentEur = (annualTurnoverEur * 2n) / 100n;
  const nis2StatutoryExposureEur = nis2TwoPercentEur > 10000000n ? nis2TwoPercentEur : 10000000n;

  const shipRepairUsd = toBigIntSafe(input.cable_ship_repair_usd, 2200000n, 0n);
  const impactedTbps = toBigIntSafe(input.impacted_tbps, 100n, 0n);
  const slaLossUsd = impactedTbps * 1500n * outageDays;
  const impactedMw = toBigIntSafe(input.impacted_mw, 0n, 0n);
  const hvdcLossEur = impactedMw * 24n * 95n * outageDays;

  return {
    incident_id: generateId('inc'),
    cable_system_id: input.cable_system_id,
    title: String(input.title || 'Subsea Cable Cyber-Physical Incident'),
    category: String(input.category || 'ANCHOR_DRAG_OR_SABOTAGE'),
    severity: String(input.severity || 'CRITICAL'),
    detected_at: new Date(baseMs).toISOString(),
    status: 'OPEN',
    statutory_deadlines: {
      coast_guard_maritime_fusion_15m: addMs(15 * 60 * 1000),
      fcc_nors_dirt_2h: addMs(2 * 60 * 60 * 1000),
      eu_nis2_cer_cisa_early_warning_24h: addMs(24 * 60 * 60 * 1000),
      csirt_team_telecom_intermediate_72h: addMs(72 * 60 * 60 * 1000),
      final_forensics_icpc_report_30d: addMs(30 * 24 * 60 * 60 * 1000)
    },
    exposure_bigint: {
      estimated_outage_days: outageDays.toString(),
      fcc_47usc503b_forfeiture_usd: fccStatutoryExposureUsd.toString(),
      eu_nis2_max_fine_eur: nis2StatutoryExposureEur.toString(),
      cable_ship_repair_usd: shipRepairUsd.toString(),
      capacity_sla_loss_usd: slaLossUsd.toString(),
      hvdc_curtailment_eur: hvdcLossEur.toString(),
      combined_usd_exposure: (fccStatutoryExposureUsd + shipRepairUsd + slaLossUsd).toString()
    }
  };
}
