import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createDroneSecServer } from '../src/server.js';
import {
  CERT_PREFIXES,
  generateTotpCode,
  isPrivateOrReservedIp,
  assertSafeWebhookUrl,
  sanitizeHostHeader,
  neutralizeCsvCell,
  verifyEd25519Certificate,
  SlidingWindowRateLimiter,
} from '../src/security.js';
import {
  validateCta2063Serial,
  generateCta2063Serial,
  validateFaaRegistration,
  validateEasaOperatorId,
  generateEasaOperatorId,
  validateIcao24Hex,
  validateFccId,
  classifyFleetScope,
  evaluatePreFlightGate,
  evaluateFirmwareOta,
  verifyFirmwareDetachedSignature,
  analyzeTelemetryStream,
  calculateIncidentClocksAndExposure,
  evaluateMissionCorridor,
} from '../src/dronesec-engine.js';
import { CONTROL_CATALOG, NON_WAIVABLE_CONTROLS } from '../src/compliance-engine.js';
import { MIN_RETENTION_DAYS, decryptVaultRecord } from '../src/vault-engine.js';
import { signWebhookPayload } from '../src/webhook-engine.js';
import { DroneSecForgeClient, createDroneSecDispatchGateMiddleware } from '../sdk/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '../bin/dronesecforge.js');

const TEST_API_KEY = 'dsf-test-key-60-suite';

async function startTestServer(storePath = null) {
  const instance = createDroneSecServer({
    apiKey: TEST_API_KEY,
    storePath,
    rateMaxRequests: 5000,
  });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    store: instance.store,
    getTotpSecret: instance.getTotpSecret,
    close: async () => {
      instance.sseHub.closeAll();
      await new Promise((resolve) => instance.server.close(resolve));
    },
  };
}

async function reqJson(baseUrl, route, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (options.auth !== false) headers['x-api-key'] = TEST_API_KEY;
  const res = await fetch(`${baseUrl}${route}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }
  return { status: res.status, headers: res.headers, data };
}

function buildCleanGatePayload(overrides = {}) {
  return {
    fleetId: 'fleet-us-grid-01',
    bom_components: [
      { category: 'FLIGHT_CONTROLLER', vendor: 'ModalAI', origin_country: 'US', fcc_covered_list: false, foreign_telemetry_phone_home: false },
      { category: 'C2_RADIO', vendor: 'Doodle Labs', origin_country: 'US', fcc_covered_list: false, foreign_telemetry_phone_home: false },
      { category: 'GNSS_RECEIVER', vendor: 'Septentrio', origin_country: 'BE', fcc_covered_list: false, foreign_telemetry_phone_home: false },
    ],
    c2_cipher: 'AES-256-GCM',
    c2_anti_replay: true,
    cleartext_mavlink_disabled: true,
    gcs_wan_isolated: true,
    rogue_debug_rf_disabled: true,
    remote_id_mode: 'STANDARD',
    remote_id_selftest_passed: true,
    geofence_signed: true,
    geofence_readonly_enforced: true,
    independent_fts_armed: true,
    fts_response_ms: 115,
    gnss_constellations_count: 3,
    ins_baro_crosscheck_enabled: true,
    gnss_spoof_detector_active: true,
    gnss_degraded_action: 'INS_RTH',
    ussp_mtls_signed_auth: true,
    zero_foreign_cloud_exfil: true,
    is_diab_or_vertiport: false,
    ...overrides,
  };
}

function buildCleanFirmwarePayload(totpSecret, overrides = {}) {
  return {
    fleetId: 'fleet-us-grid-01',
    version: '4.3.0-ndaa-signed',
    target_subsystem: 'FLIGHT_CONTROLLER',
    signature_alg: 'ED25519',
    sha256_digest: 'b'.repeat(64),
    signature_verified: true,
    sbom_format: 'CYCLONEDX',
    cisa_kev_count: 0,
    critical_cve_count: 0,
    hitl_passed: true,
    hitl_fts_latency_ms: 120,
    canary_pct: 5,
    aircraft_state: 'GROUNDED_DISARMED',
    props_removed_or_interlocked: true,
    active_bvlos_missions: 0,
    test_cage_verified: true,
    totp_code: generateTotpCode(totpSecret),
    ...overrides,
  };
}

test('DroneSecForge v1.1.0 — Complete 76-Subtest Verification Suite', async (t) => {
  const ctx = await startTestServer();
  const client = new DroneSecForgeClient({ baseUrl: ctx.baseUrl, apiKey: TEST_API_KEY });

  t.after(async () => {
    await ctx.close();
  });

  // =========================================================================
  // GROUP 1: AUTHENTIC DOMAIN VALIDATORS (10 subtests)
  // =========================================================================
  await t.test('01. ANSI/CTA-2063-A UAS serial generation and length-code validation', () => {
    const serial = generateCta2063Serial('SKYD', 'X10GRD9921A');
    assert.equal(serial, 'SKYDBX10GRD9921A');
    const res = validateCta2063Serial(serial);
    assert.equal(res.valid, true);
    assert.equal(res.manufacturerCode, 'SKYD');
    assert.equal(res.lengthCode, 'B');
    assert.equal(res.declaredLength, 11);
  });

  await t.test('02. ANSI/CTA-2063-A rejects forbidden I/O letters and length mismatches', () => {
    const badChars = validateCta2063Serial('SKYD4ABCDI');
    assert.equal(badChars.valid, false);
    const badLen = validateCta2063Serial('SKYD9SHORT');
    assert.equal(badLen.valid, false);
  });

  await t.test('03. FAA Part 107 FAxxxxxxxx and Part 135/eVTOL N-Number validation', () => {
    const fa = validateFaaRegistration('FA3X7K9M2P');
    assert.equal(fa.valid, true);
    assert.equal(fa.type, 'FAA_PART_107_UAS_FA_NUMBER');
    const nNum = validateFaaRegistration('N842EV');
    assert.equal(nNum.valid, true);
    assert.equal(nNum.type, 'FAA_AIRCRAFT_N_NUMBER');
  });

  await t.test('04. FAA registration rejects invalid N0 prefix and letters I/O', () => {
    assert.equal(validateFaaRegistration('N042EV').valid, false);
    assert.equal(validateFaaRegistration('N842IO').valid, false);
    assert.equal(validateFaaRegistration('INVALID123').valid, false);
  });

  await t.test('05. EASA EU 2019/947 Operator ID deterministic Mod-36 checksum generation & validation', () => {
    const id = generateEasaOperatorId('DE', 'U5P4C3BVL0S1');
    const res = validateEasaOperatorId(id);
    assert.equal(res.valid, true);
    assert.equal(res.countryCode, 'DE');
    assert.equal(res.operatorCode, 'U5P4C3BVL0S1');
  });

  await t.test('06. EASA Operator ID rejects tampered checksum digits', () => {
    const id = generateEasaOperatorId('FR', 'DR0N3DEL1V01');
    const tampered = `${id.slice(0, -1)}${id.endsWith('0') ? '1' : '0'}`;
    const res = validateEasaOperatorId(tampered);
    assert.equal(res.valid, false);
    assert.match(res.error, /checksum mismatch/i);
  });

  await t.test('07. ICAO 24-bit Mode-S hex validator accepts valid hex & rejects 000000/FFFFFF', () => {
    assert.equal(validateIcao24Hex('a4b2c9').valid, true);
    assert.equal(validateIcao24Hex('a4b2c9').normalized, 'A4B2C9');
    assert.equal(validateIcao24Hex('000000').valid, false);
    assert.equal(validateIcao24Hex('FFFFFF').valid, false);
    assert.equal(validateIcao24Hex('12345G').valid, false);
  });

  await t.test('08. FCC 47 CFR §2.925 Equipment ID validator checks valid & malformed IDs', () => {
    assert.equal(validateFccId('2A9XY-C2TX900').valid, true);
    assert.equal(validateFccId('AB-1').valid, false);
  });

  await t.test('09. POST /api/v1/validators/check validates full identifier bundle', async () => {
    const easa = generateEasaOperatorId('NL', '5ENT1NELD0CK');
    const res = await client.validateIdentifiers({
      cta2063_serial: 'SKYDBX10GRD9921A',
      faa_registration: 'FA3X7K9M2P',
      easa_operator_id: easa,
      icao24_hex: 'A4B2C9',
      fcc_id: '2A9XY-C2TX900',
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.allValid, true);
  });

  await t.test('10. POST /api/v1/fleets rejects invalid domain identifiers with HTTP 400', async () => {
    const res = await client.registerFleet({
      name: 'Bad Identifier Fleet',
      cta2063_serial: 'BADSERIAL',
      faa_registration: 'N000BAD',
    });
    assert.equal(res.status, 400);
    assert.match(res.data.error, /validation failed/i);
  });

  // =========================================================================
  // GROUP 2: JARUS SORA 2.5 & FLEET CERTIFICATION (5 subtests)
  // =========================================================================
  await t.test('11. SORA 2.5 iGRC/fGRC/ARC -> SAIL matrix & multi-jurisdiction regimes', () => {
    const res = classifyFleetScope({
      id: 'sora-eu-test',
      name: 'EU Urban Medical BVLOS',
      jurisdictions: ['US', 'EU'],
      ops_mode: 'BVLOS',
      mtow_kg: 18,
      characteristic_dim_m: 2.0,
      population_density: 'POPULATED',
      air_risk_class: 'ARC-c',
      ground_mitigation_credit: 2,
      aircraft_count: 10,
      unit_value_usd: 50000,
      daily_revenue_per_aircraft_usd: 2000,
      federal_funded_or_critical_infra: true,
      uspace_airspace: true,
    });
    assert.equal(res.intrinsicGrc, 5);
    assert.equal(res.finalGrc, 3);
    assert.equal(res.sailLevel, 'SAIL IV');
    assert.equal(res.easaCategory, 'SPECIFIC_SORA');
    assert.equal(res.ndaaAsdaMandatory, true);
    assert.equal(res.independentFtsMandatory, true);
    assert.equal(res.fleetHullValueCents, '50000000');
    assert.ok(res.applicableRegimes.includes('FAA_PART_108_BVLOS'));
    assert.ok(res.applicableRegimes.includes('US_NDAA_848_ASDA_2023'));
    assert.ok(res.applicableRegimes.includes('EASA_U_SPACE_EU_2021_664'));
    assert.ok(res.applicableRegimes.includes('RTCA_DO_326A_ED_202A'));
  });

  await t.test('12. eVTOL passenger scope escalates to SAIL VI CERTIFIED category', () => {
    const res = classifyFleetScope({
      id: 'evtol-01',
      name: 'Urban Air Mobility Vertiport Fleet',
      jurisdictions: ['US'],
      ops_mode: 'EVTOL_PASSENGER',
      mtow_kg: 2200,
      characteristic_dim_m: 11.5,
      population_density: 'GATHERING',
      air_risk_class: 'ARC-d',
    });
    assert.equal(res.sailLevel, 'SAIL VI');
    assert.equal(res.easaCategory, 'CERTIFIED');
    assert.equal(res.cyberRobustness, 'HIGH');
  });

  await t.test('13. POST /api/v1/sora/classify returns deterministic classification via API', async () => {
    const res = await client.classifySora({
      id: 'api-sora',
      name: 'API SORA Fleet',
      jurisdictions: ['EU'],
      ops_mode: 'VLOS',
      mtow_kg: 1.5,
      characteristic_dim_m: 0.8,
      population_density: 'CONTROLLED',
      air_risk_class: 'ARC-a',
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.sailLevel, 'SAIL I');
    assert.equal(res.data.easaCategory, 'OPEN');
  });

  await t.test('14. Register fleet and certify with offline-verifiable UASC1 Ed25519 cert', async () => {
    const easa = generateEasaOperatorId('FR', 'PAR1SGRID001');
    const created = await client.registerFleet({
      name: 'Paris Sub-Station BVLOS Fleet',
      jurisdictions: ['EU'],
      easa_operator_id: easa,
      cta2063_serial: generateCta2063Serial('PRRT', 'ANAF1U5A881'),
      ops_mode: 'BVLOS',
      mtow_kg: 4.5,
      characteristic_dim_m: 0.9,
      population_density: 'SPARSELY_POPULATED',
      air_risk_class: 'ARC-b',
      uspace_airspace: true,
    });
    assert.equal(created.status, 201);
    const certRes = await client.certifyFleet(created.data.fleet.id);
    assert.equal(certRes.status, 201);
    assert.equal(certRes.data.certificate.prefix, 'UASC1');
    const jwks = await client.getJwks();
    const verified = DroneSecForgeClient.verifyCertificateOffline(certRes.data.certificate.certificate, jwks.data, {
      expectedPrefix: 'UASC1',
    });
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.fleetId, created.data.fleet.id);
  });

  await t.test('15. Health and overview endpoints expose seeded fleets and valid audit chain', async () => {
    const health = await client.health();
    assert.equal(health.status, 200);
    assert.equal(health.data.service, 'DroneSecForge');
    const ov = await client.getOverview();
    assert.equal(ov.status, 200);
    assert.equal(ov.data.kpis.auditChainValid, true);
    assert.ok(ov.data.kpis.fleets >= 3);
  });

  // =========================================================================
  // GROUP 3: 5-HARD-BLOCK PRE-FLIGHT & NDAA §848 / ASDA GATE (8 subtests)
  // =========================================================================
  await t.test('16. Clean BVLOS pre-flight gate clears flight and issues UASG1 certificate', async () => {
    const res = await client.evaluatePreFlightGate(buildCleanGatePayload());
    assert.equal(res.status, 200);
    assert.equal(res.data.evaluation.verdict, 'CLEARED_FOR_FLIGHT');
    assert.equal(res.data.evaluation.hardBlockCount, 0);
    assert.equal(res.data.certificate.prefix, 'UASG1');
  });

  await t.test('17. HB-UAS-01 hard-blocks NDAA/ASDA covered-country (CN/RU/IR/KP) & entity (DJI/Autel) with HTTP 423', async () => {
    const res = await client.evaluatePreFlightGate(
      buildCleanGatePayload({
        bom_components: [
          { category: 'FLIGHT_CONTROLLER', vendor: 'DJI Matrice', origin_country: 'CN', fcc_covered_list: true, foreign_telemetry_phone_home: true },
        ],
      }),
    );
    assert.equal(res.status, 423);
    assert.equal(res.data.evaluation.verdict, 'GROUNDED_HARD_BLOCK');
    assert.ok(res.data.evaluation.blocks.some((b) => b.code === 'HB-UAS-01'));
  });

  await t.test('18. HB-UAS-02 hard-blocks cleartext MAVLink or weak C2 cipher', async () => {
    const res = await client.evaluatePreFlightGate(
      buildCleanGatePayload({ c2_cipher: 'NONE', cleartext_mavlink_disabled: false }),
    );
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.blocks.some((b) => b.code === 'HB-UAS-02'));
  });

  await t.test('19. HB-UAS-03 hard-blocks missing Remote ID self-test or FTS > 250ms', async () => {
    const res = await client.evaluatePreFlightGate(
      buildCleanGatePayload({ remote_id_selftest_passed: false, fts_response_ms: 480 }),
    );
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.blocks.some((b) => b.code === 'HB-UAS-03'));
  });

  await t.test('20. HB-UAS-04 hard-blocks single-constellation GNSS or disabled spoof detector', async () => {
    const res = await client.evaluatePreFlightGate(
      buildCleanGatePayload({ gnss_constellations_count: 1, gnss_spoof_detector_active: false }),
    );
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.blocks.some((b) => b.code === 'HB-UAS-04'));
  });

  await t.test('21. HB-UAS-05 hard-blocks DIAB / Vertiport without physical E-Stop interlock', async () => {
    const res = await client.evaluatePreFlightGate(
      buildCleanGatePayload({ is_diab_or_vertiport: true, physical_estop_interlock_verified: false }),
    );
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.blocks.some((b) => b.code === 'HB-UAS-05'));
  });

  await t.test('22. NDAA commercial waiver cannot bypass mandatory federal/critical-infra NDAA fleet', async () => {
    const res = await client.evaluatePreFlightGate(
      buildCleanGatePayload({
        ndaa_commercial_waiver_id: 'WAIVER-123',
        bom_components: [{ category: 'CAMERA', vendor: 'Hikvision', origin_country: 'CN' }],
      }),
    );
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.blocks.some((b) => b.code === 'HB-UAS-01'));
  });

  await t.test('23. Vendor screening prohibits covered foreign supplier & blocks UAVN1 attestation', async () => {
    const badVendor = await client.registerVendor({
      name: 'Autel Robotics Payload Division',
      category: 'OPTICAL_THERMAL_CAMERA',
      origin_country: 'CN',
      fcc_covered_list: true,
    });
    assert.equal(badVendor.status, 201);
    assert.equal(badVendor.data.vendor.status, 'PROHIBITED_NDAA_ASDA');
    const badAttest = await client.attestVendor(badVendor.data.vendor.id);
    assert.equal(badAttest.status, 422);

    const goodVendor = await client.registerVendor({
      name: 'Teledyne FLIR Defense US',
      category: 'OPTICAL_THERMAL_CAMERA',
      origin_country: 'US',
      blue_uas_cleared: true,
      sbom_verified: true,
    });
    assert.equal(goodVendor.status, 201);
    assert.equal(goodVendor.data.vendor.status, 'APPROVED');
    const goodAttest = await client.attestVendor(goodVendor.data.vendor.id);
    assert.equal(goodAttest.status, 201);
    assert.equal(goodAttest.data.certificate.prefix, 'UAVN1');
  });

  // =========================================================================
  // GROUP 4: SIGNED FIRMWARE OTA GATE & GLOBAL FREEZE KILL-SWITCH (5 subtests)
  // =========================================================================
  await t.test('24. Signed Firmware OTA passes Grounded-Disarmed + HITL <=250ms + <=10% canary + TOTP & issues UAFW1', async () => {
    const res = await client.evaluateFirmwareOta(buildCleanFirmwarePayload(ctx.getTotpSecret()));
    assert.equal(res.status, 201);
    assert.equal(res.data.evaluation.verdict, 'APPROVED_FOR_CANARY_OTA');
    assert.equal(res.data.certificate.prefix, 'UAFW1');
  });

  await t.test('25. Firmware OTA rejects airborne state, active BVLOS missions, CISA KEV > 0, or canary > 10%', async () => {
    const res = await client.evaluateFirmwareOta(
      buildCleanFirmwarePayload(ctx.getTotpSecret(), {
        aircraft_state: 'IN_FLIGHT',
        props_removed_or_interlocked: false,
        active_bvlos_missions: 2,
        cisa_kev_count: 1,
        canary_pct: 25,
      }),
    );
    assert.equal(res.status, 422);
    const codes = res.data.evaluation.failures.map((f) => f.code);
    assert.ok(codes.includes('OTA-VULN'));
    assert.ok(codes.includes('OTA-CANARY'));
    assert.ok(codes.includes('OTA-GROUNDED-GATE'));
  });

  await t.test('26. Firmware OTA approval rejects invalid 2FA TOTP code with HTTP 401', async () => {
    const res = await client.evaluateFirmwareOta(
      buildCleanFirmwarePayload(ctx.getTotpSecret(), { totp_code: '000000' }),
    );
    assert.equal(res.status, 401);
    assert.equal(res.data.code, 'INVALID_TOTP');
  });

  await t.test('27. Global Fleet Grounding Kill-Switch enforces HTTP 451 across Pre-Flight Gate & Firmware OTA', async () => {
    const totp = generateTotpCode(ctx.getTotpSecret());
    const onRes = await client.toggleGlobalFreeze({
      active: true,
      reason: 'FAA Emergency Airworthiness Directive AD-2026-99',
      totp_code: totp,
    });
    assert.equal(onRes.status, 200);
    assert.equal(onRes.data.globalFreezeActive, true);

    const gate451 = await client.evaluatePreFlightGate(buildCleanGatePayload());
    assert.equal(gate451.status, 451);
    assert.equal(gate451.data.verdict, 'GROUNDED_GLOBAL_FREEZE');

    const fw451 = await client.evaluateFirmwareOta(buildCleanFirmwarePayload(ctx.getTotpSecret()));
    assert.equal(fw451.status, 451);

    const offRes = await client.toggleGlobalFreeze({
      active: false,
      totp_code: generateTotpCode(ctx.getTotpSecret()),
    });
    assert.equal(offRes.status, 200);
    assert.equal(offRes.data.globalFreezeActive, false);
  });

  await t.test('28. Pure evaluateFirmwareOta unit check enforces HITL <= 250ms & SBOM format', () => {
    const bad = evaluateFirmwareOta({
      signature_alg: 'MD5',
      sha256_digest: 'bad',
      signature_verified: false,
      sbom_format: 'NONE',
      cisa_kev_count: 0,
      critical_cve_count: 0,
      hitl_passed: true,
      hitl_fts_latency_ms: 251,
      canary_pct: 5,
      aircraft_state: 'GROUNDED_DISARMED',
      props_removed_or_interlocked: true,
      active_bvlos_missions: 0,
      test_cage_verified: true,
    });
    assert.equal(bad.passed, false);
    assert.ok(bad.failures.some((f) => f.code === 'OTA-HITL'));
    assert.ok(bad.failures.some((f) => f.code === 'OTA-SBOM'));
    assert.ok(bad.failures.some((f) => f.code === 'OTA-SIG-ALG'));
  });

  // =========================================================================
  // GROUP 5: EXACT BIGINT TELEMETRY ANTI-SPOOFING & INCIDENTS (6 subtests)
  // =========================================================================
  await t.test('29. Nominal telemetry stream returns NOMINAL_CLEAN and signs UATL1 cert', async () => {
    const res = await client.analyzeTelemetry({
      fleetId: 'fleet-us-grid-01',
      frames: [
        { seq: 1, ts_ms: 1000, lat_deg: 30.2672, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100.2, c2_snr_db: 22, c2_packet_loss_pct: 0.2, battery_pct: 85, airborne: true },
        { seq: 2, ts_ms: 2000, lat_deg: 30.2673, lon_deg: -97.7431, gnss_alt_m: 100.5, baro_alt_m: 100.4, c2_snr_db: 21, c2_packet_loss_pct: 0.3, battery_pct: 84, airborne: true },
      ],
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.analysis.status, 'NOMINAL_CLEAN');
    assert.equal(res.data.certificate.prefix, 'UATL1');
  });

  await t.test('30. Exact BigInt telemetry engine catches GNSS teleportation, altitude spoof, C2 replay, jamming & flatline', async () => {
    const res = await client.analyzeTelemetry({
      fleetId: 'fleet-us-grid-01',
      frames: [
        { seq: 10, ts_ms: 1000, lat_deg: 30.2672, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100, c2_snr_db: 20, c2_packet_loss_pct: 0.5, battery_pct: 70, airborne: true },
        { seq: 11, ts_ms: 2000, lat_deg: 30.2950, lon_deg: -97.7431, gnss_alt_m: 260, baro_alt_m: 101, c2_snr_db: 4, c2_packet_loss_pct: 38, battery_pct: 15, airborne: true },
        { seq: 11, ts_ms: 3000, lat_deg: 30.2950, lon_deg: -97.7431, gnss_alt_m: 260, baro_alt_m: 101, c2_snr_db: 4, c2_packet_loss_pct: 38, battery_pct: 15, airborne: true },
        { seq: 12, ts_ms: 4000, lat_deg: 30.2950, lon_deg: -97.7431, gnss_alt_m: 260, baro_alt_m: 101, c2_snr_db: 4, c2_packet_loss_pct: 38, battery_pct: 15, airborne: true },
      ],
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.analysis.status, 'COMPROMISED_SPOOF_ALERT');
    const types = new Set(res.data.analysis.anomalies.map((a) => a.type));
    assert.ok(types.has('GNSS_TELEPORTATION_SPOOF'));
    assert.ok(types.has('ALTITUDE_SPOOF_DIVERGENCE'));
    assert.ok(types.has('C2_SEQUENCE_REPLAY'));
    assert.ok(types.has('C2_RF_JAMMING'));
    assert.ok(types.has('BATTERY_RESERVE_BREACH'));
    assert.ok(types.has('TELEMETRY_REPLAY_FLATLINE'));
  });

  await t.test('31. Pure analyzeTelemetryStream handles empty stream cleanly', () => {
    const empty = analyzeTelemetryStream([]);
    assert.equal(empty.status, 'NO_DATA');
    assert.equal(empty.summary.framesAnalyzed, 0);
  });

  await t.test('32. Incident creation computes exact 15m/24h/72h/10d/30d statutory clocks & BigInt penalty exposure', async () => {
    const detected = '2026-12-09T10:00:00.000Z';
    const res = await client.createIncident({
      fleetId: 'fleet-us-grid-01',
      title: 'Test Controlled BVLOS Flyaway Drill',
      category: 'FLYAWAY_AIRSPACE_INCURSION',
      severity: 'HIGH',
      detected_at: detected,
      commercial_uas: true,
      violation_count: 2,
      eu_nis2_applicable: true,
      global_annual_turnover_usd: 600_000_000,
      asda_violation: true,
      federal_grant_usd: 500_000,
      grounded_aircraft_count: 4,
      daily_revenue_per_aircraft_usd: 1500,
      estimated_downtime_days: 2,
      hull_and_liability_usd: 100_000,
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.certificate.prefix, 'UAIN1');
    assert.equal(res.data.incident.clocks.atc_ussp_emergency_15m, '2026-12-09T10:15:00.000Z');
    assert.equal(res.data.incident.clocks.cisa_nis2_early_warning_24h, '2026-12-10T10:00:00.000Z');
    assert.equal(res.data.incident.clocks.easa_376_csirt_72h, '2026-12-12T10:00:00.000Z');
    // FAA: 2 * $75,000 = $150,000 (15,000,000 cents)
    // NIS2: max($10M, 2% of $600M = $12M) = $12,000,000 (1,200,000,000 cents)
    // ASDA: $500,000 (50,000,000 cents)
    // Grounding: 4 * $1,500 * 2 = $12,000 (1,200,000 cents)
    // Hull: $100,000 (10,000,000 cents)
    // Total = $12,762,000.00 (1,276,200,000 cents)
    assert.equal(res.data.incident.exposureCents.totalExposureCents, '1276200000');

    const closeRes = await client.closeIncident(res.data.incident.id, { resolutionNotes: 'Drill closed' });
    assert.equal(closeRes.status, 200);
    assert.equal(closeRes.data.incident.status, 'CLOSED');
  });

  await t.test('33. Critical open incident blocks Audit Regression Gate until closed', async () => {
    const crit = await client.createIncident({
      fleetId: 'fleet-eu-med-02',
      title: 'Critical C2 Hijack Incident',
      severity: 'CRITICAL',
    });
    assert.equal(crit.status, 201);
    const blockedPack = await client.issueAuditPack({ fleetId: 'fleet-eu-med-02' });
    assert.equal(blockedPack.status, 422);
    assert.equal(blockedPack.data.code, 'AUDIT_REGRESSION_BLOCKED');

    await client.closeIncident(crit.data.incident.id, { resolutionNotes: 'Mitigated' });
    const passPack = await client.issueAuditPack({ fleetId: 'fleet-eu-med-02' });
    assert.equal(passPack.status, 201);
    assert.equal(passPack.data.certificate.prefix, 'UAPA1');
  });

  await t.test('34. calculateIncidentClocksAndExposure uses $37,377 rate for non-commercial UAS', () => {
    const calc = calculateIncidentClocksAndExposure({ commercial_uas: false, violation_count: 1 });
    assert.equal(calc.exposureCents.faaCivilPenaltyCents, '3737700');
  });

  // =========================================================================
  // GROUP 6: 18 CONTROLS, NON-WAIVABLE INVARIANTS & RBAC (5 subtests)
  // =========================================================================
  await t.test('35. Control catalog contains 18 controls with UAS-01..UAS-04 non-waivable', async () => {
    assert.equal(CONTROL_CATALOG.length, 18);
    assert.deepEqual([...NON_WAIVABLE_CONTROLS], ['UAS-01', 'UAS-02', 'UAS-03', 'UAS-04']);
    const res = await client.listControls();
    assert.equal(res.status, 200);
    assert.equal(res.data.controls.length, 18);
  });

  await t.test('36. Requesting a waiver on non-waivable invariants UAS-01..UAS-04 returns HTTP 403', async () => {
    for (const id of ['UAS-01', 'UAS-02', 'UAS-03', 'UAS-04']) {
      const res = await client.requestWaiver({
        controlId: id,
        reason: 'Attempted bypass',
        totp_code: generateTotpCode(ctx.getTotpSecret()),
      });
      assert.equal(res.status, 403);
      assert.equal(res.data.code, 'NON_WAIVABLE_SAFETY_INVARIANT');
    }
  });

  await t.test('37. Failing waivable control UAS-15 blocks certification until waived with 2FA TOTP (UAWV1)', async () => {
    await client.updateControl('UAS-15', { status: 'FAIL', notes: 'Test cage calibration due' });
    const blocked = await client.issueAuditPack({});
    assert.equal(blocked.status, 422);

    const wav = await client.requestWaiver({
      controlId: 'UAS-15',
      reason: 'Scheduled HITL rig recalibration',
      compensatingControl: 'Manual pre-flight bench check',
      durationDays: 14,
      totp_code: generateTotpCode(ctx.getTotpSecret()),
    });
    assert.equal(wav.status, 201);
    assert.equal(wav.data.certificate.prefix, 'UAWV1');

    const cleared = await client.issueAuditPack({});
    assert.equal(cleared.status, 201);
    await client.updateControl('UAS-15', { status: 'PASS', notes: 'Recalibrated' });
  });

  await t.test('38. RBAC blocks AUDITOR from mutating fleets, gates, or global freeze (HTTP 403)', async () => {
    const auditorClient = new DroneSecForgeClient({ baseUrl: ctx.baseUrl, apiKey: TEST_API_KEY, role: 'AUDITOR' });
    const r1 = await auditorClient.registerFleet({ name: 'Unauthorized Fleet' });
    assert.equal(r1.status, 403);
    const r2 = await auditorClient.toggleGlobalFreeze({ active: true, totp_code: generateTotpCode(ctx.getTotpSecret()) });
    assert.equal(r2.status, 403);
    const r3 = await auditorClient.listFleets();
    assert.equal(r3.status, 200);
  });

  await t.test('39. Auth rejects missing/wrong API key (401) & prototype pollution (__proto__/constructor -> 400)', async () => {
    const unauth = await reqJson(ctx.baseUrl, '/api/v1/fleets', { auth: false });
    assert.equal(unauth.status, 401);

    const rawProto = await fetch(`${ctx.baseUrl}/api/v1/validators/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': TEST_API_KEY },
      body: '{"cta2063_serial":"SKYDBX10GRD9921A","__proto__":{"polluted":true}}',
    });
    assert.equal(rawProto.status, 400);
    const body = await rawProto.json();
    assert.equal(body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  // =========================================================================
  // GROUP 7: 10-YEAR AES-256-GCM VAULT, KEK ROTATION & LEGAL HOLD (5 subtests)
  // =========================================================================
  await t.test('40. Vault enforces >= 3,653-day (10-year) retention & AES-256-GCM AAD encrypt/decrypt', async () => {
    assert.equal(MIN_RETENTION_DAYS, 3653);
    const stored = await client.storeVaultRecord({
      fleetId: 'fleet-us-grid-01',
      category: 'HITL_BENCH_LOG',
      title: 'FTS Latency Test Capture',
      retentionDays: 30, // Must clamp up to 3653
      content: { ftsLatencyMs: 112, operator: 'AeroGrid' },
    });
    assert.equal(stored.status, 201);
    assert.ok(stored.data.record.retentionDays >= 3653);

    const dec = await client.decryptVaultRecord(stored.data.record.id);
    assert.equal(dec.status, 200);
    assert.deepEqual(JSON.parse(dec.data.plaintext), { ftsLatencyMs: 112, operator: 'AeroGrid' });
  });

  await t.test('41. Vault KEK rotation re-encrypts all records with zero downtime', async () => {
    const rot = await client.rotateVaultKek();
    assert.equal(rot.status, 200);
    assert.ok(rot.data.newKekVersion >= 2);
    assert.ok(rot.data.reencryptedRecords >= 2);

    const list = await client.listVault();
    assert.equal(list.data.activeKekVersion, rot.data.newKekVersion);
    const firstId = list.data.records[0].id;
    const dec = await client.decryptVaultRecord(firstId);
    assert.equal(dec.status, 200);
  });

  await t.test('42. Vault Legal Hold re-encrypts AAD and blocks shredding with HTTP 423', async () => {
    const created = await client.storeVaultRecord({
      fleetId: 'fleet-us-grid-01',
      title: 'Hold Test Artifact',
      content: 'Immutable incident telemetry',
    });
    const recId = created.data.record.id;
    const hold = await client.setVaultLegalHold(recId, true);
    assert.equal(hold.status, 200);
    assert.equal(hold.data.record.legalHold, true);

    const shredBlocked = await client.shredVaultRecord(recId, {
      totp_code: generateTotpCode(ctx.getTotpSecret()),
      forceExpiredBypass: true,
    });
    assert.equal(shredBlocked.status, 423);
    assert.equal(shredBlocked.data.code, 'VAULT_LEGAL_HOLD_LOCKED');
  });

  await t.test('43. Vault shredding enforces 10-year retention (423) unless bypassed with 2FA after hold lift', async () => {
    const created = await client.storeVaultRecord({
      fleetId: 'fleet-us-grid-01',
      title: 'Disposable Drill Artifact',
      content: 'Drill payload',
    });
    const recId = created.data.record.id;

    const locked = await client.shredVaultRecord(recId, {
      totp_code: generateTotpCode(ctx.getTotpSecret()),
      forceExpiredBypass: false,
    });
    assert.equal(locked.status, 423);
    assert.equal(locked.data.code, 'VAULT_RETENTION_LOCKED');

    const shredded = await client.shredVaultRecord(recId, {
      totp_code: generateTotpCode(ctx.getTotpSecret()),
      forceExpiredBypass: true,
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.data.shreddedId, recId);
  });

  await t.test('44. Vault live-metadata AAD tamper causes AES-256-GCM decryption failure', () => {
    const target = ctx.store.state.vaultRecords[0];
    const origCategory = target.category;
    target.category = 'TAMPERED_CATEGORY';
    assert.throws(() => {
      decryptVaultRecord(ctx.store.state, target);
    }, /unable to authenticate|unsupported state/i);
    target.category = origCategory;
  });

  // =========================================================================
  // GROUP 8: ED25519 JWKS ROTATION & ZERO-LEAKAGE REGULATOR PORTAL (5 subtests)
  // =========================================================================
  await t.test('45. Ed25519 key rotation keeps retired keys in JWKS for continuous offline verification', async () => {
    const beforeCerts = await client.listCertificates();
    const oldCert = beforeCerts.data.certificates[0].certificate;
    const rot = await client.rotateKeys();
    assert.equal(rot.status, 200);
    assert.ok(rot.data.totalKeys >= 2);
    const jwks = await client.getJwks();
    const verifiedOld = DroneSecForgeClient.verifyCertificateOffline(oldCert, jwks.data);
    assert.equal(verifiedOld.valid, true);
  });

  await t.test('46. Offline certificate verifier rejects tampered payloads & revoked JTIs', async () => {
    const certs = await client.listCertificates();
    const validCert = certs.data.certificates[0];
    const jwks = await client.getJwks();
    const parts = validCert.certificate.split('.');
    const tamperedSig = `${parts[0]}.${parts[1]}.${parts[2]}.AAAA${parts[3].slice(4)}`;
    assert.equal(verifyEd25519Certificate(tamperedSig, jwks.data).valid, false);
    const revokedCheck = DroneSecForgeClient.verifyCertificateOffline(validCert.certificate, jwks.data, {
      revokedJtis: [validCert.jti],
    });
    assert.equal(revokedCheck.valid, false);
  });

  await t.test('47. Zero-Leakage PIN-gated Regulator Portal exposes scoped fleet without vault/secrets', async () => {
    const created = await client.createPortalSession({
      fleetId: 'fleet-us-grid-01',
      auditorOrg: 'FAA Part 108 Inspector',
      pin: '739150',
      ttlDays: 7,
    });
    assert.equal(created.status, 201);
    const { token, id: portalId } = created.data.session;

    const badPin = await client.accessPortal(token, '000000');
    assert.equal(badPin.status, 401);

    const access = await client.accessPortal(token, '739150');
    assert.equal(access.status, 200);
    assert.equal(access.data.fleet.id, 'fleet-us-grid-01');
    const serialized = JSON.stringify(access.data);
    assert.equal(serialized.includes('ciphertextB64'), false);
    assert.equal(serialized.includes('totpSecret'), false);
    assert.equal(serialized.includes('privatePem'), false);
    assert.equal(serialized.includes('fleet-eu-med-02'), false);

    const rev = await client.revokePortalSession(portalId);
    assert.equal(rev.status, 200);
    const afterRev = await client.accessPortal(token, '739150');
    assert.equal(afterRev.status, 401);
  });

  await t.test('48. Remote certificate verification endpoint validates UASC1 and rejects garbage', async () => {
    const certs = await client.listCertificates();
    const ok = await client.verifyCertificateRemote(certs.data.certificates[0].certificate);
    assert.equal(ok.status, 200);
    assert.equal(ok.data.valid, true);
    const bad = await client.verifyCertificateRemote('BAD.TOKEN');
    assert.equal(bad.status, 200);
    assert.equal(bad.data.valid, false);
  });

  await t.test('49. Live-metadata AAD tamper causes HTTP 500 GCM auth tag failure on decrypt endpoint', async () => {
    const stored = await client.storeVaultRecord({
      fleetId: 'fleet-us-grid-01',
      title: 'AAD Tamper Target',
      content: 'Top secret flight logs',
    });
    const rec = ctx.store.state.vaultRecords.find((r) => r.id === stored.data.record.id);
    const origTitle = rec.category;
    rec.category = 'MODIFIED_FOR_TEST';
    const dec = await client.decryptVaultRecord(rec.id);
    assert.equal(dec.status, 500);
    rec.category = origTitle;
  });

  // =========================================================================
  // GROUP 9: SSRF-HARDENED WEBHOOKS, EXPORTS, CSP, UI, SDK & CLI (11 subtests)
  // =========================================================================
  await t.test('50. SSRF protection blocks localhost, IPv4 private CIDRs, [::1], ::ffff:127.0.0.1 & decimal/hex IPs', async () => {
    assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('::1'), true);
    assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('::ffff:7f00:0001'), true);
    assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
    assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);

    for (const badUrl of [
      'http://localhost:8080/hook',
      'http://[::1]:8080/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://169.254.169.254/latest/meta-data',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'ftp://example.com/hook',
    ]) {
      await assert.rejects(() => assertSafeWebhookUrl(badUrl), /SSRF|protocol/i);
    }
  });

  await t.test('51. Dual-secret HMAC-SHA256 webhook registration, secret redaction & rotation', async () => {
    const reg = await client.registerWebhook({
      name: 'SOC SIEM Alert Sink',
      url: 'https://siem.example.com/dronesec-hook',
      events: ['gate.hard_blocked', 'test.ping'],
    });
    assert.equal(reg.status, 201);
    assert.ok(reg.data.oneTimeSecret.startsWith('whsec_dsf_'));
    assert.equal(reg.data.webhook.hasPrimarySecret, true);
    assert.equal(reg.data.webhook.primarySecret, undefined);

    const rot = await client.rotateWebhookSecret(reg.data.webhook.id);
    assert.equal(rot.status, 200);
    assert.equal(rot.data.webhook.hasSecondarySecret, true);
    assert.notEqual(rot.data.oneTimeNewSecret, reg.data.oneTimeSecret);

    const list = await client.listWebhooks();
    assert.equal(list.status, 200);
    assert.equal(JSON.stringify(list.data.webhooks).includes(rot.data.oneTimeNewSecret), false);

    const sig = signWebhookPayload('{"hello":"world"}', rot.data.oneTimeNewSecret, 1700000000);
    assert.match(sig, /^[0-9a-f]{64}$/);
  });

  await t.test('52. OWASP formula-neutralized UTF-8 BOM CSV export escapes =, +, -, @ prefixes', async () => {
    assert.equal(neutralizeCsvCell('=CMD()'), "'=CMD()");
    assert.equal(neutralizeCsvCell('+1+1'), "'+1+1");
    await client.registerFleet({
      name: '=HYPERLINK("http://evil.example","Click")',
      jurisdictions: ['US'],
      ops_mode: 'VLOS',
    });
    const res = await fetch(`${ctx.baseUrl}/api/v1/exports/csv/fleets`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    assert.equal(res.status, 200);
    const rawBuf = Buffer.from(await res.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf);
    const text = rawBuf.toString('utf8');
    assert.ok(text.includes("'=HYPERLINK("));
  });

  await t.test('53. Printable A4 HTML dossier uses dynamic SHA-256 CSP style hash with zero unsafe-inline', async () => {
    const res = await fetch(`${ctx.baseUrl}/api/v1/exports/dossier`, {
      headers: { 'x-api-key': TEST_API_KEY },
    });
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    assert.match(csp, /style-src 'self' 'sha256-[A-Za-z0-9+/=]+'/);
    assert.equal(csp.includes('unsafe-inline'), false);
    const html = await res.text();
    assert.match(html, /DroneSecForge/);
  });

  await t.test('54. OpenAPI 3.1 sanitizes malicious Host headers to prevent host header injection', async () => {
    assert.equal(sanitizeHostHeader('evil.com/path?x=1', 'localhost:4186'), 'localhost:4186');
    const urlObj = new URL(ctx.baseUrl);
    const spec = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: urlObj.hostname,
          port: urlObj.port,
          path: '/api/v1/openapi.json',
          method: 'GET',
          headers: { Host: 'evil.com\\@attacker.tld' },
        },
        (resp) => {
          let raw = '';
          resp.on('data', (c) => {
            raw += c;
          });
          resp.on('end', () => resolve(JSON.parse(raw)));
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(spec.openapi, '3.1.0');
    assert.equal(spec.servers[0].url, 'http://localhost:4186');
  });

  await t.test('55. Dark-Mode Studio UI, Regulator Portal, Shadow-DOM Widget & Trust Badge respond with strict CSP', async () => {
    for (const route of ['/', '/app.js', '/styles.css', '/portal', '/portal.js', '/widget.js', '/api/v1/badge']) {
      const res = await fetch(`${ctx.baseUrl}${route}`);
      assert.equal(res.status, 200, `Expected 200 on ${route}`);
      const csp = res.headers.get('content-security-policy') || '';
      assert.equal(csp.includes('unsafe-inline'), false);
    }
  });

  await t.test('56. SDK Express/Connect Dispatch-Gate Middleware allows clean dispatch, returns 423 on block & 451 on freeze', async () => {
    const mw = createDroneSecDispatchGateMiddleware({
      client,
      gatePayloadResolver: (req) => req.gatePayload,
    });

    const makeRes = () => {
      const out = { statusCode: 200, body: null };
      return {
        out,
        status(code) {
          out.statusCode = code;
          return this;
        },
        json(payload) {
          out.body = payload;
          return this;
        },
      };
    };

    // 1. Clean dispatch -> next() called & req.droneSecForgeGate attached
    let nextCalled = false;
    const req1 = { headers: {}, query: {}, gatePayload: buildCleanGatePayload() };
    const res1 = makeRes();
    await mw(req1, res1, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(req1.droneSecForgeGate.fleetId, 'fleet-us-grid-01');

    // 2. Banned NDAA component -> HTTP 423
    let next2 = false;
    const req2 = {
      headers: {},
      query: {},
      gatePayload: buildCleanGatePayload({
        bom_components: [{ category: 'C2_RADIO', vendor: 'DJI', origin_country: 'CN' }],
      }),
    };
    const res2 = makeRes();
    await mw(req2, res2, () => {
      next2 = true;
    });
    assert.equal(next2, false);
    assert.equal(res2.out.statusCode, 423);

    // 3. Global Freeze -> HTTP 451
    await client.toggleGlobalFreeze({ active: true, reason: 'Middleware 451 check', totp_code: generateTotpCode(ctx.getTotpSecret()) });
    const req3 = { headers: {}, query: {}, gatePayload: buildCleanGatePayload() };
    const res3 = makeRes();
    await mw(req3, res3, () => {});
    assert.equal(res3.out.statusCode, 451);
    await client.toggleGlobalFreeze({ active: false, totp_code: generateTotpCode(ctx.getTotpSecret()) });
  });

  await t.test('57. CLI validate & sora commands execute cleanly with accurate JSON output', () => {
    const valOut = execFileSync('node', [
      CLI_PATH,
      'validate',
      '--cta2063',
      'SKYDBX10GRD9921A',
      '--faa',
      'FA3X7K9M2P',
      '--icao',
      'A4B2C9',
      '--fcc',
      '2A9XY-C2TX900',
    ], { encoding: 'utf8' });
    const parsedVal = JSON.parse(valOut);
    assert.equal(parsedVal.allValid, true);

    const soraOut = execFileSync('node', [
      CLI_PATH,
      'sora',
      '--ops',
      'BVLOS',
      '--dim',
      '2.0',
      '--pop',
      'POPULATED',
      '--arc',
      'ARC-c',
      '--gmc',
      '2',
    ], { encoding: 'utf8' });
    const parsedSora = JSON.parse(soraOut);
    assert.equal(parsedSora.sailLevel, 'SAIL IV');
  });

  await t.test('58. CLI gate-check exits 0 for clean NDAA config and exits 2 for banned supplier', () => {
    const cleanOut = execFileSync('node', [CLI_PATH, 'gate-check', '--vendor', 'ModalAI', '--country', 'US'], {
      encoding: 'utf8',
    });
    assert.equal(JSON.parse(cleanOut).verdict, 'CLEARED_FOR_FLIGHT');

    let exitCode = 0;
    try {
      execFileSync('node', [CLI_PATH, 'gate-check', '--vendor', 'DJI', '--country', 'CN'], { encoding: 'utf8' });
    } catch (err) {
      exitCode = err.status;
    }
    assert.equal(exitCode, 2);
  });

  await t.test('59. SHA-256 tamper-evident audit chain detects entry modification', async () => {
    const ok = await client.verifyAuditChain();
    assert.equal(ok.data.valid, true);
    assert.ok(ok.data.entriesVerified >= 10);

    const origAction = ctx.store.state.auditLog[1].action;
    ctx.store.state.auditLog[1].action = 'TAMPERED_ACTION';
    const broken = await client.verifyAuditChain();
    assert.equal(broken.data.valid, false);
    assert.equal(broken.data.reason, 'entryHash tamper detected');
    ctx.store.state.auditLog[1].action = origAction;
  });

  await t.test('60. Atomic JSON file persistence reloads fleets, vault records, and audit chain across restarts', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsf-persist-'));
    const storeFile = path.join(tmpDir, 'dronesecforge-state.json');

    const s1 = await startTestServer(storeFile);
    const c1 = new DroneSecForgeClient({ baseUrl: s1.baseUrl, apiKey: TEST_API_KEY });
    await c1.registerFleet({
      id: 'fleet-persist-99',
      name: 'Persistent Test Fleet',
      jurisdictions: ['US'],
      ops_mode: 'BVLOS',
    });
    await s1.close();

    const s2 = await startTestServer(storeFile);
    const c2 = new DroneSecForgeClient({ baseUrl: s2.baseUrl, apiKey: TEST_API_KEY });
    const fleets = await c2.listFleets();
    assert.ok(fleets.data.fleets.some((f) => f.id === 'fleet-persist-99'));
    const audit = await c2.verifyAuditChain();
    assert.equal(audit.data.valid, true);
    await s2.close();

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // =========================================================================
  // GROUP 10: v1.1.0 HARDENING, MISSION NFZ CORRIDOR, DETACHED FW ED25519 & CRL (16 subtests)
  // =========================================================================
  await t.test('61. SSRF hardening blocks expanded IPv6 loopback/unspecified & inspects hex-mapped IPv4-in-IPv6 accurately', () => {
    assert.equal(isPrivateOrReservedIp('0:0:0:0:0:0:0:1'), true);
    assert.equal(isPrivateOrReservedIp('0000:0000:0000:0000:0000:0000:0000:0001'), true);
    assert.equal(isPrivateOrReservedIp('0:0:0:0:0:0:0:0'), true);
    assert.equal(isPrivateOrReservedIp('::0'), true);
    assert.equal(isPrivateOrReservedIp('::ffff:0a00:0001'), true); // 10.0.0.1
    assert.equal(isPrivateOrReservedIp('::ffff:0808:0808'), false); // 8.8.8.8 public
  });

  await t.test('62. SlidingWindowRateLimiter prunes expired buckets to prevent unbounded memory growth', () => {
    const limiter = new SlidingWindowRateLimiter({ windowMs: 20, maxRequests: 2, maxBuckets: 3 });
    assert.equal(limiter.check('ip-1').allowed, true);
    assert.equal(limiter.check('ip-2').allowed, true);
    assert.equal(limiter.check('ip-3').allowed, true);
    assert.equal(limiter.buckets.size, 3);
    limiter.prune(Date.now() + 100);
    assert.equal(limiter.buckets.size, 0);
  });

  await t.test('63. Telemetry engine detects non-monotonic timestamp regression replay attacks', () => {
    const res = analyzeTelemetryStream([
      { seq: 1, ts_ms: 5000, lat_deg: 30.2672, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100, c2_snr_db: 20, c2_packet_loss_pct: 0, battery_pct: 80, airborne: true },
      { seq: 2, ts_ms: 4000, lat_deg: 30.2673, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100, c2_snr_db: 20, c2_packet_loss_pct: 0, battery_pct: 79, airborne: true },
    ]);
    assert.equal(res.status, 'COMPROMISED_SPOOF_ALERT');
    assert.ok(res.anomalies.some((a) => a.type === 'TIMESTAMP_REGRESSION_REPLAY'));
  });

  await t.test('64. Telemetry engine rejects out-of-bounds WGS-84 coordinates & handles anti-meridian wraparound', () => {
    const bad = analyzeTelemetryStream([
      { seq: 1, ts_ms: 1000, lat_deg: 95.5, lon_deg: -200.1, gnss_alt_m: 100, baro_alt_m: 100, airborne: true },
    ]);
    assert.equal(bad.status, 'COMPROMISED_SPOOF_ALERT');
    assert.ok(bad.anomalies.some((a) => a.type === 'INVALID_GNSS_COORDINATES'));

    // Crossing 179.99995 -> -179.99995 (~11m in 1s, NOT a 40,000 km teleport!)
    const wrap = analyzeTelemetryStream([
      { seq: 1, ts_ms: 1000, lat_deg: 0.0, lon_deg: 179.99995, gnss_alt_m: 80, baro_alt_m: 80, c2_snr_db: 22, c2_packet_loss_pct: 0, battery_pct: 80, airborne: true },
      { seq: 2, ts_ms: 2000, lat_deg: 0.0, lon_deg: -179.99995, gnss_alt_m: 80, baro_alt_m: 80, c2_snr_db: 22, c2_packet_loss_pct: 0, battery_pct: 79, airborne: true },
    ]);
    assert.equal(wrap.status, 'NOMINAL_CLEAN');
    assert.equal(wrap.anomalies.length, 0);
  });

  await t.test('65. Real Ed25519 detached firmware artifact signature verification passes valid & blocks tampered digest', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const digest = 'f1e2d3c4b5a697887766554433221100ffeeddccbbaa99887766554433221100';
    const sigB64 = crypto.sign(null, Buffer.from(digest, 'utf8'), privateKey).toString('base64');

    const ok = verifyFirmwareDetachedSignature(digest, sigB64, pubPem);
    assert.equal(ok.valid, true);

    const tampered = verifyFirmwareDetachedSignature('0000d3c4b5a697887766554433221100ffeeddccbbaa99887766554433221100', sigB64, pubPem);
    assert.equal(tampered.valid, false);
  });

  await t.test('66. Firmware OTA endpoint enforces real Ed25519 detached signature when signature_b64 is supplied', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const digest = '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff';
    const validSig = crypto.sign(null, Buffer.from(digest, 'utf8'), privateKey).toString('base64');
    const badSig = crypto.sign(null, Buffer.from('wrong-digest', 'utf8'), privateKey).toString('base64');

    const basePayload = {
      fleetId: 'fleet-us-grid-01',
      version: '4.3.0-crypto-verified',
      target_subsystem: 'FLIGHT_CONTROLLER',
      signature_alg: 'ED25519',
      sha256_digest: digest,
      signing_public_key_pem: pubPem,
      sbom_format: 'CYCLONEDX',
      cisa_kev_count: 0,
      critical_cve_count: 0,
      hitl_passed: true,
      hitl_fts_latency_ms: 95,
      canary_pct: 5,
      aircraft_state: 'GROUNDED_DISARMED',
      props_removed_or_interlocked: true,
      active_bvlos_missions: 0,
      test_cage_verified: true,
      totp_code: generateTotpCode(ctx.getTotpSecret()),
    };

    const failRes = await client.evaluateFirmwareOta({ ...basePayload, signature_b64: badSig });
    assert.equal(failRes.status, 422);
    assert.ok(failRes.data.evaluation.failures.some((f) => f.code === 'OTA-SIG-CRYPTO'));

    const passRes = await client.evaluateFirmwareOta({ ...basePayload, signature_b64: validSig });
    assert.equal(passRes.status, 201);
    assert.equal(passRes.data.certificate.prefix, CERT_PREFIXES.FIRMWARE_OTA);
  });

  await t.test('67. Mission corridor validator authorizes clean BVLOS corridor and issues UAFP1 Ed25519 cert', async () => {
    const res = await client.authorizeMission({
      fleetId: 'fleet-us-grid-01',
      name: 'Austin North HV Corridor',
      laanc_auth_code: 'LAANC-TX-7741',
      laanc_altitude_ceiling_m: 121.92,
      aircraft_endurance_min: 50,
      planned_duration_min: 30,
      waypoints: [
        { lat_deg: 30.39, lon_deg: -97.72, alt_agl_m: 90 },
        { lat_deg: 30.43, lon_deg: -97.70, alt_agl_m: 100 },
      ],
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.mission.verdict, 'CORRIDOR_AUTHORIZED');
    assert.equal(res.data.certificate.prefix, CERT_PREFIXES.FLIGHT_PLAN);
    assert.ok(res.data.mission.metrics.totalRouteDistanceKm > 4);

    const jwks = await client.getJwks();
    const offline = DroneSecForgeClient.verifyCertificateOffline(res.data.certificate.certificate, jwks.data, {
      expectedPrefix: CERT_PREFIXES.FLIGHT_PLAN,
    });
    assert.equal(offline.valid, true);
  });

  await t.test('68. Mission corridor hard-blocks Airport NFZ incursion, >400ft ceiling breach & battery reserve violation with HTTP 423', async () => {
    const res = await client.authorizeMission({
      fleetId: 'fleet-us-grid-01',
      name: 'Unsafe KAUS Airport Penetration',
      laanc_altitude_ceiling_m: 121.92,
      aircraft_endurance_min: 40,
      planned_duration_min: 38,
      waypoints: [
        { lat_deg: 30.1945, lon_deg: -97.6699, alt_agl_m: 150 },
        { lat_deg: 30.2000, lon_deg: -97.6700, alt_agl_m: 130 },
      ],
    });
    assert.equal(res.status, 423);
    assert.equal(res.data.mission.verdict, 'CORRIDOR_REJECTED_HARD_BLOCK');
    const codes = res.data.mission.blocks.map((b) => b.code);
    assert.ok(codes.includes('FP-NFZ-VIOLATION'));
    assert.ok(codes.includes('FP-ALTITUDE-CEILING'));
    assert.ok(codes.includes('FP-BATTERY-RESERVE'));
  });

  await t.test('69. Global Fleet Freeze grounds Mission Corridor Authorization with HTTP 451', async () => {
    await client.toggleGlobalFreeze({
      active: true,
      reason: 'FAA TFR Emergency Grounding',
      totp_code: generateTotpCode(ctx.getTotpSecret()),
    });
    const res = await client.authorizeMission({
      fleetId: 'fleet-us-grid-01',
      name: 'Frozen Mission Attempt',
      waypoints: [
        { lat_deg: 30.39, lon_deg: -97.72, alt_agl_m: 80 },
        { lat_deg: 30.40, lon_deg: -97.72, alt_agl_m: 80 },
      ],
    });
    assert.equal(res.status, 451);
    assert.equal(res.data.code, 'GLOBAL_FLEET_FREEZE_451');
    await client.toggleGlobalFreeze({
      active: false,
      totp_code: generateTotpCode(ctx.getTotpSecret()),
    });
  });

  await t.test('70. GET /api/v1/missions lists seeded and newly evaluated corridors', async () => {
    const res = await client.listMissions();
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.data.missions));
    assert.ok(res.data.missions.some((m) => m.id === 'msn-seed-ercot-001'));
  });

  await t.test('71. Live Certificate Revocation List (CRL) revokes JTI with 2FA TOTP and invalidates remote & offline verification', async () => {
    const certRes = await client.certifyFleet('fleet-us-grid-01');
    assert.equal(certRes.status, 201);
    const { certificate, jti } = certRes.data.certificate;

    // Without TOTP -> 401
    const noTotp = await client.revokeCertificate(jti, { reason: 'No 2FA' });
    assert.equal(noTotp.status, 401);

    // With valid TOTP -> 200
    const rev = await client.revokeCertificate(jti, {
      reason: 'Compromised GCS terminal',
      totp_code: generateTotpCode(ctx.getTotpSecret()),
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.data.revoked, true);

    // Public CRL feed contains revoked JTI
    const crl = await client.getCrl();
    assert.equal(crl.status, 200);
    assert.ok(crl.data.revokedJtis.includes(jti));

    // Remote verification now returns valid: false, revoked: true
    const remote = await client.verifyCertificateRemote(certificate);
    assert.equal(remote.status, 200);
    assert.equal(remote.data.valid, false);
    assert.equal(remote.data.revoked, true);

    // Offline verification with CRL rejects revoked JTI
    const jwks = await client.getJwks();
    const offline = DroneSecForgeClient.verifyCertificateOffline(certificate, jwks.data, {
      revokedJtis: crl.data.revokedJtis,
    });
    assert.equal(offline.valid, false);
  });

  await t.test('72. RBAC blocks AUDITOR from revoking certificates or authorizing missions (HTTP 403)', async () => {
    const auditorClient = new DroneSecForgeClient({
      baseUrl: ctx.baseUrl,
      apiKey: TEST_API_KEY,
      role: 'AUDITOR',
    });
    const mRes = await auditorClient.authorizeMission({
      waypoints: [
        { lat_deg: 30.39, lon_deg: -97.72, alt_agl_m: 80 },
        { lat_deg: 30.40, lon_deg: -97.72, alt_agl_m: 80 },
      ],
    });
    assert.equal(mRes.status, 403);
    const rRes = await auditorClient.revokeCertificate('uasc1-dummy', {
      totp_code: generateTotpCode(ctx.getTotpSecret()),
    });
    assert.equal(rRes.status, 403);
  });

  await t.test('73. OWASP formula-neutralized CSV exports work for missions, telemetry & certificates datasets', async () => {
    for (const dataset of ['missions', 'telemetry', 'certificates']) {
      const res = await fetch(`${ctx.baseUrl}/api/v1/exports/csv/${dataset}`, {
        headers: { 'x-api-key': TEST_API_KEY },
      });
      assert.equal(res.status, 200, `Expected 200 for CSV dataset ${dataset}`);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.equal(buf[0], 0xef);
      assert.equal(buf[1], 0xbb);
      assert.equal(buf[2], 0xbf);
      assert.ok(buf.toString('utf8').split('\r\n').length >= 2);
    }
  });

  await t.test('74. Printable A4 Dossier v1.1.0 includes Mission Corridors and OpenAPI 3.1 documents v1.1.0 routes', async () => {
    const dossierRes = await client.getDossier('fleet-us-grid-01');
    assert.equal(dossierRes.status, 200);
    assert.match(dossierRes.data.raw, /Authorized BVLOS Mission Corridors/);
    assert.match(dossierRes.data.raw, /msn-seed-ercot-001/);

    const openapi = await client.getOpenApi();
    assert.equal(openapi.status, 200);
    assert.equal(openapi.data.info.version, '1.1.0');
    assert.ok(openapi.data.paths['/api/v1/missions/authorize']);
    assert.ok(openapi.data.paths['/api/v1/certificates/crl']);
  });

  await t.test('75. Webhook test endpoint persists audit log entry & returns signed delivery preview', async () => {
    const beforeAudit = ctx.store.state.auditLog.length;
    const testRes = await client.testWebhooks('test.ping');
    assert.equal(testRes.status, 200);
    assert.ok(Array.isArray(testRes.data.deliveries));
    assert.ok(ctx.store.state.auditLog.length > beforeAudit);
    assert.equal(ctx.store.state.auditLog[ctx.store.state.auditLog.length - 1].action, 'WEBHOOK_TEST_DISPATCHED');
  });

  await t.test('76. CLI mission-check & telemetry-check commands exit 0 on clean data and exit 2 on NFZ/spoof violations', () => {
    const cleanMission = execFileSync('node', [
      CLI_PATH, 'mission-check', '--lat', '30.39', '--lon', '-97.72', '--alt', '90',
    ], { encoding: 'utf8' });
    assert.equal(JSON.parse(cleanMission).verdict, 'CORRIDOR_AUTHORIZED');

    let nfzExit = 0;
    try {
      execFileSync('node', [
        CLI_PATH, 'mission-check', '--lat', '30.1945', '--lon', '-97.6699', '--alt', '150',
      ], { encoding: 'utf8' });
    } catch (err) {
      nfzExit = err.status;
    }
    assert.equal(nfzExit, 2);

    const cleanFrames = JSON.stringify([
      { seq: 1, ts_ms: 1000, lat_deg: 30.2672, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100, c2_snr_db: 22, c2_packet_loss_pct: 0, battery_pct: 85, airborne: true },
      { seq: 2, ts_ms: 2000, lat_deg: 30.2673, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100, c2_snr_db: 22, c2_packet_loss_pct: 0, battery_pct: 84, airborne: true },
    ]);
    const cleanTel = execFileSync('node', [CLI_PATH, 'telemetry-check', '--frames', cleanFrames], { encoding: 'utf8' });
    assert.equal(JSON.parse(cleanTel).status, 'NOMINAL_CLEAN');

    const spoofFrames = JSON.stringify([
      { seq: 1, ts_ms: 2000, lat_deg: 30.2672, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100, airborne: true },
      { seq: 2, ts_ms: 1000, lat_deg: 30.2673, lon_deg: -97.7431, gnss_alt_m: 100, baro_alt_m: 100, airborne: true },
    ]);
    let telExit = 0;
    try {
      execFileSync('node', [CLI_PATH, 'telemetry-check', '--frames', spoofFrames], { encoding: 'utf8' });
    } catch (err) {
      telExit = err.status;
    }
    assert.equal(telExit, 2);
  });
});
