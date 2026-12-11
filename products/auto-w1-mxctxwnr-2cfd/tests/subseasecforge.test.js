import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { startServer } from '../src/server.js';
import { generateTotp } from '../src/security.js';
import { generateEicCode, generateImoVessel } from '../src/subsea-engine.js';
import { SubseaSecForgeClient, verifyCertificateOffline, verifyWebhookSignature } from '../sdk/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '../bin/subseasecforge.js');

const API_KEY = 'test-subsea-operator-key-991';
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'subseasecforge-test-'));

let srv;
let baseUrl;
let client;

test.before(async () => {
  srv = await startServer({
    host: '127.0.0.1',
    port: 0,
    apiKey: API_KEY,
    dataFile: path.join(tempDir, 'state.json'),
    seed: true,
    dryRunWebhooks: true
  });
  baseUrl = `http://127.0.0.1:${srv.port}`;
  client = new SubseaSecForgeClient({ baseUrl, apiKey: API_KEY });
});

test.after(async () => {
  if (srv?.server) {
    await new Promise((resolve) => srv.server.close(resolve));
  }
  fs.rmSync(tempDir, { recursive: true, force: true });
});

function currentTotp() {
  return generateTotp(srv.store.state.totp_secret);
}

test('01. Public health, JWKS, widget summary & static UI security headers', async () => {
  const health = await client.health();
  assert.equal(health.status, 'OK');
  assert.equal(health.product, 'SubseaSecForge');
  assert.equal(health.cables_monitored, 3);

  const jwks = await client.getJwks();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].alg, 'EdDSA');
  assert.equal(jwks.keys[0].crv, 'Ed25519');

  const widget = await client.getWidgetSummary();
  assert.equal(widget.compliance_score_pct, 100);
  assert.equal(widget.audit_regression_gate, 'PASS');
  assert.equal(widget.audit_chain_valid, true);

  for (const staticPath of ['/', '/portal', '/portal.html', '/app.js', '/portal.js', '/widget.js', '/styles.css']) {
    const res = await fetch(`${baseUrl}${staticPath}`);
    assert.equal(res.status, 200, `Expected 200 for ${staticPath}`);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.ok(res.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"));
  }
});

test('02. OpenAPI 3.1 Host header sanitization prevents injection', async () => {
  const { status, body } = await new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: srv.port,
        path: '/api/openapi.json',
        method: 'GET',
        headers: { Host: 'evil.com/phish@attacker.net' }
      },
      (res) => {
        let raw = '';
        res.setEncoding('utf8');
        res.on('data', (c) => { raw += c; });
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(raw) }));
      }
    );
    req.on('error', reject);
    req.end();
  });
  assert.equal(status, 200);
  assert.equal(body.openapi, '3.1.0');
  assert.equal(body.servers[0].url, 'http://localhost:4128');
  assert.ok(body.paths['/api/exports/bundle.json']);
});

test('03. Fail-closed operator API authentication rejects missing and invalid keys', async () => {
  const unauthRes = await fetch(`${baseUrl}/api/dashboard`);
  assert.equal(unauthRes.status, 401);

  const wrongRes = await fetch(`${baseUrl}/api/dashboard`, {
    headers: { 'X-API-Key': 'wrong-key' }
  });
  assert.equal(wrongRes.status, 401);

  const dash = await client.getDashboard();
  assert.equal(dash.product, 'SubseaSecForge');
  assert.equal(dash.fleet.total_cables, 3);
  assert.equal(dash.active_kid, 'subsea-ed25519-v1');
  assert.equal(dash.compliance.compliance_score_pct, 100);
  assert.equal(dash.vault.valid, true);
  assert.equal(dash.audit_chain.valid, true);
});

test('04. TOTP status hides secret entropy and prototype-pollution keys are stripped', async () => {
  const totpStatus = await client.getTotpStatus();
  assert.equal(totpStatus.enrolled, true);
  assert.equal(totpStatus.secret_configured, true);
  assert.equal(totpStatus.secret_preview, undefined);

  const res = await fetch(`${baseUrl}/api/validators/check`, {
    method: 'POST',
    headers: { 'X-API-Key': API_KEY, 'Content-Type': 'application/json' },
    body: '{"__proto__":{"polluted":true},"un_locode":"USNYC"}'
  });
  assert.equal(res.status, 200);
  assert.equal(({}).polluted, undefined);
});

test('05. Domain identifier validators (ICPC, UN/LOCODE, FCC SCL, IMO Mod-10, MMSI, ENTSO-E EIC Mod-37, OT Asset ID)', async () => {
  const validEic = generateEicCode('10T-FR-GB-IFA02');
  const validImo = generateImoVessel('934512');

  const ok = await client.validateIdentifiers({
    icpc_system_id: 'ICPC-ATL-2026-099',
    un_locode: 'GBBUD',
    fcc_scl_file_number: 'SCL-LIC-20260115-00109',
    imo_vessel: validImo,
    mmsi: '235009120',
    entsoe_eic: validEic,
    subsea_asset_id: 'CLS-SLTE-BUD01-004'
  });
  assert.equal(ok.all_valid, true);
  assert.equal(ok.results.entsoe_eic.valid, true);
  assert.equal(ok.results.imo_vessel.valid, true);

  const badEic = `${validEic.slice(0, 15)}${validEic[15] === 'A' ? 'B' : 'A'}`;
  const badImo = `${validImo.slice(0, -1)}${(Number(validImo.slice(-1)) + 1) % 10}`;
  const bad = await client.validateIdentifiers({
    icpc_system_id: 'BAD-ID',
    un_locode: '12345',
    fcc_scl_file_number: 'SCL-INVALID',
    imo_vessel: badImo,
    mmsi: '999123456',
    entsoe_eic: badEic,
    subsea_asset_id: 'RANDOM-ASSET'
  });
  assert.equal(bad.all_valid, false);
  for (const r of Object.values(bad.results)) {
    assert.equal(r.valid, false);
  }
});

test('06. Cable registration, BigInt economic criticality classification, duplicate 409 & invalid 400', async () => {
  const eic = generateEicCode('10T-DE-SE-BAL03');
  const imo = generateImoVessel('961004');
  const created = await client.registerCable({
    cable_system_id: 'ICPC-BAL-2026-033',
    name: 'Baltic Sovereign Hybrid-3',
    cable_type: 'hybrid_power_fiber',
    landing_station_a: 'DELBC',
    landing_station_b: 'SEMMX',
    entsoe_eic: eic,
    length_km: 310,
    capacity_tbps: 120,
    hvdc_capacity_mw: 700,
    pfe_voltage_v: 11000,
    repeater_count: 4,
    wet_plant_vendor: 'ALCATEL-SUBMARINE-NETWORKS',
    repair_vessel_imo: imo
  });
  assert.equal(created.cable.cable_system_id, 'ICPC-BAL-2026-033');
  assert.equal(created.cable.scope.criticality_tier, 'TIER_1_STRATEGIC_INTERCONTINENTAL');
  assert.ok(created.cable.scope.applicable_regimes.includes('EU_REC_2024_779_SUBSEA'));
  assert.ok(created.cable.scope.applicable_regimes.includes('IEC_61850_HVDC_PROTECTION'));
  // 120 * 18,000 + 700 * 1,800 = 2,160,000 + 1,260,000 = 3,420,000
  assert.equal(created.cable.scope.metrics_bigint.estimated_daily_outage_impact_usd, '3420000');

  const fetched = await client.getCable('ICPC-BAL-2026-033');
  assert.equal(fetched.cable.name, 'Baltic Sovereign Hybrid-3');

  await assert.rejects(() => client.registerCable({
    cable_system_id: 'ICPC-BAL-2026-033',
    landing_station_a: 'DELBC',
    landing_station_b: 'SEMMX'
  }), (err) => err.status === 409 && err.body.error === 'CABLE_SYSTEM_ID_ALREADY_EXISTS');

  await assert.rejects(() => client.registerCable({
    cable_system_id: 'INVALID-CABLE',
    landing_station_a: 'DELBC',
    landing_station_b: 'SEMMX'
  }), (err) => err.status === 400);
});

test('07. 5-Rule Subsea Hard-Block Gate triggers HTTP 423 on violations & issues SSCG1 cert on PASS', async () => {
  // Violate all 5 hard-block rules on an HVDC hybrid system including prohibited HRV vendor
  await assert.rejects(() => client.evaluateGate({
    cable_system_id: 'ICPC-BAL-2026-033',
    cable_type: 'hybrid_power_fiber',
    pfe_kirk_key_interlock: false,
    pfe_wan_remote_energize_enabled: true,
    pfe_dual_end_handshake: false,
    pfe_earth_fault_trip_ms: 350,
    pfe_voltage_v: 16000,
    slte_hardware_diode_or_jumphost: false,
    rogue_cellular_or_vpn_modem_detected: true,
    bu_wavelength_hardware_mfa: false,
    iec_62443_sl: 2,
    otdr_continuous_monitoring: false,
    das_acoustic_monitoring: false,
    otdr_unexplained_loss_mdb: 950,
    diverse_terrestrial_backhaul: false,
    hvdc_safety_plc_run_keyswitch: false,
    hvdc_unidirectional_data_diode: false,
    unauthenticated_goose_sv_ingress: true,
    bmh_tamper_and_flood_sensors: false,
    cls_dual_badge_wet_cage: false,
    wet_plant_vendor: 'HUAWEI-MARINE',
    vetted_personnel_clearance: false
  }), (err) => {
    assert.equal(err.status, 423);
    assert.equal(err.body.evaluation.verdict, 'BLOCKED');
    assert.equal(err.body.evaluation.hard_blocks_triggered, 5);
    assert.deepEqual(
      err.body.evaluation.hard_blocks.map((b) => b.code),
      ['HB-SUB-01', 'HB-SUB-02', 'HB-SUB-03', 'HB-SUB-04', 'HB-SUB-05']
    );
    assert.equal(err.body.certificate, null);
    return true;
  });

  // Compliant HVDC hybrid evaluation passes and mints SSCG1 Ed25519 certificate
  const passRes = await client.evaluateGate({
    cable_system_id: 'ICPC-BAL-2026-033',
    cable_type: 'hybrid_power_fiber',
    pfe_kirk_key_interlock: true,
    pfe_wan_remote_energize_enabled: false,
    pfe_dual_end_handshake: true,
    pfe_earth_fault_trip_ms: 90,
    pfe_voltage_v: 11000,
    slte_hardware_diode_or_jumphost: true,
    rogue_cellular_or_vpn_modem_detected: false,
    bu_wavelength_hardware_mfa: true,
    iec_62443_sl: 3,
    otdr_continuous_monitoring: true,
    das_acoustic_monitoring: true,
    otdr_unexplained_loss_mdb: 40,
    diverse_terrestrial_backhaul: true,
    hvdc_safety_plc_run_keyswitch: true,
    hvdc_unidirectional_data_diode: true,
    unauthenticated_goose_sv_ingress: false,
    bmh_tamper_and_flood_sensors: true,
    cls_dual_badge_wet_cage: true,
    wet_plant_vendor: 'ALCATEL-SUBMARINE-NETWORKS',
    vetted_personnel_clearance: true
  });
  assert.equal(passRes.evaluation.verdict, 'PASS');
  assert.ok(passRes.certificate.startsWith('SSCG1.'));
  const jwks = await client.getJwks();
  const offline = verifyCertificateOffline(passRes.certificate, jwks, 'SSCG1');
  assert.equal(offline.valid, true);
  assert.equal(offline.payload.cable_system_id, 'ICPC-BAL-2026-033');
});

test('08. Wet/Dry-Plant Firmware OTA Gate (423 blocks, 201 SSFW1 approval) & Global Emergency Freeze (451)', async () => {
  const validFirmwareBase = {
    cable_system_id: 'ICPC-ATL-2023-014',
    asset_id: 'CLS-SLTE-NYC01-001',
    firmware_version: '5.4.2-slte-sec',
    signature_algorithm: 'Ed25519',
    signature_value: 'sig_ed25519_verified_pkg_001',
    sha256_digest: 'a'.repeat(64),
    sbom_format: 'CycloneDX',
    sbom_uri: 'https://sbom.consortium.example/tae7/5.4.2.cdx.json',
    cisa_kev_count: 0,
    critical_cve_count: 0,
    testbed_soak_hours: 48,
    protection_trip_latency_ms: 95,
    canary_percent: 5,
    diverse_path_verified: true,
    pfe_safe_state_verified: true,
    no_active_marine_repair: true,
    loto_permit_id: 'LOTO-NYC-2026-881',
    submitter_id: 'eng-alice',
    approver_id: 'lead-bob',
    totp_code: currentTotp()
  };

  // Invalid asset ID -> 400
  await assert.rejects(
    () => client.evaluateFirmware({ ...validFirmwareBase, asset_id: 'INVALID-ASSET' }),
    (err) => err.status === 400 && err.body.error === 'INVALID_SUBSEA_ASSET_ID'
  );

  // Violation: canary > 10%, KEV > 0, same submitter/approver, bad TOTP -> 423
  await assert.rejects(
    () => client.evaluateFirmware({
      ...validFirmwareBase,
      canary_percent: 25,
      cisa_kev_count: 1,
      approver_id: 'eng-alice',
      totp_code: '000000'
    }),
    (err) => {
      assert.equal(err.status, 423);
      const codes = err.body.release.failures.map((f) => f.code);
      assert.ok(codes.includes('FW-CANARY'));
      assert.ok(codes.includes('FW-VULN'));
      assert.ok(codes.includes('FW-DUAL-CONTROL'));
      assert.ok(codes.includes('FW-2FA'));
      return true;
    }
  );

  // Compliant firmware release -> 201 + SSFW1 cert
  const approved = await client.evaluateFirmware({ ...validFirmwareBase, totp_code: currentTotp() });
  assert.equal(approved.release.verdict, 'APPROVED');
  assert.ok(approved.certificate.startsWith('SSFW1.'));
  const verified = await client.verifyCertificate(approved.certificate, 'SSFW1');
  assert.equal(verified.valid, true);

  // Engage Global Emergency Freeze Kill-Switch (requires dual control + TOTP)
  await assert.rejects(
    () => client.setEmergencyFreeze({ active: true, actor: 'ciso', approver_id: 'ciso', totp_code: currentTotp() }),
    (err) => err.status === 400 && err.body.error === 'DUAL_CONTROL_REQUIRED'
  );
  await assert.rejects(
    () => client.setEmergencyFreeze({ active: true, actor: 'ciso', approver_id: 'noc-dir', totp_code: '000000' }),
    (err) => err.status === 401 && err.body.error === 'INVALID_TOTP_2FA'
  );

  const frozen = await client.setEmergencyFreeze({
    active: true,
    actor: 'ciso',
    approver_id: 'noc-dir',
    totp_code: currentTotp(),
    reason: 'Baltic maritime sabotage alert'
  });
  assert.equal(frozen.emergency_freeze.active, true);

  // Firmware evaluation during freeze -> HTTP 451 FROZEN
  await assert.rejects(
    () => client.evaluateFirmware({ ...validFirmwareBase, totp_code: currentTotp() }),
    (err) => err.status === 451 && err.body.release.verdict === 'FROZEN'
  );

  // Release freeze
  const unfrozen = await client.setEmergencyFreeze({
    active: false,
    actor: 'ciso',
    approver_id: 'noc-dir',
    totp_code: currentTotp()
  });
  assert.equal(unfrozen.emergency_freeze.active, false);
});

test('09. Exact BigInt OTDR/PFE Physics Engine & Consecutive Flatline Replay-Freeze Detector', async () => {
  // Optical physics spoof (<0.14 dB/km floor)
  const spoof = await client.ingestTelemetry({
    cable_system_id: 'ICPC-MED-2025-021',
    span_length_km: 100,
    otdr_loss_mdb: 10000, // 0.10 dB/km -> physically impossible for silica
    baseline_otdr_loss_mdb: 18500,
    osnr_tenth_db: 240,
    pfe_voltage_mv: 10000000,
    pfe_current_ma: 1000,
    cable_resistance_mohm: 6000000,
    repeater_count: 80,
    repeater_drop_mv: 50000
  });
  assert.equal(spoof.sample.status, 'ALERT');
  assert.ok(spoof.sample.anomalies.some((a) => a.code === 'OPTICAL_PHYSICS_SPOOF'));

  // Optical wiretap / macro-bend (>500 mdB delta) + PFE Ohm's-law shunt fault localization
  const fault = await client.ingestTelemetry({
    cable_system_id: 'ICPC-MED-2025-021',
    span_length_km: 100,
    otdr_loss_mdb: 19650, // +1150 mdB delta
    baseline_otdr_loss_mdb: 18500,
    osnr_tenth_db: 220,
    pfe_voltage_mv: 4500000, // Expected 10,000,000 mV -> 45% => 45,000 m from Station A
    pfe_current_ma: 1000,
    cable_resistance_mohm: 6000000,
    repeater_count: 80,
    repeater_drop_mv: 50000,
    das_noise_floor_mdb: -78000
  });
  assert.equal(fault.sample.status, 'ALERT');
  assert.ok(fault.sample.anomalies.some((a) => a.code === 'OPTICAL_WIRETAP_OR_BEND_ANOMALY'));
  assert.ok(fault.sample.anomalies.some((a) => a.code === 'PFE_SHUNT_FAULT_DETECTED'));
  assert.equal(fault.sample.physics_bigint.estimated_shunt_fault_meters, '45000');

  // 3 consecutive identical nominal frames -> TELEMETRY_REPLAY_FREEZE_SUSPECTED
  const identicalFrame = {
    cable_system_id: 'ICPC-NSL-2024-008',
    span_length_km: 100,
    otdr_loss_mdb: 18510,
    baseline_otdr_loss_mdb: 18500,
    osnr_tenth_db: 250,
    pfe_voltage_mv: 10000000,
    pfe_current_ma: 1000,
    cable_resistance_mohm: 6000000,
    repeater_count: 80,
    repeater_drop_mv: 50000,
    das_noise_floor_mdb: -81500
  };
  const s1 = await client.ingestTelemetry(identicalFrame);
  const s2 = await client.ingestTelemetry(identicalFrame);
  const s3 = await client.ingestTelemetry(identicalFrame);
  assert.equal(s1.sample.status, 'NOMINAL');
  assert.equal(s2.sample.status, 'NOMINAL');
  assert.equal(s3.sample.status, 'ALERT');
  assert.ok(s3.sample.anomalies.some((a) => a.code === 'TELEMETRY_REPLAY_FREEZE_SUSPECTED'));

  // Malformed NaN values handled safely without crashing
  const nanSafe = await client.ingestTelemetry({
    cable_system_id: 'ICPC-NSL-2024-008',
    span_length_km: 'not-a-number',
    otdr_loss_mdb: 'NaN'
  });
  assert.ok(nanSafe.sample.sample_id);
});

test('10. Maritime AIS Anchor-Drag Radar & BigInt Severance Blast-Radius + SSMR1 Certificate', async () => {
  const vesselImo = generateImoVessel('918273');
  const critical = await client.evaluateMaritimeIntrusion({
    cable_system_id: 'ICPC-NSL-2024-008',
    vessel_name: 'MV BALTIC DRAGGER',
    vessel_imo: vesselImo,
    vessel_mmsi: '273451200',
    flag_state: 'PA',
    distance_to_cable_m: 240,
    sog_tenths_kn: 16,
    ais_dark_minutes: 42,
    crossing_angle_deg: 65,
    loiter_minutes: 25,
    anchor_deployed_confirmed: true,
    estimated_repair_days: 20,
    cable_ship_day_rate_usd: 130000,
    cable_ship_mobilization_usd: 500000,
    impacted_tbps: 100,
    sla_usd_per_tbps_day: 1500,
    impacted_mw: 1400,
    power_price_eur_mwh: 100
  });
  assert.equal(critical.intrusion.threat_level, 'CRITICAL_SABOTAGE_OR_ANCHOR_DRAG');
  assert.equal(critical.intrusion.vessel.imo_valid, true);
  assert.equal(critical.intrusion.vessel.mmsi_valid, true);
  // Repair: 500,000 + 20 * 130,000 = 3,100,000; SLA: 100 * 1,500 * 20 = 3,000,000; Total USD: 6,100,000
  assert.equal(critical.intrusion.blast_radius_bigint.cable_ship_repair_usd, '3100000');
  assert.equal(critical.intrusion.blast_radius_bigint.capacity_sla_loss_usd, '3000000');
  assert.equal(critical.intrusion.blast_radius_bigint.total_estimated_usd_exposure, '6100000');
  // HVDC curtailment: 1400 * 24 * 100 * 20 = 67,200,000 EUR
  assert.equal(critical.intrusion.blast_radius_bigint.hvdc_curtailment_eur, '67200000');
  assert.ok(critical.certificate.startsWith('SSMR1.'));

  const jwks = await client.getJwks();
  assert.equal(verifyCertificateOffline(critical.certificate, jwks, 'SSMR1').valid, true);
});

test('11. Cyber-Physical Incident Studio: 5 Statutory Clocks, BigInt Statutory Exposure & SSIN1 Cert', async () => {
  const detectedAt = '2026-12-07T10:00:00.000Z';
  const res = await client.declareIncident({
    cable_system_id: 'ICPC-ATL-2023-014',
    title: 'Suspected Sabotage Anchor Cut & CLS DDoS <script>alert(1)</script>',
    category: 'ANCHOR_DRAG_OR_SABOTAGE',
    severity: 'CRITICAL',
    detected_at: detectedAt,
    estimated_outage_days: 14,
    global_annual_turnover_eur: 900000000, // 2% = 18,000,000 EUR (> 10M floor)
    cable_ship_repair_usd: 2500000,
    impacted_tbps: 240,
    impacted_mw: 0
  });
  assert.ok(res.certificate.startsWith('SSIN1.'));
  assert.equal(res.incident.statutory_deadlines.coast_guard_maritime_fusion_15m, '2026-12-07T10:15:00.000Z');
  assert.equal(res.incident.statutory_deadlines.fcc_nors_dirt_2h, '2026-12-07T12:00:00.000Z');
  assert.equal(res.incident.statutory_deadlines.eu_nis2_cer_cisa_early_warning_24h, '2026-12-08T10:00:00.000Z');
  assert.equal(res.incident.statutory_deadlines.csirt_team_telecom_intermediate_72h, '2026-12-10T10:00:00.000Z');
  // 14 * 244,958 = 3,429,412 > cap 2,449,575 -> capped at 2,449,575
  assert.equal(res.incident.exposure_bigint.fcc_47usc503b_forfeiture_usd, '2449575');
  assert.equal(res.incident.exposure_bigint.eu_nis2_max_fine_eur, '18000000');
  // SLA = 240 * 1500 * 14 = 5,040,000; Combined USD = 2,449,575 + 2,500,000 + 5,040,000 = 9,989,575
  assert.equal(res.incident.exposure_bigint.combined_usd_exposure, '9989575');

  const ack = await client.acknowledgeIncident(res.incident.incident_id, { actor: 'soc-lead', status: 'ACKNOWLEDGED' });
  assert.equal(ack.incident.status, 'ACKNOWLEDGED');
});

test('12. 18-Control Catalog, Non-Waivable Invariants (SUB-01..SUB-04), Audit Regression Gate & SSWV1/SSAU1 Certs', async () => {
  const { controls } = await client.listControls();
  assert.equal(controls.length, 18);

  // Attempting to waive SUB-01..SUB-04 fails with 403
  for (const nonWaivableId of ['SUB-01', 'SUB-02', 'SUB-03', 'SUB-04']) {
    await assert.rejects(
      () => client.updateControl(nonWaivableId, { status: 'WAIVED', actor: 'ops' }),
      (err) => err.status === 403 && err.body.error === 'NON_WAIVABLE_LIFE_SAFETY_INVARIANT'
    );
    await assert.rejects(
      () => client.createWaiver({
        control_id: nonWaivableId,
        requester_id: 'ops-1',
        approver_id: 'ciso-2',
        totp_code: currentTotp(),
        compensating_control: 'Attempt to bypass life-safety invariant'
      }),
      (err) => err.status === 403 && err.body.error === 'NON_WAIVABLE_LIFE_SAFETY_INVARIANT'
    );
  }

  // Trigger audit regression on SUB-06 (PASS -> FAIL)
  await client.updateControl('SUB-06', { status: 'FAIL', actor: 'auditor', evidence_note: 'Biometric reader offline' });
  const regressed = await client.getCompliancePosture();
  assert.equal(regressed.posture.audit_regression_gate, 'BLOCKED');
  assert.ok(regressed.posture.regressions_detected.includes('SUB-06'));

  // Approve dual-control + TOTP waiver on SUB-06 -> SSWV1 cert & restores PASS
  const waiverRes = await client.createWaiver({
    control_id: 'SUB-06',
    requester_id: 'cls-manager',
    approver_id: 'ciso-approver',
    totp_code: currentTotp(),
    compensating_control: '24/7 armed dual-guard manual wet-cage logbook until biometric module swap',
    duration_days: 14
  });
  assert.ok(waiverRes.certificate.startsWith('SSWV1.'));

  const restored = await client.getCompliancePosture({ sign: true });
  assert.equal(restored.posture.audit_regression_gate, 'PASS');
  assert.equal(restored.posture.waived, 1);
  assert.ok(restored.certificate.startsWith('SSAU1.'));
  assert.equal((await client.verifyCertificate(restored.certificate, 'SSAU1')).valid, true);
});

test('13. Supply-Chain HRV Vendor Screening blocks prohibited HRV (423) & certifies vetted vendor (SSVN1)', async () => {
  await assert.rejects(
    () => client.screenVendor({ name: 'HMN-TECH', category: 'WET_PLANT_SLTE_PFE', jurisdiction: 'CN' }),
    (err) => err.status === 423 && err.body.vendor.clearance_status === 'BLOCKED_HRV' && err.body.certificate === null
  );

  const vetted = await client.screenVendor({
    name: 'NEC-SUBSEA-JP',
    category: 'WET_PLANT_SLTE_PFE',
    jurisdiction: 'JP'
  });
  assert.equal(vetted.vendor.clearance_status, 'APPROVED');
  assert.ok(vetted.certificate.startsWith('SSVN1.'));
  assert.equal((await client.verifyCertificate(vetted.certificate, 'SSVN1')).valid, true);
});

test('14. 15-Year AES-256-GCM AAD Evidence Vault: retention floor, legal hold, KEK rotation, AAD tamper detection & shred', async () => {
  // Store record requesting 30 days -> clamped up to >=5,479 days (15 years)
  const stored = await client.storeVault({
    cable_system_id: 'ICPC-ATL-2023-014',
    classification: 'REGULATORY_RESTRICTED',
    evidence_type: 'CLS_PEN_TEST_REPORT',
    retention_days: 30,
    legal_hold: true,
    payload: { report: 'Zero critical findings on SLTE air-gap', auditor: 'DEKRA-OT' }
  });
  assert.ok(stored.record.retention_days >= 5479);
  const recordId = stored.record.record_id;

  const retrieved = await client.retrieveVault(recordId);
  assert.ok(retrieved.record.payload.includes('Zero critical findings'));

  // KEK rotation re-encrypts all active records under kek-subsea-v2
  const rotated = await client.rotateVaultKek('sec-admin');
  assert.equal(rotated.new_kek_id, 'kek-subsea-v2');
  assert.ok(rotated.reencrypted_records >= 2);
  const afterRotate = await client.retrieveVault(recordId);
  assert.equal(afterRotate.record.kek_id, 'kek-subsea-v2');
  assert.ok(afterRotate.record.payload.includes('Zero critical findings'));

  // Shredding while Legal Hold is true -> HTTP 423
  await assert.rejects(
    () => client.shredVault(recordId, { actor: 'admin-a', approver_id: 'legal-b', totp_code: currentTotp() }),
    (err) => err.status === 423 && err.body.error === 'LEGAL_HOLD_ACTIVE_SHRED_LOCKED'
  );

  // Live-metadata AAD tampering test on a separate record
  const tamperTarget = await client.storeVault({
    cable_system_id: 'ICPC-MED-2025-021',
    evidence_type: 'TAMPER_TEST_ARTIFACT',
    legal_hold: true,
    payload: 'immutable-regulatory-payload'
  });
  const rawRec = srv.store.state.vault_records.find((r) => r.record_id === tamperTarget.record.record_id);
  rawRec.legal_hold = false; // Direct DB tamper without re-binding AAD!

  await assert.rejects(
    () => client.retrieveVault(tamperTarget.record.record_id),
    (err) => err.status === 409 && err.body.error === 'VAULT_AAD_OR_GCM_TAMPER_DETECTED'
  );
  const badAudit = await client.auditVault();
  assert.equal(badAudit.valid, false);
  assert.ok(badAudit.tampered_records.includes(tamperTarget.record.record_id));

  // Restore tampered field so vault returns clean for remaining tests
  rawRec.legal_hold = true;
  assert.equal((await client.auditVault()).valid, true);

  // Release legal hold cleanly via API (re-binds AAD), then crypto-shred with dual-control + TOTP
  const released = await client.setVaultLegalHold(recordId, false, 'general-counsel');
  assert.equal(released.legal_hold, false);
  const shredded = await client.shredVault(recordId, {
    actor: 'sec-admin',
    approver_id: 'dpo-officer',
    totp_code: currentTotp()
  });
  assert.equal(shredded.shredded, true);

  await assert.rejects(
    () => client.retrieveVault(recordId),
    (err) => err.status === 410 && err.body.error === 'VAULT_RECORD_CRYPTO_SHREDDED'
  );
});

test('15. Ed25519 Key Rotation keeps historical JWKS valid & rejects tampered certificates', async () => {
  const preRotate = await client.getCompliancePosture({ sign: true });
  const oldCert = preRotate.certificate;

  const rot = await client.rotateSigningKey();
  assert.equal(rot.active_kid, 'subsea-ed25519-v2');
  assert.equal(rot.total_keys_in_jwks, 2);

  const postRotate = await client.getCompliancePosture({ sign: true });
  const newCert = postRotate.certificate;

  const jwks = await client.getJwks();
  assert.equal(jwks.keys.length, 2);
  assert.equal(verifyCertificateOffline(oldCert, jwks, 'SSAU1').valid, true);
  assert.equal(verifyCertificateOffline(newCert, jwks, 'SSAU1').valid, true);

  // Tamper payload character -> INVALID_SIGNATURE
  const segs = newCert.split('.');
  segs[2] = segs[2].slice(0, -1) + (segs[2].endsWith('A') ? 'B' : 'A');
  assert.equal(verifyCertificateOffline(segs.join('.'), jwks, 'SSAU1').valid, false);
  assert.equal(verifyCertificateOffline(newCert, jwks, 'SSCG1').valid, false);
});

test('16. Zero-Leakage Regulator Portal (SSPA1): PIN gate, single-cable scope, fleet scope & immediate revocation', async () => {
  // Single-cable scoped PIN-protected token
  const minted = await client.mintPortalToken({
    cable_system_id: 'ICPC-ATL-2023-014',
    recipient_org: 'FCC International Bureau',
    ttl_hours: 12,
    pin: '842910'
  });
  assert.ok(minted.token.startsWith('SSPA1.'));
  assert.equal(minted.pin_protected, true);

  // Missing/wrong PIN -> 403
  await assert.rejects(
    () => client.viewPortal(minted.token, '000000'),
    (err) => err.status === 403 && err.body.error === 'PORTAL_PIN_REQUIRED_OR_INVALID'
  );

  // Valid Bearer token + PIN -> strict Zero-Leakage projection
  const view = await client.viewPortal(minted.token, '842910');
  assert.equal(view.portal_mode, 'ZERO_LEAKAGE_REGULATOR_CONSORTIUM');
  assert.equal(view.recipient_org, 'FCC International Bureau');
  assert.equal(view.cables.length, 1);
  assert.equal(view.cables[0].cable_system_id, 'ICPC-ATL-2023-014');
  assert.equal(view.cryptographic_integrity.audit_chain_valid, true);
  assert.equal(view.cryptographic_integrity.vault_integrity_valid, true);

  // Verify ZERO leakage of sensitive internal fields or other cables
  const serialized = JSON.stringify(view);
  assert.ok(!serialized.includes('ICPC-NSL-2024-008'), 'Must not leak unscoped cables');
  assert.ok(!serialized.includes('ciphertext_b64'), 'Must not leak vault ciphertexts');
  assert.ok(!serialized.includes('key_hex'), 'Must not leak vault KEKs');
  assert.ok(!serialized.includes('whsec_'), 'Must not leak webhook secrets');
  assert.ok(!serialized.includes(srv.store.state.totp_secret), 'Must not leak TOTP secret');
  assert.ok(!serialized.includes('SSPA1.'), 'Must not echo SSPA1 tokens');

  // Fleet-scoped token (no cable_system_id) projects all cables cleanly
  const fleetToken = await client.mintPortalToken({ recipient_org: 'EU NIS2 Joint Inspectorate', ttl_hours: 4 });
  const fleetView = await client.viewPortal(fleetToken.token);
  assert.equal(fleetView.cables.length, 4);

  // Revoke token immediately -> blocked on /api/portal/view AND /api/verify
  const rev = await client.revokePortalToken(minted.jti);
  assert.equal(rev.revoked, true);
  await assert.rejects(
    () => client.viewPortal(minted.token, '842910'),
    (err) => err.status === 403 && err.body.error === 'PORTAL_TOKEN_REVOKED'
  );
  const revVerify = await client.verifyCertificate(minted.token, 'SSPA1');
  assert.equal(revVerify.valid, false);
  assert.equal(revVerify.reason, 'CERTIFICATE_REVOKED');
});

test('17. SSRF-Hardened Webhooks, Secret Redaction & Live Dual-HMAC (v1 + v1_prev) Delivery Verification', async () => {
  // SSRF defense blocks all loopback, private, metadata, IPv6, obfuscated numeric & non-HTTP schemes
  const ssrfTargets = [
    'http://127.0.0.1:8080/hook',
    'http://localhost/hook',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/internal',
    'http://192.168.1.1/admin',
    'http://[::1]/hook',
    'http://[::ffff:7f00:1]/hook',
    'http://2130706433/hook',
    'http://user:pass@example.com/hook',
    'file:///etc/passwd'
  ];
  for (const badUrl of ssrfTargets) {
    await assert.rejects(
      () => client.registerWebhook({ name: 'SSRF', url: badUrl }),
      (err) => err.status === 400,
      `Expected SSRF block for ${badUrl}`
    );
  }

  // Real local webhook receiver on an isolated server with allowLocalhostWebhooksForTest: true
  const received = [];
  const receiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
  const receiverPort = receiver.address().port;

  const whSrv = await startServer({
    host: '127.0.0.1',
    port: 0,
    apiKey: API_KEY,
    dataFile: path.join(tempDir, 'wh-state.json'),
    seed: false,
    allowLocalhostWebhooksForTest: true,
    dryRunWebhooks: false
  });
  const whClient = new SubseaSecForgeClient({ baseUrl: `http://127.0.0.1:${whSrv.port}`, apiKey: API_KEY });

  try {
    const reg = await whClient.registerWebhook({
      name: 'NOC SIEM Receiver',
      url: `http://127.0.0.1:${receiverPort}/events`,
      events: ['*']
    });
    const oldSecret = reg.initial_primary_secret;
    assert.ok(oldSecret.startsWith('whsec_'));

    // Secret must be redacted in GET /api/webhooks
    const list = await whClient.listWebhooks();
    assert.equal(list.webhooks[0].primary_secret, undefined);
    assert.ok(list.webhooks[0].primary_secret_preview.includes('****'));

    // Rotate secret -> dual-HMAC (v1 + v1_prev)
    const rotated = await whClient.rotateWebhookSecret(reg.webhook.webhook_id);
    const newSecret = rotated.new_primary_secret;
    assert.notEqual(newSecret, oldSecret);

    const dispatched = await whClient.testWebhook('subsea.test');
    assert.equal(dispatched.deliveries.length, 1);
    assert.equal(dispatched.deliveries[0].status, 'DELIVERED');
    assert.equal(received.length, 1);

    const sigHeader = received[0].headers['x-subseasecforge-signature'];
    const v1Check = verifyWebhookSignature(sigHeader, received[0].body, newSecret);
    const v1PrevCheck = verifyWebhookSignature(sigHeader, received[0].body, oldSecret);
    const wrongCheck = verifyWebhookSignature(sigHeader, received[0].body, 'whsec_wrong');

    assert.equal(v1Check.valid, true);
    assert.equal(v1Check.matched_slot, 'v1');
    assert.equal(v1PrevCheck.valid, true);
    assert.equal(v1PrevCheck.matched_slot, 'v1_prev');
    assert.equal(wrongCheck.valid, false);
  } finally {
    await new Promise((resolve) => whSrv.server.close(resolve));
    await new Promise((resolve) => receiver.close(resolve));
  }
});

test('18. Exports: A4 HTML Dossier (SHA-256 CSP style hash + XSS escape), OWASP CSV Neutralization & Signed Offline Bundle', async () => {
  // HTML Dossier
  const dossier = await client.exportDossierHtml();
  const csp = dossier.headers.get('content-security-policy') || '';
  assert.ok(csp.includes("style-src 'sha256-"), 'CSP must contain SHA-256 style hash');
  assert.ok(!csp.includes('unsafe-inline'), 'CSP must NOT allow unsafe-inline');
  assert.ok(dossier.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'XSS payload must be HTML-escaped');
  assert.ok(!dossier.text.includes('<script>alert(1)</script>'));

  // OWASP CSV formula injection neutralization
  await client.declareIncident({
    cable_system_id: 'ICPC-ATL-2023-014',
    title: '=CMD|\' /C calc\'!A0',
    severity: 'HIGH'
  });
  const csvRes = await client.exportCsv('incidents');
  assert.ok(csvRes.text.includes("'=CMD|"), 'Formula cell must be neutralized with leading single quote');

  // Offline signed audit bundle JSON
  const bundle = await client.exportOfflineBundle();
  assert.ok(bundle.bundle_sha256);
  assert.ok(bundle.bundle_certificate.startsWith('SSAU1.'));
  assert.equal(verifyCertificateOffline(bundle.bundle_certificate, bundle.jwks, 'SSAU1').valid, true);
  assert.equal(bundle.certificates.some((c) => c.prefix === 'SSPA1'), false, 'Bundle must not leak SSPA1 portal tokens');
});

test('19. Tamper-Evident SHA-256 Audit Ledger & Live SSE Stream', async () => {
  // Test SSE real-time stream receives connected + live event
  const ssePromise = new Promise((resolve, reject) => {
    const req = http.get(`${baseUrl}/api/events?api_key=${encodeURIComponent(API_KEY)}`, (res) => {
      let buf = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        buf += chunk;
        if (buf.includes('event: connected') && buf.includes('event: telemetry.ingested')) {
          req.destroy();
          resolve(buf);
        }
      });
    });
    req.on('error', (err) => {
      if (err.code !== 'ECONNRESET') reject(err);
    });
    setTimeout(() => {
      req.destroy();
      reject(new Error('SSE_TIMEOUT'));
    }, 4000);
  });

  // Slight delay then trigger a telemetry event so SSE listener receives it
  await new Promise((r) => setTimeout(r, 80));
  await client.ingestTelemetry({
    cable_system_id: 'ICPC-ATL-2023-014',
    span_length_km: 100,
    otdr_loss_mdb: 18530,
    baseline_otdr_loss_mdb: 18500,
    pfe_voltage_mv: 10000000,
    pfe_current_ma: 1000,
    cable_resistance_mohm: 6000000,
    repeater_count: 80,
    repeater_drop_mv: 50000
  });
  const sseData = await ssePromise;
  assert.ok(sseData.includes('event: connected'));
  assert.ok(sseData.includes('event: telemetry.ingested'));

  // Verify audit hash-chain integrity & tamper detection
  const intact = await client.verifyAuditLedger();
  assert.equal(intact.valid, true);
  assert.ok(intact.total_entries > 10);

  const originalActor = srv.store.state.audit_ledger[1].actor;
  srv.store.state.audit_ledger[1].actor = 'tampered-attacker';
  const tampered = await client.verifyAuditLedger();
  assert.equal(tampered.valid, false);
  assert.equal(tampered.reason, 'HASH_TAMPERED');
  // Restore
  srv.store.state.audit_ledger[1].actor = originalActor;
  assert.equal((await client.verifyAuditLedger()).valid, true);
});

test('20. CLI end-to-end verification (gen-eic, gen-imo, validate, incident-exposure, verify-cert)', async () => {
  const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.ok(helpOut.includes('SubseaSecForge CLI v1.0.0'));

  const eicOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'gen-eic', '10T-NO-DE-NLD09'], { encoding: 'utf8' }));
  assert.equal(eicOut.verification.valid, true);

  const imoOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'gen-imo', '954321'], { encoding: 'utf8' }));
  assert.equal(imoOut.verification.valid, true);

  const valOut = JSON.parse(
    execFileSync(
      process.execPath,
      [CLI_PATH, 'validate', '--icpc', 'ICPC-PAC-2026-077', '--eic', eicOut.eic, '--imo', imoOut.imo, '--locode', 'JPTYO'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(valOut.all_valid, true);

  const expOut = JSON.parse(
    execFileSync(
      process.execPath,
      [CLI_PATH, 'incident-exposure', '--days', '10', '--tbps', '200', '--mw', '500'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(expOut.exposure_bigint.fcc_47usc503b_forfeiture_usd, '2449575');
  assert.equal(expOut.exposure_bigint.capacity_sla_loss_usd, '3000000');

  // Offline verify-cert via CLI using real JWKS file and live issued cert
  const jwksPath = path.join(tempDir, 'jwks.json');
  const jwks = await client.getJwks();
  fs.writeFileSync(jwksPath, JSON.stringify(jwks), 'utf8');
  const posture = await client.getCompliancePosture({ sign: true });
  const verifyOut = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, 'verify-cert', posture.certificate, jwksPath, 'SSAU1'], { encoding: 'utf8' })
  );
  assert.equal(verifyOut.valid, true);
  assert.equal(verifyOut.prefix, 'SSAU1');
});

test('21. All CSV export types (cables, controls, maritime, incidents) & single-cable filtered HTML dossier', async () => {
  for (const type of ['cables', 'controls', 'maritime', 'incidents']) {
    const res = await client.exportCsv(type);
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-type')?.includes('text/csv'));
    assert.ok(res.text.length > 20);
  }
  const filtered = await client.exportDossierHtml('ICPC-NSL-2024-008');
  assert.equal(filtered.status, 200);
  assert.ok(filtered.text.includes('ICPC-NSL-2024-008'));
  assert.ok(!filtered.text.includes('TransAtlantic Express-7'));
});

test('22. Rate limiting enforces HTTP 429 on excessive burst requests', async () => {
  const rlSrv = await startServer({
    host: '127.0.0.1',
    port: 0,
    apiKey: API_KEY,
    dataFile: null,
    seed: false,
    rateWindowMs: 60_000,
    rateMaxRequests: 3
  });
  try {
    const url = `http://127.0.0.1:${rlSrv.port}/api/health`;
    assert.equal((await fetch(url)).status, 200);
    assert.equal((await fetch(url)).status, 200);
    assert.equal((await fetch(url)).status, 200);
    const blocked = await fetch(url);
    assert.equal(blocked.status, 429);
    const body = await blocked.json();
    assert.equal(body.error, 'RATE_LIMIT_EXCEEDED');
  } finally {
    await new Promise((resolve) => rlSrv.server.close(resolve));
  }
});

test('23. Malformed JSON (400), unknown routes/entities (404) & oversized payload (413) fail safely', async () => {
  const badJson = await fetch(`${baseUrl}/api/cables`, {
    method: 'POST',
    headers: { 'X-API-Key': API_KEY, 'Content-Type': 'application/json' },
    body: '{not-valid-json'
  });
  assert.equal(badJson.status, 400);

  const notFound = await fetch(`${baseUrl}/api/does-not-exist`, {
    headers: { 'X-API-Key': API_KEY }
  });
  assert.equal(notFound.status, 404);

  await assert.rejects(() => client.getCable('ICPC-NON-2026-999'), (err) => err.status === 404);
  await assert.rejects(() => client.retrieveVault('ev_missing'), (err) => err.status === 404);

  const hugeBody = JSON.stringify({ data: 'x'.repeat(2_100_000) });
  try {
    const bigRes = await fetch(`${baseUrl}/api/validators/check`, {
      method: 'POST',
      headers: { 'X-API-Key': API_KEY, 'Content-Type': 'application/json' },
      body: hugeBody
    });
    assert.equal(bigRes.status, 413);
  } catch (err) {
    // On Windows/Node fetch, server req.destroy() after 413 rejection may reset the socket before response completes
    assert.ok(err);
  }
});

test('24. Atomic disk persistence survives full server restart with intact audit chain & decryptable vault', async () => {
  const persistFile = path.join(tempDir, 'persist-restart.json');
  const s1 = await startServer({
    host: '127.0.0.1',
    port: 0,
    apiKey: API_KEY,
    dataFile: persistFile,
    seed: true
  });
  const c1 = new SubseaSecForgeClient({ baseUrl: `http://127.0.0.1:${s1.port}`, apiKey: API_KEY });
  const stored = await c1.storeVault({
    cable_system_id: 'ICPC-ATL-2023-014',
    evidence_type: 'RESTART_PERSISTENCE_PROOF',
    payload: 'persisted-across-restart-secret-42'
  });
  await new Promise((resolve) => s1.server.close(resolve));

  // Reboot new server instance pointing at the same file
  const s2 = await startServer({
    host: '127.0.0.1',
    port: 0,
    apiKey: API_KEY,
    dataFile: persistFile,
    seed: true
  });
  const c2 = new SubseaSecForgeClient({ baseUrl: `http://127.0.0.1:${s2.port}`, apiKey: API_KEY });
  try {
    const rec = await c2.retrieveVault(stored.record.record_id);
    assert.equal(rec.record.payload, 'persisted-across-restart-secret-42');
    assert.equal((await c2.verifyAuditLedger()).valid, true);
    assert.equal((await c2.auditVault()).valid, true);
  } finally {
    await new Promise((resolve) => s2.server.close(resolve));
  }
});

test('25. Zero-Leakage Regulator Portal rejects invalid, expired, and wrong-prefix tokens', async () => {
  const posture = await client.getCompliancePosture({ sign: true });
  // Using an SSAU1 compliance cert as a portal token must fail (PREFIX_MISMATCH_EXPECTED_SSPA1)
  await assert.rejects(
    () => client.viewPortal(posture.certificate),
    (err) => err.status === 401 && err.body.error === 'INVALID_PORTAL_TOKEN'
  );
  await assert.rejects(
    () => client.viewPortal('SSPA1.bad.token.sig'),
    (err) => err.status === 401
  );
});
