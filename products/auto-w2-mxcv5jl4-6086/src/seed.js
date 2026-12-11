import {
  generateCta2063Serial,
  generateEasaOperatorId,
  classifyFleetScope,
  evaluatePreFlightGate,
  evaluateFirmwareOta,
  analyzeTelemetryStream,
  calculateIncidentClocksAndExposure,
  evaluateMissionCorridor,
} from './dronesec-engine.js';
import { createInitialControlStates } from './compliance-engine.js';
import {
  generateEd25519KeyRecord,
  generateTotpSecret,
  issueEd25519Certificate,
  CERT_PREFIXES,
  hashPin,
} from './security.js';
import { createKekRecord, createVaultRecord } from './vault-engine.js';

export function buildSeedState() {
  const signingKey = generateEd25519KeyRecord('dsf-ed25519');
  const kek1 = createKekRecord(1);
  const totpSecret = process.env.DSF_TOTP_SECRET || generateTotpSecret();
  const now = new Date().toISOString();

  const fleet1 = {
    id: 'fleet-us-grid-01',
    name: 'ERCOT High-Voltage BVLOS Inspection Fleet',
    operator_name: 'AeroGrid Infrastructure Aviation LLC',
    jurisdictions: ['US'],
    faa_registration: 'FA3X7K9M2P',
    easa_operator_id: null,
    cta2063_serial: generateCta2063Serial('SKYD', 'X10GRD9921A'),
    icao24_hex: 'A4B2C9',
    fcc_id: '2A9XY-C2TX900',
    ops_mode: 'BVLOS',
    mtow_kg: 11.4,
    characteristic_dim_m: 1.45,
    population_density: 'SPARSELY_POPULATED',
    air_risk_class: 'ARC-b',
    ground_mitigation_credit: 1,
    aircraft_count: 18,
    unit_value_usd: 38500,
    daily_revenue_per_aircraft_usd: 1650,
    federal_funded_or_critical_infra: true,
    ndaa_asda_mandated: true,
    commercial_package_delivery: false,
    uspace_airspace: false,
    critical_infra_sector: true,
    createdAt: now,
  };
  fleet1.scope = classifyFleetScope(fleet1);

  const fleet2 = {
    id: 'fleet-eu-med-02',
    name: 'Rhine-Main Urgent Biologics U-Space Delivery Fleet',
    operator_name: 'EuroMediWing GmbH',
    jurisdictions: ['EU'],
    faa_registration: null,
    easa_operator_id: generateEasaOperatorId('DE', 'EUR0MED1W1NG'),
    cta2063_serial: generateCta2063Serial('WNGX', 'M3D8VL0S442'),
    icao24_hex: '3C6701',
    fcc_id: '2B4EU-UWB5800',
    ops_mode: 'BVLOS',
    mtow_kg: 24.8,
    characteristic_dim_m: 2.35,
    population_density: 'POPULATED',
    air_risk_class: 'ARC-c',
    ground_mitigation_credit: 2,
    aircraft_count: 12,
    unit_value_usd: 64000,
    daily_revenue_per_aircraft_usd: 2400,
    federal_funded_or_critical_infra: false,
    ndaa_asda_mandated: false,
    commercial_package_delivery: true,
    uspace_airspace: true,
    critical_infra_sector: true,
    createdAt: now,
  };
  fleet2.scope = classifyFleetScope(fleet2);

  const fleet3 = {
    id: 'fleet-diab-port-03',
    name: 'Automated DIAB LNG/Solar Perimeter Security Fleet',
    operator_name: 'SentinelDock Autonomous Ops Inc.',
    jurisdictions: ['US', 'EU'],
    faa_registration: 'N842EV',
    easa_operator_id: generateEasaOperatorId('NL', '5ENT1NELD0CK'),
    cta2063_serial: generateCta2063Serial('SNTL', 'D1AB7731K2'),
    icao24_hex: '4841A2',
    fcc_id: '2C7SD-DIAB24G',
    ops_mode: 'DIAB_BVLOS',
    mtow_kg: 28.5,
    characteristic_dim_m: 2.8,
    population_density: 'CONTROLLED',
    air_risk_class: 'ARC-b',
    ground_mitigation_credit: 1,
    aircraft_count: 8,
    unit_value_usd: 82000,
    daily_revenue_per_aircraft_usd: 1900,
    federal_funded_or_critical_infra: true,
    ndaa_asda_mandated: true,
    commercial_package_delivery: false,
    uspace_airspace: true,
    critical_infra_sector: true,
    createdAt: now,
  };
  fleet3.scope = classifyFleetScope(fleet3);

  const vendors = [
    {
      id: 'vnd-blue-fc-01',
      name: 'ModalAI / CubePilot NDAA Avionics',
      category: 'FLIGHT_CONTROLLER',
      origin_country: 'US',
      blue_uas_cleared: true,
      fcc_covered_list: false,
      foreign_telemetry_phone_home: false,
      sbom_verified: true,
      status: 'APPROVED',
      verifiedAt: now,
    },
    {
      id: 'vnd-c2-radio-02',
      name: 'Microhard / Doodle Labs Encrypted C2',
      category: 'C2_RADIO',
      origin_country: 'CA',
      blue_uas_cleared: true,
      fcc_covered_list: false,
      foreign_telemetry_phone_home: false,
      sbom_verified: true,
      status: 'APPROVED',
      verifiedAt: now,
    },
    {
      id: 'vnd-gnss-03',
      name: 'u-blox / Septentrio Anti-Spoof PNT',
      category: 'GNSS_RECEIVER',
      origin_country: 'CH',
      blue_uas_cleared: true,
      fcc_covered_list: false,
      foreign_telemetry_phone_home: false,
      sbom_verified: true,
      status: 'APPROVED',
      verifiedAt: now,
    },
  ];

  const seedGateInput = {
    fleetId: fleet1.id,
    bom_components: [
      { category: 'FLIGHT_CONTROLLER', vendor: 'CubePilot US', origin_country: 'US', fcc_covered_list: false, foreign_telemetry_phone_home: false },
      { category: 'C2_RADIO', vendor: 'Doodle Labs', origin_country: 'US', fcc_covered_list: false, foreign_telemetry_phone_home: false },
      { category: 'GNSS_RECEIVER', vendor: 'Septentrio', origin_country: 'BE', fcc_covered_list: false, foreign_telemetry_phone_home: false },
      { category: 'OPTICAL_THERMAL_CAMERA', vendor: 'Teledyne FLIR', origin_country: 'US', fcc_covered_list: false, foreign_telemetry_phone_home: false },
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
    fts_response_ms: 118,
    gnss_constellations_count: 3,
    ins_baro_crosscheck_enabled: true,
    gnss_spoof_detector_active: true,
    gnss_degraded_action: 'INS_RTH',
    ussp_mtls_signed_auth: true,
    zero_foreign_cloud_exfil: true,
    is_diab_or_vertiport: false,
  };
  const seedGateResult = {
    id: 'gate-seed-001',
    fleetId: fleet1.id,
    ...evaluatePreFlightGate(seedGateInput, fleet1.scope),
  };

  const seedFirmwareInput = {
    id: 'fw-seed-px4-420',
    fleetId: fleet1.id,
    version: '4.2.0-ndaa-hardened',
    target_subsystem: 'FLIGHT_CONTROLLER',
    signature_alg: 'ED25519',
    sha256_digest: 'a3f1b7c9d2e4f608192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80',
    signature_verified: true,
    sbom_format: 'CYCLONEDX',
    cisa_kev_count: 0,
    critical_cve_count: 0,
    hitl_passed: true,
    hitl_fts_latency_ms: 112,
    canary_pct: 5,
    aircraft_state: 'GROUNDED_DISARMED',
    props_removed_or_interlocked: true,
    active_bvlos_missions: 0,
    test_cage_verified: true,
    status: 'APPROVED',
    createdAt: now,
  };
  seedFirmwareInput.evaluation = evaluateFirmwareOta(seedFirmwareInput, { globalFreezeActive: false });

  const seedTelemetryFrames = [
    { seq: 101, ts_ms: 1000, lat_deg: 30.267200, lon_deg: -97.743100, gnss_alt_m: 95.0, baro_alt_m: 94.6, c2_snr_db: 21, c2_packet_loss_pct: 0.4, battery_pct: 84, airborne: true },
    { seq: 102, ts_ms: 2000, lat_deg: 30.267310, lon_deg: -97.743100, gnss_alt_m: 95.4, baro_alt_m: 95.1, c2_snr_db: 20, c2_packet_loss_pct: 0.5, battery_pct: 83, airborne: true },
    { seq: 103, ts_ms: 3000, lat_deg: 30.267420, lon_deg: -97.743100, gnss_alt_m: 95.8, baro_alt_m: 95.5, c2_snr_db: 21, c2_packet_loss_pct: 0.3, battery_pct: 82, airborne: true },
  ];
  const seedTelemetryAnalysis = {
    id: 'tel-seed-001',
    fleetId: fleet1.id,
    aircraftSerial: fleet1.cta2063_serial,
    ...analyzeTelemetryStream(seedTelemetryFrames),
  };

  const seedIncidentBase = {
    id: 'inc-seed-001',
    fleetId: fleet2.id,
    title: 'Transient GNSS L1 Spoofing Beacon Detected Near Frankfurt Corridor',
    category: 'GNSS_SPOOFING_ATTEMPT',
    severity: 'MEDIUM',
    status: 'MITIGATED',
    detected_at: now,
    commercial_uas: true,
    violation_count: 1,
    eu_nis2_applicable: true,
    global_annual_turnover_usd: 45_000_000,
    asda_violation: false,
    grounded_aircraft_count: 2,
    daily_revenue_per_aircraft_usd: 2400,
    estimated_downtime_days: 1,
    hull_and_liability_usd: 0,
    resolutionNotes: 'Automatic INS/Baro dead-reckoning RTH executed safely; zero airspace incursion.',
    createdAt: now,
  };
  const seedIncident = {
    ...seedIncidentBase,
    ...calculateIncidentClocksAndExposure(seedIncidentBase),
  };

  const state = {
    meta: {
      service: 'DroneSecForge',
      version: '1.1.0',
      initializedAt: now,
    },
    governance: {
      globalFreezeActive: false,
      freezeReason: null,
      freezeActivatedAt: null,
      freezeActivatedBy: null,
      totpSecret,
    },
    signingKeys: [signingKey],
    vaultKeks: [kek1],
    vaultRecords: [],
    fleets: [fleet1, fleet2, fleet3],
    missions: [],
    vendors,
    controls: createInitialControlStates(),
    waivers: [],
    gateEvaluations: [seedGateResult],
    firmwareReleases: [seedFirmwareInput],
    telemetryAnalyses: [seedTelemetryAnalysis],
    incidents: [seedIncident],
    certificates: [],
    portalSessions: [],
    revokedPortalJtis: [],
    revokedCertJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  // Seed baseline authorized BVLOS inspection corridor mission + UAFP1 cert
  const seedMissionInput = {
    id: 'msn-seed-ercot-001',
    fleetId: fleet1.id,
    name: 'ERCOT 345kV Transmission Corridor North-Loop',
    laanc_auth_code: 'LAANC-TX-2026-8841',
    laanc_altitude_ceiling_m: 121.92,
    aircraft_endurance_min: 55,
    planned_duration_min: 32,
    waypoints: [
      { lat_deg: 30.3900, lon_deg: -97.7200, alt_agl_m: 85 },
      { lat_deg: 30.4250, lon_deg: -97.7100, alt_agl_m: 95 },
      { lat_deg: 30.4500, lon_deg: -97.6950, alt_agl_m: 90 },
    ],
  };
  const seedMissionEval = evaluateMissionCorridor(seedMissionInput);
  const seedMissionCert = issueEd25519Certificate(
    CERT_PREFIXES.FLIGHT_PLAN,
    {
      missionId: seedMissionInput.id,
      fleetId: seedMissionInput.fleetId,
      verdict: seedMissionEval.verdict,
      totalRouteDistanceKm: seedMissionEval.metrics.totalRouteDistanceKm,
    },
    signingKey,
  );
  state.missions.push({
    ...seedMissionInput,
    ...seedMissionEval,
    certificateJti: seedMissionCert.jti,
    createdAt: now,
  });
  state.certificates.push(seedMissionCert);

  // Seed vault evidence record
  const seedVaultRec = createVaultRecord(state, {
    id: 'ev-seed-sora-001',
    fleetId: fleet1.id,
    category: 'NDAA_BOM_DECLARATION',
    title: 'FY2026 NDAA §848 / ASDA Clean Avionics BOM & Remote ID Self-Test Capture',
    content: JSON.stringify({
      fleetId: fleet1.id,
      faaRegistration: fleet1.faa_registration,
      cta2063Serial: fleet1.cta2063_serial,
      ndaaStatus: 'CLEAN_ZERO_COVERED_ENTITIES',
      remoteIdTest: 'ASTM_F3411_22A_PASS',
    }),
    uploadedBy: 'UAS_CISO',
  });
  state.vaultRecords.push(seedVaultRec);

  // Issue initial Fleet Scope Certificate (UASC1)
  const scopeCert = issueEd25519Certificate(
    CERT_PREFIXES.FLEET_SCOPE,
    {
      fleetId: fleet1.id,
      faaRegistration: fleet1.faa_registration,
      cta2063Serial: fleet1.cta2063_serial,
      sailLevel: fleet1.scope.sailLevel,
      applicableRegimes: fleet1.scope.applicableRegimes,
    },
    signingKey,
  );
  state.certificates.push(scopeCert);

  // Seed a regulator portal invite (PIN: 248610)
  const portalToken = issueEd25519Certificate(
    CERT_PREFIXES.PORTAL_TOKEN,
    {
      portalId: 'portal-seed-faa-01',
      fleetId: fleet1.id,
      auditorOrg: 'FAA Part 108 / Enterprise Audit Desk',
      scope: ['fleet', 'gate', 'certificates', 'controls_summary'],
      exp: Math.floor(Date.now() / 1000) + 30 * 86400,
    },
    signingKey,
  );
  state.portalSessions.push({
    id: 'portal-seed-faa-01',
    fleetId: fleet1.id,
    auditorOrg: 'FAA Part 108 / Enterprise Audit Desk',
    jti: portalToken.jti,
    token: portalToken.certificate,
    pinHash: hashPin('248610'),
    createdAt: now,
    expiresAt: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
    revoked: false,
  });

  return state;
}
