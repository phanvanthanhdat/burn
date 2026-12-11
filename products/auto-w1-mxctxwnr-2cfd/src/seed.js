import {
  generateEicCode,
  generateImoVessel,
  classifySubseaScope,
  evaluateSubseaHardBlockGate,
  evaluateTelemetrySample
} from './subsea-engine.js';
import { buildDefaultControlCatalog } from './compliance-engine.js';
import { storeVaultEvidence } from './vault-engine.js';
import { signCertificate, generateId } from './security.js';

export function seedInitialData(store) {
  if (store.state.controls.length === 0) {
    store.state.controls = buildDefaultControlCatalog();
  }
  if (store.state.cables.length > 0) {
    return;
  }

  const northSeaEic = generateEicCode('10T-GB-NO-NSL01');
  const medHybridEic = generateEicCode('10T-IT-EG-MED02');
  const repairVesselImo = generateImoVessel('943218');

  const initialCables = [
    {
      cable_system_id: 'ICPC-ATL-2023-014',
      name: 'TransAtlantic Express-7 (TAE-7)',
      cable_type: 'telecom_fiber',
      landing_station_a: 'USNYC',
      landing_station_b: 'FRMRS',
      fcc_scl_file_number: 'SCL-LIC-20230418-00042',
      entsoe_eic: null,
      length_km: 6650,
      capacity_tbps: 240,
      hvdc_capacity_mw: 0,
      pfe_voltage_v: 12000,
      repeater_count: 82,
      wet_plant_vendor: 'SUBCOM-US',
      cls_operator: 'Atlantic Subsea Consortium',
      repair_vessel_imo: repairVesselImo,
      created_at: new Date().toISOString()
    },
    {
      cable_system_id: 'ICPC-NSL-2024-008',
      name: 'North Sea Sovereign HVDC Link-2',
      cable_type: 'hvdc_power',
      landing_station_a: 'GBNCL',
      landing_station_b: 'NOOSL',
      fcc_scl_file_number: null,
      entsoe_eic: northSeaEic,
      length_km: 720,
      capacity_tbps: 0,
      hvdc_capacity_mw: 1400,
      pfe_voltage_v: 0,
      repeater_count: 0,
      wet_plant_vendor: 'PRYSMIAN-EU',
      cls_operator: 'NordGrid Interconnector JV',
      repair_vessel_imo: repairVesselImo,
      created_at: new Date().toISOString()
    },
    {
      cable_system_id: 'ICPC-MED-2025-021',
      name: 'MedLink Hybrid Power & Optical Corridor',
      cable_type: 'hybrid_power_fiber',
      landing_station_a: 'ITGEN',
      landing_station_b: 'EGSUZ',
      fcc_scl_file_number: null,
      entsoe_eic: medHybridEic,
      length_km: 2480,
      capacity_tbps: 160,
      hvdc_capacity_mw: 600,
      pfe_voltage_v: 10500,
      repeater_count: 34,
      wet_plant_vendor: 'ALCATEL-SUBMARINE-NETWORKS',
      cls_operator: 'EuroMed Critical Infrastructure Co.',
      repair_vessel_imo: repairVesselImo,
      created_at: new Date().toISOString()
    }
  ];

  for (const cable of initialCables) {
    const scope = classifySubseaScope(cable);
    store.state.cables.push({ ...cable, scope });
  }

  // Seed initial passing gate evaluation & SSCG1 certificate for TAE-7
  const gateInput = {
    cable_system_id: 'ICPC-ATL-2023-014',
    cable_type: 'telecom_fiber',
    pfe_kirk_key_interlock: true,
    pfe_wan_remote_energize_enabled: false,
    pfe_dual_end_handshake: true,
    pfe_earth_fault_trip_ms: 85,
    pfe_voltage_v: 12000,
    slte_hardware_diode_or_jumphost: true,
    rogue_cellular_or_vpn_modem_detected: false,
    bu_wavelength_hardware_mfa: true,
    iec_62443_sl: 3,
    otdr_continuous_monitoring: true,
    das_acoustic_monitoring: true,
    otdr_unexplained_loss_mdb: 45,
    diverse_terrestrial_backhaul: true,
    bmh_tamper_and_flood_sensors: true,
    cls_dual_badge_wet_cage: true,
    wet_plant_vendor: 'SUBCOM-US',
    hrv_wet_plant_detected: false,
    vetted_personnel_clearance: true
  };
  const gateEval = evaluateSubseaHardBlockGate(gateInput);
  const signingKey = store.getActiveSigningKey();
  const gateCert = signCertificate(
    'SSCG1',
    {
      cable_system_id: gateEval.cable_system_id,
      evaluation_id: gateEval.evaluation_id,
      verdict: gateEval.verdict,
      hard_blocks_triggered: gateEval.hard_blocks_triggered
    },
    signingKey
  );
  gateEval.certificate_jti = gateCert.jti;
  store.state.gate_evaluations.push(gateEval);
  store.recordCertificate(gateCert);

  // Seed nominal telemetry sample for TAE-7
  const nominalSample = evaluateTelemetrySample(
    {
      cable_system_id: 'ICPC-ATL-2023-014',
      span_length_km: 100,
      otdr_loss_mdb: 18520,
      baseline_otdr_loss_mdb: 18500,
      osnr_tenth_db: 245,
      pfe_voltage_mv: 10000000,
      pfe_current_ma: 1000,
      cable_resistance_mohm: 6000000,
      repeater_count: 80,
      repeater_drop_mv: 50000,
      das_noise_floor_mdb: -82100
    },
    []
  );
  store.state.telemetry_samples.push(nominalSample);

  // Seed supply-chain vendors
  const vettedVendors = [
    {
      vendor_id: generateId('vnd'),
      name: 'SUBCOM-US',
      category: 'WET_PLANT_SLTE_PFE',
      jurisdiction: 'US',
      hrv_restricted: false,
      clearance_status: 'APPROVED',
      eu_2024_779_compliant: true,
      team_telecom_cleared: true,
      last_audited_at: new Date().toISOString()
    },
    {
      vendor_id: generateId('vnd'),
      name: 'ALCATEL-SUBMARINE-NETWORKS',
      category: 'WET_PLANT_SLTE_PFE',
      jurisdiction: 'FR',
      hrv_restricted: false,
      clearance_status: 'APPROVED',
      eu_2024_779_compliant: true,
      team_telecom_cleared: true,
      last_audited_at: new Date().toISOString()
    },
    {
      vendor_id: generateId('vnd'),
      name: 'PRYSMIAN-EU',
      category: 'HVDC_CABLE_AND_REPAIR',
      jurisdiction: 'IT',
      hrv_restricted: false,
      clearance_status: 'APPROVED',
      eu_2024_779_compliant: true,
      team_telecom_cleared: true,
      last_audited_at: new Date().toISOString()
    }
  ];
  for (const v of vettedVendors) {
    const cert = signCertificate(
      'SSVN1',
      {
        subject: v.name,
        vendor_id: v.vendor_id,
        category: v.category,
        jurisdiction: v.jurisdiction,
        clearance_status: v.clearance_status
      },
      signingKey
    );
    v.certificate_jti = cert.jti;
    store.state.vendors.push(v);
    store.recordCertificate(cert);
  }

  // Seed 15-year encrypted As-Built Route & CLS Audit Evidence
  storeVaultEvidence(
    store,
    {
      cable_system_id: 'ICPC-ATL-2023-014',
      classification: 'REGULATORY_RESTRICTED',
      evidence_type: 'AS_BUILT_RPL_AND_CLS_OT_AUDIT',
      retention_days: 5479,
      legal_hold: true,
      payload: {
        document: 'TAE-7 Route Position List (RPL) & IEC 62443 SL-3 CLS Baseline',
        station_a: 'USNYC-CLS-01',
        station_b: 'FRMRS-CLS-02',
        fcc_scl_file_number: 'SCL-LIC-20230418-00042',
        verified_by: 'Lead Subsea OT Auditor'
      }
    },
    'system-seed'
  );

  store.appendAudit('SYSTEM_SEED_COMPLETED', 'system', {
    cables: store.state.cables.length,
    controls: store.state.controls.length,
    vendors: store.state.vendors.length
  });
  store.save();
}
