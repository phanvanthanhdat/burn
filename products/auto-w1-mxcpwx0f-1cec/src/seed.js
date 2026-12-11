'use strict';

const { hashSecretPin, ensureSigningKeys, appendAuditEvent } = require('./security');
const { buildValidEedFacilityId, computeEedSustainabilityMetrics, evaluateOtSubsystemGate, evaluateFirmwareChangeGate } = require('./dcsec-engine');
const { createDefaultControls, issueTypedCertificate } = require('./compliance-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    meta: {
      product: 'DCSecForge',
      version: '1.0.0',
      createdAt: now,
    },
    governance: {
      emergencyChangeFreeze: {
        active: false,
        reason: null,
        activatedBy: null,
        activatedAt: null,
      },
    },
    users: [
      {
        id: 'usr_admin',
        name: 'Elena Vance (Platform Admin)',
        email: 'admin@dcsecforge.local',
        role: 'ADMIN',
        apiKey: 'dcsec_admin_key_2026_v1',
        esigPinHash: hashSecretPin('847291'),
        active: true,
      },
      {
        id: 'usr_ciso',
        name: 'Marcus Weber (DC OT CISO)',
        email: 'ciso@dcsecforge.local',
        role: 'DC_OT_CISO',
        apiKey: 'dcsec_ciso_key_2026_v1',
        esigPinHash: hashSecretPin('441902'),
        active: true,
      },
      {
        id: 'usr_mep',
        name: 'Hannah Lindholm (Facility MEP Director)',
        email: 'mep@dcsecforge.local',
        role: 'FACILITY_MEP_DIRECTOR',
        apiKey: 'dcsec_mep_key_2026_v1',
        esigPinHash: hashSecretPin('559104'),
        active: true,
      },
      {
        id: 'usr_bms',
        name: 'Lukas Meyer (BMS/EPMS Lead Engineer)',
        email: 'bms@dcsecforge.local',
        role: 'BMS_EPMS_ENGINEER',
        apiKey: 'dcsec_bms_key_2026_v1',
        esigPinHash: hashSecretPin('220198'),
        active: true,
      },
      {
        id: 'usr_noc',
        name: 'Priya Nair (24x7 NOC Operator)',
        email: 'noc@dcsecforge.local',
        role: 'NOC_OPERATOR',
        apiKey: 'dcsec_noc_key_2026_v1',
        esigPinHash: hashSecretPin('331847'),
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Dr. Tobias Brandt (External EN 50600 Auditor)',
        email: 'auditor@tuv-audit.local',
        role: 'AUDITOR',
        apiKey: 'dcsec_auditor_key_2026_v1',
        esigPinHash: hashSecretPin('990123'),
        active: true,
      },
    ],
    signingKeys: [],
    facilities: [],
    subsystems: [],
    eedReports: [],
    controls: [],
    audits: [],
    firmwareReleases: [],
    incidents: [],
    vendors: [],
    waivers: [],
    certificates: [],
    portalTokens: [
      {
        id: 'ptok_seed_tenant',
        token: 'dcpt_hyperscale_tenant_demo_2026',
        label: 'Hyperscale AI Tenant & EU Regulator Assurance Portal (FRA-AI-1)',
        audience: 'HYPERSCALE_TENANT',
        facilityId: 'fac_fra_ai1',
        active: true,
        createdBy: 'usr_ciso',
        createdAt: now,
        expiresAt: new Date(Date.now() + 180 * 86400000).toISOString(),
      },
      {
        id: 'ptok_seed_regulator',
        token: 'dcpt_eu_regulator_all_2026',
        label: 'EU NIS2 / EED National Competent Authority Portal',
        audience: 'EU_REGULATOR',
        facilityId: null,
        active: true,
        createdBy: 'usr_ciso',
        createdAt: now,
        expiresAt: new Date(Date.now() + 180 * 86400000).toISOString(),
      },
    ],
    webhooks: [],
    webhookDeliveries: [],
    vault: { activeKekId: null, keks: {}, records: [] },
    auditLog: [],
  };

  ensureSigningKeys(state);

  const fraEedId = buildValidEedFacilityId('DE', 2026, '004812');
  const dubEedId = buildValidEedFacilityId('IE', 2025, '001290');

  const fac1 = {
    id: 'fac_fra_ai1',
    name: 'Frankfurt AI-1 Hyperscale Liquid-Cooled Campus',
    operatorName: 'EuroCore AI Infrastructure GmbH',
    countryCode: 'DE',
    city: 'Frankfurt am Main',
    campusZone: 'EU_CENTRAL_FRA1',
    eedFacilityId: fraEedId,
    peeringDbId: 'PDB-FAC-18422',
    tier: 'TIER-IV',
    en50600Class: 'CLASS-4',
    installedItPowerKw: 48000,
    maxRackDensityKw: 120,
    commissioningYear: 2026,
    staffCount: 310,
    annualTurnoverEurCents: '62000000000', // €620M
    contractedMrrEurCents: '840000000', // €8.4M/mo
    isCloudOrIxSystemic: true,
    coolingArchitecture: 'DIRECT_TO_CHIP_LIQUID_CDU_HYBRID',
    internalManagementCidr: '10.240.16.0/20', // Redacted in zero-leakage portal!
    status: 'CERTIFIED',
    createdAt: now,
  };

  const fac2 = {
    id: 'fac_dub_edge3',
    name: 'Dublin Edge-3 Enterprise Colocation Facility',
    operatorName: 'EuroCore AI Infrastructure Ireland Ltd',
    countryCode: 'IE',
    city: 'Dublin',
    campusZone: 'EU_WEST_DUB3',
    eedFacilityId: dubEedId,
    peeringDbId: 'PDB-FAC-29104',
    tier: 'TIER-III',
    en50600Class: 'CLASS-3',
    installedItPowerKw: 12000,
    maxRackDensityKw: 45,
    commissioningYear: 2024,
    staffCount: 85,
    annualTurnoverEurCents: '14500000000', // €145M
    contractedMrrEurCents: '210000000', // €2.1M/mo
    isCloudOrIxSystemic: false,
    coolingArchitecture: 'CHILLED_WATER_CRAH_REAR_DOOR',
    internalManagementCidr: '10.241.32.0/20',
    status: 'ACTIVE',
    createdAt: now,
  };

  state.facilities.push(fac1, fac2);
  state.controls.push(...createDefaultControls(fac1.id), ...createDefaultControls(fac2.id));

  const sub1 = {
    id: 'sub_fra_cdu01',
    facilityId: fac1.id,
    controllerId: 'HALL-01-ROW-A-CDU-001',
    name: 'Hall 01 Liquid-Cooling Primary CDU Cluster (1.5 MW)',
    subsystemType: 'LIQUID_COOLING_CDU',
    vendor: 'Vertiv CoolChip',
    protocol: 'BACNET_SC_TLS13',
    bacnetDeviceInstance: 104201,
    iec62443Zone: 'ZONE_1_OT_COOLING',
    internalIp: '10.240.18.11', // Redacted in portal
    routableFromCorpIt: false,
    routableFromTenantNetwork: false,
    iec62443DmzProxyEnforced: true,
    remoteIpActuationEnabled: false,
    physicalKeySwitchAirGap: true,
    hardwareThermalWatchdog: true,
    vendorCellularModemActive: false,
    vendorRemoteAccessEnabled: true,
    dualControlJitEnforced: true,
    tenantVrfIsolated: true,
    sharedIpmiBmcBackbone: false,
    defaultCredentialsPresent: false,
    unpatchedKevAgeDays: 0,
    compensatingVirtualPatchOrAirGap: true,
    createdAt: now,
  };
  sub1.lastEvaluation = evaluateOtSubsystemGate(sub1, fac1);

  const sub2 = {
    id: 'sub_fra_epo01',
    facilityId: fac1.id,
    controllerId: 'SUB-01-EPO-001',
    name: 'Substation 01 Hardwired EPO & Generator ATS Safety Interlock',
    subsystemType: 'EPO_SAFETY_INTERLOCK',
    vendor: 'Schneider EcoStruxure Safety',
    protocol: 'HARDWIRED_DRY_CONTACT',
    bacnetDeviceInstance: 100001,
    iec62443Zone: 'ZONE_0_SAFETY_AIRGAP',
    internalIp: 'AIRGAPPED_NONE',
    routableFromCorpIt: false,
    routableFromTenantNetwork: false,
    iec62443DmzProxyEnforced: true,
    remoteIpActuationEnabled: false,
    physicalKeySwitchAirGap: true,
    hardwareThermalWatchdog: true,
    vendorCellularModemActive: false,
    vendorRemoteAccessEnabled: false,
    dualControlJitEnforced: true,
    tenantVrfIsolated: true,
    sharedIpmiBmcBackbone: false,
    defaultCredentialsPresent: false,
    unpatchedKevAgeDays: 0,
    compensatingVirtualPatchOrAirGap: true,
    createdAt: now,
  };
  sub2.lastEvaluation = evaluateOtSubsystemGate(sub2, fac1);

  const sub3 = {
    id: 'sub_dub_ups01',
    facilityId: fac2.id,
    controllerId: 'UPS-A-001',
    name: 'Dublin Feed-A Modular Rotary UPS Controller',
    subsystemType: 'UPS_STS_PDU',
    vendor: 'Eaton PowerXpert',
    protocol: 'MODBUS_TLS_802',
    bacnetDeviceInstance: 204100,
    iec62443Zone: 'ZONE_1_OT_POWER',
    internalIp: '10.241.34.10',
    routableFromCorpIt: false,
    routableFromTenantNetwork: false,
    iec62443DmzProxyEnforced: true,
    remoteIpActuationEnabled: false,
    physicalKeySwitchAirGap: true,
    hardwareThermalWatchdog: true,
    vendorCellularModemActive: false,
    vendorRemoteAccessEnabled: false,
    dualControlJitEnforced: true,
    tenantVrfIsolated: true,
    sharedIpmiBmcBackbone: false,
    defaultCredentialsPresent: false,
    unpatchedKevAgeDays: 0,
    compensatingVirtualPatchOrAirGap: true,
    createdAt: now,
  };
  sub3.lastEvaluation = evaluateOtSubsystemGate(sub3, fac2);

  state.subsystems.push(sub1, sub2, sub3);

  const eed1Input = {
    id: 'eed_fra_2026',
    facilityId: fac1.id,
    reportingPeriod: '2026-ANNUAL',
    installedItPowerKw: 48000,
    totalFacilityEnergyKwh: 394200000,
    itEquipmentEnergyKwh: 334067797, // PUE = 1.180 (<= 1.200 DE EnEfG 2026!)
    waterConsumptionLiters: 83516949, // WUE = 0.250 L/kWh
    renewableEnergyKwh: 374490000, // REF = 95.00%
    reusedWasteHeatKwh: 51246000, // ERF = 13.00% (>= 10% DE EnEfG 2026!)
    createdAt: now,
  };
  const eed1 = { ...eed1Input, metrics: computeEedSustainabilityMetrics(eed1Input, fac1) };

  const eed2Input = {
    id: 'eed_dub_2026',
    facilityId: fac2.id,
    reportingPeriod: '2026-ANNUAL',
    installedItPowerKw: 12000,
    totalFacilityEnergyKwh: 106872000,
    itEquipmentEnergyKwh: 84151181, // PUE = 1.270 (<= 1.350 IE)
    waterConsumptionLiters: 42075590, // WUE = 0.500 L/kWh
    renewableEnergyKwh: 96184800, // REF = 90.00%
    reusedWasteHeatKwh: 8549760, // ERF = 8.00%
    createdAt: now,
  };
  const eed2 = { ...eed2Input, metrics: computeEedSustainabilityMetrics(eed2Input, fac2) };
  state.eedReports.push(eed1, eed2);

  const fw1 = {
    id: 'fw_fra_cdu_421',
    facilityId: fac1.id,
    subsystemId: sub1.id,
    controllerModel: 'Vertiv CoolChip CDU-1500',
    firmwareVersion: '4.2.1-lts-sec',
    signatureAlg: 'ED25519',
    sha256Digest: 'a'.repeat(64),
    sbomAttested: true,
    sbomFormat: 'CYCLONEDX',
    labThermalSoakPassed: true,
    targetPowerFeed: 'FEED_A',
    nPlusOneRedundancyVerified: true,
    canaryBlastRadiusPercent: 5,
    ambientTempC: 24,
    coolingHeadroomPercent: 32,
    status: 'APPROVED',
    createdAt: now,
  };
  fw1.lastEvaluation = evaluateFirmwareChangeGate(fw1, fac1, state);
  state.firmwareReleases.push(fw1);

  state.vendors.push({
    id: 'vnd_vertiv_jit1',
    facilityId: fac1.id,
    vendorName: 'Vertiv Thermal Field Engineering GmbH',
    scope: 'CDU-001 Manifold Pressure Sensor Calibration',
    cellularModemDisabledVerified: true,
    dualControlApprover: 'usr_mep',
    jitSessionActive: false,
    jitExpiresAt: new Date(Date.now() + 4 * 3600 * 1000).toISOString(),
    status: 'VERIFIED',
    createdAt: now,
  });

  state.audits.push({
    id: 'aud_fra_2026_q4',
    facilityId: fac1.id,
    standard: 'EN 50600 + IEC 62443-3-3 + EU NIS2 + EU EED 2024/1364',
    auditorName: 'Dr. Tobias Brandt (TUV EN 50600 Lead)',
    status: 'CERTIFIED',
    scoreAtApproval: 100,
    createdAt: now,
    approvedAt: now,
  });

  storeVaultDocument(
    state,
    {
      facilityId: fac1.id,
      campusZone: fac1.campusZone,
      artifactType: 'EN50600_EPO_AIRGAP_SCHEMATIC',
      title: 'FRA-AI-1 Hardwired EPO & Generator ATS Physical Air-Gap Commissioning Pack',
      content: JSON.stringify({
        facilityId: fac1.id,
        eedFacilityId: fac1.eedFacilityId,
        verifiedBy: 'usr_mep',
        physicalKeySwitchSerial: 'KWS-FRA1-88412',
        zeroIpRouteVerified: true,
      }),
      retentionMonths: 120,
      legalHold: false,
    },
    state.users[1]
  );

  issueTypedCertificate(state, 'DCSC1', {
    facilityId: fac1.id,
    facilityName: fac1.name,
    eedFacilityId: fac1.eedFacilityId,
    peeringDbId: fac1.peeringDbId,
    tier: fac1.tier,
    en50600Class: fac1.en50600Class,
    nis2EntityType: 'ESSENTIAL_ENTITY',
  });

  issueTypedCertificate(state, 'DCEE1', {
    facilityId: fac1.id,
    eedFacilityId: fac1.eedFacilityId,
    reportingPeriod: eed1.reportingPeriod,
    pueFormatted: eed1.metrics.pueFormatted,
    wueLitersPerKwhFormatted: eed1.metrics.wueLitersPerKwhFormatted,
    refPercentFormatted: eed1.metrics.refPercentFormatted,
    erfPercentFormatted: eed1.metrics.erfPercentFormatted,
    eedStatus: eed1.metrics.eedStatus,
  });

  appendAuditEvent(state, 'SYSTEM_INITIALIZED', state.users[0], {
    product: 'DCSecForge',
    version: '1.0.0',
    facilitiesSeeded: 2,
    controlsSeeded: state.controls.length,
  });

  return state;
}

module.exports = { createInitialState };
