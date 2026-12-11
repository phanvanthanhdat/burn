'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  appendAudit,
} = require('./security');
const { computeEicCheckChar } = require('./windsec-engine');
const {
  registerWindFarm,
  updateControl,
  registerTurbineNode,
  approveTurbineNode,
  recordHvdcAudit,
  approveHvdcAudit,
  createFirmwareOta,
  approveFirmwareOta,
  deployFirmwareOta,
  openWindIncident,
  registerWindVendor,
  approveWindVendor,
  certifyWindFarm,
  createPortalInvite,
} = require('./compliance-engine');
const { ensureVaultKeys, storeVaultDocument } = require('./vault-engine');

function buildValidEic(prefix15) {
  const check = computeEicCheckChar(prefix15);
  if (!check) {
    throw new Error(`Prefix "${prefix15}" generated forbidden hyphen check char`);
  }
  return `${prefix15}${check}`;
}

const DEMO_API_KEYS = {
  ADMIN: 'wsf_admin_demo_key_2026',
  WIND_OT_CISO: 'wsf_ciso_demo_key_2026',
  TSO_GRID_LIAISON: 'wsf_tso_demo_key_2026',
  SCADA_FIELD_ENGINEER: 'wsf_scada_demo_key_2026',
  GRID_ZONE_OPERATOR: 'wsf_ercot_zone_key_2026',
  AUDITOR: 'wsf_auditor_demo_key_2026',
};

const DEMO_ESIG_PINS = {
  ADMIN: '904218',
  WIND_OT_CISO: '774129',
  TSO_GRID_LIAISON: '618305',
};

function createInitialState() {
  const state = {
    meta: {
      product: 'WindSecForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
    },
    governance: {
      otaFreezeActive: false,
      freezeReason: null,
      updatedBy: 'system',
      updatedAt: new Date().toISOString(),
    },
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Freja Lindqvist (WindSec Platform Admin)',
        role: 'ADMIN',
        gridZone: 'ALL',
        keyHash: sha256Hex(DEMO_API_KEYS.ADMIN),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.ADMIN),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'usr_ciso',
        name: 'Henrik Sorensen (Offshore Wind OT CISO)',
        role: 'WIND_OT_CISO',
        gridZone: 'ALL',
        keyHash: sha256Hex(DEMO_API_KEYS.WIND_OT_CISO),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.WIND_OT_CISO),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'usr_tso',
        name: 'Klara Weber (ENTSO-E / TenneT TSO Liaison)',
        role: 'TSO_GRID_LIAISON',
        gridZone: 'ALL',
        keyHash: sha256Hex(DEMO_API_KEYS.TSO_GRID_LIAISON),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.TSO_GRID_LIAISON),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'usr_scada',
        name: 'Mikkel Madsen (SCADA & Nacelle PLC Engineer)',
        role: 'SCADA_FIELD_ENGINEER',
        gridZone: 'ALL',
        keyHash: sha256Hex(DEMO_API_KEYS.SCADA_FIELD_ENGINEER),
        esigPinHash: null,
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'usr_ercot_op',
        name: 'Devon Alvarez (US ERCOT Onshore Zone Operator)',
        role: 'GRID_ZONE_OPERATOR',
        gridZone: 'US_ERCOT_ONSHORE',
        keyHash: sha256Hex(DEMO_API_KEYS.GRID_ZONE_OPERATOR),
        esigPinHash: null,
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'usr_auditor',
        name: 'Dr. Astrid Nyman (DNV / TUV External OT Auditor)',
        role: 'AUDITOR',
        gridZone: 'ALL',
        keyHash: sha256Hex(DEMO_API_KEYS.AUDITOR),
        esigPinHash: null,
        active: true,
        createdAt: new Date().toISOString(),
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    farms: [],
    controls: [],
    nodes: [],
    audits: [],
    otaReleases: [],
    incidents: [],
    vendors: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
    lastRadarRun: null,
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultKeys(state);

  const cisoActor = state.apiKeys[1];
  const scadaActor = state.apiKeys[3];

  // Farm 1: North Sea Offshore 1,200 MW HVDC Flagship (Fully Certified)
  const farm1 = registerWindFarm(
    state,
    {
      name: 'North Sea Dogger HVDC Array Alpha',
      gridZone: 'NORTH_SEA_OFFSHORE',
      farmType: 'HYBRID_WIND_HVDC_HUB',
      iec61400WppId: 'WPP-DK-NSDGR01',
      entsoEicCode: buildValidEic('10W1001A1001N01'),
      eiaPlantCode: null,
      tsoOperator: 'Energinet / TenneT North Sea HVDC',
      turbineOem: 'Vestas V236-15.0 MW Offshore',
      installedMw: 1200,
      turbineCount: 80,
      hasHvdcInterconnect: true,
      blackStartCapable: true,
      capacityFactorBps: 5200,
      wholesalePriceCentsPerMwh: 9200,
      annualTurnoverCents: '85000000000',
    },
    cisoActor
  );

  // Mark all 18 controls PASS on Farm 1
  for (const c of state.controls.filter((x) => x.farmId === farm1.id)) {
    updateControl(
      state,
      c.id,
      {
        status: 'PASS',
        evidenceRef: `DNV-IEC61400-25-${c.code}`,
        notes: 'Verified via hardware data-diode test & IEC 62443-3-3 SL-3 audit',
      },
      scadaActor
    );
  }

  // Register & approve Pitch Safety-PLC + HVDC Converter PLC on Farm 1
  const node1 = registerTurbineNode(
    state,
    {
      farmId: farm1.id,
      name: 'WTG-001 Pitch & Overspeed Safety PLC',
      iec61400NodeId: 'WPP-DK-NSDGR01-WTG-001',
      nodeRole: 'PITCH_SAFETY_PLC',
      logicalNode: 'WROT',
      protocol: 'HARDWIRED_SIL2_LOOP',
      firmwareVersion: 'v6.4.1-signed-ed25519',
      safetyPlcAirGapped: true,
      directInternetOrCellular: false,
      hardwareOverspeedInterlockIsolated: true,
      iec62351TlsOrHmacEnabled: true,
      sharedOemCredentialsDisabled: true,
      oemRemoteVpnJitOnly: true,
      mfaEnforced: true,
      iec62443SlAchieved: 4,
      openCisaKevCount: 0,
      maxKevAgeDays: 0,
    },
    scadaActor
  );
  approveTurbineNode(
    state,
    node1.id,
    { esigPin: DEMO_ESIG_PINS.WIND_OT_CISO, signatureMeaning: 'TURBINE_SAFETY_PLC_NODE_APPROVED' },
    cisoActor
  );

  const node2 = registerTurbineNode(
    state,
    {
      farmId: farm1.id,
      name: 'OSS-001 525kV HVDC Converter Station PLC',
      iec61400NodeId: 'WPP-DK-NSDGR01-OSS-001',
      nodeRole: 'HVDC_CONVERTER_PLC',
      logicalNode: 'WCNV',
      protocol: 'IEC_61850_GOOSE',
      firmwareVersion: 'v9.2.0-hvdc-sec',
      safetyPlcAirGapped: true,
      directInternetOrCellular: false,
      hardwareOverspeedInterlockIsolated: true,
      iec62351TlsOrHmacEnabled: true,
      sharedOemCredentialsDisabled: true,
      oemRemoteVpnJitOnly: true,
      mfaEnforced: true,
      iec62443SlAchieved: 4,
      openCisaKevCount: 0,
      maxKevAgeDays: 0,
    },
    scadaActor
  );
  approveTurbineNode(
    state,
    node2.id,
    { esigPin: DEMO_ESIG_PINS.WIND_OT_CISO, signatureMeaning: 'TURBINE_SAFETY_PLC_NODE_APPROVED' },
    cisoActor
  );

  // Approved HVDC Substation Audit on Farm 1
  const audit1 = recordHvdcAudit(
    state,
    {
      farmId: farm1.id,
      title: 'Annual IEC 62443-3-3 SL-3 & ENTSO-E NCCS Offshore HVDC Audit',
      auditorOrg: 'DNV Cyber Energy Assurance',
      standardScope: 'IEC 61400-25 / IEC 62443-3-3 / ENTSO-E NCCS EU 2024/1366',
      verdict: 'PASS',
      criticalFindings: 0,
      highFindings: 0,
    },
    scadaActor
  );
  approveHvdcAudit(
    state,
    audit1.id,
    { esigPin: DEMO_ESIG_PINS.WIND_OT_CISO, signatureMeaning: 'HVDC_SUBSTATION_AUDIT_APPROVED' },
    cisoActor
  );

  // Approved Turbine OEM Vendor on Farm 1
  const vendor1 = registerWindVendor(
    state,
    {
      farmId: farm1.id,
      name: 'Nordic Wind Turbine OEM Systems A/S',
      vendorType: 'TURBINE_OEM',
      country: 'DK',
      criticalOem: true,
      iso27001OrIec62443Certified: true,
      jitVpnEnforced: true,
      sbomDeliveryContractual: true,
    },
    scadaActor
  );
  approveWindVendor(
    state,
    vendor1.id,
    { esigPin: DEMO_ESIG_PINS.WIND_OT_CISO, signatureMeaning: 'TURBINE_OEM_INTEGRATOR_APPROVED' },
    cisoActor
  );

  // Approved & Deployed Signed Rotor Firmware OTA on Farm 1
  const ota1 = createFirmwareOta(
    state,
    {
      farmId: farm1.id,
      releaseVersion: 'v6.4.2-pitch-ctrl-hardened',
      targetNodeRole: 'ROTOR_CONTROLLER',
      vendorName: 'Nordic Wind Turbine OEM Systems A/S',
      signatureAlg: 'Ed25519',
      signatureVerified: true,
      firmwareSha256: sha256Hex('windsecforge-fw-v6.4.2-binary'),
      sbomSha256: sha256Hex('windsecforge-fw-v6.4.2-cyclonedx-sbom'),
      rollbackSha256: sha256Hex('windsecforge-fw-v6.4.1-known-good'),
      hilBenchPassed: true,
      turbinesFeathered: true,
      canaryTurbinePercent: 4,
      windSpeedMs: 7.5,
    },
    scadaActor
  );
  approveFirmwareOta(
    state,
    ota1.id,
    { esigPin: DEMO_ESIG_PINS.WIND_OT_CISO, signatureMeaning: 'ROTOR_FIRMWARE_OTA_RELEASE_APPROVED' },
    cisoActor
  );
  deployFirmwareOta(state, ota1.id, cisoActor);

  // Certify Farm 1 (issues WSFC1 certificate)
  certifyWindFarm(
    state,
    farm1.id,
    { esigPin: DEMO_ESIG_PINS.WIND_OT_CISO, signatureMeaning: 'WIND_FARM_GRID_CLEARANCE_CERTIFIED' },
    cisoActor
  );

  // Store 10-year AES-256-GCM Vault evidence for Farm 1
  storeVaultDocument(
    state,
    {
      farmId: farm1.id,
      gridZone: farm1.gridZone,
      artifactType: 'IEC61400_DATA_DIODE_ATTESTATION',
      title: 'North Sea Dogger HVDC Optical Data-Diode & Pitch Overspeed Test Report',
      content: JSON.stringify({
        farm: farm1.iec61400WppId,
        eic: farm1.entsoEicCode,
        diodeModel: 'Owl Cyber Defense OPDS-1000D',
        overspeedMechanicalTripRpm: 11.4,
        verifiedBy: 'DNV Cyber Energy Assurance',
      }),
      legalHold: false,
    },
    cisoActor
  );

  // Create Zero-Leakage TSO Portal Invite for Farm 1
  createPortalInvite(
    state,
    {
      farmId: farm1.id,
      recipientName: 'Soren Lind (Energinet TSO Inspector)',
      recipientOrg: 'Energinet Grid Security Authority',
      recipientRole: 'TSO_INSPECTOR',
      pin: '482910',
      ttlHours: 168,
    },
    cisoActor
  );

  // Farm 2: Baltic Sea Offshore 600 MW (Active Remediation — has a BLOCKED Pitch PLC & Open Critical Incident)
  const farm2 = registerWindFarm(
    state,
    {
      name: 'Baltic Offshore Array Kriegers East',
      gridZone: 'BALTIC_OFFSHORE',
      farmType: 'OFFSHORE_FIXED_BOTTOM',
      iec61400WppId: 'WPP-DE-BLTKR02',
      entsoEicCode: buildValidEic('11W0000000BALT2'),
      eiaPlantCode: null,
      tsoOperator: '50Hertz Transmission GmbH',
      turbineOem: 'Siemens Gamesa SG 14-236 DD',
      installedMw: 600,
      turbineCount: 42,
      hasHvdcInterconnect: true,
      blackStartCapable: false,
      capacityFactorBps: 4700,
      wholesalePriceCentsPerMwh: 8800,
      annualTurnoverCents: '42000000000',
    },
    cisoActor
  );

  // Register a BLOCKED Pitch Safety-PLC (cellular modem exposed + shared OEM creds!) to showcase live hard blocks
  registerTurbineNode(
    state,
    {
      farmId: farm2.id,
      name: 'WTG-019 Nacelle Pitch Safety-PLC (Cellular Exposure)',
      iec61400NodeId: 'WPP-DE-BLTKR02-WTG-019',
      nodeRole: 'PITCH_SAFETY_PLC',
      logicalNode: 'WROT',
      protocol: 'IEC_61400_25_MMS',
      firmwareVersion: 'v3.9.0-legacy',
      safetyPlcAirGapped: false,
      directInternetOrCellular: true,
      hardwareOverspeedInterlockIsolated: true,
      iec62351TlsOrHmacEnabled: false,
      sharedOemCredentialsDisabled: false,
      oemRemoteVpnJitOnly: false,
      mfaEnforced: false,
      iec62443SlAchieved: 1,
      openCisaKevCount: 2,
      maxKevAgeDays: 24,
    },
    scadaActor
  );

  // Open active 1h TSO / 24h NIS2 incident on Farm 2
  openWindIncident(
    state,
    {
      farmId: farm2.id,
      title: 'Unauthorized Cellular Modem Session Detected on WTG-019 Nacelle Subnet',
      category: 'PITCH_YAW_SAFETY_TAMPER',
      severity: 'CRITICAL',
      affectedMw: 45,
      description: 'IDS detected unauthenticated TCP/102 traffic attempting to reach WTG-019 pitch PLC via field service LTE router.',
    },
    scadaActor
  );

  // Farm 3: US ERCOT Onshore 480 MW (NERC CIP Medium Impact — for cross-grid-zone isolation testing!)
  const farm3 = registerWindFarm(
    state,
    {
      name: 'West Texas Permian Wind Ranch',
      gridZone: 'US_ERCOT_ONSHORE',
      farmType: 'ONSHORE_UTILITY_SCALE',
      iec61400WppId: 'WPP-US-TXPRM03',
      entsoEicCode: buildValidEic('17W0000000TXPR3'),
      eiaPlantCode: '64289',
      tsoOperator: 'ERCOT ISO',
      turbineOem: 'GE Vernova 6.1-158',
      installedMw: 480,
      turbineCount: 78,
      hasHvdcInterconnect: false,
      blackStartCapable: false,
      capacityFactorBps: 3900,
      wholesalePriceCentsPerMwh: 5400,
      annualTurnoverCents: '29000000000',
    },
    cisoActor
  );

  storeVaultDocument(
    state,
    {
      farmId: farm3.id,
      gridZone: farm3.gridZone,
      artifactType: 'NERC_CIP005_ESP_DIAGRAM',
      title: 'ERCOT West Texas ESP & Interactive Remote Access Jump-Host Topology',
      content: JSON.stringify({
        farm: farm3.iec61400WppId,
        eiaPlantCode: farm3.eiaPlantCode,
        nercImpact: 'MEDIUM',
        espFirewall: 'FortiGate Rugged 70F HA',
      }),
    },
    cisoActor
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    gridZone: 'ALL',
    resourceType: 'system',
    resourceId: 'seed',
    summary: 'Initialized WindSecForge v1.0.0 with 3 multi-zone wind farms (2,280 MW), 18-control IEC 61400-25/NIS2/NERC catalog & Ed25519 PKI',
    details: { farms: 3, totalMw: 2280 },
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  DEMO_ESIG_PINS,
  buildValidEic,
  createInitialState,
};
