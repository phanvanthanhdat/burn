'use strict';

const crypto = require('node:crypto');
const {
  hashSecretScrypt,
  ensureSigningKeys,
  appendAuditEvent,
} = require('./security');
const {
  computeEntsoeEicCheckChar,
  deriveSfdiFromLfdi,
  classifySolarRegulatoryScope,
  evaluateInverterOtGate,
} = require('./solarsec-engine');
const { createDefaultControls, issueTypedCertificate } = require('./compliance-engine');
const { storeVaultDocument } = require('./vault-engine');

function buildValidEic(base15) {
  const ch = computeEntsoeEicCheckChar(base15);
  if (!ch) throw new Error(`Base ${base15} yields invalid '-' EIC check character`);
  return `${base15}${ch}`;
}

function createSeedState() {
  const adminKey = process.env.SOLARSEC_ADMIN_KEY || 'ssf_admin_local_dev_key';
  const portalSecret = process.env.SOLARSEC_PORTAL_SECRET || 'ssf_portal_hmac_dev_secret_change_me';

  const state = {
    version: '1.0.0',
    portalSecret,
    governance: {
      emergencyGridFreeze: false,
      freezeReason: null,
      freezeUpdatedBy: null,
      freezeUpdatedAt: null,
    },
    apiUsers: [
      {
        id: 'usr_admin',
        name: 'Avery Vance (Platform Admin)',
        email: 'admin@solarsecforge.local',
        role: 'ADMIN',
        apiKey: adminKey,
        esigPinHash: hashSecretScrypt('246810'),
        active: true,
      },
      {
        id: 'usr_ciso',
        name: 'Elena Rostova (Grid OT CISO)',
        email: 'ciso@solarsecforge.local',
        role: 'GRID_OT_CISO',
        apiKey: 'ssf_ciso_dev_key',
        esigPinHash: hashSecretScrypt('112233'),
        active: true,
      },
      {
        id: 'usr_director',
        name: 'Marcus Chen (Plant Ops Director)',
        email: 'director@solarsecforge.local',
        role: 'PLANT_OPERATIONS_DIRECTOR',
        apiKey: 'ssf_director_dev_key',
        esigPinHash: hashSecretScrypt('445566'),
        active: true,
      },
      {
        id: 'usr_engineer',
        name: 'Priya Nair (Inverter SCADA Engineer)',
        email: 'engineer@solarsecforge.local',
        role: 'INVERTER_SCADA_ENGINEER',
        apiKey: 'ssf_engineer_dev_key',
        esigPinHash: hashSecretScrypt('778899'),
        active: true,
      },
      {
        id: 'usr_noc',
        name: 'Tomasz Novak (NOC Dispatch Operator)',
        email: 'noc@solarsecforge.local',
        role: 'NOC_DISPATCH_OPERATOR',
        apiKey: 'ssf_noc_dev_key',
        esigPinHash: hashSecretScrypt('135790'),
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Claire Moreau (Utility/TSO Auditor)',
        email: 'auditor@solarsecforge.local',
        role: 'UTILITY_AUDITOR_READONLY',
        apiKey: 'ssf_auditor_dev_key',
        esigPinHash: hashSecretScrypt('990011'),
        active: true,
      },
    ],
    signingKeys: [],
    vaultKeys: [],
    plants: [],
    controls: [],
    inverters: [],
    pkiEndpoints: [],
    firmwarePackages: [],
    incidents: [],
    vendors: [],
    waivers: [],
    vaultDocuments: [],
    certificates: [],
    portalTokens: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);

  // Seed Plant 1: Mojave Mesa 250 MW Utility-Scale Solar PV (US NERC Category 2 IBR + BES)
  const plant1 = {
    id: 'plt_mojave_mesa',
    name: 'Mojave Mesa Utility Solar PV Park',
    operator: 'Helios Grid Infrastructure LLC',
    jurisdiction: 'US_NERC_CA_RULE21',
    architectureType: 'UTILITY_CENTRAL_INVERTER_PV',
    isDerAggregator: false,
    ieee2030_5Enabled: true,
    eiaPlantCode: 'EIA-64821',
    nercNcrId: 'NCR-11842',
    entsoeEicCode: null,
    acCapacityMw: 250,
    dcCapacityMw: 325,
    aggregateVppMw: 250,
    interconnectionKv: 230,
    balancingAuthority: 'CAISO',
    createdAt: new Date().toISOString(),
  };
  plant1.scope = classifySolarRegulatoryScope(plant1);

  // Seed Plant 2: Iberia SunGrid 140 MW Distributed VPP/DER Fleet (EU NCCS / NIS2 High-Impact)
  const iberiaEic = buildValidEic('18WSUNGRID140PV');
  const plant2 = {
    id: 'plt_iberia_vpp',
    name: 'Iberia SunGrid 140 MW VPP DER Aggregator',
    operator: 'Solaria Europa Flex Energy S.L.',
    jurisdiction: 'EU_ENTSOE_NCCS',
    architectureType: 'VPP_DER_AGGREGATOR',
    isDerAggregator: true,
    ieee2030_5Enabled: true,
    eiaPlantCode: 'EIA-90412',
    nercNcrId: null,
    entsoeEicCode: iberiaEic,
    acCapacityMw: 140,
    dcCapacityMw: 175,
    aggregateVppMw: 140,
    interconnectionKv: 132,
    balancingAuthority: 'REE (Red Eléctrica)',
    createdAt: new Date().toISOString(),
  };
  plant2.scope = classifySolarRegulatoryScope(plant2);

  state.plants.push(plant1, plant2);
  state.controls.push(...createDefaultControls(plant1.id), ...createDefaultControls(plant2.id));

  // Valid IEEE 2030.5 LFDIs & derived SFDIs
  const lfdi1 = '3E4F45AB31EDFE5B67E343E5E4562E31984E23E5';
  const sfdi1 = deriveSfdiFromLfdi(lfdi1);
  const lfdi2 = '9A7C220F1B84E3C9014D7F22A88C1104E6B93D21';
  const sfdi2 = deriveSfdiFromLfdi(lfdi2);
  const lfdi3 = '5B1288E40C39AF7102BC9844D10E772A33F51C09';
  const sfdi3 = deriveSfdiFromLfdi(lfdi3);

  const in180Days = new Date(Date.now() + 180 * 86400 * 1000).toISOString();
  const in22Days = new Date(Date.now() + 22 * 86400 * 1000).toISOString();

  state.pkiEndpoints.push(
    {
      id: 'pki_mojave_ppc_01',
      plantId: plant1.id,
      deviceName: 'Mojave PPC-01 CSIP Gateway',
      lfdi: lfdi1,
      sfdi: sfdi1.formatted,
      tlsCipherSuite: 'TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8',
      certIssuer: 'SunSpec Alliance Root CA v2',
      certExpiresAt: in180Days,
      controlledCapacityMw: 42,
      revoked: false,
      createdAt: new Date().toISOString(),
    },
    {
      id: 'pki_iberia_agg_01',
      plantId: plant2.id,
      deviceName: 'Iberia VPP Head-End Aggregator 01',
      lfdi: lfdi2,
      sfdi: sfdi2.formatted,
      tlsCipherSuite: 'TLS_AES_256_GCM_SHA384',
      certIssuer: 'EU-DER Qualified Trust Anchor',
      certExpiresAt: in22Days,
      controlledCapacityMw: 38,
      revoked: false,
      createdAt: new Date().toISOString(),
    }
  );

  const inv1 = {
    id: 'inv_mojave_blk_a',
    plantId: plant1.id,
    name: 'Mojave Block-A Central Inverter Skid (42 MW)',
    assetType: 'CENTRAL_INVERTER_SKID',
    oemVendor: 'SunCore Power Systems',
    firmwareVersion: 'v4.12.2-signed',
    sunspecModels: [1, 103, 123, 701, 704, 707, 708],
    hasUndocumentedCellularModem: false,
    directVendorCloudCellularEnabled: false,
    publicInternetExposed: false,
    dnp3OrIec104TripEnabled: true,
    dnp3SaV5OrIec62351Enabled: true,
    tls13MtlsEnforced: true,
    ieee2030_5Enabled: true,
    lfdi: lfdi1,
    sfdi: sfdi1.formatted,
    tlsCipherSuite: 'TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8',
    certExpiresAt: in180Days,
    certRevoked: false,
    singleCredentialBlastRadiusMw: 42,
    dualControlRampRateInterlock: true,
    corporateVlanWritable: false,
    rideThroughSettingsRemoteWritable: false,
    physicalLocalLockoutSwitch: true,
    ul2941Certified: true,
    unidirectionalTelemetryDiode: true,
    createdAt: new Date().toISOString(),
  };
  inv1.lastGateResult = evaluateInverterOtGate(inv1);

  const inv2 = {
    id: 'inv_iberia_cluster_b',
    plantId: plant2.id,
    name: 'Iberia Cluster-B String Inverter Gateway (38 MW)',
    assetType: 'DER_FLEET_GATEWAY',
    oemVendor: 'EuroVolt Solar GmbH',
    firmwareVersion: 'v3.8.1-eu-nccs',
    sunspecModels: [1, 103, 701, 704, 705, 706],
    hasUndocumentedCellularModem: false,
    directVendorCloudCellularEnabled: false,
    publicInternetExposed: false,
    dnp3OrIec104TripEnabled: true,
    dnp3SaV5OrIec62351Enabled: true,
    tls13MtlsEnforced: true,
    ieee2030_5Enabled: true,
    lfdi: lfdi3,
    sfdi: sfdi3.formatted,
    tlsCipherSuite: 'TLS_AES_128_GCM_SHA256',
    certExpiresAt: in180Days,
    certRevoked: false,
    singleCredentialBlastRadiusMw: 38,
    dualControlRampRateInterlock: true,
    corporateVlanWritable: false,
    rideThroughSettingsRemoteWritable: false,
    physicalLocalLockoutSwitch: true,
    ul2941Certified: true,
    unidirectionalTelemetryDiode: true,
    createdAt: new Date().toISOString(),
  };
  inv2.lastGateResult = evaluateInverterOtGate(inv2);

  state.inverters.push(inv1, inv2);

  state.vendors.push({
    id: 'vnd_suncore',
    plantId: plant1.id,
    name: 'SunCore Power Systems Inc.',
    country: 'US',
    hardwareCategory: 'CENTRAL_INVERTER_AND_PPC',
    ul2941Listed: true,
    sbomSupplied: true,
    cellularModemAttestationSigned: true,
    riskTier: 'LOW',
    status: 'APPROVED',
    createdAt: new Date().toISOString(),
  });

  state.firmwarePackages.push({
    id: 'ota_mojave_413',
    plantId: plant1.id,
    inverterModel: 'SunCore SG-4200MV',
    version: 'v4.13.0-gridcode',
    signatureAlgorithm: 'Ed25519',
    sha256Digest: crypto.createHash('sha256').update('suncore-v4.13.0-gridcode').digest('hex'),
    sbomFormat: 'CycloneDX',
    sbomSha256: crypto.createHash('sha256').update('suncore-v4.13.0-sbom-cdx').digest('hex'),
    unmitigatedCisaKevCount: 0,
    unmitigatedCriticalCveCount: 0,
    hilRideThroughPassed: true,
    canaryInverterPct: 8,
    currentPlantOutputPct: 12,
    isoGridAlertLevel: 'NORMAL',
    rollbackImageVerified: true,
    submittedBy: 'usr_engineer',
    status: 'PENDING_APPROVAL',
    gateResult: { decision: 'ALLOW', blockerCount: 0, blockers: [], warnings: [] },
    createdAt: new Date().toISOString(),
  });

  // Seed initial vault evidence document (10-year retention)
  storeVaultDocument(
    state,
    {
      plantId: plant1.id,
      category: 'IEEE_1547_HIL_TEST_REPORT',
      title: 'Mojave Mesa IEEE 1547-2018 Cat III Ride-Through & UL 2941 Baseline Report',
      content: JSON.stringify({
        plant: plant1.name,
        eiaPlantCode: plant1.eiaPlantCode,
        hilLab: 'NREL-Accredited Grid Integration Lab',
        rideThroughVerdict: 'PASS',
        rogueModemRfSweep: 'ZERO_UNDOCUMENTED_RADIOS_DETECTED',
      }),
      retentionDays: 3652,
      legalHold: false,
    },
    { id: 'usr_ciso', role: 'GRID_OT_CISO' }
  );

  // Issue initial PVSC1 plant compliance certificate
  issueTypedCertificate(state, 'PVSC1', {
    plantId: plant1.id,
    subjectId: plant1.id,
    eiaPlantCode: plant1.eiaPlantCode,
    nercNcrId: plant1.nercNcrId,
    criticalityTier: plant1.scope.criticalityTier,
    summary: 'Mojave Mesa 250 MW Solar PV Baseline OT Compliance Attestation',
  });

  appendAuditEvent(state, {
    actor: 'system',
    role: 'SYSTEM',
    action: 'factory.bootstrap',
    targetId: 'solarsecforge',
    details: { plantsSeeded: 2, controlsSeeded: state.controls.length },
  });

  return state;
}

module.exports = { createSeedState };
