'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { ensureVaultKeys, storeVaultDocument } = require('./vault-engine');
const { createMission } = require('./compliance-engine');

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    schemaVersion: 1,
    createdAt: now,
    governance: {
      globalFreeze: {
        active: false,
        reason: null,
        updatedBy: 'system',
        updatedAt: now,
      },
    },
    apiKeys: [
      {
        id: 'usr_space_director',
        name: 'Cmdr. Elena Vance (Chief Space Cyber Director)',
        role: 'SPACE_CYBER_DIRECTOR',
        jurisdictionScope: 'ALL',
        keyHash: sha256Hex('ssf_director_demo_key_2026'),
        esigPinHash: hashSecretPin('840111'),
        active: true,
      },
      {
        id: 'usr_flight_ops_mgr',
        name: 'Marcus Thorne (Flight Ops Security Manager)',
        role: 'FLIGHT_OPS_SECURITY_MGR',
        jurisdictionScope: 'ALL',
        keyHash: sha256Hex('ssf_ops_mgr_demo_key_2026'),
        esigPinHash: hashSecretPin('355002'),
        active: true,
      },
      {
        id: 'usr_sdls_engineer',
        name: 'Dr. Priya Nair (Principal CCSDS SDLS Flight Engineer)',
        role: 'SDLS_FLIGHT_ENGINEER',
        jurisdictionScope: 'ALL',
        keyHash: sha256Hex('ssf_sdls_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_us_fcc_liaison',
        name: 'David Morales (US FCC / USSPACECOM Liaison)',
        role: 'JURISDICTION_LIAISON',
        jurisdictionScope: 'US_FCC_USSPACECOM',
        keyHash: sha256Hex('ssf_us_liaison_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_space_auditor',
        name: 'Claire Dubois (Independent Orbital Cyber Auditor)',
        role: 'AUDITOR',
        jurisdictionScope: 'ALL',
        keyHash: sha256Hex('ssf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    missions: [],
    controls: [],
    spaceAssets: [],
    audits: [],
    uplinkPackages: [],
    incidents: [],
    vendors: [],
    waivers: [],
    portalInvites: [],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    lastRadar: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultKeys(state);

  const engineer = state.apiKeys[2];
  const director = state.apiKeys[0];

  // Mission 1: Cleared US FCC/USSPACECOM LEO Constellation (PASS)
  const m1 = createMission(
    state,
    {
      id: 'msn_us_aether_leo_01',
      name: 'Aether-LEO Earth Observation & Broadband Constellation',
      operatorName: 'Aether Orbital Systems Corp.',
      noradCatId: '58412',
      cosparId: '2025-042A',
      spaceFilingId: 'S3120',
      jurisdiction: 'US_FCC_USSPACECOM',
      orbitalRegime: 'LEO_CONSTELLATION',
      spacecraftCount: 64,
      govDualUse: true,
      deorbit5YearCompliant: true,
      transponderHourlyRevenueUsd: 24000,
      mocLocation: 'Colorado Springs Air-Gapped Primary MOC',
      initialControlStatus: 'PASS',
    },
    engineer
  ).mission;

  const goldenFsw1 = sha256Hex('aether-leo-fsw-v4.2-sdls-golden');
  const asset1 = {
    id: 'spa_aether_ttc_01',
    missionId: m1.id,
    name: 'Aether Bus TT&C S/X-Band SDLS Transponder',
    segmentType: 'SPACECRAFT_TT_C',
    rfBand: 'S-BAND TC / X-BAND TM',
    cryptoSuite: 'AES-256-GCM',
    sdlsAuthenticatedTc: true,
    antiReplayCounterEnabled: true,
    mocAirGapEnforced: true,
    rfUplinkDualControl: true,
    keyRotationDays: 30,
    goldenFswSha256: goldenFsw1,
    complianceFindings: [],
    status: 'APPROVED',
    createdBy: engineer.id,
    createdAt: now,
    approvedBy: director.id,
    approvedAt: now,
  };
  asset1.certificateToken = signCertificate(state, 'SPSD1', {
    assetId: asset1.id,
    missionId: m1.id,
    segmentType: asset1.segmentType,
    cryptoSuite: asset1.cryptoSuite,
    goldenFswSha256: asset1.goldenFswSha256,
    issuedAt: now,
  }).token;
  state.spaceAssets.push(asset1);

  const audit1 = {
    id: 'aud_aether_2026_q1',
    missionId: m1.id,
    title: 'Q1 2026 NIST IR 8401 & CCSDS 355.0-B-2 SDLS Flight Readiness Audit',
    auditFramework: 'NIST_IR_8401_CCSDS_SDLS',
    unauthenticatedTcPaths: 0,
    mocDirectInternetPaths: 0,
    sdlsKeyCoveragePct: 100,
    rfAnomalyDetectionEnabled: true,
    safeModeAutonomousFallbackTested: true,
    telemetryLogRetentionMonths: 60,
    goldenGroundConfigSha256: sha256Hex('aether-moc-baseline-2026'),
    complianceFindings: [],
    status: 'APPROVED',
    createdBy: engineer.id,
    createdAt: now,
    approvedBy: director.id,
    approvedAt: now,
  };
  audit1.certificateToken = signCertificate(state, 'SPAU1', {
    auditId: audit1.id,
    missionId: m1.id,
    auditFramework: audit1.auditFramework,
    goldenGroundConfigSha256: audit1.goldenGroundConfigSha256,
    issuedAt: now,
  }).token;
  state.audits.push(audit1);

  const uplink1 = {
    id: 'upl_aether_fsw_420',
    missionId: m1.id,
    title: 'Aether-LEO Flight Software v4.2.0 Anti-Jam Telemetry Patch',
    packageType: 'FSW_FIRMWARE_UPLINK',
    patchStatus: 'STANDARD_RELEASE',
    sdlsSignedFrameVerified: true,
    dualPartitionRollbackReady: true,
    hardwareInLoopSimPassed: true,
    cleanBuildKioskEngines: 3,
    goldenPayloadSha256: sha256Hex('aether-fsw-4.2.0-signed-image'),
    compensatingControls: '',
    complianceFindings: [],
    status: 'APPROVED',
    createdBy: engineer.id,
    createdAt: now,
    approvedBy: director.id,
    approvedAt: now,
  };
  uplink1.certificateToken = signCertificate(state, 'SPUP1', {
    uplinkId: uplink1.id,
    missionId: m1.id,
    packageType: uplink1.packageType,
    goldenPayloadSha256: uplink1.goldenPayloadSha256,
    issuedAt: now,
  }).token;
  state.uplinkPackages.push(uplink1);

  const vendor1 = {
    id: 'vnd_orbital_bus_oem_01',
    missionId: m1.id,
    name: 'Apex Space Bus & Rad-Hard Avionics Ltd.',
    vendorType: 'SPACECRAFT_BUS_OEM',
    sbomProvided: true,
    sdlsComplianceAttested: true,
    supplyChainProvenanceVerified: true,
    breachNoticeHours: 12,
    submittedVia: 'INTERNAL',
    complianceFindings: [],
    status: 'APPROVED',
    createdBy: engineer.id,
    createdAt: now,
    approvedBy: director.id,
    approvedAt: now,
  };
  vendor1.certificateToken = signCertificate(state, 'SPVN1', {
    vendorId: vendor1.id,
    missionId: m1.id,
    vendorName: vendor1.name,
    vendorType: vendor1.vendorType,
    issuedAt: now,
  }).token;
  state.vendors.push(vendor1);

  m1.certificateToken = signCertificate(state, 'SPMS1', {
    missionId: m1.id,
    noradCatId: m1.noradCatId,
    cosparId: m1.cosparId,
    spaceFilingId: m1.spaceFilingId,
    jurisdiction: m1.jurisdiction,
    readinessScore: 100,
    issuedAt: now,
  }).token;
  m1.certifiedAt = now;
  m1.certifiedBy = director.id;

  // Mission 2: Blocked EU Space Act / ESA GEO Comms Mission (BLOCKED)
  const m2 = createMission(
    state,
    {
      id: 'msn_eu_helios_geo_02',
      name: 'Helios-GEO Ka-Band European Trunking Satellite',
      operatorName: 'Helios European SatCom S.A.',
      noradCatId: '61209',
      cosparId: '2024-118BC',
      spaceFilingId: 'EUSA-SAT-2025-0142',
      jurisdiction: 'EU_SPACE_ACT_ESA',
      orbitalRegime: 'GEO_FSS_BSS',
      spacecraftCount: 2,
      govDualUse: true,
      deorbit5YearCompliant: true,
      transponderHourlyRevenueUsd: 42000,
      mocLocation: 'Toulouse Backup Ground Segment MOC',
      initialControlStatus: 'IN_PROGRESS',
    },
    engineer
  ).mission;

  state.spaceAssets.push({
    id: 'spa_helios_legacy_tc_02',
    missionId: m2.id,
    name: 'Helios Legacy C-Band Emergency Telecommand Receiver',
    segmentType: 'SPACECRAFT_TT_C',
    rfBand: 'C-BAND TC',
    cryptoSuite: 'CLEARTEXT',
    sdlsAuthenticatedTc: false,
    antiReplayCounterEnabled: false,
    mocAirGapEnforced: false,
    rfUplinkDualControl: false,
    keyRotationDays: 365,
    goldenFswSha256: '',
    complianceFindings: [
      'CCSDS 355.0-B-2 SDLS authenticated Telecommand (TC) is disabled on RF/command path',
      'Unapproved or weak crypto suite "CLEARTEXT"',
    ],
    status: 'PENDING_REVIEW',
    certificateToken: null,
    createdBy: engineer.id,
    createdAt: now,
    approvedBy: null,
    approvedAt: null,
  });

  state.incidents.push({
    id: 'inc_helios_rf_jam_01',
    missionId: m2.id,
    title: 'Co-Channel Ka-Band Uplink Jamming Spike Over Eastern Mediterranean Footprint',
    severity: 'RF_JAMMING_SPOOFING',
    summary: 'Detected +18 dB noise floor elevation on Ka-band TT&C feeder link; Space-ISAC / EU NIS2 notice pending.',
    detectedAt: new Date(Date.now() - 30 * 3600 * 1000).toISOString(),
    regulatorNotifiedAt: null,
    spaceIsacRef: null,
    safeModePreserved: true,
    status: 'OPEN',
    closureNote: null,
    certificateToken: null,
    createdBy: engineer.id,
    createdAt: now,
    closedBy: null,
    closedAt: null,
  });

  // Seed 15-year AES-256-GCM Orbital Evidence Vault document
  storeVaultDocument(
    state,
    {
      missionId: m1.id,
      jurisdiction: m1.jurisdiction,
      artifactType: 'CCSDS_SDLS_KEY_PROVISIONING_PROOF',
      title: 'Aether-LEO CCSDS 355.0-B-2 SDLS Root Key Ceremony & FlatSat Attestation',
      content: JSON.stringify({
        mission: m1.id,
        norad: m1.noradCatId,
        sdlsStandard: 'CCSDS 355.0-B-2',
        hsmCluster: 'FIPS-140-3-LEVEL-3-MOC-01',
        verifiedBy: director.name,
      }),
      legalHold: false,
      retentionMonths: 180,
    },
    director
  );

  // Seed Zero-Leakage Regulator Portal Invite
  state.portalInvites.push({
    id: 'pinv_fcc_inspector_01',
    inviteCode: 'FCC-ORBITAL-2026',
    missionId: m1.id,
    jurisdiction: m1.jurisdiction,
    recipientName: 'FCC Space Bureau / USSPACECOM Inspector',
    recipientRole: 'SPACE_REGULATOR',
    pinHash: hashSecretPin('840129'),
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
    createdBy: director.id,
    createdAt: now,
  });

  appendAudit(state, {
    action: 'WORKSPACE_SEEDED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    jurisdictionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'spacesecforge',
    summary: 'Initialized SpaceSecForge SPD-5 / CCSDS 355.0-B-2 / EU Space Act commercial workspace',
  });

  return state;
}

module.exports = { createInitialState };
