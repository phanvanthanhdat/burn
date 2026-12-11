'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { MANDATORY_CONTROLS_CATALOG } = require('./semisec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    schemaVersion: 1,
    product: 'SemiSecForge',
    createdAt: now,
    users: [
      {
        id: 'usr_director_01',
        name: 'Elena Vance (VP Fab Cybersecurity)',
        email: 'director@semisecforge.local',
        role: 'FAB_CYBER_DIRECTOR',
        jurisdictionScope: 'ALL',
        apiKeySha256: sha256Hex('smf_director_demo_key_2026'),
        pinHash: hashSecretPin('187001'),
        active: true,
      },
      {
        id: 'usr_ot_mgr_02',
        name: 'Kenji Sato (Cleanroom OT Manager)',
        email: 'otmgr@semisecforge.local',
        role: 'CLEANROOM_OT_MGR',
        jurisdictionScope: 'ALL',
        apiKeySha256: sha256Hex('smf_ot_mgr_demo_key_2026'),
        pinHash: hashSecretPin('188002'),
        active: true,
      },
      {
        id: 'usr_tool_eng_03',
        name: 'Min-Ji Park (SEMI E187 Tool Security Engineer)',
        email: 'tooleng@semisecforge.local',
        role: 'TOOL_SECURITY_ENGINEER',
        jurisdictionScope: 'ALL',
        apiKeySha256: sha256Hex('smf_tool_eng_demo_key_2026'),
        pinHash: null,
        active: true,
      },
      {
        id: 'usr_us_liaison_04',
        name: 'David Brooks (US CHIPS / NIST Liaison)',
        email: 'usliaison@semisecforge.local',
        role: 'JURISDICTION_LIAISON',
        jurisdictionScope: 'US_CHIPS_NIST',
        apiKeySha256: sha256Hex('smf_us_liaison_demo_key_2026'),
        pinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor_05',
        name: 'Dr. Clara Lindqvist (Independent SEMI Auditor)',
        email: 'auditor@semisecforge.local',
        role: 'AUDITOR',
        jurisdictionScope: 'ALL',
        apiKeySha256: sha256Hex('smf_auditor_demo_key_2026'),
        pinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalHmacSecret: null,
    governance: {
      globalFreeze: false,
      freezeReason: null,
      lastRadarRunAt: null,
      lastRadarCertificate: null,
    },
    fabs: [
      {
        id: 'fab_us_az_300mm_01',
        name: 'Phoenix 300mm 3nm Logic MegaFab (Fab 12)',
        operatorOrg: 'Aether Silicon Foundry Inc.',
        siteRegistrationId: 'CHIPS-US-2026-0118',
        registrationType: 'US_CHIPS_FAB',
        referenceLotId: 'LOT-2026-EUV-0042',
        jurisdiction: 'US_CHIPS_NIST',
        fabType: 'LEADING_EDGE_300MM_LOGIC',
        processNodeNm: 3,
        wspmCapacity: 60000,
        avgWaferValueUsd: 16500,
        estimatedOutageHours: 24,
        chipsActFunded: true,
        status: 'ACTIVE',
        certifiedAt: now,
        latestCertificate: null,
        createdBy: 'usr_tool_eng_03',
        createdAt: now,
      },
      {
        id: 'fab_eu_de_sic_02',
        name: 'Dresden 200mm SiC Power Fab (Fab 04)',
        operatorOrg: 'EuroPower Semi GmbH',
        siteRegistrationId: 'EUCHIPS-DE-2026-0301',
        registrationType: 'EU_CHIPS_FAB',
        referenceLotId: 'FOUP-2026-SIC-0109',
        jurisdiction: 'EU_CHIPS_NIS2',
        fabType: 'POWER_SIC_GAN_200MM',
        processNodeNm: 65,
        wspmCapacity: 28000,
        avgWaferValueUsd: 4200,
        estimatedOutageHours: 48,
        chipsActFunded: false,
        status: 'ACTIVE',
        certifiedAt: null,
        latestCertificate: null,
        createdBy: 'usr_tool_eng_03',
        createdAt: now,
      },
    ],
    controls: [],
    tools: [],
    mfeiAudits: [],
    patches: [],
    incidents: [],
    vendors: [],
    waivers: [],
    certificates: [],
    portalInvites: [],
    revokedPortalJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  // Seed mandatory 12 controls for both fabs
  for (const tmpl of MANDATORY_CONTROLS_CATALOG) {
    state.controls.push({
      id: `ctl_us_${tmpl.code.toLowerCase()}`,
      fabId: 'fab_us_az_300mm_01',
      code: tmpl.code,
      pillar: tmpl.pillar,
      title: tmpl.title,
      reference: tmpl.reference,
      nonWaivable: Boolean(tmpl.nonWaivable),
      status: 'IMPLEMENTED',
      evidenceSummary: 'Verified against SEMI E187/E188 & IEC 62443-3-3 SL-3 cleanroom baseline',
      updatedBy: 'usr_director_01',
      updatedAt: now,
    });
    state.controls.push({
      id: `ctl_eu_${tmpl.code.toLowerCase()}`,
      fabId: 'fab_eu_de_sic_02',
      code: tmpl.code,
      pillar: tmpl.pillar,
      title: tmpl.title,
      reference: tmpl.reference,
      nonWaivable: Boolean(tmpl.nonWaivable),
      status: tmpl.code === 'SEM-OS-1' || tmpl.code === 'SEM-END-1' ? 'IN_PROGRESS' : 'IMPLEMENTED',
      evidenceSummary:
        tmpl.code === 'SEM-OS-1'
          ? 'Legacy metrology controller awaiting micro-segmentation firewall'
          : 'Baseline documented',
      updatedBy: 'usr_tool_eng_03',
      updatedAt: now,
    });
  }

  // Seed compliant EUV Lithography Tool on US Fab 12
  const euvHash = sha256Hex('FAB12-LITH-EUV01-GOLDEN-IMAGE-V4.8.2');
  const usToolCert = signCertificate(state, 'SMTL1', {
    toolId: 'tool_us_euv_01',
    fabId: 'fab_us_az_300mm_01',
    equipmentId: 'FAB12-LITH-EUV01',
    toolType: 'EUV_DUV_LITHOGRAPHY',
    hsmsCryptoSuite: 'TLS1.3-MTLS-AES256-GCM',
    goldenImageSha256: euvHash,
    approvedBy: 'usr_director_01',
    issuedAt: now,
  });
  state.tools.push({
    id: 'tool_us_euv_01',
    fabId: 'fab_us_az_300mm_01',
    equipmentId: 'FAB12-LITH-EUV01',
    toolName: 'Twinscan NXE:3800E EUV Scanner #01',
    toolType: 'EUV_DUV_LITHOGRAPHY',
    oemVendor: 'ASML Lithography Systems',
    cleanroomBay: 'BAY-L01',
    controllerOs: 'RHEL 9.4 Real-Time Hardened',
    eolCompensatingFirewall: false,
    hsmsCryptoSuite: 'TLS1.3-MTLS-AES256-GCM',
    hsmsPortAllowlistEnforced: true,
    fabExternalRoutingBlocked: true,
    usbPhysicalLockEnabled: true,
    appAllowlistingEnabled: true,
    siemSyslogEnabled: true,
    goldenImageSha256: euvHash,
    status: 'APPROVED',
    complianceSnapshot: { compliant: true, isEolOs: false, issues: [] },
    approvedBy: 'usr_director_01',
    approvedAt: now,
    certificate: usToolCert.certificate,
    createdBy: 'usr_tool_eng_03',
    createdAt: now,
  });

  // Seed non-compliant EOL tool on EU SiC Fab 04
  state.tools.push({
    id: 'tool_eu_met_02',
    fabId: 'fab_eu_de_sic_02',
    equipmentId: 'FAB04-METR-019B',
    toolName: 'Legacy Wafer Defect Inspection Tool #19',
    toolType: 'METROLOGY_INSPECTION',
    oemVendor: 'KLA Metrology Europe',
    cleanroomBay: 'BAY-M04',
    controllerOs: 'Windows 7 Embedded SP1',
    eolCompensatingFirewall: false,
    hsmsCryptoSuite: 'CLEARTEXT_HSMS',
    hsmsPortAllowlistEnforced: false,
    fabExternalRoutingBlocked: true,
    usbPhysicalLockEnabled: false,
    appAllowlistingEnabled: false,
    siemSyslogEnabled: false,
    goldenImageSha256: '',
    status: 'PENDING_APPROVAL',
    complianceSnapshot: { compliant: false, isEolOs: true, issues: ['UNAPPROVED_HSMS_CRYPTO_SUITE:CLEARTEXT_HSMS'] },
    certificate: null,
    createdBy: 'usr_tool_eng_03',
    createdAt: now,
  });

  // Seed clean SEMI E188 MFEI audit on US Fab 12
  const usMfeiCert = signCertificate(state, 'SMMF1', {
    auditId: 'mfei_us_01',
    fabId: 'fab_us_az_300mm_01',
    equipmentId: 'FAB12-LITH-EUV01',
    malwareScanEnginesCount: 3,
    signatureAgeHours: 4,
    approvedBy: 'usr_director_01',
    issuedAt: now,
  });
  state.mfeiAudits.push({
    id: 'mfei_us_01',
    fabId: 'fab_us_az_300mm_01',
    equipmentId: 'FAB12-LITH-EUV01',
    auditScope: 'SEMI E188 Cleanroom Entry Dual-Kiosk Malware-Free Verification',
    malwareScanEnginesCount: 3,
    signatureAgeHours: 4,
    malwareFindingsCount: 0,
    usbMediaSanitizedAtKiosk: true,
    unauthenticatedHsmsPaths: 0,
    fabDirectInternetPaths: 0,
    forensicLogRetentionMonths: 48,
    status: 'APPROVED',
    complianceSnapshot: { compliant: true, issues: [] },
    approvedBy: 'usr_director_01',
    approvedAt: now,
    certificate: usMfeiCert.certificate,
    createdBy: 'usr_tool_eng_03',
    createdAt: now,
  });

  // Seed approved Tool OEM on US Fab 12
  const usVendorCert = signCertificate(state, 'SMVN1', {
    vendorId: 'vnd_us_asml_01',
    fabId: 'fab_us_az_300mm_01',
    vendorName: 'ASML Lithography Systems',
    vendorRole: 'LITHOGRAPHY_OEM',
    approvedBy: 'usr_director_01',
    issuedAt: now,
  });
  state.vendors.push({
    id: 'vnd_us_asml_01',
    fabId: 'fab_us_az_300mm_01',
    vendorName: 'ASML Lithography Systems',
    vendorRole: 'LITHOGRAPHY_OEM',
    semiE187Attested: true,
    mfeiCompliant: true,
    sbomDelivered: true,
    remoteAccessZeroStanding: true,
    submissionSource: 'INTERNAL',
    status: 'APPROVED',
    approvedBy: 'usr_director_01',
    approvedAt: now,
    certificate: usVendorCert.certificate,
    createdBy: 'usr_tool_eng_03',
    createdAt: now,
  });

  // Seed open critical incident on EU SiC Fab 04
  state.incidents.push({
    id: 'inc_eu_01',
    fabId: 'fab_eu_de_sic_02',
    equipmentId: 'FAB04-METR-019B',
    severity: 'SECS_GEM_RECIPE_TAMPER',
    title: 'Unauthorized HSMS Recipe Parameter Drift Detected in Bay M04',
    description: 'Anomalous SECS-II S7F3 process program download attempt logged from maintenance laptop',
    detectedAt: new Date(Date.now() - 2 * 3600 * 1000).toISOString(),
    regulatorNotifiedAt: null,
    regulatorReference: null,
    containmentActions: 'Bay M04 isolated from MES host pending forensic disk capture',
    status: 'OPEN',
    certificate: null,
    createdBy: 'usr_tool_eng_03',
    createdAt: now,
  });

  // Seal US Fab 12 initial SMFB1 cert
  const usFabCert = signCertificate(state, 'SMFB1', {
    fabId: 'fab_us_az_300mm_01',
    fabName: 'Phoenix 300mm 3nm Logic MegaFab (Fab 12)',
    siteRegistrationId: 'CHIPS-US-2026-0118',
    jurisdiction: 'US_CHIPS_NIST',
    riskTier: 'TIER_1_STRATEGIC_FOUNDRY',
    controlsImplemented: 12,
    toolsApproved: 1,
    mfeiAuditsApproved: 1,
    certifiedBy: 'usr_director_01',
    issuedAt: now,
  });
  state.fabs[0].latestCertificate = usFabCert.certificate;

  state.certificates.push(
    { id: 'cert_seed_fb', prefix: 'SMFB1', fabId: 'fab_us_az_300mm_01', resourceId: 'fab_us_az_300mm_01', kid: usFabCert.kid, certificate: usFabCert.certificate, issuedBy: 'usr_director_01', issuedAt: now },
    { id: 'cert_seed_tl', prefix: 'SMTL1', fabId: 'fab_us_az_300mm_01', resourceId: 'tool_us_euv_01', kid: usToolCert.kid, certificate: usToolCert.certificate, issuedBy: 'usr_director_01', issuedAt: now },
    { id: 'cert_seed_mf', prefix: 'SMMF1', fabId: 'fab_us_az_300mm_01', resourceId: 'mfei_us_01', kid: usMfeiCert.kid, certificate: usMfeiCert.certificate, issuedBy: 'usr_director_01', issuedAt: now },
    { id: 'cert_seed_vn', prefix: 'SMVN1', fabId: 'fab_us_az_300mm_01', resourceId: 'vnd_us_asml_01', kid: usVendorCert.kid, certificate: usVendorCert.certificate, issuedBy: 'usr_director_01', issuedAt: now }
  );

  // Seed External Portal Invite for US Fab 12
  state.portalInvites.push({
    id: 'inv_seed_oem_01',
    inviteCode: 'SEMI-OEM-2026',
    fabId: 'fab_us_az_300mm_01',
    jurisdiction: 'US_CHIPS_NIST',
    partnerName: 'Foundry Customer QA & Tool OEM Portal',
    partnerRole: 'TOOL_OEM_ENGINEER',
    pinHash: hashSecretPin('187188'),
    revoked: false,
    createdBy: 'usr_director_01',
    createdAt: now,
  });

  // Seed encrypted vault artifact
  storeVaultDocument(
    state,
    {
      fabId: 'fab_us_az_300mm_01',
      jurisdiction: 'US_CHIPS_NIST',
      artifactType: 'SEMI_E188_MFEI_KIOSK_REPORT',
      title: 'Fab 12 Bay L01 EUV Scanner MFEI Triple-Engine Clean Scan Log',
      content: JSON.stringify({
        equipmentId: 'FAB12-LITH-EUV01',
        engines: ['ClamAV-AirGap', 'Defender-Offline', 'TrendMicro-TXOne'],
        findings: 0,
        goldenImageSha256: euvHash,
      }),
      retentionMonths: 180,
    },
    { id: 'usr_director_01' }
  );

  appendAudit(state, {
    action: 'WORKSPACE_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    resourceType: 'SYSTEM',
    resourceId: 'semisecforge',
    details: { seededFabs: 2, seededControls: 24 },
  });

  return state;
}

module.exports = { createInitialState };
