'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { createTerminalWithControls } = require('./compliance-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    version: '1.0.0',
    product: 'PortSecForge',
    createdAt: now,
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    freezes: {},
    radarRuns: [],
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Platform Security Admin',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_admin_demo_key_2026'),
        esigPinHash: hashSecretPin('742910'),
        active: true,
      },
      {
        id: 'usr_cyso',
        name: 'Capt. Elena Vance (Port CySO)',
        role: 'PORT_CYSO',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_cyso_demo_key_2026'),
        esigPinHash: hashSecretPin('331901'),
        active: true,
      },
      {
        id: 'usr_otdir',
        name: 'Marcus Chen (Terminal OT Director)',
        role: 'TERMINAL_OT_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_otdir_demo_key_2026'),
        esigPinHash: hashSecretPin('681902'),
        active: true,
      },
      {
        id: 'usr_eng',
        name: 'Priya Nair (Principal Crane & TOS Engineer)',
        role: 'CRANE_TOS_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_uscg_liaison',
        name: 'Daniel Brooks (Pacific MTSA Liaison)',
        role: 'REGIONAL_PORT_LIAISON',
        regionScope: 'USCG_MTSA_PACIFIC',
        keyHash: sha256Hex('psf_uscg_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Sarah Lindqvist (Independent Maritime Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('psf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    terminals: [],
    controls: [],
    otAssets: [],
    complianceAudits: [],
    changePatchItems: [],
    incidents: [],
    craneVendors: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  const systemActor = { id: 'usr_eng', role: 'CRANE_TOS_ENGINEER' };

  // Terminal #1: USLAX Pier 400 — Fully Cleared (PASS)
  const lax = createTerminalWithControls(
    state,
    {
      id: 'term_uslax_pier400',
      name: 'San Pedro Pier 400 Container Terminal',
      operatorName: 'Pacific Gate Marine Terminals LLC',
      unLocode: 'USLAX',
      mtsaFacilityId: 'USCG-FSP-048219',
      portRegion: 'USCG_MTSA_PACIFIC',
      cysoName: 'Capt. Elena Vance',
      annualTeu: 1850000,
      stsCraneCount: 14,
      handlesHazmatLng: true,
      dailyBerthLossUsd: 950000,
      projectedOutageDays: 4,
      statutoryPenaltyDays: 10,
      initialControlsPassed: true,
    },
    systemActor
  );

  // Terminal #2: NLRTM Maasvlakte — Blocked (Open MARSEC/NIS2 findings)
  const rtm = createTerminalWithControls(
    state,
    {
      id: 'term_nlrtm_maasvlakte',
      name: 'Rotterdam Maasvlakte II Deepwater Terminal',
      operatorName: 'EuroPort Automated Terminals BV',
      unLocode: 'NLRTM',
      mtsaFacilityId: 'GISIS-NLRTM-0014',
      portRegion: 'EU_NIS2_TENT_PORT',
      cysoName: 'Hendrik van Dijk',
      annualTeu: 1400000,
      stsCraneCount: 10,
      handlesHazmatLng: false,
      dailyBerthLossUsd: 780000,
      projectedOutageDays: 3,
      statutoryPenaltyDays: 10,
      initialControlsPassed: false,
    },
    systemActor
  );

  const craneFwHash = sha256Hex('sts-crane-plc-v4.12.0-signed');
  const tosFwHash = sha256Hex('navis-tos-core-v9.4.2-signed');
  const goldenRecoveryHash = sha256Hex('uslax-tos-airgap-golden-2026-q4');

  const asset1Cert = signCertificate(state, 'PSAS1', {
    assetId: 'ast_uslax_sts01',
    terminalId: lax.id,
    assetClass: 'STS_CRANE_PLC',
    signedFirmwareSha256: craneFwHash,
    approvedBy: 'usr_cyso',
    signedAt: now,
  });

  const asset2Cert = signCertificate(state, 'PSAS1', {
    assetId: 'ast_uslax_tos01',
    terminalId: lax.id,
    assetClass: 'TOS_CORE_SERVER',
    signedFirmwareSha256: tosFwHash,
    approvedBy: 'usr_cyso',
    signedAt: now,
  });

  state.otAssets.push(
    {
      id: 'ast_uslax_sts01',
      terminalId: lax.id,
      portRegion: lax.portRegion,
      name: 'STS Super-Post-Panamax Crane #01 PLC',
      assetClass: 'STS_CRANE_PLC',
      vendorName: 'ZPMC / Pacific Crane Retrofits',
      restrictedOemCrane: true,
      externalModemDisabled: true,
      remoteOemAccessAirGapped: true,
      itOtDmzSegmented: true,
      mfaEnforced: true,
      defaultVendorCredsRemoved: true,
      physicalEmergencyStopIsolated: true,
      signedFirmwareSha256: craneFwHash,
      approvalStatus: 'APPROVED',
      certificateToken: asset1Cert.token,
      createdBy: 'usr_eng',
      approvedBy: 'usr_cyso',
      createdAt: now,
      approvedAt: now,
    },
    {
      id: 'ast_uslax_tos01',
      terminalId: lax.id,
      portRegion: lax.portRegion,
      name: 'Pier 400 Terminal Operating System (TOS) Core',
      assetClass: 'TOS_CORE_SERVER',
      vendorName: 'MaritimeTOS Systems Inc.',
      restrictedOemCrane: false,
      externalModemDisabled: true,
      remoteOemAccessAirGapped: true,
      itOtDmzSegmented: true,
      mfaEnforced: true,
      defaultVendorCredsRemoved: true,
      physicalEmergencyStopIsolated: true,
      signedFirmwareSha256: tosFwHash,
      approvalStatus: 'APPROVED',
      certificateToken: asset2Cert.token,
      createdBy: 'usr_eng',
      approvedBy: 'usr_cyso',
      createdAt: now,
      approvedAt: now,
    },
    {
      id: 'ast_nlrtm_sts07',
      terminalId: rtm.id,
      portRegion: rtm.portRegion,
      name: 'Maasvlakte Quay Crane #07 PLC (Modem Audit Pending)',
      assetClass: 'STS_CRANE_PLC',
      vendorName: 'Legacy QuayCrane OEM',
      restrictedOemCrane: true,
      externalModemDisabled: false,
      remoteOemAccessAirGapped: false,
      itOtDmzSegmented: false,
      mfaEnforced: true,
      defaultVendorCredsRemoved: false,
      physicalEmergencyStopIsolated: true,
      signedFirmwareSha256: craneFwHash,
      approvalStatus: 'PENDING_REVIEW',
      certificateToken: null,
      createdBy: 'usr_eng',
      approvedBy: null,
      createdAt: now,
      approvedAt: null,
    }
  );

  const audit1Cert = signCertificate(state, 'PSAU1', {
    auditId: 'aud_uslax_2026_q4',
    terminalId: lax.id,
    stage: 'SEMI_ANNUAL_MTSA_ASSESSMENT',
    daysSinceLastCyberDrill: 42,
    approvedBy: 'usr_cyso',
    signedAt: now,
  });

  state.complianceAudits.push({
    id: 'aud_uslax_2026_q4',
    terminalId: lax.id,
    portRegion: lax.portRegion,
    stage: 'SEMI_ANNUAL_MTSA_ASSESSMENT',
    title: '2026 Q4 USCG 33 CFR §101.650 Assessment & Berth Ransomware Drill',
    cysoDesignated: true,
    networkDiagramCurrent: true,
    kevPatchedWithin14Days: true,
    offlineImmutableBackupVerified: true,
    daysSinceLastCyberDrill: 42,
    unmitigatedCriticalCotpFindings: 0,
    goldenTosRecoverySha256: goldenRecoveryHash,
    approvalStatus: 'APPROVED',
    certificateToken: audit1Cert.token,
    createdBy: 'usr_eng',
    approvedBy: 'usr_cyso',
    createdAt: now,
    approvedAt: now,
  });

  const change1Cert = signCertificate(state, 'PSCH1', {
    changeId: 'chg_uslax_kev_01',
    terminalId: lax.id,
    changeType: 'CISA_KEV_PATCH',
    cveId: 'CVE-2026-21904',
    approvedBy: 'usr_otdir',
    signedAt: now,
  });

  state.changePatchItems.push({
    id: 'chg_uslax_kev_01',
    terminalId: lax.id,
    portRegion: lax.portRegion,
    changeType: 'CISA_KEV_PATCH',
    title: 'TOS Gate OCR Firewall Edge Patch (14-Day KEV SLA)',
    cveId: 'CVE-2026-21904',
    severity: 'CRITICAL',
    patchAgeDays: 5,
    cysoAuthorized: true,
    cotpChangeTicketValid: true,
    mfaJumpHostRecorded: true,
    plcRollbackPlanVerified: true,
    compensatingControlDocumented: false,
    sampleContainerBic: 'CSQU3054383',
    approvalStatus: 'APPROVED',
    certificateToken: change1Cert.token,
    createdBy: 'usr_eng',
    approvedBy: 'usr_otdir',
    createdAt: now,
    approvedAt: now,
  });

  state.incidents.push({
    id: 'inc_nlrtm_01',
    terminalId: rtm.id,
    portRegion: rtm.portRegion,
    category: 'CRANE_TELEMETRY_ANOMALY',
    severity: 'HIGH',
    title: 'Unauthorized Outbound Cellular Beacon Detected on Quay Crane #07',
    marsecLevel: 'MARSEC_2',
    berthOperationsSafe: false,
    cotpNotified: false,
    detectedAt: now,
    nrcNotifiedAt: null,
    cisaNis2NotifiedAt: null,
    fullReportSubmittedAt: null,
    status: 'OPEN',
    certificateToken: null,
    createdBy: 'usr_eng',
    closedBy: null,
    createdAt: now,
    closedAt: null,
  });

  const vendor1Cert = signCertificate(state, 'PSVN1', {
    vendorId: 'vnd_uslax_tos_01',
    terminalId: lax.id,
    vendorName: 'MaritimeTOS Systems Inc.',
    approvedBy: 'usr_cyso',
    signedAt: now,
  });

  state.craneVendors.push({
    id: 'vnd_uslax_tos_01',
    terminalId: lax.id,
    portRegion: lax.portRegion,
    vendorName: 'MaritimeTOS Systems Inc.',
    equipmentScope: 'TOS Core & TWIC Gate Integration',
    restrictedOemFlag: false,
    marsec1054Mitigated: true,
    sbomSha256: sha256Hex('maritimetos-cyclonedx-sbom-v9.4.2'),
    approvalStatus: 'APPROVED',
    certificateToken: vendor1Cert.token,
    createdBy: 'usr_eng',
    approvedBy: 'usr_cyso',
    createdAt: now,
    approvedAt: now,
  });

  // Certify USLAX terminal cleanly
  const termCert = signCertificate(state, 'PSTM1', {
    terminalId: lax.id,
    unLocode: lax.unLocode,
    mtsaFacilityId: lax.mtsaFacilityId,
    tier: lax.tier,
    decision: 'PASS',
    certifiedBy: 'usr_cyso',
    signedAt: now,
  });
  lax.certificationStatus = 'CERTIFIED';
  lax.certificateToken = termCert.token;
  lax.certifiedAt = now;
  lax.certifiedBy = 'usr_cyso';

  // Seed 10-year SSI Vault Record
  storeVaultDocument(
    state,
    {
      terminalId: lax.id,
      portRegion: lax.portRegion,
      artifactType: 'MTSA_SSI_CYBER_PLAN',
      title: 'USLAX Pier 400 33 CFR §101.630 Facility Cybersecurity Plan (SSI)',
      content: JSON.stringify({
        facilityId: lax.mtsaFacilityId,
        unLocode: lax.unLocode,
        cyso: lax.cysoName,
        marsec1054Verified: true,
        goldenTosRecoverySha256: goldenRecoveryHash,
      }),
      retentionMonths: 120,
      legalHold: false,
    },
    { id: 'usr_cyso' }
  );

  // Seed External Regulator & Crane-OEM Portal Invites
  const in30Days = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  state.portalInvites.push(
    {
      id: 'inv_cotp_uslax',
      inviteCode: 'COTP-USLAX-2026',
      terminalId: lax.id,
      portRegion: lax.portRegion,
      portalRole: 'USCG_COTP_INSPECTOR',
      organization: 'USCG Sector Los Angeles-Long Beach COTP',
      pinHash: hashSecretPin('331909'),
      status: 'ACTIVE',
      expiresAt: in30Days,
      createdBy: 'usr_cyso',
      createdAt: now,
    },
    {
      id: 'inv_oem_crane',
      inviteCode: 'OEM-CRANE-2026',
      terminalId: lax.id,
      portRegion: lax.portRegion,
      portalRole: 'CRANE_TOS_OEM_VENDOR',
      organization: 'Pacific Crane Retrofits & SBOM Team',
      pinHash: hashSecretPin('441908'),
      status: 'ACTIVE',
      expiresAt: in30Days,
      createdBy: 'usr_cyso',
      createdAt: now,
    }
  );

  appendAudit(state, {
    action: 'SYSTEM_SEEDED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'portsecforge',
    summary: 'Initialized PortSecForge with USLAX Pier 400 (PASS) and NLRTM Maasvlakte II (BLOCKED)',
  });

  return state;
}

module.exports = { createInitialState };
