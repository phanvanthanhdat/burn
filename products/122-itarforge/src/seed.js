'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { createProgramWithControls } = require('./compliance-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    version: '1.0.0',
    product: 'ITARForge',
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
        keyHash: sha256Hex('itf_admin_demo_key_2026'),
        esigPinHash: hashSecretPin('842200'),
        active: true,
      },
      {
        id: 'usr_eo',
        name: 'Col. Victoria Hale (Empowered Official)',
        role: 'EMPOWERED_OFFICIAL',
        regionScope: 'ALL',
        keyHash: sha256Hex('itf_eo_demo_key_2026'),
        esigPinHash: hashSecretPin('332201'),
        active: true,
      },
      {
        id: 'usr_ecd',
        name: 'David Morales (Export Compliance Director)',
        role: 'EXPORT_COMPLIANCE_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('itf_ecd_demo_key_2026'),
        esigPinHash: hashSecretPin('682202'),
        active: true,
      },
      {
        id: 'usr_eng',
        name: 'Hannah Park (TCP Security Architect)',
        role: 'TCP_SECURITY_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('itf_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_aero_liaison',
        name: 'Ryan Carter (Defense Aerospace Liaison)',
        role: 'DIVISION_EXPORT_LIAISON',
        regionScope: 'US_DEFENSE_AEROSPACE',
        keyHash: sha256Hex('itf_aero_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Claire Bennett (Independent DDTC Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('itf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    programs: [],
    controls: [],
    enclaves: [],
    tcpAudits: [],
    deemedExports: [],
    incidents: [],
    defenseVendors: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  const engActor = { id: 'usr_eng', role: 'TCP_SECURITY_ENGINEER' };

  // Program #1: USML-IV(a)(1) Propulsion — Fully Cleared (PASS)
  const p1 = createProgramWithControls(
    state,
    {
      id: 'prg_usml_propulsion_01',
      name: 'Sentinel Solid-Fuel Propulsion & Guidance (USML Cat. IV)',
      contractorName: 'Vanguard Aerospace Defense Corp.',
      ddtcRegistrantCode: 'M-48219',
      classificationCode: 'USML-IV(a)(1)',
      cageCode: '1VGD9',
      divisionScope: 'US_DEFENSE_AEROSPACE',
      empoweredOfficialName: 'Col. Victoria Hale',
      projectedViolationCount: 3,
      initialControlsPassed: true,
    },
    engActor
  );

  // Program #2: EAR 3E001 EUV/GaN Dual-Use — Blocked (Open findings)
  const p2 = createProgramWithControls(
    state,
    {
      id: 'prg_ear_3e001_gan_02',
      name: 'GaN RF Monolithic Microwave IC Tech (ECCN 3E001)',
      contractorName: 'Apex Semiconductor Systems Inc.',
      ddtcRegistrantCode: 'M-77310',
      classificationCode: '3E001',
      cageCode: '8APX4',
      divisionScope: 'US_SEMICONDUCTOR_DUALUSE',
      empoweredOfficialName: 'David Morales',
      projectedViolationCount: 2,
      transactionValueUsd: 2400000,
      initialControlsPassed: false,
    },
    engActor
  );

  const dlpHash = sha256Hex('govcloud-fips140-3-itar-dlp-v3');
  const tcpHash = sha256Hex('vanguard-tcp-2026-signed-pdf');

  const encCert = signCertificate(state, 'ITEN1', {
    enclaveId: 'enc_govcloud_01',
    programId: p1.id,
    dlpPolicySha256: dlpHash,
    approvedBy: 'usr_eo',
    signedAt: now,
  });

  state.enclaves.push(
    {
      id: 'enc_govcloud_01',
      programId: p1.id,
      divisionScope: p1.divisionScope,
      name: 'AWS GovCloud US-West CAD & PLM Enclave',
      hostingPlatform: 'AWS_GOVCLOUD_US_WEST',
      usPersonSysAdminsOnly: true,
      fips1403Encrypted: true,
      usSoilOnlyHosting: true,
      zero1261Access: true,
      tcpBannerEnforced: true,
      dlpPolicySha256: dlpHash,
      approvalStatus: 'APPROVED',
      certificateToken: encCert.token,
      createdBy: 'usr_eng',
      approvedBy: 'usr_eo',
      createdAt: now,
      approvedAt: now,
    },
    {
      id: 'enc_gan_unhardened_02',
      programId: p2.id,
      divisionScope: p2.divisionScope,
      name: 'Commercial Cloud Lithography Share (Pending FIPS/US-Person Lock)',
      hostingPlatform: 'COMMERCIAL_MULTI_REGION',
      usPersonSysAdminsOnly: false,
      fips1403Encrypted: false,
      usSoilOnlyHosting: false,
      zero1261Access: false,
      tcpBannerEnforced: true,
      dlpPolicySha256: dlpHash,
      approvalStatus: 'PENDING_REVIEW',
      certificateToken: null,
      createdBy: 'usr_eng',
      approvedBy: null,
      createdAt: now,
      approvedAt: null,
    }
  );

  const audCert = signCertificate(state, 'ITAU1', {
    auditId: 'aud_tcp_2026_01',
    programId: p1.id,
    daysSinceLastTrainingAudit: 64,
    approvedBy: 'usr_eo',
    signedAt: now,
  });

  state.tcpAudits.push({
    id: 'aud_tcp_2026_01',
    programId: p1.id,
    divisionScope: p1.divisionScope,
    stage: 'ANNUAL_DDTC_TCP_AUDIT',
    title: '2026 Annual ITAR TCP & Empowered Official Self-Audit',
    empoweredOfficialDesignated: true,
    jurisdictionMatrixCurrent: true,
    foreignPersonSegregationVerified: true,
    daysSinceLastTrainingAudit: 64,
    open1261Findings: 0,
    tcpPlanSha256: tcpHash,
    approvalStatus: 'APPROVED',
    certificateToken: audCert.token,
    createdBy: 'usr_eng',
    approvedBy: 'usr_eo',
    createdAt: now,
    approvedAt: now,
  });

  const deCert = signCertificate(state, 'ITDE1', {
    requestId: 'de_us_eng_01',
    programId: p1.id,
    nationalityCountryCode: 'US',
    approvedBy: 'usr_ecd',
    signedAt: now,
  });

  state.deemedExports.push({
    id: 'de_us_eng_01',
    programId: p1.id,
    divisionScope: p1.divisionScope,
    personName: 'Dr. Sarah Collins',
    nationalityCountryCode: 'US',
    verifiedUsPerson: true,
    validLicenseOrTaaRef: 'US_PERSON_PASSPORT_VERIFIED',
    empoweredOfficialAuthorized: true,
    scopedRepoIsolationVerified: true,
    approvalStatus: 'APPROVED',
    certificateToken: deCert.token,
    createdBy: 'usr_eng',
    approvedBy: 'usr_ecd',
    createdAt: now,
    approvedAt: now,
  });

  state.incidents.push({
    id: 'inc_ear_leak_01',
    programId: p2.id,
    divisionScope: p2.divisionScope,
    category: 'UNAUTHORIZED_DEEMED_EXPORT',
    severity: 'HIGH',
    title: 'Unlicensed Foreign National Accessed 3E001 GDSII Folder',
    enclaveContained: false,
    detectedAt: now,
    ddtcInitialNoticeAt: null,
    fullVsdSubmittedAt: null,
    status: 'OPEN',
    certificateToken: null,
    createdBy: 'usr_eng',
    closedBy: null,
    createdAt: now,
    closedAt: null,
  });

  const vndCert = signCertificate(state, 'ITVN1', {
    vendorId: 'vnd_subtier_01',
    programId: p1.id,
    vendorName: 'Precision Avionics Machining LLC',
    approvedBy: 'usr_eo',
    signedAt: now,
  });

  state.defenseVendors.push({
    id: 'vnd_subtier_01',
    programId: p1.id,
    divisionScope: p1.divisionScope,
    vendorName: 'Precision Avionics Machining LLC',
    ddtcCode: 'M-31094',
    cageCode: '5PAM2',
    ddtcRegisteredVerified: true,
    flowDownSigned: true,
    approvalStatus: 'APPROVED',
    certificateToken: vndCert.token,
    createdBy: 'usr_eng',
    approvedBy: 'usr_eo',
    createdAt: now,
    approvedAt: now,
  });

  const prgCert = signCertificate(state, 'ITPR1', {
    programId: p1.id,
    classificationCode: p1.classificationCode,
    ddtcRegistrantCode: p1.ddtcRegistrantCode,
    decision: 'PASS',
    certifiedBy: 'usr_eo',
    signedAt: now,
  });
  p1.certificationStatus = 'CERTIFIED';
  p1.certificateToken = prgCert.token;
  p1.certifiedAt = now;
  p1.certifiedBy = 'usr_eo';

  storeVaultDocument(
    state,
    {
      programId: p1.id,
      divisionScope: p1.divisionScope,
      artifactType: 'ITAR_TCP_TECHNICAL_DATA',
      title: 'USML Cat. IV Technology Control Plan & DDTC M-48219 Registration Letter',
      content: JSON.stringify({ ddtc: p1.ddtcRegistrantCode, cage: p1.cageCode, tcpSha256: tcpHash }),
      retentionMonths: 120,
      legalHold: false,
    },
    { id: 'usr_eo' }
  );

  const in30Days = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  state.portalInvites.push(
    {
      id: 'inv_ddtc_auditor',
      inviteCode: 'DDTC-PRIME-2026',
      programId: p1.id,
      divisionScope: p1.divisionScope,
      portalRole: 'DDTC_BIS_INSPECTOR',
      organization: 'US Prime Contractor Export Audit Office',
      pinHash: hashSecretPin('332209'),
      status: 'ACTIVE',
      expiresAt: in30Days,
      createdBy: 'usr_eo',
      createdAt: now,
    },
    {
      id: 'inv_subtier_oem',
      inviteCode: 'SUBTIER-DEF-2026',
      programId: p1.id,
      divisionScope: p1.divisionScope,
      portalRole: 'DEFENSE_SUBTIER_SUPPLIER',
      organization: 'Orbital Actuator Sub-Tier LLC',
      pinHash: hashSecretPin('442208'),
      status: 'ACTIVE',
      expiresAt: in30Days,
      createdBy: 'usr_eo',
      createdAt: now,
    }
  );

  appendAudit(state, {
    action: 'SYSTEM_SEEDED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'itarforge',
    summary: 'Initialized ITARForge with USML Cat. IV Propulsion (PASS) and EAR 3E001 GaN (BLOCKED)',
  });

  return state;
}

module.exports = { createInitialState };
