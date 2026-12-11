'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { createDeviceLineWithControls } = require('./compliance-engine');
const { storeVaultDocument, ensureVaultKeys } = require('./vault-engine');

const DEMO_KEYS = {
  ADMIN: 'msf_admin_demo_key_2026',
  PRODUCT_SECURITY_OFFICER: 'msf_pso_demo_key_2026',
  HOSPITAL_CISO: 'msf_ciso_demo_key_2026',
  CLINICAL_BIOMED_ENGINEER: 'msf_biomed_demo_key_2026',
  CARE_DOMAIN_LIAISON: 'msf_icu_demo_key_2026',
  AUDITOR: 'msf_auditor_demo_key_2026',
};

const DEMO_ESIG_PINS = {
  ADMIN: '524000',
  PRODUCT_SECURITY_OFFICER: '524101',
  HOSPITAL_CISO: '524202',
};

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    schemaVersion: 1,
    product: 'MedSecForge',
    createdAt: now,
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'System Administrator',
        role: 'ADMIN',
        careDomain: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.ADMIN),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.ADMIN),
        active: true,
      },
      {
        id: 'usr_pso',
        name: 'Dr. Elena Rostova (Product Security Officer — PSIRT)',
        role: 'PRODUCT_SECURITY_OFFICER',
        careDomain: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.PRODUCT_SECURITY_OFFICER),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.PRODUCT_SECURITY_OFFICER),
        active: true,
      },
      {
        id: 'usr_ciso',
        name: 'Marcus Vance (Hospital CISO — Clinical Risk)',
        role: 'HOSPITAL_CISO',
        careDomain: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.HOSPITAL_CISO),
        esigPinHash: hashSecretPin(DEMO_ESIG_PINS.HOSPITAL_CISO),
        active: true,
      },
      {
        id: 'usr_biomed',
        name: 'Priya Nair (Clinical Biomed / HTM Security Engineer)',
        role: 'CLINICAL_BIOMED_ENGINEER',
        careDomain: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.CLINICAL_BIOMED_ENGINEER),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_icu_liaison',
        name: 'David Kim (ICU Infusion Therapy Liaison)',
        role: 'CARE_DOMAIN_LIAISON',
        careDomain: 'ICU_INFUSION_THERAPY',
        keyHash: sha256Hex(DEMO_KEYS.CARE_DOMAIN_LIAISON),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Claire Dubois (FDA CDRH / Notified Body Auditor)',
        role: 'AUDITOR',
        careDomain: 'ALL',
        keyHash: sha256Hex(DEMO_KEYS.AUDITOR),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    portalInvites: [],
    deviceLines: [],
    controls: [],
    iomtNodes: [],
    sbomPackages: [],
    kevPatches: [],
    incidents: [],
    soupVendors: [],
    waivers: [],
    freezes: {},
    radarRuns: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultKeys(state);

  const pso = state.apiKeys[1];
  const ciso = state.apiKeys[2];
  const biomed = state.apiKeys[3];

  // Device Line 1 (PASS / CERTIFIED): Class II Smart Wireless ICU Infusion Pump
  const dev1 = createDeviceLineWithControls(
    state,
    {
      id: 'dev_icu_pump',
      name: 'AeroInfuse X9 Smart Wireless ICU Infusion Pump',
      manufacturerName: 'VitalFlow MedTech Inc.',
      fdaSubmissionId: 'K251482',
      fdaDeviceClass: 'CLASS_II',
      udiDi: '00884838091238',
      mds2DocId: 'MDS2-2026-VITALFLOW-0014',
      careDomain: 'ICU_INFUSION_THERAPY',
      psirtLeadName: 'Dr. Elena Rostova',
      deployedHospitalUnits: 420,
      estimatedDowntimeHours: 12,
      initialControlsPassed: true,
    },
    biomed
  );

  // Device Line 2 (BLOCKED / Class III): Implantable Cardiac Defibrillator Programmer & Telemetry Hub
  const dev2 = createDeviceLineWithControls(
    state,
    {
      id: 'dev_cardiac_icd',
      name: 'PulseSync Pro Class III Implantable ICD & Telemetry Hub',
      manufacturerName: 'CardioNova Medical Corp.',
      fdaSubmissionId: 'P240018',
      fdaDeviceClass: 'CLASS_III',
      lifeSustaining: true,
      udiDi: '+H421CARDIOICD91',
      mds2DocId: 'MDS2-2026-CARDIONOVA-0008',
      careDomain: 'CARDIAC_IMPLANTABLE_CRM',
      psirtLeadName: 'Dr. Elena Rostova',
      deployedHospitalUnits: 180,
      estimatedDowntimeHours: 24,
      initialControlsPassed: false,
    },
    biomed
  );

  const node1Cert = signCertificate(state, 'MSND1', {
    nodeId: 'node_icu_vlan42',
    deviceLineId: dev1.id,
    vlanSegment: 'VLAN-42-ICU-IOMT-NAC',
    approvedBy: pso.id,
    approvedAt: now,
  });

  state.iomtNodes.push(
    {
      id: 'node_icu_vlan42',
      deviceLineId: dev1.id,
      name: 'ICU Wing-B Wireless Infusion Fleet Gateway',
      vlanSegment: 'VLAN-42-ICU-IOMT-NAC',
      dedicatedIomtVlanIsolated: true,
      zeroDirectInternetRoute: true,
      tls13ClinicalTelemetry: true,
      signedSecureBootEnabled: true,
      zeroHardcodedCredentials: true,
      sbomSha256: sha256Hex('aeroinfuse-x9-cyclonedx-1.6-sbom-v2026'),
      approvalStatus: 'APPROVED',
      certificateToken: node1Cert.token,
      createdBy: biomed.id,
      approvedBy: pso.id,
      approvedAt: now,
      createdAt: now,
    },
    {
      id: 'node_cardiac_hub01',
      deviceLineId: dev2.id,
      name: 'Cath-Lab ICD Bedside Programmer Bridge',
      vlanSegment: 'SHARED-CLINICAL-LAN-PENDING',
      dedicatedIomtVlanIsolated: false,
      zeroDirectInternetRoute: false,
      tls13ClinicalTelemetry: true,
      signedSecureBootEnabled: true,
      zeroHardcodedCredentials: false,
      sbomSha256: sha256Hex('pulsesync-icd-hub-sbom-draft'),
      approvalStatus: 'PENDING_APPROVAL',
      certificateToken: null,
      createdBy: biomed.id,
      approvedBy: null,
      approvedAt: null,
      createdAt: now,
    }
  );

  const sbom1Cert = signCertificate(state, 'MSSB1', {
    sbomPackageId: 'sbom_icu_estar_2026',
    deviceLineId: dev1.id,
    sbomFormat: 'CYCLONEDX_1_6',
    approvedBy: pso.id,
    approvedAt: now,
  });

  state.sbomPackages.push({
    id: 'sbom_icu_estar_2026',
    deviceLineId: dev1.id,
    title: 'FDA §524B eSTAR Cyber SBOM & MDS2 v2026.1 Submission Package',
    sbomFormat: 'CYCLONEDX_1_6',
    componentCount: 148,
    mds2Current: true,
    spdfThreatModelComplete: true,
    zeroUnmitigatedCisaKev: true,
    openCriticalCves: 0,
    daysSincePenTest: 42,
    estarBundleSha256: sha256Hex('estar-524b-aeroinfuse-x9-2026'),
    approvalStatus: 'APPROVED',
    certificateToken: sbom1Cert.token,
    createdBy: biomed.id,
    approvedBy: pso.id,
    approvedAt: now,
    createdAt: now,
  });

  const patch1Cert = signCertificate(state, 'MSKV1', {
    patchId: 'kev_icu_2026_01',
    deviceLineId: dev1.id,
    cveId: 'CVE-2026-10421',
    approvedBy: ciso.id,
    approvedAt: now,
  });

  state.kevPatches.push({
    id: 'kev_icu_2026_01',
    deviceLineId: dev1.id,
    cveId: 'CVE-2026-10421',
    affectedComponent: 'mbedTLS 3.5.x Wi-Fi Supplicant',
    cvssScore: 7.5,
    cisaKevListed: false,
    uncontrolledPatientHarm: false,
    remediationDays: 14,
    exploitabilityAssessed: true,
    compensatingControlPublished: true,
    signedPatchVerified: true,
    patchArtifactSha256: sha256Hex('aeroinfuse-x9-fw-4.2.1-signed-ed25519'),
    approvalStatus: 'APPROVED',
    certificateToken: patch1Cert.token,
    createdBy: biomed.id,
    approvedBy: ciso.id,
    approvedAt: now,
    createdAt: now,
  });

  const vendor1Cert = signCertificate(state, 'MSSP1', {
    vendorId: 'vnd_rtos_safe',
    deviceLineId: dev1.id,
    vendorName: 'SafeKernel Medical RTOS GmbH',
    approvedBy: pso.id,
    approvedAt: now,
  });

  state.soupVendors.push({
    id: 'vnd_rtos_safe',
    deviceLineId: dev1.id,
    vendorName: 'SafeKernel Medical RTOS GmbH',
    componentCategory: 'IEC_62304_CLASS_C_RTOS',
    mds2DocId: 'MDS2-2026-SAFEKERN-0091',
    sbomFlowDownVerified: true,
    cvdSlaHours: 24,
    approvalStatus: 'APPROVED',
    certificateToken: vendor1Cert.token,
    createdBy: biomed.id,
    approvedBy: pso.id,
    approvedAt: now,
    createdAt: now,
  });

  const dev1Cert = signCertificate(state, 'MSDL1', {
    deviceLineId: dev1.id,
    fdaSubmissionId: dev1.fdaSubmissionId,
    udiDi: dev1.udiDi,
    mds2DocId: dev1.mds2DocId,
    decision: 'PASS',
    certifiedBy: pso.id,
    certifiedAt: now,
  });
  dev1.certificationStatus = 'CERTIFIED';
  dev1.certificateToken = dev1Cert.token;
  dev1.certifiedAt = now;
  dev1.certifiedBy = pso.id;

  storeVaultDocument(
    state,
    {
      deviceLineId: dev1.id,
      careDomain: dev1.careDomain,
      artifactType: 'FDA_524B_ESTAR_SBOM_EVIDENCE',
      title: 'AeroInfuse X9 Signed CycloneDX 1.6 SBOM & IEC 81001-5-1 SPDF Threat Model',
      content: JSON.stringify({
        deviceLineId: dev1.id,
        fdaSubmissionId: dev1.fdaSubmissionId,
        udiDi: dev1.udiDi,
        mds2DocId: dev1.mds2DocId,
        sbomFormat: 'CYCLONEDX_1_6',
        components: 148,
        zeroUnmitigatedKev: true,
      }),
    },
    pso
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    careDomain: 'ALL',
    resourceType: 'system',
    resourceId: 'medsecforge',
    summary: 'Initialized MedSecForge FDA §524B & EU MDR MDCG 2019-16 baseline with 2 medical device lines',
    details: { deviceLines: [dev1.id, dev2.id] },
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  DEMO_ESIG_PINS,
  createInitialState,
};
