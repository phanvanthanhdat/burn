'use strict';

const { ensureSigningKeys, issueCertificate, hashPin, appendAudit } = require('./security');
const { categorizeFips199 } = require('./fedramp-engine');
const { ensureVault, storeVaultDocument } = require('./vault-engine');

const DEMO_API_KEYS = {
  fedramp_adm_demo_001: { id: 'usr_admin', name: 'FedRAMP Platform Admin', role: 'ADMIN', agencyScope: 'ALL' },
  fedramp_ciso_demo_002: { id: 'usr_ciso', name: 'CSO Chief InfoSec Officer (ISSO)', role: 'ISSO_CISO', agencyScope: 'ALL' },
  fedramp_ao_demo_003: { id: 'usr_ao', name: 'Agency Authorizing Official Liaison', role: 'AGENCY_AO_LIAISON', agencyScope: 'ALL' },
  fedramp_eng_demo_004: { id: 'usr_eng', name: 'Cloud Security Engineer', role: 'CLOUD_SEC_ENGINEER', agencyScope: 'ALL' },
  fedramp_dod_demo_005: { id: 'usr_dod', name: 'DoD DISA ConMon Liaison', role: 'DOD_DISA_LIAISON', agencyScope: 'DOD_DISA' },
  fedramp_aud_demo_006: { id: 'usr_aud', name: 'Independent Read-Only Auditor', role: 'AUDITOR', agencyScope: 'ALL' },
};

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const fiveDaysAgoIso = new Date(now.getTime() - 5 * 24 * 3600 * 1000).toISOString();
  const tenDaysAgoIso = new Date(now.getTime() - 10 * 24 * 3600 * 1000).toISOString();
  const inFortyDaysIso = new Date(now.getTime() + 40 * 24 * 3600 * 1000).toISOString();
  const inTwoYearsIso = new Date(now.getTime() + 730 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'FedRAMPForge',
      version: '1.0.0',
      createdAt: nowIso,
    },
    apiKeys: DEMO_API_KEYS,
    security: {},
    governance: {
      globalFreeze: { active: false, reason: null, updatedAt: nowIso, updatedBy: 'system' },
      lastRadarRunAt: null,
      lastRadarCertificate: null,
    },
    packages: [],
    controlStates: {},
    scans: [],
    poams: [],
    deviations: [],
    scrs: [],
    cryptoModules: [],
    waivers: [],
    portalInvites: [],
    portalRfis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const gsaPkg = {
    id: 'pkg_gsa_mod_001',
    fedrampId: 'FR230481920',
    name: 'AegisCloud Federal GovOps SaaS',
    csoOrgName: 'AegisCloud Federal Inc.',
    sponsoringAgency: 'General Services Administration (GSA)',
    agencyCode: 'GSA_FEDRAMP',
    authorizationType: 'AGENCY_ATO',
    impactLevel: 'MODERATE',
    fips199: categorizeFips199({ confidentiality: 'MODERATE', integrity: 'MODERATE', availability: 'MODERATE' }),
    regions: ['US_GOV_WEST_1', 'US_GOV_EAST_1'],
    usPersonOnly: true,
    threePaoOrgName: 'Coalfire Federal Advisory LLC',
    threePaoAccreditation: 'A2LA-3041-01',
    fedramp20xEnabled: true,
    ksiAutomatedFeedUrl: 'https://ksi.aegiscloud.example.gov/v1/feed',
    status: 'AUTHORIZED',
    conmonVersion: '2026-12',
    lastAnnualAssessmentAt: tenDaysAgoIso,
    atoIssuedAt: tenDaysAgoIso,
    atoCertificate: null,
    lastConMonCert: null,
    createdAt: tenDaysAgoIso,
    createdBy: 'usr_eng',
  };

  const dodPkg = {
    id: 'pkg_dod_high_002',
    fedrampId: 'FR240915331',
    name: 'SentinelMesh Sovereign Telemetry Cloud',
    csoOrgName: 'SentinelMesh Defense Systems Corp.',
    sponsoringAgency: 'DoD DISA / Joint Authorizing Office',
    agencyCode: 'DOD_DISA',
    authorizationType: 'AGENCY_ATO',
    impactLevel: 'HIGH',
    fips199: categorizeFips199({ confidentiality: 'HIGH', integrity: 'HIGH', availability: 'HIGH' }),
    regions: ['US_GOV_WEST_1', 'AZURE_USGOV_VIRGINIA'],
    usPersonOnly: true,
    threePaoOrgName: 'Schellman Federal 3PAO LLC',
    threePaoAccreditation: 'A2LA-3819-02',
    fedramp20xEnabled: true,
    ksiAutomatedFeedUrl: 'https://ksi.sentinelmesh.example.gov/v1/feed',
    status: 'AUTHORIZED',
    conmonVersion: '2026-12',
    lastAnnualAssessmentAt: tenDaysAgoIso,
    atoIssuedAt: tenDaysAgoIso,
    atoCertificate: null,
    lastConMonCert: null,
    createdAt: tenDaysAgoIso,
    createdBy: 'usr_dod',
  };

  const gsaCert = issueCertificate(state, 'FRAT1', {
    packageId: gsaPkg.id,
    fedrampId: gsaPkg.fedrampId,
    impactLevel: gsaPkg.impactLevel,
    agencyCode: gsaPkg.agencyCode,
    readinessBps: 10000,
    coreCoverageBps: 10000,
    ksiPassBps: 10000,
    certifiedBy: 'usr_ao',
    aoMemoRef: 'GSA-ATO-2026-001',
  });
  gsaPkg.atoCertificate = gsaCert.certificate;

  const dodCert = issueCertificate(state, 'FRAT1', {
    packageId: dodPkg.id,
    fedrampId: dodPkg.fedrampId,
    impactLevel: dodPkg.impactLevel,
    agencyCode: dodPkg.agencyCode,
    readinessBps: 10000,
    coreCoverageBps: 10000,
    ksiPassBps: 10000,
    certifiedBy: 'usr_ao',
    aoMemoRef: 'DISA-ATO-2026-002',
  });
  dodPkg.atoCertificate = dodCert.certificate;

  state.packages.push(gsaPkg, dodPkg);
  state.controlStates[gsaPkg.id] = {};
  state.controlStates[dodPkg.id] = {};

  // Seed all 4 mandatory monthly ConMon scan types for both packages (fresh, >=98% coverage)
  const scanTypes = [
    { type: 'OS_INFRA', tool: 'Tenable Nessus Federal 10.7', scanned: 248, total: 250 },
    { type: 'WEB_APP_DAST', tool: 'Burp Enterprise FedRAMP Edition', scanned: 20, total: 20 },
    { type: 'CONTAINER_IMAGE', tool: 'Aqua Trivy FIPS Scanner', scanned: 118, total: 120 },
    { type: 'DATABASE', tool: 'Tenable DB Compliance Audit', scanned: 32, total: 32 },
  ];
  for (const pkg of [gsaPkg, dodPkg]) {
    for (let i = 0; i < scanTypes.length; i += 1) {
      const st = scanTypes[i];
      state.scans.push({
        id: `scn_${pkg.id.slice(-3)}_${i + 1}`,
        packageId: pkg.id,
        agencyCode: pkg.agencyCode,
        scanType: st.type,
        scannerTool: st.tool,
        scannedAt: fiveDaysAgoIso,
        assetsScanned: st.scanned,
        totalAssets: st.total,
        assetCoverageBps: Math.floor((st.scanned * 10000) / st.total),
        highFindings: 0,
        moderateFindings: pkg.id === dodPkg.id && i === 0 ? 1 : 0,
        lowFindings: 1,
        evidenceSha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
        uploadedBy: 'usr_eng',
        createdAt: fiveDaysAgoIso,
      });
    }
  }

  // Seed one active (non-overdue) MODERATE POA&M on DoD High package
  state.poams.push({
    id: 'poam_dod_001',
    packageId: dodPkg.id,
    agencyCode: dodPkg.agencyCode,
    controlId: 'SI-2',
    cveId: 'CVE-2026-31842',
    title: 'Upgrade Container Base Libc Patch Level',
    weaknessDescription: 'Moderate advisory detected in worker base image during Dec 2026 ConMon scan',
    severity: 'MODERATE',
    isCisaKev: false,
    slaDays: 90,
    slaBasis: 'FedRAMP ConMon MODERATE (90d)',
    detectedAt: fiveDaysAgoIso,
    statutoryDueDate: new Date(Date.parse(fiveDaysAgoIso) + 90 * 24 * 3600 * 1000).toISOString(),
    scheduledCompletionDate: inFortyDaysIso,
    remediationBudgetCents: '450000',
    status: 'OPEN',
    createdAt: fiveDaysAgoIso,
    createdBy: 'usr_dod',
    closedAt: null,
    closedBy: null,
    closeoutCertificate: null,
  });

  // Seed FIPS 140-3 compliant & attested crypto modules for both packages
  const gsaCryptoCert = issueCertificate(state, 'FRCR1', {
    cryptoId: 'crp_gsa_001',
    packageId: gsaPkg.id,
    cmvpNumber: '#4759',
    standard: 'FIPS_140_3',
    securityLevel: 1,
    attestedBy: 'usr_ciso',
  });
  const dodCryptoCert = issueCertificate(state, 'FRCR1', {
    cryptoId: 'crp_dod_002',
    packageId: dodPkg.id,
    cmvpNumber: '#4812',
    standard: 'FIPS_140_3',
    securityLevel: 3,
    attestedBy: 'usr_ciso',
  });
  state.cryptoModules.push(
    {
      id: 'crp_gsa_001',
      packageId: gsaPkg.id,
      agencyCode: gsaPkg.agencyCode,
      moduleName: 'AWS-LC Cryptographic Module (FIPS 140-3)',
      vendor: 'Amazon Web Services',
      componentScope: 'DATA_IN_TRANSIT',
      cmvpNumber: '#4759',
      standard: 'FIPS_140_3',
      securityLevel: 1,
      fipsModeEnforced: true,
      algorithms: ['AES-256-GCM', 'TLS-1.3', 'SHA-384', 'ECDSA-P384'],
      cmvpTransitionMipId: null,
      validUntil: inTwoYearsIso,
      compliant: true,
      errors: [],
      warnings: [],
      status: 'ATTESTED',
      registeredBy: 'usr_eng',
      registeredAt: tenDaysAgoIso,
      attestedBy: 'usr_ciso',
      attestedAt: tenDaysAgoIso,
      certificate: gsaCryptoCert.certificate,
    },
    {
      id: 'crp_dod_002',
      packageId: dodPkg.id,
      agencyCode: dodPkg.agencyCode,
      moduleName: 'Thales Luna HSM FIPS 140-3 L3',
      vendor: 'Thales CPL',
      componentScope: 'DATA_AT_REST_KMS',
      cmvpNumber: '#4812',
      standard: 'FIPS_140_3',
      securityLevel: 3,
      fipsModeEnforced: true,
      algorithms: ['AES-256-GCM', 'SHA-256', 'SHA-512', 'ED25519'],
      cmvpTransitionMipId: null,
      validUntil: inTwoYearsIso,
      compliant: true,
      errors: [],
      warnings: [],
      status: 'ATTESTED',
      registeredBy: 'usr_dod',
      registeredAt: tenDaysAgoIso,
      attestedBy: 'usr_ciso',
      attestedAt: tenDaysAgoIso,
      certificate: dodCryptoCert.certificate,
    }
  );

  // Seed one approved adaptive SCR for GSA package
  state.scrs.push({
    id: 'scr_gsa_001',
    packageId: gsaPkg.id,
    agencyCode: gsaPkg.agencyCode,
    title: 'Routine Security Patch Rollout — Node.js Runtime Minor Release',
    description: 'Standard monthly OS/runtime patch inside existing GovCloud boundary without new interconnections',
    changeType: 'ADAPTIVE',
    siaRiskScore: 10,
    riskTier: 'LOW',
    requiresAoPreApproval: false,
    requires3paoSia: false,
    triggers: [],
    threePaoSiaRef: null,
    status: 'AUTO_NOTIFIED',
    proposedBy: 'usr_eng',
    proposedAt: fiveDaysAgoIso,
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  });

  // Seed External 3PAO Portal Invite (Demo PIN: 3PAO-2026)
  state.portalInvites.push({
    id: 'pinv_3pao_001',
    packageId: gsaPkg.id,
    fedrampId: gsaPkg.fedrampId,
    agencyCode: gsaPkg.agencyCode,
    portalRole: '3PAO_ASSESSOR',
    recipientOrg: 'Coalfire Federal Advisory LLC',
    recipientEmail: 'lead.assessor@coalfire-demo.example.gov',
    pinHash: hashPin('3PAO-2026'),
    status: 'ACTIVE',
    activeJtis: [],
    createdAt: tenDaysAgoIso,
    createdBy: 'usr_ciso',
  });

  // Seed encrypted ConMon Vault artifact
  storeVaultDocument(
    state,
    {
      packageId: gsaPkg.id,
      agencyCode: gsaPkg.agencyCode,
      docType: 'CONMON_SCAN_REPORT',
      sensitivityMarking: 'CUI//FEDRAMP-CONMON',
      title: 'Dec 2026 Monthly ConMon Executive Summary & RA-5 Scan Evidence',
      content: JSON.stringify({
        fedrampId: gsaPkg.fedrampId,
        period: '2026-12',
        osCoverage: '99.20%',
        highOpenFindings: 0,
        fips140Mode: 'ENFORCED',
      }),
    },
    DEMO_API_KEYS.fedramp_ciso_demo_002
  );

  appendAudit(state, 'FEDRAMPFORGE_INITIALIZED', { id: 'system', role: 'SYSTEM', agencyScope: 'ALL' }, {
    packages: state.packages.length,
    version: '1.0.0',
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createInitialState,
};
