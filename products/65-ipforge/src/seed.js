'use strict';

const { createApiKey } = require('./security');
const { registerRepository, registerContributor, recordAssignment } = require('./assignment-engine');
const { disclosePriorInvention } = require('./conflict-engine');
const { createCleanRoomSession, recordAiProvenance, recordOssFinding } = require('./provenance-engine');
const { registerIpAsset } = require('./asset-engine');
const { createDiligencePack, createDiligencePortal } = require('./governance-engine');
const { storeVaultDocument } = require('./vault-engine');
const { runRadarSweep } = require('./radar-engine');

function seedDemoWorkspace(state) {
  if ((state.apiKeys || []).length > 0) {
    return null;
  }

  const adminKey = createApiKey(state, { name: 'Workspace Admin', role: 'admin', actorEmail: 'admin@novascale.io' });
  const gcKey = createApiKey(state, { name: 'General Counsel', role: 'general_counsel', actorEmail: 'gc@novascale.io' });
  const ipMgrKey = createApiKey(state, { name: 'IP Operations Manager', role: 'ip_manager', actorEmail: 'ip-ops@novascale.io' });
  const engKey = createApiKey(state, { name: 'VP Engineering', role: 'eng_lead', actorEmail: 'vp-eng@novascale.io' });
  const extKey = createApiKey(state, { name: 'Outside M&A Counsel', role: 'outside_counsel', actorEmail: 'counsel@wilson-demo.law' });
  const audKey = createApiKey(state, { name: 'Read-Only Auditor', role: 'auditor', actorEmail: 'auditor@novascale.io' });

  const adminActor = { role: 'admin', email: 'admin@novascale.io' };
  const gcActor = { role: 'general_counsel', email: 'gc@novascale.io' };
  const ipMgrActor = { role: 'ip_manager', email: 'ip-ops@novascale.io' };

  const repoCore = registerRepository(state, {
    id: 'repo_core_engine',
    name: 'novascale-core-engine',
    vcsUrl: 'https://github.com/novascale/novascale-core-engine',
    tier: 'tier_0_core',
    productLine: 'Distributed Consensus Engine',
    techDomains: ['distributed-systems', 'cryptography', 'consensus'],
    keywords: ['raft', 'merkle', 'wal', 'replication', 'storage-engine']
  }, adminActor);

  const repoApi = registerRepository(state, {
    id: 'repo_cloud_api',
    name: 'novascale-cloud-api',
    vcsUrl: 'https://github.com/novascale/novascale-cloud-api',
    tier: 'tier_1_product',
    productLine: 'Cloud Control Plane',
    techDomains: ['api-gateway', 'billing', 'rbac'],
    keywords: ['oauth', 'metering', 'graphql', 'webhooks']
  }, adminActor);

  const repoDocs = registerRepository(state, {
    id: 'repo_internal_cli',
    name: 'novascale-internal-cli',
    vcsUrl: 'https://github.com/novascale/novascale-internal-cli',
    tier: 'tier_2_internal',
    productLine: 'Internal Tooling',
    techDomains: ['devtools', 'cli'],
    keywords: ['scaffold', 'release-scripts']
  }, adminActor);

  // 1. Founder with pre-incorporation commits & executed Founder IP Assignment
  const founder = registerContributor(state, {
    id: 'ctr_elena_founder',
    fullName: 'Elena Vance',
    email: 'elena@novascale.io',
    gitHandle: 'evance',
    contributorType: 'founder',
    jurisdictionState: 'DE',
    hireOrStartDate: '2023-03-01',
    firstCommitDate: '2023-03-10',
    lastCommitDate: '2026-11-28',
    commitCount: 1420,
    repoIds: [repoCore.id, repoApi.id]
  }, ipMgrActor);

  recordAssignment(state, {
    contributorId: founder.id,
    agreementType: 'FOUNDER_IP_ASSIGNMENT',
    effectiveDate: '2023-06-15',
    signedDate: '2023-06-15',
    coversPriorWork: true,
    coversPreIncorporation: true,
    statutoryNoticeIncluded: true,
    assignmentText: 'Assignor hereby irrevocably assigns to NovaScale Systems, Inc. all pre-incorporation and present inventions, waives all moral rights, and grants limited power of attorney. Statutory invention notice under 19 Del. C. §805 acknowledged.'
  }, gcActor);

  // 2. California Staff Engineer with §2870 statutory notice & present-tense PIIA
  const staffEng = registerContributor(state, {
    id: 'ctr_marcus_staff',
    fullName: 'Marcus Chen',
    email: 'marcus@novascale.io',
    gitHandle: 'mchen',
    contributorType: 'employee',
    jurisdictionState: 'CA',
    hireOrStartDate: '2024-01-15',
    firstCommitDate: '2024-01-18',
    lastCommitDate: '2026-12-01',
    commitCount: 980,
    repoIds: [repoCore.id]
  }, ipMgrActor);

  recordAssignment(state, {
    contributorId: staffEng.id,
    agreementType: 'PIIA',
    effectiveDate: '2024-01-15',
    signedDate: '2024-01-15',
    coversPriorWork: false,
    statutoryNoticeIncluded: true,
    assignmentText: 'Employee hereby assigns all right, title, and interest in Company Inventions to NovaScale Systems, Inc., waives all moral rights, and grants power of attorney. California Labor Code §2870 statutory notice is attached as Exhibit B.'
  }, gcActor);

  // 3. Independent Contractor with valid present-tense CONTRACTOR_WORK_FOR_HIRE
  const contractorClean = registerContributor(state, {
    id: 'ctr_priya_contractor',
    fullName: 'Priya Nair',
    email: 'priya@nair-consulting.io',
    gitHandle: 'pnair',
    contributorType: 'contractor',
    jurisdictionState: 'NY',
    hireOrStartDate: '2025-02-01',
    firstCommitDate: '2025-02-05',
    lastCommitDate: '2026-10-12',
    commitCount: 310,
    repoIds: [repoApi.id]
  }, ipMgrActor);

  recordAssignment(state, {
    contributorId: contractorClean.id,
    agreementType: 'CONTRACTOR_WORK_FOR_HIRE',
    effectiveDate: '2025-02-01',
    signedDate: '2025-02-01',
    coversPriorWork: true,
    assignmentText: 'Contractor hereby irrevocably assigns to NovaScale Systems, Inc. all deliverables and work product created under SOW-2025-02, waives all moral rights, and appoints Company as attorney-in-fact.'
  }, gcActor);

  // 4. Internal Tooling Employee (clean)
  const devops = registerContributor(state, {
    id: 'ctr_sam_devops',
    fullName: 'Samir Patel',
    email: 'samir@novascale.io',
    gitHandle: 'spatel',
    contributorType: 'employee',
    jurisdictionState: 'TX',
    hireOrStartDate: '2024-07-01',
    firstCommitDate: '2024-07-03',
    lastCommitDate: '2026-11-20',
    commitCount: 240,
    repoIds: [repoDocs.id, repoApi.id]
  }, ipMgrActor);

  recordAssignment(state, {
    contributorId: devops.id,
    agreementType: 'PIIA',
    effectiveDate: '2024-07-01',
    signedDate: '2024-07-01',
    assignmentText: 'Employee hereby assigns all inventions to NovaScale Systems, Inc., waives moral rights, and grants power of attorney.'
  }, gcActor);

  // Prior Invention Carve-Out (low-overlap personal hobby project, already cleared)
  disclosePriorInvention(state, {
    id: 'pinv_hobby_audio',
    contributorId: staffEng.id,
    title: 'Modular Synthesizer DSP Filter Library',
    description: 'Open-source C++ audio filter plugins built in 2021 for personal music production.',
    creationYear: 2021,
    techDomains: ['audio-dsp', 'music-synthesis'],
    keywords: ['vst3', 'oscillator', 'biquad'],
    status: 'cleared_no_overlap',
    counselReviewNotes: 'Zero overlap with distributed consensus or cloud control plane.'
  }, gcActor);

  // Clean-Room Session (in progress)
  createCleanRoomSession(state, {
    id: 'crm_wal_codec',
    name: 'Clean-Room Binary WAL Codec Re-Implementation',
    repoId: repoCore.id,
    referenceTarget: 'Legacy GPL-3.0 Binary Log Parser',
    specificationTeam: ['spec-arch@novascale.io'],
    implementationTeam: ['clean-impl@novascale.io'],
    functionalSpecSummary: 'Black-box wire-format functional specification defining frame checksums and crash-recovery invariants.'
  }, ipMgrActor);

  // AI Provenance (compliant enterprise indemnified tool)
  recordAiProvenance(state, {
    id: 'aip_core_v2',
    repoId: repoCore.id,
    releaseTag: 'v2.4.0',
    toolName: 'Enterprise Copilot Business',
    licenseTier: 'enterprise_indemnified',
    trainingOptOut: true,
    estimatedAiLocPctBps: 1850,
    humanSubstantialModificationVerified: true
  }, ipMgrActor);

  // Permissive OSS finding (clean baseline)
  recordOssFinding(state, {
    id: 'oss_mit_fasthttp',
    repoId: repoApi.id,
    packageName: 'fast-router',
    version: '3.2.1',
    spdxLicense: 'MIT',
    linkageMode: 'linked_library',
    status: 'open'
  }, ipMgrActor);

  // Formal IP Assets (all aligned to NovaScale Systems, Inc. in baseline)
  registerIpAsset(state, {
    id: 'ipa_pat_consensus',
    assetType: 'patent_utility',
    title: 'Deterministic Zero-Copy Raft Log Compaction System',
    registrationNumber: 'US-18/492,104',
    jurisdiction: 'USPTO',
    registeredOwner: 'NovaScale Systems, Inc.',
    filingDate: '2024-09-12',
    renewalOrConversionDate: '2028-09-12',
    criticality: 'critical',
    assignmentRecordedWithOffice: true
  }, gcActor);

  registerIpAsset(state, {
    id: 'ipa_tm_novascale',
    assetType: 'trademark',
    title: 'NOVASCALE (Class 9 & 42)',
    registrationNumber: 'USPTO-98102445',
    jurisdiction: 'USPTO',
    registeredOwner: 'NovaScale Systems, Inc.',
    filingDate: '2023-08-01',
    renewalOrConversionDate: '2029-08-01',
    criticality: 'high',
    assignmentRecordedWithOffice: true
  }, gcActor);

  // M&A Series B Diligence Pack
  const pack = createDiligencePack(state, {
    id: 'pack_series_b_2026',
    name: 'Series B Financing & IP Indemnification Diligence Pack',
    packType: 'series_a_c_financing',
    counterpartyName: 'Sequoia-Demo Venture Counsel LLP',
    targetCloseDate: '2026-12-31',
    repoIds: [repoCore.id, repoApi.id, repoDocs.id],
    internalLegalNotes: 'CONFIDENTIAL PRIVILEGED ATTORNEY-CLIENT NOTE: Verify contractor SOW-2025-02 before closing.'
  }, ipMgrActor);

  // Encrypted Vault Document
  storeVaultDocument(state, {
    title: 'Elena Vance — Executed Founder IP Assignment (2023-06-15)',
    docType: 'founder_ip_assignment',
    contributorId: founder.id,
    packId: pack.id,
    legalHold: true,
    legalHoldReason: 'Series B M&A Chain-of-Title Permanent Preservation',
    content: 'FOUNDER IP ASSIGNMENT: Elena Vance hereby irrevocably assigns all pre-incorporation software inventions to NovaScale Systems, Inc. SSN-Ref: 123-45-6789 (Vault Encrypted Only).'
  }, gcActor);

  // Zero-Leakage M&A Diligence Portal
  createDiligencePortal(state, {
    packId: pack.id,
    slug: 'ma-series-b-2026',
    buyerFirmName: 'Sequoia-Demo Venture Counsel LLP',
    pin: '20264090'
  }, gcActor);

  // Initial Radar Sweep
  runRadarSweep(state, adminActor, { force: true });

  return {
    adminKey: adminKey.rawKey,
    generalCounselKey: gcKey.rawKey,
    ipManagerKey: ipMgrKey.rawKey,
    engLeadKey: engKey.rawKey,
    outsideCounselKey: extKey.rawKey,
    auditorKey: audKey.rawKey,
    portalSlug: 'ma-series-b-2026',
    portalPin: '20264090',
    packId: pack.id
  };
}

module.exports = { seedDemoWorkspace };
