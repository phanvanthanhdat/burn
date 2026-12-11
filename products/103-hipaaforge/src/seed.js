'use strict';

const { ensureSigningKeys, issueCertificate, hashPin, appendAudit } = require('./security');
const {
  HIPAA_CONTROLS_CATALOG,
  MANDATORY_BAA_CLAUSES,
  classifyHipaaEntity,
  scoreSraRisk,
  lintBaaClauses,
  adjudicateBreachLoProCo,
  evaluateRestoreDrill,
} = require('./hipaa-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const isoNow = now.toISOString();
  const futureYear = new Date(now.getTime() + 365 * 86400 * 1000).toISOString();
  const past45Days = new Date(now.getTime() - 45 * 86400 * 1000).toISOString();
  const past15Days = new Date(now.getTime() - 15 * 86400 * 1000).toISOString();

  const state = {
    meta: {
      product: 'HIPAAForge',
      version: '1.0.0',
      standard: 'US HIPAA Security Rule (45 CFR Part 164 — 2025/2026 NPRM) & HITECH Act',
      createdAt: isoNow,
    },
    apiKeys: [
      { key: 'hipaa_adm_demo_001', id: 'usr_admin', name: 'Platform Compliance Admin', role: 'ADMIN', entityScope: 'ALL' },
      { key: 'hipaa_sec_demo_002', id: 'usr_sec_officer', name: 'Dr. Elena Vance (HIPAA Security Officer)', role: 'SECURITY_OFFICER', entityScope: 'ALL' },
      { key: 'hipaa_prv_demo_003', id: 'usr_prv_officer', name: 'Marcus Thorne (HIPAA Privacy Officer)', role: 'PRIVACY_OFFICER', entityScope: 'ALL' },
      { key: 'hipaa_eng_demo_004', id: 'usr_clin_eng', name: 'Priya Nair (Clinical Cloud Security Engineer)', role: 'CLINICAL_IT_ENGINEER', entityScope: 'ALL' },
      { key: 'hipaa_site_demo_005', id: 'usr_midwest_liaison', name: 'Jordan Brooks (Midwest Clinics Liaison)', role: 'CLINIC_SITE_LIAISON', entityScope: 'MIDWEST_CLINICS' },
      { key: 'hipaa_aud_demo_006', id: 'usr_auditor', name: 'External HIPAA Assessor (Read-Only)', role: 'AUDITOR', entityScope: 'ALL' },
    ],
    governance: {
      globalFreeze: { active: false, reason: null, updatedAt: isoNow, updatedBy: 'system' },
    },
    entities: [],
    controlStates: {},
    risks: [],
    baas: [],
    breaches: [],
    accessReviews: [],
    restoreDrills: [],
    waivers: [],
    portalInvites: [],
    portalRfis: [],
    webhooks: [],
    webhookDeliveries: [],
    radar: { lastRunAt: null, runCount: 0, lastCertificate: null, results: [] },
    auditLog: [],
  };

  ensureSigningKeys(state);

  // Entity 1: Meridian TeleHealth Cloud (Business Associate) — Fully Compliant PASS Gate
  const ent1 = {
    id: 'ent_telehealth_001',
    name: 'Meridian TeleHealth Cloud (BA)',
    entityType: 'BUSINESS_ASSOCIATE',
    entityScope: 'TELEHEALTH_BA',
    ein: '84-2910482',
    npi: '1457829103', // Valid CMS Luhn NPI (80840 prefix mod 10 = 0)
    securityOfficer: 'Dr. Elena Vance',
    privacyOfficer: 'Marcus Thorne',
    ePhiEnclaveDescription: 'AWS HIPAA-Eligible VPC with KMS AES-256-GCM ePHI RDS & FHIR API',
    annualEphiRecords: 620000,
    usesSubcontractors: true,
    classification: classifyHipaaEntity({
      entityType: 'BUSINESS_ASSOCIATE',
      storesEphi: true,
      usesSubcontractors: true,
      annualEphiRecords: 620000,
    }),
    status: 'SRA_CERTIFIED',
    lastSraCertifiedAt: past15Days,
    sraCertificate: null,
    createdAt: past45Days,
    createdBy: 'usr_clin_eng',
  };

  // Entity 2: Midwest Regional Clinics EHR (Covered Entity Provider) — Realistic BLOCKED Gate
  const ent2 = {
    id: 'ent_midwest_002',
    name: 'Midwest Regional Clinics EHR (CE)',
    entityType: 'COVERED_ENTITY_PROVIDER',
    entityScope: 'MIDWEST_CLINICS',
    ein: '36-4819205',
    npi: '1760482913', // Valid CMS Luhn NPI (80840 prefix mod 10 = 0)
    securityOfficer: 'Jordan Brooks',
    privacyOfficer: 'Marcus Thorne',
    ePhiEnclaveDescription: 'Multi-Clinic On-Prem & Hybrid EHR Imaging Cluster',
    annualEphiRecords: 185000,
    usesSubcontractors: true,
    classification: classifyHipaaEntity({
      entityType: 'COVERED_ENTITY_PROVIDER',
      storesEphi: true,
      usesSubcontractors: true,
      annualEphiRecords: 185000,
    }),
    status: 'PENDING_SRA',
    lastSraCertifiedAt: null,
    sraCertificate: null,
    createdAt: past45Days,
    createdBy: 'usr_midwest_liaison',
  };

  state.entities.push(ent1, ent2);

  // Control states: ent1 100% implemented, ent2 missing MFA & Encryption NPRM mandates
  state.controlStates[ent1.id] = {};
  state.controlStates[ent2.id] = {};
  for (const ctrl of HIPAA_CONTROLS_CATALOG) {
    state.controlStates[ent1.id][ctrl.id] = {
      status: 'VERIFIED_BY_ASSESSOR',
      evidenceRef: `EVD-${ctrl.id.replace(/[^A-Z0-9]/gi, '')}-2026`,
      owner: 'usr_sec_officer',
      updatedAt: past15Days,
      updatedBy: 'usr_sec_officer',
    };
    const isGap = ctrl.id === '164.312(d)' || ctrl.id === '164.312(a)(2)(iv)' || ctrl.id === 'NPRM-2025-SEG-NET';
    state.controlStates[ent2.id][ctrl.id] = {
      status: isGap ? 'NON_COMPLIANT' : 'IMPLEMENTED',
      evidenceRef: isGap ? '' : `MW-EVD-${ctrl.id.replace(/[^A-Z0-9]/gi, '')}`,
      owner: 'usr_midwest_liaison',
      updatedAt: past15Days,
      updatedBy: 'usr_midwest_liaison',
    };
  }

  ent1.sraCertificate = issueCertificate(state, 'HPRA1', {
    entityId: ent1.id,
    entityName: ent1.name,
    entityType: ent1.entityType,
    ein: ent1.ein,
    npi: ent1.npi,
    readinessPct: '100.00',
    nprmReadinessPct: '100.00',
    methodology: 'NIST SP 800-30 Rev. 1 / 45 CFR §164.308(a)(1)(ii)(A)',
    certifiedBy: 'usr_sec_officer',
  });

  // Seed Risks
  const rsk1Score = scoreSraRisk({
    likelihood: 2,
    impact: 2,
    identifiedAt: past15Days,
    remediationBudgetCents: '450000',
    status: 'CLOSED',
  });
  const rsk1Cert = issueCertificate(state, 'HPRM1', {
    riskId: 'rsk_tele_001',
    entityId: ent1.id,
    controlId: '164.312(e)(2)(ii)',
    severity: rsk1Score.severity,
    remediationEvidenceRef: 'TLS13-ENFORCED-QUALYS-APLUS',
    closedBy: 'usr_sec_officer',
  });
  state.risks.push({
    id: 'rsk_tele_001',
    entityId: ent1.id,
    entityScope: ent1.entityScope,
    controlId: '164.312(e)(2)(ii)',
    assetName: 'FHIR Ingestion Gateway',
    title: 'Legacy TLS 1.1 cipher suite disabled and verified on patient intake API',
    description: 'Hardened ingress policy to TLS 1.3 only per NIST SP 800-52 Rev. 2',
    ...rsk1Score,
    status: 'CLOSED',
    overdue: false,
    remediationEvidenceRef: 'TLS13-ENFORCED-QUALYS-APLUS',
    createdAt: past45Days,
    createdBy: 'usr_clin_eng',
    closedAt: past15Days,
    closedBy: 'usr_sec_officer',
    closeoutCertificate: rsk1Cert,
  });

  const rsk2Score = scoreSraRisk({
    likelihood: 4,
    impact: 4,
    identifiedAt: past45Days, // 45 days ago > 30d HIGH SLA -> OVERDUE!
    remediationBudgetCents: '2850000',
    status: 'OPEN',
  });
  state.risks.push({
    id: 'rsk_mw_002',
    entityId: ent2.id,
    entityScope: ent2.entityScope,
    controlId: '164.312(d)',
    assetName: 'Clinic PACS Imaging Portal',
    title: 'Missing phishing-resistant MFA on remote radiology ePHI portal',
    description: 'Remote clinician web portal lacks FIDO2/WebAuthn MFA required by 2025 HIPAA NPRM',
    ...rsk2Score,
    status: 'OPEN',
    createdAt: past45Days,
    createdBy: 'usr_midwest_liaison',
    closedAt: null,
    closedBy: null,
    closeoutCertificate: null,
  });

  // Seed BAAs
  const baa1Lint = lintBaaClauses({
    clauses: MANDATORY_BAA_CLAUSES,
    breachNoticeHours: 24,
    subcontractorFlowDownRequired: true,
    expiresAt: futureYear,
  });
  const baa1Cert = issueCertificate(state, 'HPBA1', {
    baaId: 'baa_tele_001',
    entityId: ent1.id,
    counterpartyName: 'Amazon Web Services (HIPAA BAA)',
    counterpartyEin: '91-1646860',
    relationshipRole: 'SUBCONTRACTOR_BA',
    breachNoticeHours: 24,
    expiresAt: futureYear,
    counterSignedBy: 'usr_prv_officer',
  });
  state.baas.push({
    id: 'baa_tele_001',
    entityId: ent1.id,
    entityScope: ent1.entityScope,
    counterpartyName: 'Amazon Web Services (HIPAA BAA)',
    counterpartyEin: '91-1646860',
    relationshipRole: 'SUBCONTRACTOR_BA',
    parentBaaId: null,
    ePhiCategories: ['CLOUD_STORAGE', 'RDS_EPHI', 'KMS_ENCRYPTION'],
    clauses: [...MANDATORY_BAA_CLAUSES],
    breachNoticeHours: 24,
    subcontractorFlowDownRequired: true,
    clausesCompliant: baa1Lint.compliant,
    lintReport: baa1Lint,
    expiresAt: futureYear,
    status: 'EXECUTED',
    createdAt: past45Days,
    createdBy: 'usr_clin_eng',
    executedAt: past15Days,
    executedBy: 'usr_prv_officer',
    counterpartySignatory: 'AWS Healthcare Legal',
    baaCertificate: baa1Cert,
  });

  const baa2Clauses = MANDATORY_BAA_CLAUSES.filter((c) => c !== 'SUBCONTRACTOR_FLOWDOWN' && c !== 'NPRM_24H_CONTINGENCY_NOTICE');
  const baa2Lint = lintBaaClauses({
    clauses: baa2Clauses,
    breachNoticeHours: 72,
    subcontractorFlowDownRequired: true,
    expiresAt: futureYear,
  });
  state.baas.push({
    id: 'baa_mw_002',
    entityId: ent2.id,
    entityScope: ent2.entityScope,
    counterpartyName: 'Heartland RCM Billing Services LLC',
    counterpartyEin: '47-8291034',
    relationshipRole: 'BUSINESS_ASSOCIATE',
    parentBaaId: null,
    ePhiCategories: ['CLAIMS_837', 'REMITTANCE_835'],
    clauses: baa2Clauses,
    breachNoticeHours: 72,
    subcontractorFlowDownRequired: true,
    clausesCompliant: baa2Lint.compliant,
    lintReport: baa2Lint,
    expiresAt: futureYear,
    status: 'PENDING_EXECUTION',
    createdAt: past15Days,
    createdBy: 'usr_midwest_liaison',
    executedAt: null,
    executedBy: null,
    baaCertificate: null,
  });

  // Seed Breaches: ent1 Safe-Harbor Encrypted Laptop Exempt; ent2 Major >=500 Breach Pending OCR Notice
  const brc1Eval = adjudicateBreachLoProCo({
    individualsAffected: 1200,
    discoveredAt: past15Days,
    encryptedNistSafeHarbor: true,
    encryptionKeyCompromised: false,
    natureAndExtentOfPhi: 'FULL_EHR_RECORD',
    unauthorizedPerson: 'UNAUTHORIZED_PUBLIC',
    actuallyAcquiredOrViewed: 'NO_FORENSICALLY_PROVEN',
    mitigationExtent: 'IMMEDIATE_RECALL_VERIFIED',
  });
  const brc1Cert = issueCertificate(state, 'HPBR1', {
    breachId: 'brc_tele_001',
    entityId: ent1.id,
    determination: brc1Eval.determination,
    compromiseProbabilityScore: brc1Eval.compromiseProbabilityScore,
    individualsAffected: brc1Eval.individualsAffected,
    isMajorBreach500Plus: false,
    hhsOcrTrackingNumber: null,
    certifiedBy: 'usr_prv_officer',
  });
  state.breaches.push({
    id: 'brc_tele_001',
    entityId: ent1.id,
    entityScope: ent1.entityScope,
    incidentTitle: 'Lost BitLocker AES-256 encrypted nurse workstation (Safe Harbor Exempt)',
    summary: 'MDM verified full-disk NIST SP 800-111 AES-256 encryption and remote wipe completed; keys not compromised.',
    encryptedNistSafeHarbor: true,
    encryptionKeyCompromised: false,
    ...brc1Eval,
    hhsOcrSubmittedAt: null,
    hhsOcrTrackingNumber: null,
    mediaNotifiedAt: null,
    individualsNotifiedAt: null,
    status: 'CLOSED_SAFE_HARBOR_EXEMPT',
    createdAt: past15Days,
    createdBy: 'usr_clin_eng',
    certifiedAt: past15Days,
    certifiedBy: 'usr_prv_officer',
    breachCertificate: brc1Cert,
  });

  const brc2Eval = adjudicateBreachLoProCo({
    individualsAffected: 1850,
    discoveredAt: past15Days,
    encryptedNistSafeHarbor: false,
    encryptionKeyCompromised: false,
    natureAndExtentOfPhi: 'CLINICAL_DIAGNOSIS_SSN',
    unauthorizedPerson: 'EXTERNAL_RANSOMWARE_ACTOR',
    actuallyAcquiredOrViewed: 'YES_EXFILTRATED',
    mitigationExtent: 'PARTIAL',
    cmpTier: 'TIER_3_WILLFUL_CORRECTED',
  });
  state.breaches.push({
    id: 'brc_mw_002',
    entityId: ent2.id,
    entityScope: ent2.entityScope,
    incidentTitle: 'Unauthorized SFTP export from clinic billing staging share (>=500 individuals)',
    summary: 'Forensics confirmed external exfiltration of unencrypted billing demographics; OCR & media draft in progress.',
    encryptedNistSafeHarbor: false,
    encryptionKeyCompromised: false,
    ...brc2Eval,
    hhsOcrSubmittedAt: null,
    hhsOcrTrackingNumber: null,
    mediaNotifiedAt: null,
    individualsNotifiedAt: null,
    status: 'UNDER_LOPROCO_REVIEW',
    createdAt: past15Days,
    createdBy: 'usr_midwest_liaison',
    certifiedAt: null,
    certifiedBy: null,
    breachCertificate: null,
  });

  // Seed Access Reviews
  const acr1Cert = issueCertificate(state, 'HPMN1', {
    reviewId: 'acr_tele_001',
    entityId: ent1.id,
    reviewPeriod: '2026-Q4',
    terminatedWithin24hPct: '100.00',
    mfaEnforcedPct: 100,
    attestedBy: 'usr_sec_officer',
  });
  state.accessReviews.push({
    id: 'acr_tele_001',
    entityId: ent1.id,
    entityScope: ent1.entityScope,
    reviewPeriod: '2026-Q4',
    totalEphiUsers: 84,
    excessPrivilegeCount: 0,
    terminatedCount: 6,
    terminatedWithin24hCount: 6,
    terminatedWithin24hPct: '100.00',
    mfaEnforcedPct: 100,
    compliant: true,
    status: 'ATTESTED',
    createdAt: past15Days,
    createdBy: 'usr_clin_eng',
    attestedAt: past15Days,
    attestedBy: 'usr_sec_officer',
    accessCertificate: acr1Cert,
  });

  // Seed 72h Restore Drills
  const drl1Eval = evaluateRestoreDrill({
    actualRtoHours: 4.5,
    immutableBackupVerified: true,
    checksumIntegrityVerified: true,
    executedAt: past15Days,
  });
  const drl1Cert = issueCertificate(state, 'HPDR1', {
    drillId: 'drl_tele_001',
    entityId: ent1.id,
    systemName: 'Meridian FHIR ePHI Aurora Cluster',
    actualRtoHours: 4.5,
    maxAllowedRtoHours: 72,
    certifiedBy: 'usr_sec_officer',
  });
  state.restoreDrills.push({
    id: 'drl_tele_001',
    entityId: ent1.id,
    entityScope: ent1.entityScope,
    systemName: 'Meridian FHIR ePHI Aurora Cluster',
    backupSnapshotId: 'snap-airgap-20261122',
    ...drl1Eval,
    status: 'CERTIFIED',
    createdAt: past15Days,
    createdBy: 'usr_clin_eng',
    certifiedAt: past15Days,
    certifiedBy: 'usr_sec_officer',
    drillCertificate: drl1Cert,
  });

  // Seed 6-Year AES-256-GCM ePHI-Safe Vault Doc
  storeVaultDocument(
    state,
    {
      entityId: ent1.id,
      entityScope: ent1.entityScope,
      docType: 'ANNUAL_SRA_REPORT',
      sensitivityMarking: 'HIPAA-CONFIDENTIAL//NO-RAW-PHI',
      title: '2026 Annual HIPAA Security Risk Analysis Report — Meridian TeleHealth',
      content: JSON.stringify({
        sraCycle: '2026',
        methodology: 'NIST SP 800-30 Rev. 1',
        controlsAssessed: 24,
        nprmReadinessPct: '100.00',
        signedBy: 'Dr. Elena Vance',
      }),
    },
    { id: 'usr_sec_officer', role: 'SECURITY_OFFICER', entityScope: 'ALL' }
  );

  // Seed Zero-Leakage External HHS OCR / Covered-Entity Portal Invite (PIN: OCR-2026)
  state.portalInvites.push({
    id: 'pinv_ocr_001',
    entityId: ent1.id,
    entityScope: ent1.entityScope,
    assessorName: 'Rachel Kim (HHS OCR Regional Investigator)',
    assessorRole: 'HHS_OCR_INVESTIGATOR',
    organization: 'US HHS Office for Civil Rights — Region V',
    pinHash: hashPin('OCR-2026'),
    status: 'ACTIVE',
    activeJtis: [],
    createdAt: past15Days,
    createdBy: 'usr_sec_officer',
    revokedAt: null,
  });

  appendAudit(state, 'HIPAAFORGE_INITIALIZED', { id: 'system', role: 'SYSTEM', entityScope: 'ALL' }, {
    entitiesSeeded: 2,
    controlsCatalogSize: HIPAA_CONTROLS_CATALOG.length,
  });

  return state;
}

module.exports = { createInitialState };
