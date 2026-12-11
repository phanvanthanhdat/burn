'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  sha256Hex,
  generateEd25519Keypair,
  generateVaultKey,
  appendAudit
} = require('./security');
const {
  createRopaActivity,
  createDpia,
  updateDpia,
  decideDpia,
  createTransfer,
  approveTransfer,
  createRetentionSchedule,
  createLegalHold,
  executeRetentionPurge,
  certifyRetentionPurge,
  storeEvidenceItem
} = require('./ropa-engine');
const { addDaysIso } = require('./privacy-engine');

function makeFixedKey(raw, label, role) {
  return {
    id: randomId('key'),
    label,
    role,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    active: true,
    createdAt: new Date().toISOString()
  };
}

function createSeedState() {
  const nowIso = new Date().toISOString();
  const signingKey = generateEd25519Keypair('pfk_primary_v1');
  const vaultKey = generateVaultKey('pfv_kek_v1');

  const demoKeys = {
    admin: 'pf_adm_demo_admin_privacyforge_2026_key_0001',
    dpo: 'pf_dpo_demo_dpo_privacyforge_2026_key_000002',
    process_owner: 'pf_own_demo_owner_privacyforge_2026_key_0003',
    auditor: 'pf_aud_demo_auditor_privacyforge_2026_key_04',
    observer: 'pf_obs_demo_observer_privacyforge_2026_key_5'
  };

  const state = {
    version: '1.0.0',
    org: {
      name: 'CloudPulse Technologies Ltd.',
      slug: 'cloudpulse-tech',
      dpoName: 'Dr. Elena Rostova, CIPP/E',
      dpoEmail: 'dpo@cloudpulse.io',
      supervisoryAuthority: 'CNIL (France) / ICO (UK) / MPS-A05 (Vietnam)',
      createdAt: nowIso
    },
    portalSecret: crypto.randomBytes(32).toString('hex'),
    activeSigningKid: signingKey.kid,
    signingKeys: [signingKey],
    activeVaultKid: vaultKey.kid,
    vaultKeys: [vaultKey],
    apiKeys: [
      makeFixedKey(demoKeys.admin, 'Primary Legal Ops Admin', 'admin'),
      makeFixedKey(demoKeys.dpo, 'Lead Data Protection Officer', 'dpo'),
      makeFixedKey(demoKeys.process_owner, 'Engineering Department Owner', 'process_owner'),
      makeFixedKey(demoKeys.auditor, 'External GDPR Regulator / Auditor', 'auditor'),
      makeFixedKey(demoKeys.observer, 'Executive Board Observer', 'observer')
    ],
    demoKeys,
    ropaActivities: [],
    dpias: [],
    transfers: [],
    retentionSchedules: [],
    legalHolds: [],
    purgeLogs: [],
    evidenceVault: [],
    portalLinks: [],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    lastSweepAt: null,
    lastReadinessCertificate: null,
    auditLog: []
  };

  appendAudit(state, 'system.initialized', 'system', 'org', state.org.slug, {
    orgName: state.org.name,
    signingKid: signingKey.kid,
    vaultKid: vaultKey.kid
  });

  // 1. Customer Billing & Subscriptions (Compliant)
  const actBilling = createRopaActivity(state, {
    code: 'ROPA-001',
    name: 'Customer Subscription Billing & Invoicing',
    department: 'Finance',
    ownerEmail: 'finance.lead@cloudpulse.io',
    role: 'controller',
    purposes: ['Contractual billing', 'VAT tax compliance', 'Fraud prevention'],
    lawfulBasis: 'contract',
    dataSubjectCategories: ['B2B Customer Contacts', 'Billing Administrators'],
    personalDataCategories: ['Full Name', 'Work Email', 'Billing Address', 'VAT ID', 'Masked Payment Token'],
    specialCategoryData: false,
    recipients: ['Stripe Payments Europe', 'External Tax Auditors'],
    subprocessors: ['Stripe Inc.', 'AWS Frankfurt (eu-central-1)'],
    retentionDays: 2555,
    retentionTrigger: 'invoice_issue_date',
    securityMeasures: ['TLS 1.3 in transit', 'AES-256 at rest', 'RBAC + MFA', 'SOC2 Type II'],
    jurisdictions: ['GDPR', 'UK_GDPR', 'CCPA'],
    estimatedSubjects: 18500,
    internalLegalNotes: 'PRIVILEGED COUNSEL MEMO: Statutory 7-year commercial invoice retention overrides erasure requests under Art. 17(3)(b).'
  }, 'admin@cloudpulse.io');

  // 2. AI Product Telemetry & Churn Scoring (Mandatory DPIA - Approved)
  const actAi = createRopaActivity(state, {
    code: 'ROPA-002',
    name: 'AI Usage Telemetry & Automated Churn Scoring',
    department: 'Engineering',
    ownerEmail: 'vp.eng@cloudpulse.io',
    role: 'controller',
    purposes: ['Product reliability analytics', 'Automated account health scoring'],
    lawfulBasis: 'legitimate_interests',
    legitimateInterestSummary: 'Minimized pseudonymous workspace telemetry balanced with opt-out controls',
    dataSubjectCategories: ['SaaS End Users', 'Workspace Admins'],
    personalDataCategories: ['Pseudonymous User ID', 'Feature Clickstream', 'IP Country', 'Session Metadata'],
    specialCategoryData: false,
    recipients: ['Internal Product Engineering'],
    subprocessors: ['AWS eu-central-1', 'Snowflake EU'],
    retentionDays: 180,
    retentionTrigger: 'event_timestamp',
    securityMeasures: ['Daily salted user pseudonymization', 'TLS 1.3', 'Row-level tenant isolation'],
    jurisdictions: ['GDPR', 'UK_GDPR', 'VN_PDPD'],
    estimatedSubjects: 120000,
    dpiaCriteria: {
      systematic_profiling: true,
      innovative_tech: true,
      high_volume_subjects: true
    },
    internalLegalNotes: 'PRIVILEGED COUNSEL MEMO: Ensure human review override before any automated account suspension.'
  }, 'admin@cloudpulse.io');

  // 3. Employee HR & Payroll (Special Category Art. 9 Health/Sick Leave)
  const actHr = createRopaActivity(state, {
    code: 'ROPA-003',
    name: 'Global Employee HR, Payroll & Sick-Leave Records',
    department: 'PeopleOps',
    ownerEmail: 'hr.director@cloudpulse.io',
    role: 'controller',
    purposes: ['Payroll execution', 'Statutory sick-leave administration', 'Tax withholding'],
    lawfulBasis: 'legal_obligation',
    dataSubjectCategories: ['Full-Time Employees', 'Contractors'],
    personalDataCategories: ['Government ID', 'Bank IBAN', 'Salary', 'Medical Leave Certificates'],
    specialCategoryData: true,
    specialCategoryCondition: 'employment_social_security',
    recipients: ['National Tax Authorities', 'Occupational Health Provider'],
    subprocessors: ['Deel Inc.'],
    retentionDays: 1825,
    retentionTrigger: 'employment_termination',
    securityMeasures: ['AES-256-GCM field encryption', 'HR-only RBAC', 'Hardware security keys'],
    jurisdictions: ['GDPR', 'VN_PDPD'],
    estimatedSubjects: 420,
    dpiaCriteria: {
      special_category_data: true,
      vulnerable_subjects: true
    },
    internalLegalNotes: 'PRIVILEGED COUNSEL MEMO: Medical certificates must be segregated from performance folders.'
  }, 'admin@cloudpulse.io');

  // 4. Customer Support Ticket Vault (Active Legal Hold)
  const actSupport = createRopaActivity(state, {
    code: 'ROPA-004',
    name: 'Customer Support & Incident Ticket Vault',
    department: 'Support',
    ownerEmail: 'support.lead@cloudpulse.io',
    role: 'processor',
    purposes: ['Technical troubleshooting', 'SLA support fulfillment'],
    lawfulBasis: 'contract',
    dataSubjectCategories: ['Customer Engineers', 'End Users'],
    personalDataCategories: ['Name', 'Email', 'Diagnostic Logs', 'Attachments'],
    specialCategoryData: false,
    recipients: ['CloudPulse Tier-2 Support'],
    subprocessors: ['AWS Frankfurt'],
    retentionDays: 365,
    retentionTrigger: 'ticket_closed_date',
    securityMeasures: ['Automated PII log scrubber', 'Encrypted S3 attachments', 'Zero-trust VPN'],
    jurisdictions: ['GDPR', 'CCPA'],
    estimatedSubjects: 34000,
    internalLegalNotes: 'PRIVILEGED COUNSEL MEMO: Preserve Acme Corp ticket threads under litigation hold LIT-2026-019.'
  }, 'admin@cloudpulse.io');

  // Approved DPIA for AI Telemetry
  const dpiaAi = createDpia(state, {
    activityId: actAi.id,
    title: 'DPIA-2026-01: AI Product Usage Telemetry & Churn Scoring',
    submittedBy: 'vp.eng@cloudpulse.io',
    necessityProportionality: 'Telemetry stripped of raw PII; salted daily identifiers prevent cross-site tracking.',
    dataFlowSummary: 'Web App -> EU Collector -> Pseudonymizer -> Snowflake EU -> 180d Auto-Purge',
    riskVectors: {
      unauthorized_access: { likelihood: 3, impact: 4 },
      unwanted_modification: { likelihood: 2, impact: 3 },
      data_loss_unavailability: { likelihood: 2, impact: 3 },
      excessive_collection_reidentification: { likelihood: 4, impact: 4 },
      unlawful_cross_border_disclosure: { likelihood: 3, impact: 4 }
    },
    mitigations: [
      { title: 'Daily rotating HMAC salt pseudonymization', category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.24 },
      { title: 'Strict EU-only Snowflake storage region lock', category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.18 },
      { title: 'Automated 180-day partition drop cron with DPO audit', category: 'organizational', status: 'IMPLEMENTED', effectiveness: 0.14 }
    ]
  }, 'vp.eng@cloudpulse.io');
  updateDpia(state, dpiaAi.id, { submitForReview: true }, 'vp.eng@cloudpulse.io');
  decideDpia(state, dpiaAi.id, {
    decision: 'APPROVED',
    reviewerEmail: state.org.dpoEmail,
    comments: 'Residual risk reduced to LOW; EU region pin and pseudonymization verified.'
  }, state.org.dpoEmail);

  // Pending DPIA for HR Special Category Data
  const dpiaHr = createDpia(state, {
    activityId: actHr.id,
    title: 'DPIA-2026-02: Employee Sick-Leave & Payroll Processing',
    submittedBy: 'hr.director@cloudpulse.io',
    necessityProportionality: 'Required for statutory employment law compliance across EU and Vietnam entities.',
    dataFlowSummary: 'Employee Upload -> HR Vault -> Regional Payroll -> 5y Statutory Archive',
    riskVectors: {
      unauthorized_access: { likelihood: 3, impact: 5 },
      unwanted_modification: { likelihood: 2, impact: 4 },
      data_loss_unavailability: { likelihood: 2, impact: 4 },
      excessive_collection_reidentification: { likelihood: 3, impact: 4 },
      unlawful_cross_border_disclosure: { likelihood: 3, impact: 5 }
    },
    mitigations: [
      { title: 'AES-256-GCM field-level encryption for medical notes', category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.22 },
      { title: 'Dual-admin HR vault unlock policy', category: 'organizational', status: 'IN_PROGRESS', effectiveness: 0.15 }
    ]
  }, 'hr.director@cloudpulse.io');
  updateDpia(state, dpiaHr.id, { submitForReview: true }, 'hr.director@cloudpulse.io');

  // Cross-Border Transfers
  const trUs = createTransfer(state, {
    activityId: actBilling.id,
    importerName: 'Stripe Inc. (US Billing Backoffice)',
    importerRole: 'processor',
    destinationCountry: 'US',
    transferMechanism: 'EU_SCC_2021',
    sccVersion: '2021/914 Module 2 (C2P)',
    supplementaryMeasures: ['e2e_encryption_customer_keys', 'tls_in_transit', 'access_transparency_log'],
    submittedBy: 'finance.lead@cloudpulse.io'
  }, 'finance.lead@cloudpulse.io');
  approveTransfer(state, trUs.id, { reviewerEmail: state.org.dpoEmail }, state.org.dpoEmail);

  const trUk = createTransfer(state, {
    activityId: actSupport.id,
    importerName: 'CloudPulse UK Support Desk Ltd.',
    importerRole: 'processor',
    destinationCountry: 'GB',
    transferMechanism: 'ADEQUACY',
    supplementaryMeasures: ['tls_in_transit'],
    submittedBy: 'support.lead@cloudpulse.io'
  }, 'support.lead@cloudpulse.io');
  approveTransfer(state, trUk.id, { reviewerEmail: state.org.dpoEmail }, state.org.dpoEmail);

  createTransfer(state, {
    activityId: actAi.id,
    importerName: 'APAC Analytics Mirror (Singapore)',
    importerRole: 'subprocessor',
    destinationCountry: 'SG',
    transferMechanism: 'EU_SCC_2021',
    supplementaryMeasures: ['pseudonymization', 'tls_in_transit'],
    submittedBy: 'vp.eng@cloudpulse.io',
    expiresAt: addDaysIso(nowIso, 18)
  }, 'vp.eng@cloudpulse.io');

  // Retention Schedules + Certified Purge + Legal Hold
  const schAi = createRetentionSchedule(state, {
    activityId: actAi.id,
    name: 'Clickstream Raw Events 180-Day Purge',
    targetSystem: 'snowflake-eu-telemetry',
    dataCategory: 'Pseudonymous Event Logs',
    retentionDays: 180,
    purgeCadenceDays: 30,
    deletionMethod: 'hard_delete',
    ownerEmail: 'vp.eng@cloudpulse.io'
  }, 'admin@cloudpulse.io');

  const purgeAi = executeRetentionPurge(state, schAi.id, {
    recordsEvaluated: 482000,
    recordsPurged: 142850,
    recordsRetainedLegalHold: 0,
    executionProofSummary: 'Snowflake partition drop events_2026_05 verified rowcount=142850',
    executedBy: 'vp.eng@cloudpulse.io'
  }, 'vp.eng@cloudpulse.io');
  certifyRetentionPurge(state, purgeAi.id, {
    certifiedBy: state.org.dpoEmail,
    verificationNotes: 'Verified Snowflake QUERY_HISTORY receipt and zero residual partitions.'
  }, state.org.dpoEmail);

  const schSupport = createRetentionSchedule(state, {
    activityId: actSupport.id,
    name: 'Closed Support Tickets 365-Day Purge',
    targetSystem: 'support-postgres-eu',
    dataCategory: 'Ticket Attachments & Transcripts',
    retentionDays: 365,
    purgeCadenceDays: 90,
    deletionMethod: 'crypto_shred',
    ownerEmail: 'support.lead@cloudpulse.io',
    nextPurgeDueAt: addDaysIso(nowIso, -5)
  }, 'admin@cloudpulse.io');

  createLegalHold(state, {
    scheduleId: schSupport.id,
    activityId: actSupport.id,
    caseReference: 'LIT-2026-019',
    reason: 'Enterprise SLA dispute preservation order covering Q2-Q3 support transcripts',
    placedBy: state.org.dpoEmail
  }, state.org.dpoEmail);

  createRetentionSchedule(state, {
    activityId: actBilling.id,
    name: 'Expired Billing Session Tokens 90-Day Purge',
    targetSystem: 'billing-redis-archive',
    dataCategory: 'Checkout Metadata',
    retentionDays: 90,
    purgeCadenceDays: 30,
    deletionMethod: 'hard_delete',
    ownerEmail: 'finance.lead@cloudpulse.io',
    nextPurgeDueAt: addDaysIso(nowIso, 7)
  }, 'admin@cloudpulse.io');

  // Encrypted Evidence Vault
  storeEvidenceItem(state, {
    title: 'Signed Stripe EU SCC 2021 Data Processing Addendum',
    category: 'dpa_scc_annex',
    entityType: 'transfer',
    entityId: trUs.id,
    content: 'EXECUTED DPA & EU SCC 2021/914 MODULE 2 | Counterparty: Stripe Payments Europe & Stripe Inc. | Effective: 2026-01-15 | Customer-Key E2E Addendum Confirmed.'
  }, state.org.dpoEmail);

  storeEvidenceItem(state, {
    title: 'Snowflake EU Telemetry Partition Drop Audit Log',
    category: 'purge_sql_proof',
    entityType: 'retention',
    entityId: purgeAi.id,
    content: 'QUERY_ID=01b9c82a-0001 | ALTER TABLE events DROP PARTITION 2026_05 | ROWS_DELETED=142850 | SHA256_RECEIPT=9b8e7c6d5a4f'
  }, 'vp.eng@cloudpulse.io');

  return state;
}

module.exports = { createSeedState };
