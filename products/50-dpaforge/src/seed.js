'use strict';

const { hashPin, signToken } = require('./security');
const {
  createTemplate,
  createAgreement,
  sendAgreementToCustomer,
  recordCustomerSignature,
  counterSignAndExecuteDpa,
  updateTomsCatalog
} = require('./dpa-engine');
const {
  registerSubprocessor,
  publishSubprocessorNotice,
  fileCustomerObjection,
  addSubscriber
} = require('./subprocessor-engine');
const { storeVaultDocument } = require('./vault-engine');
const { issueWorkspacePostureCertificate } = require('./radar-engine');

function seedDemoWorkspace(store) {
  if (store.state.apiKeys.length > 0 || store.state.agreements.length > 0) {
    return null;
  }

  // 1. Seed 6 RBAC Demo API Keys
  const adminKey = store.createApiKey({ name: 'Workspace Admin Master Key', role: 'admin', createdBy: 'seed' });
  const dpoKey = store.createApiKey({ name: 'Elena Lindqvist (DPO)', role: 'dpo', createdBy: 'seed' });
  const legalKey = store.createApiKey({ name: 'Marcus Vance (Legal Counsel)', role: 'legal_counsel', createdBy: 'seed' });
  const revopsKey = store.createApiKey({ name: 'Hannah Chen (RevOps Deal Desk)', role: 'revops', createdBy: 'seed' });
  const secKey = store.createApiKey({ name: 'Raj Patel (Security Lead)', role: 'security_lead', createdBy: 'seed' });
  const obsKey = store.createApiKey({ name: 'External Privacy Auditor', role: 'observer', createdBy: 'seed' });

  // 2. Seed Annex II Technical & Organizational Measures (TOMs)
  updateTomsCatalog(
    store,
    [
      {
        code: 'TOM-01',
        category: 'Encryption in Transit & at Rest',
        control: 'TLS 1.3 enforced on all external endpoints with HSTS; AES-256-GCM authenticated encryption at rest with per-workspace key rotation.',
        standardRef: 'GDPR Art. 32(1)(a) / SOC2 CC6.1'
      },
      {
        code: 'TOM-02',
        category: 'Access Control & Least Privilege',
        control: 'Hardware-backed MFA, RBAC role separation, just-in-time production elevation, and quarterly user access certifications.',
        standardRef: 'SOC2 CC6.2 / ISO 27001 A.5.18'
      },
      {
        code: 'TOM-03',
        category: 'Multi-Tenant Logical Isolation',
        control: 'Strict tenant-scoped query enforcement, cryptographic AAD key binding, and zero-leakage customer portal tokens with instant JTI revocation.',
        standardRef: 'GDPR Art. 25 / ISO 27001 A.8.12'
      },
      {
        code: 'TOM-04',
        category: 'Incident Response & Breach Notification',
        control: '24/7 security monitoring, documented 72-hour regulatory incident playbook, and immutable SHA-256 hash-chained audit logging.',
        standardRef: 'GDPR Art. 33 / SOC2 CC7.3'
      },
      {
        code: 'TOM-05',
        category: 'Business Continuity & Secure Deletion',
        control: 'Daily encrypted geo-redundant backups tested quarterly (RPO < 1h, RTO < 4h) and cryptographic erasure upon customer contract termination.',
        standardRef: 'SOC2 A1.3 / GDPR Art. 28(3)(g)'
      }
    ],
    'security@vertexcloud.example'
  );

  // 3. Seed 3 Legal DPA Templates
  const standardTpl = createTemplate(
    store,
    {
      name: 'Standard Global B2B SaaS DPA (GDPR + EU SCC + UK IDTA + CCPA)',
      version: '2026.2',
      jurisdictions: ['EU', 'UK', 'CH', 'US'],
      defaultRole: 'controller',
      body: [
        'DATA PROCESSING AGREEMENT — Reference {{referenceCode}}',
        'This Data Processing Agreement ("DPA") is entered into between {{customerLegalName}} ("Customer", acting as {{customerRole}}) and {{processorLegalName}} ("Processor", located at {{processorAddress}}).',
        '',
        '1. SCOPE & INSTRUCTIONS (GDPR ART. 28(3)(a)): Processor shall process Personal Data solely on documented instructions from Customer for the delivery of the SaaS Services across jurisdictions: {{jurisdictions}}.',
        '2. CROSS-BORDER TRANSFERS: International transfers are governed by: {{transferMechanisms}}. Annex IV records the applicable Transfer Impact Assessment (TIA) and supplementary measures.',
        '3. SECURITY & BREACH NOTIFICATION: Processor maintains the Technical and Organizational Measures in Annex II and shall notify Customer without undue delay and no later than {{breachNoticeHours}} hours after becoming aware of a Personal Data Breach.',
        '4. SUBPROCESSORS (GDPR ART. 28(2)): Customer grants general written authorization to the Subprocessors in Annex III. Processor shall provide at least {{subprocessorNoticeDays}} calendar days prior notice before onboarding any new subprocessor.',
        '5. RETURN & DELETION: Upon termination, Processor shall return or securely erase all Customer Personal Data within {{deletionSlaDays}} calendar days.',
        '6. DATA PROTECTION LIABILITY CAP: Aggregate liability under this DPA is subject to {{liabilityCapSummary}}.',
        '7. DPO CONTACT: {{dpoName}} ({{dpoEmail}}).'
      ].join('\n')
    },
    'legal@vertexcloud.example'
  ).template;

  createTemplate(
    store,
    {
      name: 'APAC & Vietnam PDPD Decree 13/2023 Data Processing Addendum',
      version: '2026.1',
      jurisdictions: ['VN', 'SG', 'APAC'],
      defaultRole: 'controller',
      body: [
        'VIETNAM PDPD DECREE 13 & APAC DATA PROCESSING ADDENDUM — Reference {{referenceCode}}',
        'Entered between {{customerLegalName}} ({{customerRole}}) and {{processorLegalName}}.',
        '',
        '1. DECREE 13/2023/ND-CP COMPLIANCE: Processor assists Customer with Basic and Sensitive Personal Data protection, 72-hour regulatory incident reporting to MPS/A05 (contracted SLA: {{breachNoticeHours}} hours), and Article 25 Cross-Border Transfer Impact Assessment Dossiers.',
        '2. TRANSFER MECHANISMS: {{transferMechanisms}}.',
        '3. SUBPROCESSORS & NOTICE: Prior notice of {{subprocessorNoticeDays}} days applies to Annex III Subprocessors.',
        '4. DELETION & LIABILITY: Post-termination erasure within {{deletionSlaDays}} days; Liability cap: {{liabilityCapSummary}}.'
      ].join('\n')
    },
    'legal@vertexcloud.example'
  );

  // 4. Seed Subprocessors (4 Active, 1 Notice Period, 1 Proposed)
  registerSubprocessor(
    store,
    {
      name: 'Amazon Web Services (AWS Frankfurt)',
      slug: 'aws-eu-central',
      legalEntity: 'Amazon Web Services EMEA SARL',
      country: 'DE',
      purpose: 'Primary EU cloud compute, encrypted PostgreSQL storage, and KMS key management',
      dataCategories: ['Customer Application Data', 'Authentication Logs'],
      transferMechanism: 'Intra-EEA Hosting (Frankfurt eu-central-1)',
      securityCertifications: ['SOC2 Type II', 'ISO 27001', 'C5'],
      dpaOnFile: true,
      tiaCompleted: true,
      status: 'active'
    },
    'security@vertexcloud.example'
  );

  registerSubprocessor(
    store,
    {
      name: 'Cloudflare Global Edge',
      slug: 'cloudflare-edge',
      legalEntity: 'Cloudflare, Inc.',
      country: 'US',
      purpose: 'WAF, DDoS mitigation, TLS 1.3 termination, and regional edge routing',
      dataCategories: ['HTTP Request Metadata', 'Client IP Addresses'],
      transferMechanism: 'EU-US DPF + EU 2021 SCC Module 3 + UK IDTA',
      securityCertifications: ['SOC2 Type II', 'ISO 27001', 'ISO 27701'],
      dpaOnFile: true,
      tiaCompleted: true,
      status: 'active'
    },
    'security@vertexcloud.example'
  );

  registerSubprocessor(
    store,
    {
      name: 'Stripe Payments Europe',
      slug: 'stripe-billing',
      legalEntity: 'Stripe Technology Europe, Limited',
      country: 'IE',
      purpose: 'Subscription invoicing, VAT calculation, and payment processing',
      dataCategories: ['Billing Contact Name', 'Work Email', 'Invoice Metadata'],
      transferMechanism: 'Intra-EEA (Ireland) + EU 2021 SCC Module 3',
      securityCertifications: ['PCI-DSS Level 1', 'SOC2 Type II', 'ISO 27001'],
      dpaOnFile: true,
      tiaCompleted: true,
      status: 'active'
    },
    'security@vertexcloud.example'
  );

  registerSubprocessor(
    store,
    {
      name: 'Postmark Transactional Email',
      slug: 'postmark-email',
      legalEntity: 'ActiveCampaign, LLC (Postmark)',
      country: 'US',
      purpose: 'Transactional security alerts, MFA emails, and subprocessor notices',
      dataCategories: ['Recipient Email Address', 'Notification Subject Lines'],
      transferMechanism: 'EU 2021 SCC Module 3 + UK IDTA + TIA',
      securityCertifications: ['SOC2 Type II'],
      dpaOnFile: true,
      tiaCompleted: true,
      status: 'active'
    },
    'security@vertexcloud.example'
  );

  const snowflakeSub = registerSubprocessor(
    store,
    {
      name: 'Snowflake Cloud Analytics',
      slug: 'snowflake-analytics',
      legalEntity: 'Snowflake Computing Netherlands B.V.',
      country: 'US',
      purpose: 'Aggregated product usage analytics and enterprise telemetry warehouse',
      dataCategories: ['Pseudonymized User IDs', 'Workspace Usage Telemetry'],
      transferMechanism: 'EU 2021 SCC Module 3 + UK IDTA + TIA',
      securityCertifications: ['SOC2 Type II', 'ISO 27001', 'FedRAMP Moderate'],
      dpaOnFile: true,
      tiaCompleted: true,
      status: 'proposed'
    },
    'security@vertexcloud.example'
  ).subprocessor;

  registerSubprocessor(
    store,
    {
      name: 'Anthropic Enterprise Inference',
      slug: 'anthropic-inference',
      legalEntity: 'Anthropic, PBC',
      country: 'US',
      purpose: 'Zero-data-retention AI summarization & document classification',
      dataCategories: ['Prompt Text (Zero Training / Zero Retention)'],
      transferMechanism: 'EU 2021 SCC Module 3 + UK IDTA + TIA',
      securityCertifications: ['SOC2 Type II', 'ISO 27001', 'HIPAA BAA'],
      dpaOnFile: true,
      tiaCompleted: false,
      status: 'proposed'
    },
    'security@vertexcloud.example'
  );

  // 5. Seed 4 Enterprise Customer DPAs across lifecycle stages
  const nordic = createAgreement(
    store,
    {
      customerLegalName: 'NordicBank Digital AB',
      customerSlug: 'nordicbank-eu',
      customerContactName: 'Astrid Holm',
      customerContactEmail: 'privacy@nordicbank.example',
      customerRole: 'controller',
      annualArrCents: 18500000,
      jurisdictions: ['EU', 'UK', 'CH'],
      templateId: standardTpl.id,
      deviations: {
        breachNoticeHours: 36,
        liabilityCapMultiplier: 2,
        deletionSlaDays: 30
      }
    },
    'revops@vertexcloud.example'
  ).agreement;
  sendAgreementToCustomer(store, nordic.id, 'revops@vertexcloud.example');
  recordCustomerSignature(
    store,
    nordic.id,
    {
      signerName: 'Astrid Holm',
      signerTitle: 'Chief Privacy Officer',
      signerEmail: 'privacy@nordicbank.example',
      ipAddress: '198.51.100.14'
    },
    'privacy@nordicbank.example'
  );
  counterSignAndExecuteDpa(
    store,
    nordic.id,
    {
      signerName: 'Elena Lindqvist, CIPP/E',
      signerTitle: 'Data Protection Officer',
      signerEmail: 'dpo@vertexcloud.example'
    },
    'dpo@vertexcloud.example',
    'dpo'
  );

  const thames = createAgreement(
    store,
    {
      customerLegalName: 'ThamesPay Financial Ltd',
      customerSlug: 'thames-fintech-uk',
      customerContactName: 'Oliver Grant',
      customerContactEmail: 'legal@thamespay.example',
      customerRole: 'controller',
      annualArrCents: 24000000,
      jurisdictions: ['UK', 'EU'],
      templateId: standardTpl.id,
      deviations: {
        breachNoticeHours: 12,
        liabilityCapMultiplier: 5,
        deletionSlaDays: 14,
        customNotes: 'FCA-regulated fintech requesting 12h breach notice SLA and 5x ARR super-cap'
      }
    },
    'revops@vertexcloud.example'
  ).agreement;
  sendAgreementToCustomer(store, thames.id, 'revops@vertexcloud.example');
  recordCustomerSignature(
    store,
    thames.id,
    {
      signerName: 'Oliver Grant',
      signerTitle: 'General Counsel',
      signerEmail: 'legal@thamespay.example',
      ipAddress: '203.0.113.42'
    },
    'legal@thamespay.example'
  );

  const saigonTpl = store.state.templates[1];
  const saigon = createAgreement(
    store,
    {
      customerLegalName: 'SaigonCommerce Tech JSC',
      customerSlug: 'saigon-commerce-vn',
      customerContactName: 'Minh Nguyen',
      customerContactEmail: 'compliance@saigoncommerce.example',
      customerRole: 'controller',
      annualArrCents: 7200000,
      jurisdictions: ['VN', 'SG'],
      templateId: saigonTpl.id,
      deviations: {
        breachNoticeHours: 48,
        liabilityCapMultiplier: 2,
        deletionSlaDays: 30
      }
    },
    'revops@vertexcloud.example'
  ).agreement;
  sendAgreementToCustomer(store, saigon.id, 'revops@vertexcloud.example');
  recordCustomerSignature(
    store,
    saigon.id,
    {
      signerName: 'Minh Nguyen',
      signerTitle: 'Head of Legal & Compliance',
      signerEmail: 'compliance@saigoncommerce.example',
      ipAddress: '198.51.100.88'
    },
    'compliance@saigoncommerce.example'
  );
  counterSignAndExecuteDpa(
    store,
    saigon.id,
    {
      signerName: 'Elena Lindqvist, CIPP/E',
      signerTitle: 'Data Protection Officer',
      signerEmail: 'dpo@vertexcloud.example'
    },
    'dpo@vertexcloud.example',
    'dpo'
  );

  const pacific = createAgreement(
    store,
    {
      customerLegalName: 'PacificCloud SaaS Corp',
      customerSlug: 'pacific-saas-us',
      customerContactName: 'Claire Bennett',
      customerContactEmail: 'privacy@pacificsaas.example',
      customerRole: 'processor',
      annualArrCents: 11500000,
      jurisdictions: ['US', 'US-CA', 'EU'],
      templateId: standardTpl.id,
      deviations: {
        breachNoticeHours: 48,
        liabilityCapMultiplier: 2,
        deletionSlaDays: 30
      }
    },
    'revops@vertexcloud.example'
  ).agreement;
  sendAgreementToCustomer(store, pacific.id, 'revops@vertexcloud.example');

  // 6. Seed Subprocessor Subscriber + Active 30-day Notice + 1 Customer Objection
  addSubscriber(
    store,
    {
      customerSlug: 'pacific-saas-us',
      customerLegalName: 'PacificCloud SaaS Corp',
      email: 'privacy@pacificsaas.example',
      agreementId: pacific.id,
      source: 'portal_subscription'
    },
    'seed'
  );

  publishSubprocessorNotice(
    store,
    snowflakeSub.id,
    {
      noticeWindowDays: 30,
      changeType: 'new_subprocessor',
      summary: 'Onboarding Snowflake Cloud Analytics for aggregated enterprise telemetry dashboards with strict pseudonymization and EU 2021 SCC Module 3.'
    },
    'dpo@vertexcloud.example'
  );

  fileCustomerObjection(
    store,
    {
      subprocessorId: snowflakeSub.id,
      customerSlug: 'nordicbank-eu',
      agreementId: nordic.id,
      filedByEmail: 'privacy@nordicbank.example',
      reason: 'Swedish FSA banking outsourcing rules require EU-only analytics residency without US telemetry replication.',
      proposedMitigation: 'Opt NordicBank tenant out of Snowflake analytics pipeline and pin telemetry exclusively to AWS Frankfurt.'
    },
    'privacy@nordicbank.example'
  );

  // 7. Seed Encrypted AES-256-GCM Schrems II TIA Dossier in Legal Vault
  storeVaultDocument(
    store,
    {
      title: '2026 EU/UK Schrems II Transfer Impact Assessment (US Cloud Subprocessors)',
      docType: 'tia_dossier',
      jurisdiction: 'EU',
      content: 'CONFIDENTIAL TIA DOSSIER — FISA Section 702 risk evaluated as negligible for B2B enterprise SaaS metadata; TLS 1.3 + AES-256-GCM AAD-bound encryption and government challenge policy verified by DPO.'
    },
    'dpo@vertexcloud.example'
  );

  // 8. Seed a PIN-Gated Zero-Leakage Customer Counter-Sign Portal for PacificCloud (PIN: 482910)
  const signedPortal = signToken(
    {
      agreementId: pacific.id,
      customerSlug: pacific.customerSlug,
      customerLegalName: pacific.customerLegalName,
      scope: 'customer_privacy_portal'
    },
    store.state.workspace.portalSigningSecret,
    86400 * 30,
    'DPCP1'
  );
  store.state.portals.push({
    id: `prt_${signedPortal.payload.jti}`,
    jti: signedPortal.payload.jti,
    agreementId: pacific.id,
    customerSlug: pacific.customerSlug,
    customerLegalName: pacific.customerLegalName,
    pinHash: hashPin('482910'),
    pinRequired: true,
    token: signedPortal.token,
    expiresAt: new Date(signedPortal.payload.exp * 1000).toISOString(),
    revoked: false,
    createdBy: 'revops@vertexcloud.example',
    createdAt: new Date().toISOString()
  });

  // 9. Issue Initial Workspace Posture Certificate (DPPS1)
  issueWorkspacePostureCertificate(store, 'dpo@vertexcloud.example');
  store.save();

  return {
    apiKeys: {
      admin: adminKey.rawKey,
      dpo: dpoKey.rawKey,
      legal_counsel: legalKey.rawKey,
      revops: revopsKey.rawKey,
      security_lead: secKey.rawKey,
      observer: obsKey.rawKey
    },
    demoPortal: {
      customerSlug: pacific.customerSlug,
      token: signedPortal.token,
      pin: '482910'
    }
  };
}

module.exports = { seedDemoWorkspace };
