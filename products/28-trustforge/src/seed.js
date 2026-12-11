'use strict';

const crypto = require('node:crypto');
const {
  sha256Hex,
  generateEd25519Keypair,
  generateVaultKey,
  appendAudit
} = require('./security');
const { createFramework, createControl } = require('./compliance-engine');
const { createVaultDocument, submitBuyerAccessRequest } = require('./vault-engine');
const { createSubprocessor, subscribeTrustUpdates } = require('./subprocessor-engine');
const { createAnswerBankEntry, createQuestionnaireProject } = require('./questionnaire-engine');

const DEFAULT_NDA_TEXT = [
  'MUTUAL NON-DISCLOSURE & CONFIDENTIALITY AGREEMENT (TRUSTFORGE STANDARD v1.0)',
  '',
  '1. Confidential Information: All non-public SOC 2 Type II reports, penetration testing findings, network architecture diagrams, and security policies downloaded from this Trust Center constitute Confidential Information.',
  '2. Permitted Use: Recipient shall use Confidential Information solely to perform vendor security due diligence and procurement evaluation.',
  '3. Non-Redistribution & Watermarking: Confidential documents are forensically watermarked with Recipient identity. Recipient shall not redistribute, publish, or upload Confidential Information to public third-party AI services.',
  '4. Term: Confidentiality obligations remain in effect for three (3) years from electronic acceptance.'
].join('\n');

function createInitialState(options = {}) {
  const adminKeyRaw = options.adminKey || 'tfg_adm_demo_master_key_2026_trustforge';
  const secKeyRaw = options.securityKey || 'tfg_sec_demo_officer_key_2026_trustforge';
  const pubKeyRaw = options.publicKey || 'tfg_pub_demo_portal_key_2026_trustforge';
  const obsKeyRaw = options.observerKey || 'tfg_obs_demo_readonly_key_2026_trustforge';

  const edKey = generateEd25519Keypair('tfk_primary_01');
  const vaultKey = generateVaultKey('vk_primary_01');
  const now = new Date().toISOString();
  const wsId = 'ws_cloudpulse';

  const workspace = {
    id: wsId,
    slug: 'cloudpulse',
    name: 'CloudPulse Enterprise Trust Center',
    tagline: 'Continuous SOC 2 Type II, ISO 27001 & Zero-Trust Cloud Security Assurance',
    brandColor: '#0ea5e9',
    securityEmail: 'security@cloudpulse.io',
    websiteUrl: 'https://cloudpulse.io',
    dataResidency: ['US-East (AWS)', 'EU-Central (Frankfurt)', 'AP-Southeast (Singapore)'],
    nda: {
      version: '1.0',
      title: 'CloudPulse Mutual Confidentiality & Non-Disclosure Agreement',
      text: DEFAULT_NDA_TEXT,
      updatedAt: now
    },
    accessPolicy: {
      defaultGrantDays: 14,
      autoApproveDomains: ['acmecorp.com', 'globalbank.example'],
      blockedDomains: ['competitor-rival.io'],
      blockFreeEmailAutoApprove: true,
      autoApproveAllCorporate: false
    },
    createdAt: now,
    updatedAt: now
  };

  const state = {
    schemaVersion: 1,
    jwtSecret: options.jwtSecret || crypto.randomBytes(32).toString('hex'),
    signingKeys: [edKey],
    vaultKeys: [vaultKey],
    revokedJtis: [],
    alertCooldowns: {},
    workspaces: [workspace],
    apiKeys: [
      {
        id: 'key_admin_default',
        workspaceId: null,
        name: 'Master Admin Key',
        role: 'admin',
        prefix: adminKeyRaw.slice(0, 15),
        hash: sha256Hex(adminKeyRaw),
        status: 'active',
        createdAt: now
      },
      {
        id: 'key_sec_default',
        workspaceId: wsId,
        name: 'Security Officer Key',
        role: 'security_officer',
        prefix: secKeyRaw.slice(0, 15),
        hash: sha256Hex(secKeyRaw),
        status: 'active',
        createdAt: now
      },
      {
        id: 'key_pub_default',
        workspaceId: wsId,
        name: 'Public Trust Widget Key',
        role: 'public_portal',
        prefix: pubKeyRaw.slice(0, 15),
        hash: sha256Hex(pubKeyRaw),
        status: 'active',
        createdAt: now
      },
      {
        id: 'key_obs_default',
        workspaceId: wsId,
        name: 'Executive Observer Key',
        role: 'observer',
        prefix: obsKeyRaw.slice(0, 15),
        hash: sha256Hex(obsKeyRaw),
        status: 'active',
        createdAt: now
      }
    ],
    frameworks: [],
    controls: [],
    documents: [],
    accessRequests: [],
    downloadLogs: [],
    subprocessors: [],
    subprocessorNotices: [],
    subscribers: [],
    answerBank: [],
    questionnaires: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  // Seed Compliance Frameworks
  const plusDays = (d) => new Date(Date.now() + d * 86400000).toISOString();
  const minusDays = (d) => new Date(Date.now() - d * 86400000).toISOString();

  createFramework(state, wsId, {
    code: 'SOC2_TYPE_II',
    name: 'SOC 2 Type II (Security, Availability & Confidentiality)',
    version: 'AICPA 2017 Trust Services Criteria',
    status: 'certified',
    auditor: 'Johanson Group LLP',
    certificateId: 'SOC2-2026-CP-8841',
    scope: 'CloudPulse SaaS Control Plane, API Gateway & Customer Data Vault',
    issuedAt: minusDays(180),
    expiresAt: plusDays(185),
    internalNotes: 'Zero exceptions in 12-month observation window. Renewal kickoff Q3.'
  });
  createFramework(state, wsId, {
    code: 'ISO_27001',
    name: 'ISO/IEC 27001:2022 Information Security Management',
    version: '2022',
    status: 'certified',
    auditor: 'BSI Assurance UK',
    certificateId: 'IS-742910',
    scope: 'Global Engineering, Cloud Operations & Corporate IT',
    issuedAt: minusDays(120),
    expiresAt: plusDays(245),
    internalNotes: 'Surveillance audit scheduled next quarter.'
  });
  createFramework(state, wsId, {
    code: 'GDPR',
    name: 'EU/UK General Data Protection Regulation',
    version: '2016/679',
    status: 'audited',
    auditor: 'External DPO Counsel',
    scope: 'EU Customer Data Processing, SCCs & DSAR Fulfillment',
    issuedAt: minusDays(90),
    expiresAt: plusDays(275),
    internalNotes: 'Standard Contractual Clauses v2021 executed with all subprocessors.'
  });
  createFramework(state, wsId, {
    code: 'HIPAA',
    name: 'HIPAA Security & Privacy Rule (BAA Ready)',
    version: '45 CFR Part 164',
    status: 'in_progress',
    auditor: 'Schellman Readiness',
    scope: 'Dedicated Healthcare Isolated Tenant Tier',
    issuedAt: null,
    expiresAt: plusDays(22),
    internalNotes: 'Final BAA gap remediation on audit retention log archive.'
  });

  // Seed Security Controls
  const controlsSeed = [
    {
      code: 'ENC-01',
      title: 'AES-256-GCM Encryption at Rest & Envelope KMS',
      category: 'Encryption & Key Management',
      description: 'All customer databases, backups, and object storage volumes are encrypted using AES-256-GCM with automated 90-day KMS key rotation.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001', 'GDPR', 'HIPAA'],
      criteriaRefs: ['CC6.1', 'A.8.24'],
      owner: 'Platform Security',
      lastTestedAt: minusDays(12),
      reviewCycleDays: 90,
      internalRemediationNote: 'KMS rotation verified in prod-us and prod-eu.'
    },
    {
      code: 'ENC-02',
      title: 'TLS 1.3 In-Transit Encryption & HSTS Enforcement',
      category: 'Encryption & Key Management',
      description: 'All external endpoints enforce TLS 1.2+/1.3 with forward-secret cipher suites and strict HSTS preload headers.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001', 'GDPR'],
      criteriaRefs: ['CC6.7', 'A.8.24'],
      owner: 'Edge Infrastructure',
      lastTestedAt: minusDays(8),
      reviewCycleDays: 90
    },
    {
      code: 'IAM-01',
      title: 'SSO (SAML 2.0 / OIDC) & Hardware Phishing-Resistant MFA',
      category: 'Access Control',
      description: 'Production infrastructure and workforce IdP enforce FIDO2/WebAuthn MFA, least-privilege RBAC, and quarterly access recertification.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001', 'HIPAA'],
      criteriaRefs: ['CC6.2', 'A.8.5'],
      owner: 'Identity & Access',
      lastTestedAt: minusDays(15),
      reviewCycleDays: 90
    },
    {
      code: 'IAM-02',
      title: 'Automated Employee Offboarding (< 1 Hour Revocation)',
      category: 'Access Control',
      description: 'HRIS termination webhooks trigger immediate SCIM deprovisioning across IdP, Git, AWS, and VPN within 60 minutes.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001'],
      criteriaRefs: ['CC6.3', 'A.5.18'],
      owner: 'Corporate IT',
      lastTestedAt: minusDays(20),
      reviewCycleDays: 90
    },
    {
      code: 'APP-01',
      title: 'Annual Independent CREST Grey-Box Penetration Test',
      category: 'Application Security',
      description: 'Independent CREST-certified security firm performs annual web, API, and multi-tenant isolation penetration testing with critical/high SLA fixes.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001'],
      criteriaRefs: ['CC7.1', 'A.8.8'],
      owner: 'AppSec Lead',
      lastTestedAt: minusDays(45),
      reviewCycleDays: 180
    },
    {
      code: 'APP-02',
      title: 'CI/CD SAST, Dependency SCA & Mandatory Peer Review',
      category: 'Application Security',
      description: 'All production code merges require 2-person peer review, signed commits, automated SAST scanning, and critical CVE build gates.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001'],
      criteriaRefs: ['CC8.1', 'A.8.25'],
      owner: 'DevSecOps',
      lastTestedAt: minusDays(5),
      reviewCycleDays: 60
    },
    {
      code: 'NET-01',
      title: 'Multi-Tenant Logical Isolation & Private VPC Segmentation',
      category: 'Network Security',
      description: 'Row-level tenant scoping, isolated private database subnets, WAF rate-limiting, and DDoS mitigation protect all production traffic.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001', 'HIPAA'],
      criteriaRefs: ['CC6.6', 'A.8.20'],
      owner: 'Cloud Infra',
      lastTestedAt: minusDays(18),
      reviewCycleDays: 90
    },
    {
      code: 'OPS-01',
      title: '24/7 SIEM Log Aggregation & Tamper-Evident Audit Trails',
      category: 'Incident Response',
      description: 'Immutable SHA-256 hash-chained customer and infrastructure audit logs retained for 365+ days with automated anomaly alerting.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001', 'HIPAA'],
      criteriaRefs: ['CC7.2', 'A.8.15'],
      owner: 'SecOps',
      lastTestedAt: minusDays(10),
      reviewCycleDays: 90
    },
    {
      code: 'OPS-02',
      title: 'Incident Response Plan & 24-Hour Breach Notification SLA',
      category: 'Incident Response',
      description: 'Documented IRP tested semi-annually via tabletop exercises with contractual 24-hour customer notification SLA for confirmed security incidents.',
      status: 'monitoring',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001', 'GDPR'],
      criteriaRefs: ['CC7.4', 'A.5.24'],
      owner: 'CISO Office',
      lastTestedAt: minusDays(98),
      reviewCycleDays: 90,
      internalRemediationNote: 'Q4 tabletop exercise scheduled next week to refresh evidence.'
    },
    {
      code: 'BCP-01',
      title: 'Encrypted Point-in-Time Backups (RPO 15m / RTO 4h)',
      category: 'Business Continuity',
      description: 'Cross-region encrypted database snapshots run continuously with monthly automated restoration drills validating 15-min RPO and 4-hour RTO.',
      status: 'passing',
      frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001'],
      criteriaRefs: ['A1.2', 'A.8.13'],
      owner: 'SRE Team',
      lastTestedAt: minusDays(14),
      reviewCycleDays: 90
    }
  ];
  for (const ctl of controlsSeed) {
    createControl(state, wsId, ctl);
  }

  // Seed Encrypted Evidence Vault Documents
  const doc1 = createVaultDocument(state, wsId, {
    title: 'Security & Architecture Overview Whitepaper (2026)',
    category: 'security_policy',
    accessLevel: 'public',
    fileName: 'cloudpulse-security-whitepaper-2026.txt',
    frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001'],
    description: 'Public executive overview of CloudPulse encryption, multi-tenant architecture, and SDLC security.',
    watermarkEnabled: false,
    content: 'CloudPulse Security Architecture Overview (2026)\n\n- AES-256-GCM encryption at rest\n- TLS 1.3 in transit\n- Multi-region AWS US-East & EU-Central isolation\n- Annual CREST penetration testing & continuous SIEM monitoring.'
  }, 'seed');

  const doc2 = createVaultDocument(state, wsId, {
    title: 'SOC 2 Type II Audit Report (2025-2026)',
    category: 'audit_report',
    accessLevel: 'nda_required',
    fileName: 'cloudpulse-soc2-type2-2026.txt',
    frameworkCodes: ['SOC2_TYPE_II'],
    description: 'Full independent CPA attestation report covering Security, Availability, and Confidentiality criteria (Unqualified Opinion).',
    watermarkEnabled: true,
    expiresAt: plusDays(185),
    internalClassificationNote: 'CONFIDENTIAL: Release only under executed NDA. Track watermark ID per buyer.',
    content: 'INDEPENDENT SERVICE AUDITOR REPORT — SOC 2 TYPE II\nAuditor: Johanson Group LLP\nOpinion: Unqualified (Zero Exceptions)\nScope: CloudPulse SaaS Control Plane, APIs & Encrypted Data Vault\nObservation Period: 12 Months.'
  }, 'seed');

  const doc3 = createVaultDocument(state, wsId, {
    title: 'Annual External & API Penetration Test Executive Summary',
    category: 'penetration_test',
    accessLevel: 'nda_required',
    fileName: 'cloudpulse-pentest-summary-2026.txt',
    frameworkCodes: ['SOC2_TYPE_II', 'ISO_27001'],
    description: 'CREST-certified grey-box web, API, and tenant-isolation penetration test attestation letter.',
    watermarkEnabled: true,
    expiresAt: plusDays(220),
    internalClassificationNote: 'All 0 Critical, 0 High, 2 Low findings remediated and re-tested.',
    content: 'PENETRATION TEST ATTESTATION LETTER\nAssessor: Cobalt Shield CREST Team\nFindings: 0 Critical, 0 High, 0 Medium, 2 Low (Remediated & Verified).\nScope: Multi-tenant API, OAuth/SSO flows, Webhook SSRF defenses.'
  }, 'seed');

  const doc4 = createVaultDocument(state, wsId, {
    title: 'ISO/IEC 27001:2022 Certificate (BSI)',
    category: 'certificate',
    accessLevel: 'public',
    fileName: 'cloudpulse-iso27001-cert.txt',
    frameworkCodes: ['ISO_27001'],
    description: 'Public BSI Assurance ISO/IEC 27001:2022 certificate of registration.',
    watermarkEnabled: false,
    expiresAt: plusDays(245),
    content: 'CERTIFICATE OF REGISTRATION — ISO/IEC 27001:2022\nCertificate No: IS-742910\nIssued By: BSI Assurance UK\nScope: Information Security Management System for CloudPulse Enterprise Platform.'
  }, 'seed');

  const doc5 = createVaultDocument(state, wsId, {
    title: 'Detailed Network Topology & Threat Model (Restricted)',
    category: 'architecture',
    accessLevel: 'restricted',
    fileName: 'cloudpulse-threat-model-restricted.txt',
    frameworkCodes: ['SOC2_TYPE_II', 'HIPAA'],
    description: 'Deep-dive VPC peering, KMS key hierarchy, and STRIDE threat model. Requires explicit Security Officer approval.',
    watermarkEnabled: true,
    internalClassificationNote: 'RESTRICTED TIER 1: Manual CISO/Security Officer sign-off mandatory. Never auto-approve.',
    content: 'INTERNAL THREAT MODEL & VPC TOPOLOGY (RESTRICTED)\n- Zero-trust mTLS mesh between control plane and worker nodes\n- Per-tenant DEK envelope encryption backed by HSM KEK\n- Automated egress firewall blocking RFC1918 and IMDS endpoints.'
  }, 'seed');

  // Seed Subprocessors
  createSubprocessor(state, wsId, {
    name: 'Amazon Web Services (AWS)',
    purpose: 'Primary cloud infrastructure, compute, KMS, and encrypted database hosting',
    dataCategories: ['Customer Application Data', 'Audit Logs', 'Encrypted Backups'],
    regions: ['US-East (Virginia)', 'EU-Central (Frankfurt)'],
    transferMechanism: 'EU SCC 2021 + EU-US DPF',
    certifications: ['SOC 2 Type II', 'ISO 27001', 'PCI-DSS'],
    dpaUrl: 'https://aws.amazon.com/compliance/gdpr-center/',
    status: 'active',
    effectiveDate: '2024-01-01',
    internalRiskTier: 'tier_1',
    internalOwnerNote: 'Primary cloud provider. Annual SOC2 bridge letter reviewed.'
  });
  createSubprocessor(state, wsId, {
    name: 'Cloudflare, Inc.',
    purpose: 'Edge WAF, DDoS mitigation, and TLS 1.3 CDN termination',
    dataCategories: ['HTTP Request Metadata', 'IP Addresses (Transient)'],
    regions: ['Global Edge Network'],
    transferMechanism: 'EU SCC 2021 + EU-US DPF',
    certifications: ['SOC 2 Type II', 'ISO 27001'],
    dpaUrl: 'https://www.cloudflare.com/cloudflare-customer-dpa/',
    status: 'active',
    effectiveDate: '2024-01-01',
    internalRiskTier: 'tier_1'
  });
  createSubprocessor(state, wsId, {
    name: 'Postmark (ActiveCampaign)',
    purpose: 'Transactional security notifications & authentication emails',
    dataCategories: ['User Email Address', 'Notification Metadata'],
    regions: ['US-East'],
    transferMechanism: 'EU SCC 2021 + EU-US DPF',
    certifications: ['SOC 2 Type II'],
    dpaUrl: 'https://postmarkapp.com/eu-privacy',
    status: 'active',
    effectiveDate: '2024-03-15',
    internalRiskTier: 'tier_2'
  });
  createSubprocessor(state, wsId, {
    name: 'Datadog, Inc.',
    purpose: 'Infrastructure observability, SIEM alerting & security telemetry',
    dataCategories: ['System Metrics', 'PII-Scrubbed Audit Events'],
    regions: ['US-East', 'EU-Central'],
    transferMechanism: 'EU SCC 2021 + EU-US DPF',
    certifications: ['SOC 2 Type II', 'ISO 27001', 'HIPAA'],
    dpaUrl: 'https://www.datadoghq.com/legal/data-processing-addendum/',
    status: 'active',
    effectiveDate: '2024-06-01',
    internalRiskTier: 'tier_2'
  });

  // Seed initial trust subscriber
  subscribeTrustUpdates(state, wsId, {
    email: 'infosec-notices@acmecorp.com',
    company: 'Acme Corp'
  });

  // Seed Curated SIG/CAIQ Security Questionnaire Answer Bank
  const bankSeed = [
    {
      category: 'Encryption',
      question: 'How is customer data encrypted at rest and in transit?',
      shortAnswer: 'Yes — AES-256-GCM at rest, TLS 1.3 in transit',
      answer: 'All customer data at rest (databases, backups, and object storage) is encrypted with AES-256-GCM using KMS-managed envelope keys rotated every 90 days. All data in transit is encrypted using TLS 1.2+/1.3 with HSTS enforcement.',
      tags: ['aes', 'tls', 'encryption', 'kms', 'at rest', 'in transit'],
      linkedControlCodes: ['ENC-01', 'ENC-02'],
      internalSmeNote: 'Reference SOC 2 Type II Section IV CC6.1.'
    },
    {
      category: 'Access Control',
      question: 'Do you support Enterprise SSO (SAML 2.0 / OIDC) and Multi-Factor Authentication (MFA)?',
      shortAnswer: 'Yes',
      answer: 'Yes. CloudPulse supports SAML 2.0 and OIDC Single Sign-On for all enterprise workspaces, SCIM 2.0 automated provisioning, granular RBAC, and enforces hardware FIDO2/WebAuthn MFA for all internal production access.',
      tags: ['sso', 'saml', 'oidc', 'mfa', '2fa', 'scim', 'rbac'],
      linkedControlCodes: ['IAM-01', 'IAM-02']
    },
    {
      category: 'Application Security',
      question: 'Do you conduct regular third-party penetration testing and vulnerability scanning?',
      shortAnswer: 'Yes — Annually (CREST) + Continuous CI/CD Scanning',
      answer: 'Yes. An independent CREST-certified security firm performs annual grey-box web, API, and tenant-isolation penetration tests. Additionally, every pull request undergoes automated SAST, SCA dependency scanning, and peer review.',
      tags: ['pentest', 'penetration test', 'vulnerability', 'sast', 'sca', 'crest'],
      linkedControlCodes: ['APP-01', 'APP-02']
    },
    {
      category: 'Business Continuity',
      question: 'What are your backup frequency, Recovery Point Objective (RPO), and Recovery Time Objective (RTO)?',
      shortAnswer: 'Continuous PITR (RPO 15m / RTO 4h)',
      answer: 'Production databases use continuous encrypted point-in-time recovery (PITR) replicated cross-region, achieving an RPO of 15 minutes and an RTO of 4 hours. Restoration drills are executed and verified monthly.',
      tags: ['backup', 'rpo', 'rto', 'disaster recovery', 'dr', 'continuity'],
      linkedControlCodes: ['BCP-01']
    },
    {
      category: 'Incident Response',
      question: 'What is your security incident response process and breach notification SLA?',
      shortAnswer: '24-hour notification SLA with documented IRP',
      answer: 'We maintain a formal Incident Response Plan tested semi-annually via tabletop simulations. Confirmed security incidents affecting customer data trigger formal written notification within 24 hours, along with root-cause postmortem reporting.',
      tags: ['incident', 'breach', 'notification', 'sla', 'irp', 'response'],
      linkedControlCodes: ['OPS-02']
    },
    {
      category: 'Compliance',
      question: 'Which independent security certifications and compliance attestations do you hold?',
      shortAnswer: 'SOC 2 Type II, ISO/IEC 27001:2022, GDPR Audited',
      answer: 'CloudPulse holds an unqualified SOC 2 Type II report (Johanson Group LLP) and ISO/IEC 27001:2022 certification (BSI Assurance), and maintains GDPR compliance with executed EU Standard Contractual Clauses (SCCs).',
      tags: ['soc2', 'iso27001', 'gdpr', 'certification', 'compliance', 'audit'],
      linkedControlCodes: ['ENC-01', 'IAM-01', 'OPS-01']
    },
    {
      category: 'Data Privacy',
      question: 'How do you handle GDPR Data Subject Access Requests (DSAR), data deletion, and subprocessors?',
      shortAnswer: 'Automated DSAR fulfillment within 30 days + 30-day subprocessor notice',
      answer: 'Customers can export or permanently erase tenant data on demand and within 30 days of contract termination. All subprocessors are published in our Trust Center with a 30-day advance notification mechanism for additions.',
      tags: ['gdpr', 'dsar', 'deletion', 'erasure', 'retention', 'subprocessor', 'dpa'],
      linkedControlCodes: ['ENC-01']
    },
    {
      category: 'Logging & Monitoring',
      question: 'Do you provide tamper-evident audit logging and SIEM integration?',
      shortAnswer: 'Yes — SHA-256 hash-chained audit logs retained 365+ days',
      answer: 'All administrative, authentication, and data-access events are recorded in a tamper-evident SHA-256 hash-chained audit ledger retained for at least 365 days and streamed to our 24/7 SIEM.',
      tags: ['audit', 'logging', 'siem', 'monitoring', 'immutable', 'logs'],
      linkedControlCodes: ['OPS-01']
    },
    {
      category: 'Network Security',
      question: 'How is customer tenant data isolated in your multi-tenant architecture?',
      shortAnswer: 'Strict logical tenant isolation, private VPCs & scoped keys',
      answer: 'Every database record and API token is cryptographically scoped to a single workspace/tenant ID. Production workloads run inside private VPC subnets behind edge WAF and DDoS protection with zero cross-tenant query leakage.',
      tags: ['isolation', 'multi-tenant', 'tenant', 'vpc', 'waf', 'segregation'],
      linkedControlCodes: ['NET-01']
    },
    {
      category: 'Personnel Security',
      question: 'Do employees undergo background checks and annual security awareness training?',
      shortAnswer: 'Yes — Pre-hire background screening + annual training',
      answer: 'All full-time employees and contractors undergo criminal/employment background screening prior to onboarding, sign confidentiality agreements, and complete mandatory annual OWASP/phishing security awareness training.',
      tags: ['background check', 'employee', 'training', 'awareness', 'hr', 'screening'],
      linkedControlCodes: ['IAM-02']
    }
  ];
  for (const entry of bankSeed) {
    createAnswerBankEntry(state, wsId, entry, 'seed');
  }

  // Seed one approved enterprise buyer request (auto-approved via acmecorp.com allowlist) and one pending request
  submitBuyerAccessRequest(
    state,
    workspace,
    {
      buyerName: 'Elena Rostova',
      buyerEmail: 'elena.rostova@acmecorp.com',
      buyerCompany: 'Acme Corp Financial',
      buyerTitle: 'VP Information Security',
      reason: 'Annual vendor security due diligence for Enterprise 500-seat contract',
      dealValueCents: 18500000,
      internalSalesNote: 'Enterprise expansion deal closing this month — AE: Marcus',
      documentIds: [doc2.id, doc3.id],
      ndaAccepted: true
    },
    { ip: '198.51.100.24', userAgent: 'Mozilla/5.0' }
  );

  submitBuyerAccessRequest(
    state,
    workspace,
    {
      buyerName: 'David Chen',
      buyerEmail: 'dchen@northstarhealth.org',
      buyerCompany: 'Northstar Health Systems',
      buyerTitle: 'CISO',
      reason: 'HIPAA & SOC 2 review prior to BAA execution',
      dealValueCents: 24000000,
      internalSalesNote: 'Requires restricted threat model review',
      documentIds: [doc2.id, doc5.id],
      ndaAccepted: true
    },
    { ip: '203.0.113.10', userAgent: 'Mozilla/5.0' }
  );

  // Seed one sample buyer questionnaire project (auto-filled via BM25)
  createQuestionnaireProject(
    state,
    wsId,
    {
      title: 'Acme Corp SIG Lite Vendor Assessment (Q2 2026)',
      framework: 'SIG Lite',
      buyerCompany: 'Acme Corp Financial',
      buyerContactEmail: 'elena.rostova@acmecorp.com',
      dealValueCents: 18500000,
      items: [
        { refCode: 'SIG-1', section: 'Encryption', question: 'Please describe how customer data is encrypted at rest and in transit.' },
        { refCode: 'SIG-2', section: 'IAM', question: 'Do you support SAML SSO and MFA for enterprise users?' },
        { refCode: 'SIG-3', section: 'AppSec', question: 'How frequently do you perform external penetration testing?' },
        { refCode: 'SIG-4', section: 'DR/BCP', question: 'What are your backup RPO and RTO disaster recovery objectives?' },
        { refCode: 'SIG-5', section: 'Incident', question: 'What is your breach notification SLA during a security incident?' }
      ]
    },
    'seed'
  );

  appendAudit(state, {
    workspaceId: wsId,
    actor: 'system',
    action: 'workspace.initialized',
    resourceType: 'workspace',
    resourceId: wsId,
    details: {
      frameworks: state.frameworks.length,
      controls: state.controls.length,
      documents: state.documents.length,
      answerBank: state.answerBank.length,
      publicDocs: [doc1.id, doc4.id]
    }
  });

  return state;
}

module.exports = {
  DEFAULT_NDA_TEXT,
  createInitialState
};
