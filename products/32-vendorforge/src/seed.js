'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  sha256Hex,
  generateEd25519Keypair,
  generateVaultKey,
  encryptVaultBlob,
  signEd25519Certificate,
  appendAudit
} = require('./security');
const { recalculateVendorRisk } = require('./risk-engine');
const { formatUtcYmd } = require('./contract-engine');

const DAY_MS = 86400 * 1000;

function createInitialState(options = {}) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const adminKeyRaw = options.adminKey || process.env.VENDORFORGE_ADMIN_KEY || 'vfg_adm_demo_master_key_2026_vendorforge';
  const activeSigningKey = generateEd25519Keypair('vfk_primary_01');
  const activeVaultKey = generateVaultKey('vvk_primary_01');
  const tokenSecret = crypto.randomBytes(32).toString('hex');

  const state = {
    schemaVersion: 1,
    workspace: {
      name: options.workspaceName || 'Acme Cloud Inc.',
      slug: options.workspaceSlug || 'acme-cloud',
      domain: 'acmecloud.io',
      complianceFrameworks: ['SOC2_CC9_2', 'ISO27001_A15', 'GDPR_ART28', 'EU_DORA'],
      allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks),
      createdAt: nowIso
    },
    secrets: {
      tokenSecret
    },
    keys: {
      activeSigningKey,
      previousSigningKeys: [],
      activeVaultKey,
      previousVaultKeys: []
    },
    revokedJtis: [],
    alertDedupe: {},
    apiKeys: [
      {
        id: 'key_admin_bootstrap',
        name: 'Master Admin Key',
        role: 'admin',
        prefix: adminKeyRaw.slice(0, 15),
        hash: sha256Hex(adminKeyRaw),
        vendorIds: [],
        active: true,
        createdAt: nowIso
      }
    ],
    templates: [
      {
        id: 'tpl_soc2_siglite',
        name: 'SOC2 CC9.2 / SIG-Lite Core Security Review',
        framework: 'SOC2_CC9_2',
        description: 'Core third-party vendor security, encryption, access control, incident response & subprocessor questionnaire.',
        version: 1,
        questions: [
          {
            id: 'q_soc2',
            domain: 'Compliance',
            prompt: 'Do you maintain an active SOC 2 Type II or ISO 27001 certification covering the service?',
            type: 'yes_no',
            weight: 20,
            expectedAnswer: 'yes',
            knockout: true,
            knockoutSeverity: 'critical'
          },
          {
            id: 'q_enc',
            domain: 'Cryptography',
            prompt: 'Is customer data encrypted in transit (TLS 1.2+) and at rest (AES-256)?',
            type: 'yes_no',
            weight: 20,
            expectedAnswer: 'yes',
            knockout: true,
            knockoutSeverity: 'critical'
          },
          {
            id: 'q_sso',
            domain: 'Access Control',
            prompt: 'Does your platform enforce SAML/OIDC SSO and MFA for privileged administrative access?',
            type: 'yes_no',
            weight: 15,
            expectedAnswer: 'yes',
            knockout: true,
            knockoutSeverity: 'high'
          },
          {
            id: 'q_breach',
            domain: 'Incident Response',
            prompt: 'Do you contractually commit to breach notification within 48–72 hours?',
            type: 'yes_no',
            weight: 15,
            expectedAnswer: 'yes',
            knockout: true,
            knockoutSeverity: 'high'
          },
          {
            id: 'q_pentest',
            domain: 'Vulnerability Management',
            prompt: 'Do you conduct an independent third-party penetration test at least annually?',
            type: 'yes_no',
            weight: 15,
            expectedAnswer: 'yes',
            knockout: false,
            knockoutSeverity: 'medium'
          },
          {
            id: 'q_subproc',
            domain: 'Data Residency',
            prompt: 'Describe your primary cloud hosting regions and data retention/deletion policy upon termination.',
            type: 'text',
            weight: 15,
            expectedAnswer: '',
            knockout: false,
            knockoutSeverity: 'medium'
          }
        ],
        createdAt: nowIso
      },
      {
        id: 'tpl_ai_llm_addendum',
        name: 'AI / LLM Subprocessor Data Governance Addendum',
        framework: 'EU_AI_ACT_DORA',
        description: 'Evaluates zero-data-retention (ZDR), model training opt-out, prompt logging, and hallucination guardrails.',
        version: 1,
        questions: [
          {
            id: 'ai_no_train',
            domain: 'AI Data Privacy',
            prompt: 'Do you contractually guarantee customer prompts and outputs are NEVER used to train foundation models?',
            type: 'yes_no',
            weight: 35,
            expectedAnswer: 'yes',
            knockout: true,
            knockoutSeverity: 'critical'
          },
          {
            id: 'ai_zdr',
            domain: 'Retention',
            prompt: 'Is Zero Data Retention (ZDR) available for API inference payloads?',
            type: 'yes_no',
            weight: 30,
            expectedAnswer: 'yes',
            knockout: true,
            knockoutSeverity: 'high'
          },
          {
            id: 'ai_iso42001',
            domain: 'Governance',
            prompt: 'Do you maintain SOC 2 Type II or ISO/IEC 42001 AI Management System controls?',
            type: 'yes_no',
            weight: 20,
            expectedAnswer: 'yes',
            knockout: false,
            knockoutSeverity: 'medium'
          },
          {
            id: 'ai_region',
            domain: 'Residency',
            prompt: 'Specify inference hosting regions and subprocessors.',
            type: 'text',
            weight: 15,
            expectedAnswer: '',
            knockout: false,
            knockoutSeverity: 'medium'
          }
        ],
        createdAt: nowIso
      }
    ],
    vendors: [],
    contracts: [],
    evidence: [],
    assessments: [],
    findings: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  const seedVendors = [
    {
      id: 'vnd_aws_cloud',
      name: 'Amazon Web Services (AWS)',
      domain: 'aws.amazon.com',
      category: 'Cloud Infrastructure',
      department: 'Engineering',
      ownerEmail: 'infra-lead@acmecloud.io',
      securityContactEmail: 'security-compliance@aws.amazon.com',
      dataClassification: 'pii',
      accessPrivilege: 'admin_infra',
      operationalCriticality: 'mission_critical',
      isSubprocessor: true,
      subprocessorPurpose: 'Primary cloud compute, encrypted object storage, and managed PostgreSQL hosting',
      hostingRegion: 'US-East (Virginia) & EU-Central (Frankfurt)',
      aiTrainingExposure: false,
      customerFacing: true,
      crossBorderTransfer: true,
      status: 'approved',
      lastReviewedAt: new Date(nowMs - 45 * DAY_MS).toISOString(),
      lastReviewedBy: 'ciso@acmecloud.io',
      nextReviewAt: formatUtcYmd(nowMs + 135 * DAY_MS),
      internalNotes: 'Core production cloud infrastructure under Enterprise Discount Program (EDP).'
    },
    {
      id: 'vnd_stripe_pay',
      name: 'Stripe Payments',
      domain: 'stripe.com',
      category: 'Payments & Billing',
      department: 'Finance',
      ownerEmail: 'controller@acmecloud.io',
      securityContactEmail: 'security@stripe.com',
      dataClassification: 'financial',
      accessPrivilege: 'read_write',
      operationalCriticality: 'mission_critical',
      isSubprocessor: true,
      subprocessorPurpose: 'PCI-DSS Level 1 payment card processing and subscription invoicing',
      hostingRegion: 'US & EU (Ireland)',
      aiTrainingExposure: false,
      customerFacing: true,
      crossBorderTransfer: true,
      status: 'approved',
      lastReviewedAt: new Date(nowMs - 30 * DAY_MS).toISOString(),
      lastReviewedBy: 'ciso@acmecloud.io',
      nextReviewAt: formatUtcYmd(nowMs + 150 * DAY_MS),
      internalNotes: 'PCI AoC & SOC2 Type II verified annually.'
    },
    {
      id: 'vnd_vectorai',
      name: 'VectorMind AI API',
      domain: 'vectormind.ai',
      category: 'AI / LLM Provider',
      department: 'Engineering',
      ownerEmail: 'ai-eng@acmecloud.io',
      securityContactEmail: 'trust@vectormind.ai',
      dataClassification: 'pii',
      accessPrivilege: 'read_only',
      operationalCriticality: 'high',
      isSubprocessor: true,
      subprocessorPurpose: 'Enterprise LLM inference for customer support summarization',
      hostingRegion: 'US-West (Oregon)',
      aiTrainingExposure: true,
      customerFacing: true,
      crossBorderTransfer: true,
      status: 'pending_review',
      lastReviewedAt: null,
      lastReviewedBy: null,
      nextReviewAt: formatUtcYmd(nowMs + 10 * DAY_MS),
      internalNotes: 'Waiting on signed ZDR addendum and SOC2 Type II verification before full production rollout.'
    },
    {
      id: 'vnd_metricpulse',
      name: 'MetricPulse APM',
      domain: 'metricpulse.io',
      category: 'Observability & APM',
      department: 'Engineering',
      ownerEmail: 'sre@acmecloud.io',
      securityContactEmail: 'security@metricpulse.io',
      dataClassification: 'internal',
      accessPrivilege: 'read_only',
      operationalCriticality: 'high',
      isSubprocessor: false,
      subprocessorPurpose: '',
      hostingRegion: 'US-East',
      aiTrainingExposure: false,
      customerFacing: false,
      crossBorderTransfer: false,
      status: 'approved',
      lastReviewedAt: new Date(nowMs - 200 * DAY_MS).toISOString(),
      lastReviewedBy: 'secops@acmecloud.io',
      nextReviewAt: formatUtcYmd(nowMs + 165 * DAY_MS),
      internalNotes: 'Overlaps with TraceBeacon APM — candidate for renewal renegotiation/consolidation.'
    },
    {
      id: 'vnd_tracebeacon',
      name: 'TraceBeacon Cloud',
      domain: 'tracebeacon.dev',
      category: 'Observability & APM',
      department: 'Engineering',
      ownerEmail: 'devops@acmecloud.io',
      securityContactEmail: 'sec@tracebeacon.dev',
      dataClassification: 'internal',
      accessPrivilege: 'read_only',
      operationalCriticality: 'moderate',
      isSubprocessor: false,
      subprocessorPurpose: '',
      hostingRegion: 'US-East',
      aiTrainingExposure: false,
      customerFacing: false,
      crossBorderTransfer: false,
      status: 'approved',
      lastReviewedAt: new Date(nowMs - 110 * DAY_MS).toISOString(),
      lastReviewedBy: 'secops@acmecloud.io',
      nextReviewAt: formatUtcYmd(nowMs + 255 * DAY_MS),
      internalNotes: 'Secondary APM tool added by growth squad. Auto-renewal cancel deadline approaching fast!'
    },
    {
      id: 'vnd_postmark_mail',
      name: 'MailRelay Transactional',
      domain: 'mailrelay.example',
      category: 'Email Infrastructure',
      department: 'Product',
      ownerEmail: 'product@acmecloud.io',
      securityContactEmail: 'trust@mailrelay.example',
      dataClassification: 'pii',
      accessPrivilege: 'read_write',
      operationalCriticality: 'high',
      isSubprocessor: true,
      subprocessorPurpose: 'Transactional password reset and alert email delivery',
      hostingRegion: 'EU-West (Ireland)',
      aiTrainingExposure: false,
      customerFacing: true,
      crossBorderTransfer: false,
      status: 'approved',
      lastReviewedAt: new Date(nowMs - 90 * DAY_MS).toISOString(),
      lastReviewedBy: 'ciso@acmecloud.io',
      nextReviewAt: formatUtcYmd(nowMs + 275 * DAY_MS),
      internalNotes: 'DKIM/SPF verified, 30-day log retention.'
    }
  ];

  for (const v of seedVendors) {
    state.vendors.push({
      ...v,
      inherentScore: 0,
      inherentTier: 'medium',
      residualScore: 0,
      residualTier: 'medium',
      reviewCadenceDays: 365,
      riskSummary: {},
      riskAcceptanceOverride: null,
      latestCertificateId: null,
      createdAt: nowIso,
      updatedAt: nowIso
    });
  }

  // Seed AES-256-GCM encrypted compliance evidence
  const addSeedEvidence = (vendorId, evidenceType, title, content, expiresDaysFromNow, verified = true) => {
    const id = randomId('evd');
    const aad = `${vendorId}:${id}:v1`;
    state.evidence.push({
      id,
      vendorId,
      evidenceType,
      title,
      version: 1,
      sha256: sha256Hex(content),
      sizeBytes: Buffer.byteLength(content, 'utf8'),
      expiresAt: formatUtcYmd(nowMs + expiresDaysFromNow * DAY_MS),
      verified,
      verifiedBy: verified ? 'ciso@acmecloud.io' : null,
      verifiedAt: verified ? nowIso : null,
      uploadedBy: 'ciso@acmecloud.io',
      uploadedAt: nowIso,
      archived: false,
      vaultEnvelope: encryptVaultBlob(content, activeVaultKey, aad)
    });
  };

  addSeedEvidence('vnd_aws_cloud', 'soc2_type2', 'AWS SOC 2 Type II Bridge Report 2026', 'AWS SOC2 Type II Independent Auditor Opinion: Unqualified. Controls effective.', 210, true);
  addSeedEvidence('vnd_aws_cloud', 'iso27001', 'AWS ISO/IEC 27001:2022 Certificate', 'ISO 27001:2022 certified across all commercial regions.', 320, true);
  addSeedEvidence('vnd_aws_cloud', 'gdpr_dpa', 'AWS GDPR Data Processing Addendum (SCCs)', 'Executed EU Standard Contractual Clauses Module 2 & 3.', 365, true);
  addSeedEvidence('vnd_stripe_pay', 'soc2_type2', 'Stripe SOC 2 Type II & PCI-DSS AoC', 'Stripe PCI-DSS v4.0 Level 1 Service Provider & SOC 2 Type II verified.', 190, true);
  addSeedEvidence('vnd_stripe_pay', 'gdpr_dpa', 'Stripe Executed GDPR DPA', 'Signed DPA covering EU/UK data transfers.', 365, true);
  addSeedEvidence('vnd_metricpulse', 'soc2_type2', 'MetricPulse SOC 2 Type II', 'Unqualified SOC 2 Type II report.', 18, true); // Expiring within 30d!
  addSeedEvidence('vnd_postmark_mail', 'soc2_type2', 'MailRelay SOC 2 Type II', 'SOC 2 Type II Security & Availability criteria met.', 240, true);
  addSeedEvidence('vnd_postmark_mail', 'gdpr_dpa', 'MailRelay EU GDPR DPA', 'Signed GDPR Art. 28 DPA.', 300, true);

  // Seed SaaS Contracts with real notice-window radar deadlines
  state.contracts.push(
    {
      id: 'ctr_aws_edp',
      vendorId: 'vnd_aws_cloud',
      contractTitle: 'AWS Enterprise Discount Program (EDP)',
      annualSpendCents: 14400000, // $144,000/yr
      currency: 'USD',
      billingCycle: 'annual',
      seatCount: 0,
      startDate: formatUtcYmd(nowMs - 200 * DAY_MS),
      renewalDate: formatUtcYmd(nowMs + 165 * DAY_MS),
      noticeWindowDays: 60,
      autoRenew: true,
      status: 'active',
      ownerEmail: 'infra-lead@acmecloud.io',
      department: 'Engineering',
      internalNotes: 'Committed cloud spend tier.',
      decisionHistory: [],
      createdAt: nowIso,
      updatedAt: nowIso
    },
    {
      id: 'ctr_metricpulse_ent',
      vendorId: 'vnd_metricpulse',
      contractTitle: 'MetricPulse Enterprise APM (40 Hosts)',
      annualSpendCents: 4200000, // $42,000/yr
      currency: 'USD',
      billingCycle: 'annual',
      seatCount: 25,
      startDate: formatUtcYmd(nowMs - 285 * DAY_MS),
      renewalDate: formatUtcYmd(nowMs + 80 * DAY_MS),
      noticeWindowDays: 60, // Cancel deadline in 20 days -> urgent_30d!
      autoRenew: true,
      status: 'active',
      ownerEmail: 'sre@acmecloud.io',
      department: 'Engineering',
      internalNotes: 'Negotiate 20% volume discount or consolidate TraceBeacon.',
      decisionHistory: [],
      createdAt: nowIso,
      updatedAt: nowIso
    },
    {
      id: 'ctr_tracebeacon_pro',
      vendorId: 'vnd_tracebeacon',
      contractTitle: 'TraceBeacon Pro Team Plan',
      annualSpendCents: 1800000, // $18,000/yr
      currency: 'USD',
      billingCycle: 'annual',
      seatCount: 12,
      startDate: formatUtcYmd(nowMs - 325 * DAY_MS),
      renewalDate: formatUtcYmd(nowMs + 40 * DAY_MS),
      noticeWindowDays: 30, // Cancel deadline in 10 days -> critical_14d!
      autoRenew: true,
      status: 'active',
      ownerEmail: 'devops@acmecloud.io',
      department: 'Engineering',
      internalNotes: 'Shadow overlap with MetricPulse. Trigger auto-renewal kill-switch!',
      decisionHistory: [],
      createdAt: nowIso,
      updatedAt: nowIso
    },
    {
      id: 'ctr_vectorai_pilot',
      vendorId: 'vnd_vectorai',
      contractTitle: 'VectorMind AI Enterprise API Commitment',
      annualSpendCents: 3600000, // $36,000/yr
      currency: 'USD',
      billingCycle: 'annual',
      seatCount: 50,
      startDate: formatUtcYmd(nowMs - 20 * DAY_MS),
      renewalDate: formatUtcYmd(nowMs + 345 * DAY_MS),
      noticeWindowDays: 45,
      autoRenew: true,
      status: 'active',
      ownerEmail: 'ai-eng@acmecloud.io',
      department: 'Engineering',
      internalNotes: 'Pending InfoSec ZDR sign-off.',
      decisionHistory: [],
      createdAt: nowIso,
      updatedAt: nowIso
    }
  );

  // Seed one open risk finding on VectorMind AI
  state.findings.push({
    id: 'fnd_vector_zdr',
    vendorId: 'vnd_vectorai',
    assessmentId: null,
    questionId: 'ai_zdr',
    title: 'Zero Data Retention (ZDR) Addendum Pending Execution',
    description: 'VectorMind standard API terms retain prompt logs for 30 days for abuse monitoring. Enterprise ZDR addendum required before PII traffic.',
    severity: 'high',
    status: 'open',
    dueDate: formatUtcYmd(nowMs + 14 * DAY_MS),
    ownerEmail: 'ai-eng@acmecloud.io',
    internalWhisperNotes: [
      {
        id: 'wn_seed_1',
        author: 'ciso@acmecloud.io',
        text: 'Do not approve for Tier-1 customer PII until legal countersigns ZDR schedule B.',
        createdAt: nowIso
      }
    ],
    createdAt: nowIso,
    updatedAt: nowIso
  });

  // Recalculate risk profiles & issue initial Ed25519 TPRM certificate for AWS
  for (const v of state.vendors) {
    recalculateVendorRisk(state, v, nowMs);
  }
  const aws = state.vendors.find((v) => v.id === 'vnd_aws_cloud');
  if (aws) {
    const certPayload = {
      certId: 'cert_aws_initial',
      workspace: state.workspace.slug,
      workspaceName: state.workspace.name,
      vendorId: aws.id,
      vendorName: aws.name,
      vendorDomain: aws.domain,
      isSubprocessor: true,
      decision: 'approved',
      inherentScore: aws.inherentScore,
      inherentTier: aws.inherentTier,
      residualScore: aws.residualScore,
      residualTier: aws.residualTier,
      verifiedEvidenceTypes: aws.riskSummary.verifiedEvidenceTypes,
      openFindingsCount: 0,
      riskAcceptanceOverride: false,
      reviewer: 'ciso@acmecloud.io',
      reviewedAt: aws.lastReviewedAt,
      validUntil: aws.nextReviewAt
    };
    const signed = signEd25519Certificate(certPayload, activeSigningKey, 'VFRA1');
    state.certificates.push({
      id: certPayload.certId,
      vendorId: aws.id,
      decision: 'approved',
      kid: signed.kid,
      fingerprint: signed.fingerprint,
      certificate: signed.certificate,
      payload: certPayload,
      issuedAt: aws.lastReviewedAt
    });
    aws.latestCertificateId = certPayload.certId;
  }

  appendAudit(state, 'workspace.initialized', 'system', 'workspace', state.workspace.slug, {
    seededVendors: state.vendors.length,
    seededContracts: state.contracts.length,
    seededTemplates: state.templates.length
  });

  return state;
}

module.exports = { createInitialState };
