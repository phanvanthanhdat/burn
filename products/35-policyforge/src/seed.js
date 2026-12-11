'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  sha256Hex,
  hashPin,
  generateEd25519Keypair,
  generateVaultKey,
  encryptVaultBlob,
  appendAudit
} = require('./security');
const { createPolicy, publishPolicyVersion } = require('./policy-engine');
const { upsertEmployee, createCampaign, acknowledgeAssignment } = require('./attestation-engine');
const { requestWaiver, decideWaiver } = require('./waiver-engine');

function createSeedState(options = {}) {
  const adminKeyRaw = options.adminKey || process.env.POLICYFORGE_ADMIN_KEY || 'pf_adm_demo_policyforge_master_key_2026';
  const complianceKeyRaw = options.complianceKey || 'pf_cmp_demo_compliance_lead_key_2026';
  const hrKeyRaw = options.hrKey || 'pf_hr_demo_hr_operations_key_2026';
  const observerKeyRaw = options.observerKey || 'pf_obs_demo_auditor_readonly_key_2026';

  const edKey = generateEd25519Keypair('pfk_primary_2026');
  const vaultKey = generateVaultKey('pfv_primary_2026');
  const nowIso = new Date().toISOString();

  const state = {
    schemaVersion: 1,
    workspace: {
      id: 'ws_acme_policyforge',
      name: 'Acme Cloud Technologies, Inc.',
      domain: 'acmecloud.io',
      complianceContact: 'compliance@acmecloud.io',
      portalSecret: crypto.randomBytes(32).toString('hex'),
      createdAt: nowIso
    },
    activeSigningKid: edKey.kid,
    signingKeys: [edKey],
    activeVaultKid: vaultKey.kid,
    vaultKeys: [vaultKey],
    apiKeys: [
      {
        id: 'key_admin_seed',
        name: 'Default Admin Key',
        role: 'admin',
        prefix: adminKeyRaw.slice(0, 15),
        hash: sha256Hex(adminKeyRaw),
        active: true,
        createdAt: nowIso
      },
      {
        id: 'key_cmp_seed',
        name: 'Compliance Lead Key',
        role: 'compliance_lead',
        prefix: complianceKeyRaw.slice(0, 15),
        hash: sha256Hex(complianceKeyRaw),
        active: true,
        createdAt: nowIso
      },
      {
        id: 'key_hr_seed',
        name: 'HR Onboarding Ops Key',
        role: 'hr_ops',
        prefix: hrKeyRaw.slice(0, 15),
        hash: sha256Hex(hrKeyRaw),
        active: true,
        createdAt: nowIso
      },
      {
        id: 'key_obs_seed',
        name: 'External SOC2 Auditor Read-Only Key',
        role: 'observer',
        prefix: observerKeyRaw.slice(0, 15),
        hash: sha256Hex(observerKeyRaw),
        active: true,
        createdAt: nowIso
      }
    ],
    portalLinks: [],
    revokedJtis: [],
    policies: [],
    employees: [],
    campaigns: [],
    assignments: [],
    receipts: [],
    waivers: [],
    annexes: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    lastSweepAt: null,
    auditLog: []
  };

  // 1. Seed Employees (6 active, 1 onboarding new hire, 1 terminated ex-employee)
  const seedEmployees = [
    { email: 'elena.vance@acmecloud.io', fullName: 'Elena Vance', department: 'Security', roleTitle: 'VP of Security (CISO)', employmentType: 'FULL_TIME', location: 'US-SF', status: 'ACTIVE', hireDate: '2023-03-15T00:00:00Z' },
    { email: 'marcus.chen@acmecloud.io', fullName: 'Marcus Chen', department: 'Engineering', roleTitle: 'Staff Platform Engineer', employmentType: 'FULL_TIME', location: 'US-SF', managerEmail: 'elena.vance@acmecloud.io', status: 'ACTIVE', hireDate: '2024-01-10T00:00:00Z' },
    { email: 'priya.nair@acmecloud.io', fullName: 'Priya Nair', department: 'Engineering', roleTitle: 'Senior Backend Engineer', employmentType: 'FULL_TIME', location: 'UK-London', managerEmail: 'marcus.chen@acmecloud.io', status: 'ACTIVE', hireDate: '2024-06-01T00:00:00Z' },
    { email: 'liam.brooks@acmecloud.io', fullName: 'Liam Brooks', department: 'Sales', roleTitle: 'Enterprise Account Executive', employmentType: 'FULL_TIME', location: 'US-NY', managerEmail: 'claire.dubois@acmecloud.io', status: 'ACTIVE', hireDate: '2024-08-20T00:00:00Z' },
    { email: 'claire.dubois@acmecloud.io', fullName: 'Claire Dubois', department: 'Operations', roleTitle: 'Head of People & Compliance', employmentType: 'FULL_TIME', location: 'EU-Paris', status: 'ACTIVE', hireDate: '2023-05-01T00:00:00Z' },
    { email: 'tomas.silva@acmecloud.io', fullName: 'Tomas Silva', department: 'Finance', roleTitle: 'Financial Controller', employmentType: 'FULL_TIME', location: 'US-NY', managerEmail: 'claire.dubois@acmecloud.io', status: 'ACTIVE', hireDate: '2024-04-02T00:00:00Z' },
    { email: 'hana.kim@acmecloud.io', fullName: 'Hana Kim', department: 'Engineering', roleTitle: 'Frontend Engineer (New Hire)', employmentType: 'FULL_TIME', location: 'US-Remote', managerEmail: 'marcus.chen@acmecloud.io', status: 'ONBOARDING', hireDate: new Date(Date.now() - 3 * 86400000).toISOString() },
    { email: 'jordan.ex@acmecloud.io', fullName: 'Jordan Exstaff', department: 'Sales', roleTitle: 'Former SDR', employmentType: 'FULL_TIME', location: 'US-NY', status: 'TERMINATED', hireDate: '2023-09-01T00:00:00Z' }
  ];
  for (const emp of seedEmployees) {
    upsertEmployee(state, emp);
  }

  // 2. Seed Core SOC2 / ISO 27001 / AI Governance Policies
  const infosec = createPolicy(state, {
    slug: 'information-security-policy',
    title: 'Information Security Policy',
    summary: 'Master security governance framework covering access control, encryption, and annual review.',
    category: 'SECURITY',
    frameworks: ['SOC2', 'ISO27001'],
    controlRefs: ['CC1.4', 'A.5.1'],
    ownerEmail: 'elena.vance@acmecloud.io',
    approverEmail: 'claire.dubois@acmecloud.io',
    minReadSeconds: 10,
    publishNow: true,
    version: '1.0.0',
    contentMarkdown: [
      '# Information Security Policy',
      '## 1. Purpose',
      'Acme Cloud Technologies protects customer and corporate data through least-privilege access, encryption in transit (TLS 1.3), and encryption at rest (AES-256).',
      '## 2. Authentication',
      'Hardware-backed MFA is mandatory for all SSO, cloud production, and source-code repositories.',
      '## 3. Incident Reporting',
      'Suspected security incidents must be reported to security@acmecloud.io within 2 hours of discovery.'
    ].join('\n'),
    quiz: {
      enabled: true,
      passScorePct: 100,
      questions: [
        {
          id: 'q1',
          prompt: 'Within how many hours must a suspected security incident be reported?',
          options: ['Within 2 hours', 'Within 48 hours', 'At the next sprint retro'],
          correctIndex: 0,
          explanation: 'Section 3 requires reporting within 2 hours of discovery.'
        }
      ]
    }
  }, 'elena.vance@acmecloud.io');

  // Bump Acceptable Use & Generative AI Policy from v1.0.0 -> v2.0.0 to showcase semantic diff + quiz
  const aiPolicy = createPolicy(state, {
    slug: 'acceptable-use-genai-policy',
    title: 'Acceptable Use & Generative AI Policy',
    summary: 'Approved use of company devices, third-party SaaS tools, and enterprise LLM/AI assistants.',
    category: 'AI_GOVERNANCE',
    frameworks: ['SOC2', 'ISO27001', 'EU_AI_ACT'],
    controlRefs: ['CC1.4', 'A.5.10'],
    ownerEmail: 'elena.vance@acmecloud.io',
    approverEmail: 'claire.dubois@acmecloud.io',
    minReadSeconds: 15,
    publishNow: true,
    version: '1.0.0',
    contentMarkdown: [
      '# Acceptable Use & Generative AI Policy',
      '## 1. Company Assets',
      'All company laptops must run approved MDM and full-disk encryption.',
      '## 2. Generative AI Tools',
      'Staff may use approved enterprise AI workspaces only. Never paste customer PII or API keys into public consumer chatbots.'
    ].join('\n')
  }, 'elena.vance@acmecloud.io');

  publishPolicyVersion(state, aiPolicy.id, {
    bump: 'major',
    changeSummary: 'Added mandatory zero-data-retention (ZDR) LLM guardrail and banned shadow AI browser extensions.',
    contentMarkdown: [
      '# Acceptable Use & Generative AI Policy',
      '## 1. Company Assets',
      'All company laptops must run approved MDM, EDR, and full-disk encryption.',
      '## 2. Generative AI Tools (Updated v2.0.0)',
      'Staff may only use Zero-Data-Retention (ZDR) enterprise AI workspaces approved by Security.',
      'Never paste customer PII, source secrets, or unreleased financials into consumer chatbots or unapproved AI browser extensions.',
      '## 3. Code Generation Review',
      'All AI-assisted production code must pass peer review and automated secret scanning prior to merge.'
    ].join('\n'),
    quiz: {
      enabled: true,
      passScorePct: 100,
      questions: [
        {
          id: 'ai_q1',
          prompt: 'Which AI workspaces are approved for handling internal engineering context?',
          options: ['Any free consumer chatbot', 'Only Security-approved Zero-Data-Retention (ZDR) enterprise workspaces', 'Unapproved browser extensions'],
          correctIndex: 1,
          explanation: 'v2.0.0 mandates ZDR enterprise workspaces only.'
        }
      ]
    }
  }, 'elena.vance@acmecloud.io');

  const dataPrivacy = createPolicy(state, {
    slug: 'data-classification-privacy-policy',
    title: 'Data Classification & Privacy Policy',
    summary: 'Handling rules for Public, Internal, Confidential, and Restricted customer data (GDPR/HIPAA).',
    category: 'PRIVACY',
    frameworks: ['SOC2', 'GDPR', 'HIPAA'],
    controlRefs: ['CC6.1', 'P1.1'],
    ownerEmail: 'claire.dubois@acmecloud.io',
    approverEmail: 'elena.vance@acmecloud.io',
    minReadSeconds: 10,
    publishNow: true,
    version: '1.0.0',
    contentMarkdown: [
      '# Data Classification & Privacy Policy',
      '## 1. Classification Tiers',
      '- Public: Marketing documentation and public status pages.',
      '- Internal: Architecture notes and non-sensitive operational playbooks.',
      '- Confidential: Customer contracts, pricing, and employee HR records.',
      '- Restricted: Customer production PII, encryption keys, and payment tokens.',
      '## 2. Retention & Minimization',
      'Restricted data must never be exported to personal cloud storage or unencrypted CSVs.'
    ].join('\n')
  }, 'claire.dubois@acmecloud.io');

  const engSec = createPolicy(state, {
    slug: 'secure-sdlc-change-policy',
    title: 'Secure SDLC & Production Change Policy',
    summary: 'Engineering-scoped code review, secrets hygiene, and deployment separation-of-duties rules.',
    category: 'ENGINEERING',
    frameworks: ['SOC2', 'ISO27001'],
    controlRefs: ['CC8.1', 'A.8.25'],
    ownerEmail: 'marcus.chen@acmecloud.io',
    approverEmail: 'elena.vance@acmecloud.io',
    audience: { departments: ['Engineering', 'Security'] },
    minReadSeconds: 10,
    publishNow: true,
    version: '1.0.0',
    contentMarkdown: [
      '# Secure SDLC & Production Change Policy',
      '## 1. Peer Review',
      'Every production change requires independent peer review; self-approval is strictly prohibited.',
      '## 2. Dependency Hygiene',
      'Critical CVEs in production dependencies must be remediated within 7 calendar days.'
    ].join('\n')
  }, 'marcus.chen@acmecloud.io');

  // Set one policy due soon for review radar visibility (12 days remaining)
  dataPrivacy.nextReviewDueAt = new Date(Date.now() + 12 * 86400000).toISOString();

  // 3. Seed Annual Re-Attestation Campaign + pre-acknowledge half to give realistic live KPIs
  const annual = createCampaign(state, {
    name: 'FY2026 Annual Security & AI Policy Re-Attestation',
    type: 'ANNUAL_REATTESTATION',
    description: 'Mandatory SOC2 CC1.4 & ISO 27001 A.5.1 annual acknowledgement cycle across all active personnel.',
    dueAt: new Date(Date.now() + 10 * 86400000).toISOString(),
    policyIds: [infosec.id, aiPolicy.id, dataPrivacy.id, engSec.id]
  }, 'claire.dubois@acmecloud.io');

  for (const asg of annual.assignments) {
    if (['elena.vance@acmecloud.io', 'claire.dubois@acmecloud.io', 'marcus.chen@acmecloud.io'].includes(asg.employeeEmail)) {
      const pol = state.policies.find((p) => p.id === asg.policyId);
      const ver = pol.versions.find((v) => v.version === asg.policyVersion);
      const quizAnswers = ver.quiz
        ? Object.fromEntries(ver.quiz.questions.map((q) => [q.id, q.correctIndex]))
        : undefined;
      acknowledgeAssignment(state, asg.id, {
        signerName: asg.employeeName,
        contentSha256: asg.contentSha256,
        readSeconds: 45,
        quizAnswers
      }, { channel: 'SEED_VERIFIED', remoteIp: '10.0.0.1' });
    }
  }

  // Make one pending assignment slightly overdue to showcase overdue tracking
  const overdueTarget = annual.assignments.find((a) => a.status === 'PENDING' && a.employeeEmail === 'liam.brooks@acmecloud.io');
  if (overdueTarget) {
    overdueTarget.dueAt = new Date(Date.now() - 2 * 86400000).toISOString();
  }

  // 4. Seed Exception Waivers (1 approved MEDIUM with PFEX1 cert, 1 pending HIGH awaiting dual-control)
  const w1 = requestWaiver(state, {
    policyId: aiPolicy.id,
    requesterEmail: 'priya.nair@acmecloud.io',
    scope: 'INDIVIDUAL',
    scopeTarget: 'priya.nair@acmecloud.io',
    riskLevel: 'MEDIUM',
    durationDays: 90,
    justification: 'Evaluating offline open-weights coding model on isolated local workstation for latency benchmarking.',
    compensatingControls: [
      'Workstation air-gapped from production VPC and customer datasets',
      'Synthetic benchmark fixtures only — zero customer PII permitted'
    ],
    internalRiskNotes: 'Reviewed benchmark fixture repo; zero customer data present.'
  }, 'priya.nair@acmecloud.io');
  decideWaiver(state, w1.id, {
    decision: 'APPROVE',
    approverEmail: 'elena.vance@acmecloud.io',
    note: 'Approved for 90 days under synthetic-data-only guardrail.'
  }, 'elena.vance@acmecloud.io', 'admin');

  const w2 = requestWaiver(state, {
    policyId: engSec.id,
    requesterEmail: 'marcus.chen@acmecloud.io',
    scope: 'TEAM',
    scopeTarget: 'legacy-billing-cron',
    riskLevel: 'HIGH',
    durationDays: 60,
    justification: 'Legacy Ruby 2.7 dependency on isolated billing reconciliation runner awaits Q1 container migration.',
    compensatingControls: [
      'Service isolated in non-routable private subnet with egress allowlist',
      'Daily IDS telemetry & read-only replica credentials enforced'
    ],
    internalRiskNotes: 'Requires both CISO and Compliance Lead sign-off.'
  }, 'marcus.chen@acmecloud.io');
  decideWaiver(state, w2.id, {
    decision: 'APPROVE',
    approverEmail: 'elena.vance@acmecloud.io',
    note: 'First approval granted by CISO; awaiting Compliance Lead second sign-off.'
  }, 'elena.vance@acmecloud.io', 'admin');

  // 5. Seed Confidential Encrypted Policy Annex in AES-256-GCM Vault
  const annexId = randomId('anx');
  const aad = `policyforge:annex:${annexId}:${infosec.id}`;
  const annexPlain = 'BOARD RESOLUTION 2026-01: Annual Information Security Policy v1.0.0 ratified by Audit Committee on 2026-01-15. Risk appetite ceiling: 0 unmitigated CRITICAL waivers.';
  state.annexes.push({
    id: annexId,
    policyId: infosec.id,
    policySlug: infosec.slug,
    title: 'FY2026 Board Security Policy Ratification Minutes',
    classification: 'CONFIDENTIAL',
    mimeType: 'text/plain',
    sizeBytes: Buffer.byteLength(annexPlain, 'utf8'),
    contentSha256: sha256Hex(annexPlain),
    envelope: encryptVaultBlob(annexPlain, vaultKey, aad),
    uploadedBy: 'claire.dubois@acmecloud.io',
    createdAt: nowIso
  });

  // 6. Seed Default Demo PIN-protected Staff Portal link metadata record
  state.portalLinks.push({
    id: randomId('plk'),
    employeeEmail: 'priya.nair@acmecloud.io',
    jti: 'jti_seed_priya',
    pinRequired: true,
    pinHash: hashPin('2026'),
    expiresAt: new Date(Date.now() + 30 * 86400000).toISOString(),
    createdBy: 'claire.dubois@acmecloud.io',
    createdAt: nowIso
  });

  // 7. Genesis Audit Chain Entries
  appendAudit(state, 'WORKSPACE_INITIALIZED', 'system', 'workspace', state.workspace.id, {
    policies: state.policies.length,
    employees: state.employees.length,
    campaigns: state.campaigns.length,
    signingKid: edKey.kid
  });
  appendAudit(state, 'CAMPAIGN_LAUNCHED', 'claire.dubois@acmecloud.io', 'campaign', annual.campaign.id, {
    assignments: annual.assignments.length
  });
  appendAudit(state, 'WAIVER_APPROVED', 'elena.vance@acmecloud.io', 'waiver', w1.id, {
    riskLevel: w1.riskLevel,
    fingerprint: w1.certificateFingerprint
  });

  return state;
}

module.exports = { createSeedState };
