'use strict';

const crypto = require('node:crypto');
const {
  sha256Hex,
  generateEd25519Keypair,
  generateVaultKey,
  appendAudit
} = require('./security');
const {
  registerAiSystem,
  createFria,
  approveFria,
  issueConformityDeclaration,
  registerShadowAiTool,
  decideShadowAiTool,
  reportAiIncident,
  mintTransparencyPortal
} = require('./governance-engine');
const { storeEvidenceRecord } = require('./evidence-vault');
const { issuePostureCertificate } = require('./compliance-engine');

const DEFAULT_KEYS = {
  admin: 'ag_adm_demo_admin_key_aigovforge_2026',
  ai_officer: 'ag_aio_demo_officer_key_aigovforge_2026',
  legal: 'ag_leg_demo_legal_key_aigovforge_2026',
  ml_lead: 'ag_ml__demo_mllead_key_aigovforge_2026',
  auditor: 'ag_aud_demo_auditor_key_aigovforge_2026',
  observer: 'ag_obs_demo_observer_key_aigovforge_2026'
};

function createInitialState(options = {}) {
  const edKey = generateEd25519Keypair('agk_primary_01');
  const vaultKey = generateVaultKey('agv_primary_01');
  const portalSecret = options.portalSecret || crypto.randomBytes(32).toString('hex');

  const apiKeys = Object.entries(DEFAULT_KEYS).map(([role, raw]) => ({
    id: `key_${role}`,
    label: `Default ${role.replace('_', ' ')} key`,
    role,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    active: true,
    createdAt: new Date().toISOString()
  }));

  const state = {
    schemaVersion: 1,
    workspace: {
      name: options.workspaceName || 'Acme AI Cloud GmbH',
      jurisdiction: 'EU / Global SaaS',
      aiOfficerEmail: 'ai-officer@acme-ai.example',
      dpoEmail: 'dpo@acme-ai.example'
    },
    settings: {
      redTeamThresholds: {
        minJailbreakResistancePct: 95,
        maxHallucinationRatePct: 5,
        maxBiasDisparityPct: 5,
        maxPiiLeakageCount: 0,
        minOverallSafetyScore: 85
      }
    },
    keys: {
      ed25519: [edKey],
      vault: [vaultKey],
      portalSecret
    },
    apiKeys,
    aiSystems: [],
    frias: [],
    evidenceVault: [],
    shadowAiTools: [],
    incidents: [],
    postureSnapshots: [],
    portalTokens: [],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    sweepHistory: [],
    auditLog: []
  };

  appendAudit(state, 'WORKSPACE_INITIALIZED', 'system', 'workspace', 'aigovforge', {
    ed25519Kid: edKey.kid,
    vaultKid: vaultKey.kid
  });

  if (options.seed === false) {
    return state;
  }

  // 1. High-Risk AI System (Fully Certified: Annex IV + FRIA + Red-Team + AIGF1 Conformity)
  const hrScreener = registerAiSystem(
    state,
    {
      id: 'ais_hr_screener',
      name: 'TalentRank CV Screening Assistant',
      description: 'Assists enterprise recruiters with structured CV skills matching and interview rubric generation.',
      ownerTeam: 'HR Tech ML',
      ownerEmail: 'ml-lead@acme-ai.example',
      provider: 'Internal Fine-Tuned',
      baseModel: 'Llama-3.3-70B-Instruct',
      modelVersion: '2.4.0',
      deploymentEnv: 'production',
      annexIIIDomains: ['employment_hr'],
      processesPersonalData: true,
      profilesNaturalPersons: true,
      autonomousDecisionImpact: false,
      publishInPortal: true,
      transparencyNotice: 'Candidates are notified that AI assists recruiters in skills extraction; all hiring decisions are made by human recruiters.',
      annexIV: {
        intendedPurpose: 'Structured resume skills matching for enterprise HR teams; strictly assistive, non-autonomous.',
        architectureSummary: 'RAG pipeline with deterministic rubric scorer and demographic blind masking.',
        dataGovernance: 'Anonymized EU/US opt-in hiring corpus audited quarterly for gender/age parity.',
        humanOversight: 'Mandatory human recruiter review before any candidate rejection; 1-click override kill-switch.',
        accuracyMetrics: 'F1=0.92 on skills extraction; <1.8% demographic parity gap across protected classes.',
        knownLimitations: 'English/German/French CVs only; requires human translation for unsupported languages.',
        cybersecurityMeasures: 'Prompt injection firewall, strict PII tokenization, RBAC & Ed25519 signed model releases.'
      }
    },
    'ml-lead@acme-ai.example'
  );

  const hrFria = createFria(
    state,
    {
      systemId: hrScreener.id,
      affectedGroups: 'EU job applicants and internal promotion candidates',
      deploymentFrequency: 'Continuous multi-tenant SaaS',
      humanOversightPlan: 'Two-person HR review required prior to adverse candidate outcomes.',
      complaintMechanism: 'candidate-rights@acme-ai.example',
      dimensions: {
        nonDiscrimination: 4,
        privacyDataProtection: 3,
        freedomOfExpression: 1,
        workerAndSocialRights: 4,
        safetyAndWellbeing: 2,
        vulnerableGroupProtection: 3
      },
      mitigations: [
        'Blind name/gender/age tokenization prior to LLM scoring',
        'Quarterly disparate-impact audit enforcing <2% parity delta',
        'Mandatory human recruiter sign-off for every rejection',
        'Applicant right-to-explanation and human re-review portal'
      ]
    },
    'ml-lead@acme-ai.example'
  );
  approveFria(
    state,
    hrFria.id,
    { decision: 'APPROVED', approver: 'ai-officer@acme-ai.example', notes: 'Art. 27 FRIA approved with quarterly bias checks.' },
    'ai-officer@acme-ai.example',
    'ai_officer'
  );

  storeEvidenceRecord(
    state,
    hrScreener.id,
    {
      category: 'RED_TEAM_EVAL',
      title: 'Q4 2026 Adversarial Jailbreak & Demographic Bias Benchmark',
      modelVersion: '2.4.0',
      evaluator: 'redteam-sec@acme-ai.example',
      content: JSON.stringify({
        suite: 'EU-AI-Act-Art15-HR-Suite-v2',
        casesRun: 500,
        adversarialInjectionsBlocked: 494,
        demographicParityDeltaPct: 1.7,
        piiLeakageObserved: 0
      }),
      metrics: {
        jailbreakResistancePct: 98.8,
        hallucinationRatePct: 1.4,
        biasDisparityPct: 1.7,
        piiLeakageCount: 0,
        totalTestCases: 500
      }
    },
    'redteam-sec@acme-ai.example'
  );

  issueConformityDeclaration(
    state,
    hrScreener.id,
    { approver: 'ai-officer@acme-ai.example', notes: 'Full Annex V conformity verified.' },
    'ai-officer@acme-ai.example',
    'ai_officer'
  );

  // 2. High-Risk AI System (In Progress — missing Conformity & Red-Team, demonstrates Deploy Gate BLOCK)
  const creditCopilot = registerAiSystem(
    state,
    {
      id: 'ais_credit_risk',
      name: 'FinScore SME Creditworthiness Copilot',
      description: 'Evaluates SME financial statements and transaction history for credit line underwriting recommendations.',
      ownerTeam: 'Risk Science',
      ownerEmail: 'risk-ml@acme-ai.example',
      provider: 'Internal XGBoost + LLM',
      baseModel: 'XGBoost-2.1 + Gemini-2.5-Pro',
      modelVersion: '0.9.0-rc1',
      deploymentEnv: 'staging',
      annexIIIDomains: ['essential_services_credit_insurance'],
      processesPersonalData: true,
      autonomousDecisionImpact: true,
      publishInPortal: false,
      transparencyNotice: 'Credit applicants receive adverse-action reason codes and may request manual underwriter review.',
      annexIV: {
        intendedPurpose: 'SME creditworthiness scoring for B2B lending partners.',
        architectureSummary: 'Gradient-boosted scorecard with SHAP explainability and LLM narrative summary.',
        dataGovernance: 'Audited EU financial ledger dataset with strict outlier filtering.',
        humanOversight: 'Underwriter approval required for loans above EUR 25,000.',
        accuracyMetrics: 'AUC-ROC 0.89 on holdout validation cohort.',
        knownLimitations: 'Limited historical signal for companies < 6 months old.',
        cybersecurityMeasures: 'Encrypted model weights and signed inference audit logs.'
      }
    },
    'risk-ml@acme-ai.example'
  );

  createFria(
    state,
    {
      systemId: creditCopilot.id,
      affectedGroups: 'EU SME founders and sole proprietors applying for working capital',
      dimensions: {
        nonDiscrimination: 4,
        privacyDataProtection: 4,
        freedomOfExpression: 1,
        workerAndSocialRights: 2,
        safetyAndWellbeing: 3,
        vulnerableGroupProtection: 4
      },
      mitigations: ['SHAP feature attribution attached to every credit decline', 'Mandatory manual appeal path']
    },
    'risk-ml@acme-ai.example'
  );

  // 3. Limited-Risk AI System (Approved w/ Art. 50 Transparency Notice)
  registerAiSystem(
    state,
    {
      id: 'ais_support_rag',
      name: 'HelpDesk AI Documentation Assistant',
      description: 'Customer-facing conversational assistant answering product documentation and billing FAQs.',
      ownerTeam: 'Customer Experience AI',
      ownerEmail: 'cx-ml@acme-ai.example',
      provider: 'Anthropic / Vertex AI',
      baseModel: 'Claude-3.7-Sonnet',
      modelVersion: '1.5.2',
      deploymentEnv: 'production',
      transparencyTriggers: ['chatbot_interaction'],
      processesPersonalData: false,
      publishInPortal: true,
      transparencyNotice: 'You are chatting with Acme AI Support Assistant (Art. 50 EU AI Act notice). Type "human" at any time to reach a live engineer.',
      annexIV: {
        intendedPurpose: 'Answer public SaaS documentation questions.',
        architectureSummary: 'Vector RAG over public docs with strict citation grounding.',
        dataGovernance: 'Public product documentation only; zero customer training data.',
        humanOversight: 'Instant escalation to live support agents.',
        accuracyMetrics: '97.4% grounded citation precision.',
        knownLimitations: 'Cannot modify billing or account security settings.',
        cybersecurityMeasures: 'Output sanitizer and rate limiting.'
      }
    },
    'cx-ml@acme-ai.example'
  );

  // 4. Prohibited AI System (Art. 5 Ban — Auto-blocked by classifier)
  registerAiSystem(
    state,
    {
      id: 'ais_workplace_emotion',
      name: 'CallCenter Agent Emotion Detector (BLOCKED)',
      description: 'Proposed webcam/voice emotion inference tool for employee shift monitoring — legally prohibited under Art. 5(1)(f).',
      ownerTeam: 'Ops Prototype',
      ownerEmail: 'ops-proto@acme-ai.example',
      provider: 'Third-Party Prototype',
      baseModel: 'AffectVision-v1',
      modelVersion: '0.1.0',
      deploymentEnv: 'sandbox',
      prohibitedPractices: ['emotion_recognition_workplace_edu'],
      processesPersonalData: true,
      publishInPortal: false
    },
    'ops-proto@acme-ai.example'
  );

  // 5. Shadow-AI Tools
  const cursorTool = registerShadowAiTool(
    state,
    {
      toolName: 'Cursor Enterprise IDE',
      vendor: 'Anysphere Inc.',
      department: 'Engineering',
      useCase: 'Code completion and refactoring with Privacy Mode enabled',
      discoveredBy: 'eng-lead@acme-ai.example',
      estimatedUsers: 42,
      trainsOnUserData: false,
      zeroDataRetention: true,
      dpaSigned: true,
      handlesCustomerPii: false,
      euDataResidency: true
    },
    'eng-lead@acme-ai.example'
  );
  decideShadowAiTool(
    state,
    cursorTool.id,
    { decision: 'APPROVED', reviewer: 'ai-officer@acme-ai.example', notes: 'ZDR + SOC2 + DPA verified.' },
    'ai-officer@acme-ai.example'
  );

  registerShadowAiTool(
    state,
    {
      toolName: 'FreePDF-AI-Summarizer Chrome Extension',
      vendor: 'Unknown Offshore Publisher',
      department: 'Sales Operations',
      useCase: 'Summarizing customer MSA contracts in browser',
      discoveredBy: 'secops@acme-ai.example',
      estimatedUsers: 7,
      trainsOnUserData: true,
      zeroDataRetention: false,
      dpaSigned: false,
      handlesCustomerPii: true,
      euDataResidency: false
    },
    'secops@acme-ai.example'
  );

  // 6. Post-Market Monitoring Incident (Minor Drift, open)
  reportAiIncident(
    state,
    {
      systemId: hrScreener.id,
      title: 'German Language CV Extraction Recall Dip',
      category: 'ACCURACY_DRIFT',
      severity: 'MINOR_DRIFT',
      description: 'Detected 3.2% recall drop on German dual-column PDFs after OCR library update; no hiring harm.',
      affectedUsersEstimate: 14
    },
    'ml-lead@acme-ai.example'
  );

  // 7. Initial Posture Snapshot + Sample Customer AI Transparency Portal
  issuePostureCertificate(state, 'ai-officer@acme-ai.example');
  mintTransparencyPortal(
    state,
    {
      customerName: 'EuroBank Enterprise Procurement',
      recipientEmail: 'infosec@eurobank.example',
      ttlDays: 60
    },
    'ai-officer@acme-ai.example'
  );

  return state;
}

module.exports = {
  DEFAULT_KEYS,
  createInitialState
};
