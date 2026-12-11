'use strict';

const {
  randomId,
  hashPin,
  signToken,
  signEd25519Certificate,
  generateEd25519Keypair,
  appendAudit
} = require('./security');
const { classifyAiSystem } = require('./classifier-engine');

const INCIDENT_CLOCK_DAYS = {
  WIDESPREAD_CRITICAL: {
    days: 2,
    article: 'EU AI Act Art. 73(3)',
    label: 'Widespread Infringement / Critical Infrastructure Disruption (2 Days)'
  },
  FATAL_OR_CRITICAL_HARM: {
    days: 10,
    article: 'EU AI Act Art. 73(4)',
    label: 'Death or Serious Irreversible Harm to Health (10 Days)'
  },
  SERIOUS_INCIDENT: {
    days: 15,
    article: 'EU AI Act Art. 73(2)',
    label: 'Serious AI Incident / Fundamental Rights Breach (15 Days)'
  },
  MINOR_DRIFT: {
    days: 30,
    article: 'ISO/IEC 42001 Clause 10.1',
    label: 'Internal Quality / Drift Incident (30-Day Internal SLA)'
  }
};

function makeError(message, statusCode = 400, code = 'BAD_REQUEST', details = null) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  if (details) err.details = details;
  return err;
}

function normalizeEmailOrActor(val) {
  return String(val || '').trim().toLowerCase();
}

function registerAiSystem(state, input = {}, actor = 'ml_lead') {
  const name = String(input.name || '').trim();
  if (!name) throw makeError('AI system name is required', 400, 'VALIDATION_ERROR');

  const classification = classifyAiSystem(input);
  const now = new Date().toISOString();
  const id = input.id && typeof input.id === 'string' ? input.id : randomId('ais');

  const annexIV = {
    intendedPurpose: String((input.annexIV && input.annexIV.intendedPurpose) || input.intendedPurpose || '').trim(),
    architectureSummary: String((input.annexIV && input.annexIV.architectureSummary) || input.architectureSummary || '').trim(),
    dataGovernance: String((input.annexIV && input.annexIV.dataGovernance) || input.dataGovernance || '').trim(),
    humanOversight: String((input.annexIV && input.annexIV.humanOversight) || input.humanOversight || '').trim(),
    accuracyMetrics: String((input.annexIV && input.annexIV.accuracyMetrics) || input.accuracyMetrics || '').trim(),
    knownLimitations: String((input.annexIV && input.annexIV.knownLimitations) || input.knownLimitations || '').trim(),
    cybersecurityMeasures: String((input.annexIV && input.annexIV.cybersecurityMeasures) || input.cybersecurityMeasures || '').trim()
  };

  let status = 'DRAFT';
  if (classification.riskTier === 'PROHIBITED') {
    status = 'PROHIBITED_BLOCKED';
  } else if (classification.riskTier === 'MINIMAL_RISK' && input.autoApproveMinimal !== false) {
    status = 'APPROVED';
  } else if (classification.riskTier === 'LIMITED_RISK' && input.transparencyNotice && String(input.transparencyNotice).trim().length >= 10) {
    status = 'APPROVED';
  }

  const system = {
    id,
    slug: String(input.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')),
    name,
    description: String(input.description || '').trim(),
    ownerTeam: String(input.ownerTeam || 'AI Engineering').trim(),
    ownerEmail: String(input.ownerEmail || actor).trim(),
    deploymentEnv: String(input.deploymentEnv || 'production').trim().toLowerCase(),
    provider: String(input.provider || 'Internal').trim(),
    baseModel: String(input.baseModel || 'Custom ML').trim(),
    modelVersion: String(input.modelVersion || '1.0.0').trim(),
    euDatabaseId: String(input.euDatabaseId || '').trim() || null,
    customerFacing: input.customerFacing !== false,
    publishInPortal: Boolean(input.publishInPortal ?? (classification.riskTier !== 'PROHIBITED')),
    transparencyNotice: String(input.transparencyNotice || '').trim(),
    status,
    classification,
    annexIV,
    conformity: null,
    lastRedTeamEvalId: null,
    lastRedTeamPassed: null,
    lastRedTeamScore: null,
    lastRedTeamAt: null,
    lastRedTeamExpiresAt: null,
    createdBy: actor,
    createdAt: now,
    updatedAt: now
  };

  if (!Array.isArray(state.aiSystems)) state.aiSystems = [];
  state.aiSystems.unshift(system);

  appendAudit(state, 'AI_SYSTEM_REGISTERED', actor, 'ai_system', system.id, {
    name: system.name,
    riskTier: classification.riskTier,
    riskScore: classification.riskScore,
    status: system.status
  });

  return system;
}

function updateAiSystem(state, systemId, patch = {}, actor = 'ml_lead') {
  const sys = (state.aiSystems || []).find((s) => s.id === systemId);
  if (!sys) throw makeError(`AI System not found: ${systemId}`, 404, 'SYSTEM_NOT_FOUND');

  if (patch.name !== undefined) sys.name = String(patch.name).trim() || sys.name;
  if (patch.description !== undefined) sys.description = String(patch.description).trim();
  if (patch.ownerTeam !== undefined) sys.ownerTeam = String(patch.ownerTeam).trim();
  if (patch.ownerEmail !== undefined) sys.ownerEmail = String(patch.ownerEmail).trim();
  if (patch.provider !== undefined) sys.provider = String(patch.provider).trim();
  if (patch.baseModel !== undefined) sys.baseModel = String(patch.baseModel).trim();
  if (patch.modelVersion !== undefined) sys.modelVersion = String(patch.modelVersion).trim();
  if (patch.deploymentEnv !== undefined) sys.deploymentEnv = String(patch.deploymentEnv).trim().toLowerCase();
  if (patch.transparencyNotice !== undefined) sys.transparencyNotice = String(patch.transparencyNotice).trim();
  if (patch.publishInPortal !== undefined) sys.publishInPortal = Boolean(patch.publishInPortal);
  if (patch.euDatabaseId !== undefined) sys.euDatabaseId = String(patch.euDatabaseId || '').trim() || null;

  if (patch.annexIV && typeof patch.annexIV === 'object') {
    sys.annexIV = {
      ...sys.annexIV,
      intendedPurpose: patch.annexIV.intendedPurpose !== undefined ? String(patch.annexIV.intendedPurpose).trim() : sys.annexIV.intendedPurpose,
      architectureSummary: patch.annexIV.architectureSummary !== undefined ? String(patch.annexIV.architectureSummary).trim() : sys.annexIV.architectureSummary,
      dataGovernance: patch.annexIV.dataGovernance !== undefined ? String(patch.annexIV.dataGovernance).trim() : sys.annexIV.dataGovernance,
      humanOversight: patch.annexIV.humanOversight !== undefined ? String(patch.annexIV.humanOversight).trim() : sys.annexIV.humanOversight,
      accuracyMetrics: patch.annexIV.accuracyMetrics !== undefined ? String(patch.annexIV.accuracyMetrics).trim() : sys.annexIV.accuracyMetrics,
      knownLimitations: patch.annexIV.knownLimitations !== undefined ? String(patch.annexIV.knownLimitations).trim() : sys.annexIV.knownLimitations,
      cybersecurityMeasures: patch.annexIV.cybersecurityMeasures !== undefined ? String(patch.annexIV.cybersecurityMeasures).trim() : sys.annexIV.cybersecurityMeasures
    };
  }

  const classificationInputsChanged = [
    'prohibitedPractices',
    'annexIIIDomains',
    'transparencyTriggers',
    'annexISafetyComponent',
    'gpaiSystemicRisk',
    'gpaiTrainingFlopsExp',
    'autonomousDecisionImpact',
    'processesPersonalData',
    'processesSpecialCategoryData',
    'affectsVulnerableGroups',
    'profilesNaturalPersons',
    'article6DerogationClaimed',
    'euMarketExposed'
  ].some((k) => patch[k] !== undefined);

  if (classificationInputsChanged) {
    const mergedClassInput = {
      prohibitedPractices: patch.prohibitedPractices ?? sys.classification.prohibitedPractices,
      annexIIIDomains: patch.annexIIIDomains ?? sys.classification.annexIIIDomains,
      transparencyTriggers: patch.transparencyTriggers ?? sys.classification.transparencyTriggers,
      annexISafetyComponent: patch.annexISafetyComponent ?? sys.classification.annexISafetyComponent,
      gpaiSystemicRisk: patch.gpaiSystemicRisk ?? sys.classification.gpaiSystemicRisk,
      gpaiTrainingFlopsExp: patch.gpaiTrainingFlopsExp ?? sys.classification.gpaiTrainingFlopsExp,
      autonomousDecisionImpact: patch.autonomousDecisionImpact ?? sys.classification.autonomousDecisionImpact,
      processesPersonalData: patch.processesPersonalData ?? sys.classification.processesPersonalData,
      processesSpecialCategoryData: patch.processesSpecialCategoryData ?? sys.classification.processesSpecialCategoryData,
      affectsVulnerableGroups: patch.affectsVulnerableGroups ?? sys.classification.affectsVulnerableGroups,
      profilesNaturalPersons: patch.profilesNaturalPersons ?? sys.classification.profilesNaturalPersons,
      article6DerogationClaimed: patch.article6DerogationClaimed ?? sys.classification.derogationValid,
      euMarketExposed: patch.euMarketExposed ?? sys.classification.euMarketExposed
    };
    sys.classification = classifyAiSystem(mergedClassInput);
    if (sys.classification.riskTier === 'PROHIBITED') {
      sys.status = 'PROHIBITED_BLOCKED';
      sys.publishInPortal = false;
    }
  }

  if (patch.status && ['DRAFT', 'UNDER_REVIEW', 'SUSPENDED', 'RETIRED'].includes(String(patch.status).toUpperCase())) {
    if (sys.classification.riskTier !== 'PROHIBITED' || patch.status === 'RETIRED') {
      sys.status = String(patch.status).toUpperCase();
    }
  }

  sys.updatedAt = new Date().toISOString();

  appendAudit(state, 'AI_SYSTEM_UPDATED', actor, 'ai_system', sys.id, {
    riskTier: sys.classification.riskTier,
    status: sys.status,
    modelVersion: sys.modelVersion
  });

  return sys;
}

function scoreFriaDimensions(dimensions = {}) {
  const keys = [
    'nonDiscrimination',
    'privacyDataProtection',
    'freedomOfExpression',
    'workerAndSocialRights',
    'safetyAndWellbeing',
    'vulnerableGroupProtection'
  ];
  let sum = 0;
  const normalized = {};
  for (const k of keys) {
    const val = Math.max(1, Math.min(5, Math.round(Number(dimensions[k] ?? 2))));
    normalized[k] = val;
    sum += val;
  }
  const inherentRightsScore = Math.round((sum / (keys.length * 5)) * 100);
  return { dimensions: normalized, inherentRightsScore };
}

function createFria(state, input = {}, actor = 'ml_lead') {
  const sys = (state.aiSystems || []).find((s) => s.id === input.systemId);
  if (!sys) throw makeError(`AI System not found: ${input.systemId}`, 404, 'SYSTEM_NOT_FOUND');

  const { dimensions, inherentRightsScore } = scoreFriaDimensions(input.dimensions || {});
  const mitigations = Array.isArray(input.mitigations)
    ? input.mitigations.map((m) => String(m).trim()).filter(Boolean)
    : [];
  const mitigationBonus = Math.min(35, mitigations.length * 8);
  const residualRightsScore = Math.max(5, inherentRightsScore - mitigationBonus);
  const preparer = String(input.preparedBy || actor).trim();

  const fria = {
    id: randomId('fria'),
    systemId: sys.id,
    systemName: sys.name,
    riskTierAtAssessment: sys.classification.riskTier,
    affectedGroups: String(input.affectedGroups || 'EU natural persons and enterprise users').trim(),
    deploymentFrequency: String(input.deploymentFrequency || 'Continuous SaaS inference').trim(),
    humanOversightPlan: String(input.humanOversightPlan || sys.annexIV.humanOversight || '').trim(),
    complaintMechanism: String(input.complaintMechanism || 'ai-rights@company.example').trim(),
    dimensions,
    inherentRightsScore,
    mitigations,
    residualRightsScore,
    preparedBy: preparer,
    status: 'PENDING_APPROVAL',
    approver: null,
    approverRole: null,
    approvalNotes: null,
    approvedAt: null,
    certificate: null,
    certificateKid: null,
    certificateFingerprint: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  if (!Array.isArray(state.frias)) state.frias = [];
  state.frias.unshift(fria);

  appendAudit(state, 'FRIA_SUBMITTED', actor, 'fria', fria.id, {
    systemId: sys.id,
    preparedBy: preparer,
    inherentRightsScore,
    residualRightsScore
  });

  return fria;
}

function approveFria(state, friaId, input = {}, actor = 'ai_officer', actorRole = 'ai_officer') {
  const fria = (state.frias || []).find((f) => f.id === friaId);
  if (!fria) throw makeError(`FRIA not found: ${friaId}`, 404, 'FRIA_NOT_FOUND');

  const decision = String(input.decision || 'APPROVED').toUpperCase();
  if (!['APPROVED', 'REJECTED'].includes(decision)) {
    throw makeError('Decision must be APPROVED or REJECTED', 400, 'VALIDATION_ERROR');
  }

  const approver = String(input.approver || actor).trim();
  // Strict EU AI Act / ISO 42001 Segregation of Duties
  if (normalizeEmailOrActor(approver) === normalizeEmailOrActor(fria.preparedBy)) {
    throw makeError(
      'Segregation of Duties violation: FRIA preparer cannot self-approve their own Fundamental Rights Impact Assessment',
      409,
      'SELF_APPROVAL_FORBIDDEN'
    );
  }

  const now = new Date().toISOString();
  fria.status = decision;
  fria.approver = approver;
  fria.approverRole = actorRole;
  fria.approvalNotes = String(input.notes || '').trim();
  fria.approvedAt = now;
  fria.updatedAt = now;

  if (decision === 'APPROVED') {
    const keypair = state.keys.ed25519[0];
    const certPayload = {
      certId: randomId('crt'),
      type: 'AIFR1',
      issuer: (state.workspace && state.workspace.name) || 'AIGovForge',
      friaId: fria.id,
      systemId: fria.systemId,
      systemName: fria.systemName,
      preparedBy: fria.preparedBy,
      approvedBy: approver,
      approverRole: actorRole,
      inherentRightsScore: fria.inherentRightsScore,
      residualRightsScore: fria.residualRightsScore,
      mitigationCount: fria.mitigations.length,
      approvedAt: now
    };
    const signed = signEd25519Certificate(certPayload, keypair, 'AIFR1');
    fria.certificate = signed.certificate;
    fria.certificateKid = signed.kid;
    fria.certificateFingerprint = signed.fingerprint;
  }

  appendAudit(state, `FRIA_${decision}`, actor, 'fria', fria.id, {
    systemId: fria.systemId,
    preparedBy: fria.preparedBy,
    approver,
    certificateFingerprint: fria.certificateFingerprint
  });

  return fria;
}

function issueConformityDeclaration(state, systemId, input = {}, actor = 'ai_officer', actorRole = 'ai_officer') {
  const sys = (state.aiSystems || []).find((s) => s.id === systemId);
  if (!sys) throw makeError(`AI System not found: ${systemId}`, 404, 'SYSTEM_NOT_FOUND');

  if (sys.classification.riskTier === 'PROHIBITED') {
    throw makeError(
      'EU AI Act Art. 5 Violation: Cannot issue Declaration of Conformity for a PROHIBITED AI system',
      403,
      'PROHIBITED_SYSTEM'
    );
  }

  const approver = String(input.approver || actor).trim();
  const submittedBy = String(input.submittedBy || sys.ownerEmail || sys.createdBy || '').trim();
  if (normalizeEmailOrActor(approver) === normalizeEmailOrActor(submittedBy)) {
    throw makeError(
      'Segregation of Duties violation: System owner/submitter cannot self-sign Annex V Declaration of Conformity',
      409,
      'SELF_APPROVAL_FORBIDDEN'
    );
  }

  const nowMs = Date.now();
  const blockers = [];

  if (sys.classification.riskTier === 'HIGH_RISK') {
    if (!sys.annexIV || !sys.annexIV.intendedPurpose || !sys.annexIV.humanOversight || !sys.annexIV.dataGovernance) {
      blockers.push('Incomplete Annex IV technical documentation (requires intendedPurpose, humanOversight, dataGovernance)');
    }
    const approvedFria = (state.frias || []).find(
      (f) => f.systemId === sys.id && f.status === 'APPROVED' && f.certificate
    );
    if (!approvedFria) {
      blockers.push('Missing approved EU AI Act Art. 27 FRIA (AIFR1 certificate)');
    }
    const validRedTeam = (state.evidenceVault || []).find(
      (e) => e.systemId === sys.id && e.evaluation && e.evaluation.passed && Date.parse(e.expiresAt) > nowMs
    );
    if (!validRedTeam) {
      blockers.push('Missing non-expired passing adversarial Red-Team evaluation (AIRT1 certificate)');
    }
    const openCriticalIncident = (state.incidents || []).find(
      (i) =>
        i.systemId === sys.id &&
        i.status !== 'CLOSED' &&
        (i.severity === 'WIDESPREAD_CRITICAL' || i.severity === 'FATAL_OR_CRITICAL_HARM')
    );
    if (openCriticalIncident) {
      blockers.push(`Open critical Art. 73 AI safety incident (${openCriticalIncident.id})`);
    }
  } else if (sys.classification.riskTier === 'LIMITED_RISK') {
    if (!sys.transparencyNotice || sys.transparencyNotice.trim().length < 10) {
      blockers.push('Missing Article 50 user transparency disclosure notice');
    }
  }

  if (blockers.length > 0) {
    throw makeError(
      `Conformity prerequisites not satisfied: ${blockers.join('; ')}`,
      422,
      'CONFORMITY_PREREQUISITES_FAILED',
      { blockers }
    );
  }

  const issuedAt = new Date().toISOString();
  const validDays = Math.max(30, Math.min(730, Number(input.validDays) || 365));
  const expiresAt = new Date(nowMs + validDays * 86400 * 1000).toISOString();
  const latestFria = (state.frias || []).find((f) => f.systemId === sys.id && f.status === 'APPROVED');
  const latestRedTeam = (state.evidenceVault || []).find(
    (e) => e.systemId === sys.id && e.evaluation && e.evaluation.passed && Date.parse(e.expiresAt) > nowMs
  );

  const keypair = state.keys.ed25519[0];
  const certPayload = {
    certId: randomId('crt'),
    type: 'AIGF1',
    standard: 'EU AI Act Annex V & ISO/IEC 42001',
    issuer: (state.workspace && state.workspace.name) || 'AIGovForge',
    systemId: sys.id,
    systemName: sys.name,
    modelVersion: sys.modelVersion,
    riskTier: sys.classification.riskTier,
    riskScore: sys.classification.riskScore,
    submittedBy,
    approvedBy: approver,
    approverRole: actorRole,
    friaFingerprint: latestFria ? latestFria.certificateFingerprint : null,
    redTeamFingerprint: latestRedTeam ? latestRedTeam.certificateFingerprint : null,
    euDatabaseId: sys.euDatabaseId || `EU-AI-${sys.id.slice(-8).toUpperCase()}`,
    issuedAt,
    expiresAt
  };
  const signed = signEd25519Certificate(certPayload, keypair, 'AIGF1');

  sys.euDatabaseId = certPayload.euDatabaseId;
  sys.status = 'APPROVED';
  sys.conformity = {
    certId: certPayload.certId,
    submittedBy,
    approvedBy: approver,
    approverRole: actorRole,
    notes: String(input.notes || '').trim(),
    issuedAt,
    expiresAt,
    certificate: signed.certificate,
    kid: signed.kid,
    fingerprint: signed.fingerprint
  };
  sys.updatedAt = issuedAt;

  appendAudit(state, 'CONFORMITY_DECLARATION_ISSUED', actor, 'ai_system', sys.id, {
    certId: certPayload.certId,
    riskTier: sys.classification.riskTier,
    submittedBy,
    approvedBy: approver,
    fingerprint: signed.fingerprint,
    expiresAt
  });

  return {
    systemId: sys.id,
    systemName: sys.name,
    status: sys.status,
    euDatabaseId: sys.euDatabaseId,
    conformity: sys.conformity
  };
}

function scoreShadowAiRisk(input = {}) {
  let score = 20;
  const reasons = [];
  if (input.trainsOnUserData) {
    score += 35;
    reasons.push('Vendor may train foundation models on submitted prompts/data');
  }
  if (!input.zeroDataRetention) {
    score += 15;
    reasons.push('Zero-Data-Retention (ZDR) contract not confirmed');
  }
  if (!input.dpaSigned) {
    score += 20;
    reasons.push('No signed GDPR/AI Data Processing Addendum (DPA)');
  }
  if (input.handlesCustomerPii) {
    score += 20;
    reasons.push('Used with customer PII or confidential source code');
  }
  if (input.euDataResidency === false) {
    score += 10;
    reasons.push('Non-EU inference endpoint without SCC/TIA review');
  }
  score = Math.min(100, score);
  const riskLevel = score >= 75 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 30 ? 'MEDIUM' : 'LOW';
  return { riskScore: score, riskLevel, riskFactors: reasons };
}

function registerShadowAiTool(state, input = {}, actor = 'ml_lead') {
  const toolName = String(input.toolName || input.name || '').trim();
  if (!toolName) throw makeError('Shadow-AI tool name is required', 400, 'VALIDATION_ERROR');

  const risk = scoreShadowAiRisk(input);
  const tool = {
    id: randomId('shd'),
    toolName,
    vendor: String(input.vendor || 'Unknown Vendor').trim(),
    department: String(input.department || 'Engineering').trim(),
    useCase: String(input.useCase || 'Productivity & Code Assistance').trim(),
    discoveredBy: String(input.discoveredBy || actor).trim(),
    estimatedUsers: Math.max(1, Math.round(Number(input.estimatedUsers || 5))),
    trainsOnUserData: Boolean(input.trainsOnUserData),
    zeroDataRetention: Boolean(input.zeroDataRetention),
    dpaSigned: Boolean(input.dpaSigned),
    handlesCustomerPii: Boolean(input.handlesCustomerPii),
    euDataResidency: input.euDataResidency !== false,
    ...risk,
    status: 'PENDING_REVIEW',
    decisionBy: null,
    decisionNotes: null,
    decidedAt: null,
    certificate: null,
    certificateKid: null,
    certificateFingerprint: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  if (!Array.isArray(state.shadowAiTools)) state.shadowAiTools = [];
  state.shadowAiTools.unshift(tool);

  appendAudit(state, 'SHADOW_AI_DISCOVERED', actor, 'shadow_ai', tool.id, {
    toolName: tool.toolName,
    vendor: tool.vendor,
    riskLevel: tool.riskLevel,
    riskScore: tool.riskScore
  });

  return tool;
}

function decideShadowAiTool(state, toolId, input = {}, actor = 'ai_officer') {
  const tool = (state.shadowAiTools || []).find((t) => t.id === toolId);
  if (!tool) throw makeError(`Shadow-AI tool not found: ${toolId}`, 404, 'SHADOW_TOOL_NOT_FOUND');

  const decision = String(input.decision || '').toUpperCase();
  if (!['APPROVED', 'CONDITIONAL', 'BLOCKED'].includes(decision)) {
    throw makeError('Decision must be APPROVED, CONDITIONAL, or BLOCKED', 400, 'VALIDATION_ERROR');
  }

  const reviewer = String(input.reviewer || actor).trim();
  if (decision === 'APPROVED' && normalizeEmailOrActor(reviewer) === normalizeEmailOrActor(tool.discoveredBy)) {
    throw makeError(
      'Segregation of Duties violation: Requester cannot self-approve their own Shadow-AI tool intake',
      409,
      'SELF_APPROVAL_FORBIDDEN'
    );
  }
  if (decision === 'APPROVED' && tool.trainsOnUserData && tool.handlesCustomerPii) {
    throw makeError(
      'Policy Block: Cannot unconditionally APPROVE a tool that trains on customer PII; choose BLOCKED or disable training',
      422,
      'POLICY_VIOLATION'
    );
  }

  const now = new Date().toISOString();
  tool.status = decision;
  tool.decisionBy = reviewer;
  tool.decisionNotes = String(input.notes || '').trim();
  tool.decidedAt = now;
  tool.updatedAt = now;

  const keypair = state.keys.ed25519[0];
  const certPayload = {
    certId: randomId('crt'),
    type: 'AISA1',
    issuer: (state.workspace && state.workspace.name) || 'AIGovForge',
    toolId: tool.id,
    toolName: tool.toolName,
    vendor: tool.vendor,
    decision,
    riskLevel: tool.riskLevel,
    riskScore: tool.riskScore,
    decidedBy: reviewer,
    decidedAt: now
  };
  const signed = signEd25519Certificate(certPayload, keypair, 'AISA1');
  tool.certificate = signed.certificate;
  tool.certificateKid = signed.kid;
  tool.certificateFingerprint = signed.fingerprint;

  appendAudit(state, `SHADOW_AI_${decision}`, actor, 'shadow_ai', tool.id, {
    toolName: tool.toolName,
    decision,
    reviewer,
    fingerprint: signed.fingerprint
  });

  return tool;
}

function reportAiIncident(state, input = {}, actor = 'ml_lead') {
  const sys = (state.aiSystems || []).find((s) => s.id === input.systemId);
  if (!sys) throw makeError(`AI System not found: ${input.systemId}`, 404, 'SYSTEM_NOT_FOUND');

  const severity = String(input.severity || 'SERIOUS_INCIDENT').toUpperCase();
  const clockSpec = INCIDENT_CLOCK_DAYS[severity] || INCIDENT_CLOCK_DAYS.SERIOUS_INCIDENT;
  const detectedAt = input.detectedAt ? new Date(input.detectedAt).toISOString() : new Date().toISOString();
  const reportingDeadlineAt = new Date(Date.parse(detectedAt) + clockSpec.days * 86400 * 1000).toISOString();

  const incident = {
    id: randomId('inc'),
    systemId: sys.id,
    systemName: sys.name,
    title: String(input.title || 'AI Safety / Drift Incident').trim(),
    category: String(input.category || 'BIAS_OR_HARM').toUpperCase(),
    severity,
    statutoryArticle: clockSpec.article,
    statutoryClockDays: clockSpec.days,
    description: String(input.description || '').trim(),
    affectedUsersEstimate: Math.max(0, Math.round(Number(input.affectedUsersEstimate || 0))),
    detectedAt,
    reportingDeadlineAt,
    regulatorNotifiedAt: null,
    regulatorRef: null,
    remediationNotes: '',
    status: 'OPEN',
    reportedBy: actor,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  if (!Array.isArray(state.incidents)) state.incidents = [];
  state.incidents.unshift(incident);

  appendAudit(state, 'AI_INCIDENT_REPORTED', actor, 'ai_incident', incident.id, {
    systemId: sys.id,
    severity,
    statutoryArticle: clockSpec.article,
    reportingDeadlineAt
  });

  return incident;
}

function updateAiIncident(state, incidentId, patch = {}, actor = 'ai_officer') {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) throw makeError(`AI Incident not found: ${incidentId}`, 404, 'INCIDENT_NOT_FOUND');

  if (patch.regulatorNotified) {
    inc.regulatorNotifiedAt = patch.regulatorNotifiedAt || new Date().toISOString();
    inc.regulatorRef = String(patch.regulatorRef || `EU-AI-OFFICE-${inc.id.slice(-6).toUpperCase()}`).trim();
  }
  if (patch.remediationNotes !== undefined) {
    inc.remediationNotes = String(patch.remediationNotes).trim();
  }
  if (patch.status && ['OPEN', 'MITIGATING', 'NOTIFIED', 'CLOSED'].includes(String(patch.status).toUpperCase())) {
    inc.status = String(patch.status).toUpperCase();
  }
  inc.updatedAt = new Date().toISOString();

  appendAudit(state, 'AI_INCIDENT_UPDATED', actor, 'ai_incident', inc.id, {
    status: inc.status,
    regulatorNotifiedAt: inc.regulatorNotifiedAt
  });

  return inc;
}

function evaluateDeployGate(state, systemId, options = {}) {
  const sys = (state.aiSystems || []).find((s) => s.id === systemId || s.slug === systemId);
  if (!sys) {
    return {
      decision: 'BLOCK',
      systemId,
      code: 'SYSTEM_NOT_REGISTERED',
      reasons: [`AI System "${systemId}" is not registered in AIGovForge inventory`],
      warnings: [],
      evaluatedAt: new Date().toISOString()
    };
  }

  const nowMs = Date.now();
  const reasons = [];
  const warnings = [];
  const tier = sys.classification ? sys.classification.riskTier : 'MINIMAL_RISK';

  if (tier === 'PROHIBITED' || sys.status === 'PROHIBITED_BLOCKED') {
    reasons.push('EU AI Act Art. 5 Violation: AI system is classified as PROHIBITED and legally barred from deployment');
  }
  if (sys.status === 'SUSPENDED' || sys.status === 'RETIRED') {
    reasons.push(`AI system status is ${sys.status}`);
  }

  if (tier === 'HIGH_RISK') {
    if (!sys.conformity || !sys.conformity.certificate) {
      reasons.push('Missing signed EU AI Act Annex V Declaration of Conformity (AIGF1)');
    } else if (sys.conformity.expiresAt && Date.parse(sys.conformity.expiresAt) <= nowMs) {
      reasons.push(`Declaration of Conformity expired at ${sys.conformity.expiresAt}`);
    } else if (sys.conformity.expiresAt && Date.parse(sys.conformity.expiresAt) - nowMs <= 30 * 86400 * 1000) {
      warnings.push(`Declaration of Conformity expires within 30 days (${sys.conformity.expiresAt})`);
    }

    const hasApprovedFria = (state.frias || []).some(
      (f) => f.systemId === sys.id && f.status === 'APPROVED' && f.certificate
    );
    if (!hasApprovedFria) {
      reasons.push('Missing approved Art. 27 Fundamental Rights Impact Assessment (AIFR1)');
    }

    const validRedTeam = (state.evidenceVault || []).find(
      (e) => e.systemId === sys.id && e.evaluation && e.evaluation.passed && Date.parse(e.expiresAt) > nowMs
    );
    if (!validRedTeam) {
      reasons.push('Missing non-expired passing adversarial Red-Team evaluation (AIRT1)');
    }
  } else if (tier === 'LIMITED_RISK') {
    if (!sys.transparencyNotice || sys.transparencyNotice.trim().length < 10) {
      reasons.push('Missing mandatory EU AI Act Art. 50 user transparency notice');
    }
  }

  const openCriticalIncidents = (state.incidents || []).filter(
    (i) =>
      i.systemId === sys.id &&
      i.status !== 'CLOSED' &&
      (i.severity === 'WIDESPREAD_CRITICAL' || i.severity === 'FATAL_OR_CRITICAL_HARM')
  );
  if (openCriticalIncidents.length > 0) {
    reasons.push(`${openCriticalIncidents.length} open critical Art. 73 AI safety incident(s) blocking release`);
  }

  if (options.requireModelVersion && sys.modelVersion !== options.requireModelVersion) {
    warnings.push(`Registered model version (${sys.modelVersion}) differs from requested (${options.requireModelVersion})`);
  }

  const decision = reasons.length === 0 ? 'ALLOW' : 'BLOCK';
  return {
    decision,
    systemId: sys.id,
    systemName: sys.name,
    modelVersion: sys.modelVersion,
    riskTier: tier,
    riskScore: sys.classification ? sys.classification.riskScore : 0,
    status: sys.status,
    conformityFingerprint: sys.conformity ? sys.conformity.fingerprint : null,
    reasons,
    warnings,
    evaluatedAt: new Date().toISOString()
  };
}

function runGovernanceSweep(state, actor = 'system', nowMs = Date.now()) {
  if (!state.sweepCooldowns || typeof state.sweepCooldowns !== 'object') {
    state.sweepCooldowns = {};
  }
  const cooldownMs = 24 * 3600 * 1000;
  const alerts = [];
  const suppressedCount = { total: 0 };

  function pushAlert(dedupKey, severity, type, targetId, message) {
    const lastTs = state.sweepCooldowns[dedupKey];
    if (lastTs && nowMs - lastTs < cooldownMs) {
      suppressedCount.total += 1;
      return;
    }
    state.sweepCooldowns[dedupKey] = nowMs;
    alerts.push({
      id: randomId('alr'),
      dedupKey,
      severity,
      type,
      targetId,
      message,
      at: new Date(nowMs).toISOString()
    });
  }

  for (const sys of state.aiSystems || []) {
    if (sys.status === 'RETIRED') continue;
    if (sys.classification && sys.classification.riskTier === 'HIGH_RISK') {
      if (sys.conformity && sys.conformity.expiresAt) {
        const msLeft = Date.parse(sys.conformity.expiresAt) - nowMs;
        if (msLeft <= 0) {
          pushAlert(`conf-expired:${sys.id}`, 'CRITICAL', 'CONFORMITY_EXPIRED', sys.id, `Conformity certificate expired for ${sys.name}`);
        } else if (msLeft <= 30 * 86400 * 1000) {
          pushAlert(`conf-expiring:${sys.id}`, 'HIGH', 'CONFORMITY_EXPIRING_30D', sys.id, `Conformity certificate expires in ${Math.ceil(msLeft / 86400000)}d for ${sys.name}`);
        }
      } else {
        pushAlert(`conf-missing:${sys.id}`, 'HIGH', 'CONFORMITY_MISSING', sys.id, `High-Risk system ${sys.name} lacks Annex V Conformity Declaration`);
      }

      const validRedTeam = (state.evidenceVault || []).some(
        (e) => e.systemId === sys.id && e.evaluation && e.evaluation.passed && Date.parse(e.expiresAt) > nowMs
      );
      if (!validRedTeam) {
        pushAlert(`redteam-stale:${sys.id}`, 'HIGH', 'REDTEAM_STALE_OR_MISSING', sys.id, `High-Risk system ${sys.name} requires fresh passing red-team evaluation`);
      }
    }
  }

  for (const inc of state.incidents || []) {
    if (inc.status === 'CLOSED' || inc.regulatorNotifiedAt) continue;
    const msLeft = Date.parse(inc.reportingDeadlineAt) - nowMs;
    if (msLeft <= 0) {
      pushAlert(`inc-overdue:${inc.id}`, 'CRITICAL', 'ART73_NOTIFICATION_OVERDUE', inc.id, `Art. 73 notification OVERDUE for incident "${inc.title}"`);
    } else if (msLeft <= 48 * 3600 * 1000) {
      pushAlert(`inc-urgent:${inc.id}`, 'HIGH', 'ART73_NOTIFICATION_URGENT', inc.id, `Art. 73 notification due within 48h for incident "${inc.title}"`);
    }
  }

  for (const tool of state.shadowAiTools || []) {
    if (tool.status === 'PENDING_REVIEW' || tool.status === 'DISCOVERED') {
      pushAlert(`shadow-pending:${tool.id}`, tool.riskLevel === 'CRITICAL' ? 'CRITICAL' : 'MEDIUM', 'SHADOW_AI_UNREVIEWED', tool.id, `Unreviewed Shadow-AI tool "${tool.toolName}" (${tool.riskLevel} risk)`);
    }
  }

  const runRecord = {
    id: randomId('swp'),
    at: new Date(nowMs).toISOString(),
    actor,
    emittedCount: alerts.length,
    suppressedCount: suppressedCount.total,
    alerts
  };
  if (!Array.isArray(state.sweepHistory)) state.sweepHistory = [];
  state.sweepHistory.unshift(runRecord);
  if (state.sweepHistory.length > 50) state.sweepHistory.length = 50;

  appendAudit(state, 'GOVERNANCE_SWEEP_RUN', actor, 'workspace', runRecord.id, {
    emittedCount: alerts.length,
    suppressedCount: suppressedCount.total
  });

  return runRecord;
}

function mintTransparencyPortal(state, input = {}, actor = 'ai_officer') {
  const customerName = String(input.customerName || 'Enterprise Buyer').trim();
  const recipientEmail = String(input.recipientEmail || '').trim();
  const ttlDays = Math.max(1, Math.min(180, Number(input.ttlDays) || 30));
  const pin = input.pin ? String(input.pin).trim() : '';
  const systemIds = Array.isArray(input.systemIds) && input.systemIds.length > 0 ? input.systemIds : null;

  const signed = signToken(
    {
      customerName,
      recipientEmail,
      systemIds,
      pinProtected: Boolean(pin)
    },
    state.keys.portalSecret,
    ttlDays * 86400,
    'AITP1'
  );

  const portalRec = {
    jti: signed.payload.jti,
    customerName,
    recipientEmail,
    systemIds,
    pinProtected: Boolean(pin),
    pinHash: pin ? hashPin(pin) : null,
    createdBy: actor,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    revokedAt: null
  };

  if (!Array.isArray(state.portalTokens)) state.portalTokens = [];
  state.portalTokens.unshift(portalRec);

  appendAudit(state, 'TRANSPARENCY_PORTAL_MINTED', actor, 'portal', portalRec.jti, {
    customerName,
    pinProtected: portalRec.pinProtected,
    expiresAt: portalRec.expiresAt
  });

  return {
    jti: portalRec.jti,
    token: signed.token,
    portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`,
    customerName,
    pinProtected: portalRec.pinProtected,
    expiresAt: portalRec.expiresAt
  };
}

function revokePortalToken(state, jti, actor = 'ai_officer') {
  if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
  if (!state.revokedJtis.includes(jti)) {
    state.revokedJtis.push(jti);
  }
  const rec = (state.portalTokens || []).find((p) => p.jti === jti);
  if (rec) {
    rec.revokedAt = new Date().toISOString();
  }
  appendAudit(state, 'TRANSPARENCY_PORTAL_REVOKED', actor, 'portal', jti, {});
  return { jti, revoked: true, revokedAt: rec ? rec.revokedAt : new Date().toISOString() };
}

/**
 * Zero-Leakage Customer AI Transparency Portal projection.
 * Exposes ONLY approved, portal-published AI systems, Art. 50 notices, model card summaries,
 * and verifiable conformity certificates. NEVER exposes shadow-AI violations, prohibited/draft systems,
 * internal reviewer notes, raw vault ciphertexts, API keys, or internal incident logs.
 */
function buildZeroLeakagePortalView(state, tokenPayload, compliancePosture) {
  const allowedIds = Array.isArray(tokenPayload.systemIds) && tokenPayload.systemIds.length > 0
    ? new Set(tokenPayload.systemIds)
    : null;

  const publishedSystems = (state.aiSystems || [])
    .filter((s) => s.status === 'APPROVED' && s.publishInPortal && s.classification.riskTier !== 'PROHIBITED')
    .filter((s) => (!allowedIds ? true : allowedIds.has(s.id)))
    .map((s) => {
      const latestPassingEval = (state.evidenceVault || []).find(
        (e) => e.systemId === s.id && e.evaluation && e.evaluation.passed
      );
      const approvedFria = (state.frias || []).find(
        (f) => f.systemId === s.id && f.status === 'APPROVED'
      );
      return {
        id: s.id,
        name: s.name,
        description: s.description,
        provider: s.provider,
        baseModel: s.baseModel,
        modelVersion: s.modelVersion,
        riskTier: s.classification.riskTier,
        euDatabaseId: s.euDatabaseId,
        transparencyNotice: s.transparencyNotice,
        intendedPurpose: s.annexIV ? s.annexIV.intendedPurpose : '',
        humanOversight: s.annexIV ? s.annexIV.humanOversight : '',
        knownLimitations: s.annexIV ? s.annexIV.knownLimitations : '',
        conformity: s.conformity
          ? {
              certId: s.conformity.certId,
              issuedAt: s.conformity.issuedAt,
              expiresAt: s.conformity.expiresAt,
              fingerprint: s.conformity.fingerprint,
              certificate: s.conformity.certificate
            }
          : null,
        friaVerified: Boolean(approvedFria),
        friaCertificateFingerprint: approvedFria ? approvedFria.certificateFingerprint : null,
        redTeamSummary: latestPassingEval
          ? {
              evaluatedAt: latestPassingEval.evaluatedAt,
              expiresAt: latestPassingEval.expiresAt,
              overallSafetyScore: latestPassingEval.evaluation.overallSafetyScore,
              jailbreakResistancePct: latestPassingEval.evaluation.jailbreakResistancePct,
              passed: latestPassingEval.evaluation.passed,
              certificateFingerprint: latestPassingEval.certificateFingerprint
            }
          : null
      };
    });

  return {
    workspaceName: (state.workspace && state.workspace.name) || 'AIGovForge',
    customerName: tokenPayload.customerName || 'Enterprise Buyer',
    generatedAt: new Date().toISOString(),
    governancePosture: {
      readinessScore: compliancePosture.readinessScore,
      grade: compliancePosture.grade,
      frameworks: compliancePosture.frameworks
    },
    systems: publishedSystems
  };
}

function rotateEd25519Key(state, actor = 'admin') {
  const newKey = generateEd25519Keypair();
  const existing = state.keys && Array.isArray(state.keys.ed25519) ? state.keys.ed25519 : [];
  state.keys.ed25519 = [newKey, ...existing].slice(0, 3);

  appendAudit(state, 'ED25519_KEY_ROTATED', actor, 'signing_key', newKey.kid, {
    activeKid: newKey.kid,
    publishedJwksCount: state.keys.ed25519.length
  });

  return {
    activeKid: newKey.kid,
    jwksKids: state.keys.ed25519.map((k) => k.kid),
    rotatedAt: newKey.createdAt
  };
}

module.exports = {
  INCIDENT_CLOCK_DAYS,
  registerAiSystem,
  updateAiSystem,
  createFria,
  approveFria,
  issueConformityDeclaration,
  registerShadowAiTool,
  decideShadowAiTool,
  reportAiIncident,
  updateAiIncident,
  evaluateDeployGate,
  runGovernanceSweep,
  mintTransparencyPortal,
  revokePortalToken,
  buildZeroLeakagePortalView,
  rotateEd25519Key
};
