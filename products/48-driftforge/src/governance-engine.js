'use strict';

const {
  randomId,
  normalizeSlug,
  isValidSlug,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  signEd25519Certificate
} = require('./security');
const { analyzeIaCPlan, compareSnapshots } = require('./iac-engine');

function createError(message, statusCode = 400, code = 'BAD_REQUEST', extra = {}) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function registerEnvironment(store, input, actor = 'system') {
  const slug = normalizeSlug(input.slug || input.name);
  if (!isValidSlug(slug)) {
    throw createError('Environment slug must be lowercase alphanumeric with hyphens (2-64 chars)', 400, 'INVALID_ENV_SLUG');
  }
  if (store.state.environments.some((e) => e.slug === slug)) {
    throw createError(`Environment "${slug}" already exists`, 409, 'ENV_ALREADY_EXISTS');
  }

  const tier = ['tier0_prod', 'tier1_staging', 'tier2_dev'].includes(input.tier) ? input.tier : 'tier0_prod';
  const maxRiskScore = Number.isFinite(Number(input.maxRiskScore))
    ? Math.max(10, Math.min(100, Number(input.maxRiskScore)))
    : (tier === 'tier0_prod' ? store.state.workspace.defaultMaxProdRiskScore : store.state.workspace.defaultMaxStagingRiskScore);

  const env = {
    id: randomId('env'),
    slug,
    name: String(input.name || slug).slice(0, 120),
    cloudProvider: String(input.cloudProvider || 'aws').toLowerCase(),
    region: String(input.region || 'us-east-1').slice(0, 64),
    accountId: String(input.accountId || '').slice(0, 64),
    tier,
    ownerTeam: String(input.ownerTeam || 'Platform Engineering').slice(0, 80),
    monthlyInfraSpendUsd: Math.max(0, Number(input.monthlyInfraSpendUsd || 0)),
    complianceFrameworks: Array.isArray(input.complianceFrameworks) && input.complianceFrameworks.length > 0
      ? input.complianceFrameworks.map((f) => String(f))
      : ['SOC2', 'CIS'],
    maxRiskScore,
    blockOnHighViolations: input.blockOnHighViolations !== undefined
      ? Boolean(input.blockOnHighViolations)
      : (tier === 'tier0_prod'),
    scanCadenceHours: Math.max(1, Number(input.scanCadenceHours || (tier === 'tier0_prod' ? 24 : 72))),
    changeFreezeActive: Boolean(input.changeFreezeActive),
    freezeReason: input.freezeReason ? String(input.freezeReason).slice(0, 200) : null,
    freezeUntil: input.freezeUntil || null,
    desiredBaseline: Array.isArray(input.desiredBaseline) ? input.desiredBaseline : [],
    lastDriftScanAt: null,
    lastDriftStatus: 'unknown',
    createdBy: actor,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  store.state.environments.push(env);
  store.appendAudit({
    action: 'environment.registered',
    actor,
    resourceType: 'environment',
    resourceId: env.slug,
    details: { tier: env.tier, cloudProvider: env.cloudProvider, maxRiskScore: env.maxRiskScore }
  });
  store.save();
  return env;
}

function getEnvironmentBySlug(store, slug) {
  const env = store.state.environments.find((e) => e.slug === slug);
  if (!env) {
    throw createError(`Environment "${slug}" not found`, 404, 'ENV_NOT_FOUND');
  }
  return env;
}

function setChangeFreeze(store, envSlug, { active, reason = null, freezeUntil = null }, actor = 'system') {
  const env = getEnvironmentBySlug(store, envSlug);
  env.changeFreezeActive = Boolean(active);
  env.freezeReason = active ? String(reason || 'Scheduled production change freeze').slice(0, 200) : null;
  env.freezeUntil = active ? (freezeUntil || null) : null;
  env.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: active ? 'environment.freeze_enabled' : 'environment.freeze_lifted',
    actor,
    resourceType: 'environment',
    resourceId: env.slug,
    details: { changeFreezeActive: env.changeFreezeActive, freezeReason: env.freezeReason, freezeUntil: env.freezeUntil }
  });
  store.save();
  return env;
}

function updateEnvironmentBaseline(store, envSlug, desiredBaseline, actor = 'system') {
  const env = getEnvironmentBySlug(store, envSlug);
  if (!Array.isArray(desiredBaseline)) {
    throw createError('desiredBaseline must be an array of IaC resource definitions', 400, 'INVALID_BASELINE');
  }
  env.desiredBaseline = desiredBaseline;
  env.updatedAt = new Date().toISOString();
  store.appendAudit({
    action: 'environment.baseline_updated',
    actor,
    resourceType: 'environment',
    resourceId: env.slug,
    details: { resourceCount: desiredBaseline.length }
  });
  store.save();
  return env;
}

function createCustomPolicy(store, input, actor = 'system') {
  const ruleId = String(input.ruleId || `CUSTOM-${randomId('pol').slice(-6).toUpperCase()}`).trim().slice(0, 48);
  if (store.state.customPolicies.some((p) => p.ruleId === ruleId)) {
    throw createError(`Custom policy "${ruleId}" already exists`, 409, 'POLICY_EXISTS');
  }
  if (!input.attributePath) {
    throw createError('attributePath is required for custom policy', 400, 'MISSING_ATTRIBUTE_PATH');
  }
  const policy = {
    id: randomId('pol'),
    ruleId,
    name: String(input.name || ruleId).slice(0, 120),
    resourceType: String(input.resourceType || '*'),
    attributePath: String(input.attributePath),
    operator: ['eq', 'neq', 'exists', 'missing', 'contains', 'gt', 'lt'].includes(input.operator) ? input.operator : 'eq',
    mode: input.mode === 'forbid' ? 'forbid' : 'require',
    expected: input.expected !== undefined ? input.expected : true,
    severity: ['critical', 'high', 'medium', 'low'].includes(input.severity) ? input.severity : 'high',
    framework: String(input.framework || 'Internal Policy-as-Code').slice(0, 80),
    message: String(input.message || `Policy ${ruleId} violated on ${input.attributePath}`).slice(0, 200),
    enabled: input.enabled !== false,
    createdBy: actor,
    createdAt: new Date().toISOString()
  };
  store.state.customPolicies.push(policy);
  store.appendAudit({
    action: 'policy.created',
    actor,
    resourceType: 'policy',
    resourceId: policy.ruleId,
    details: { resourceType: policy.resourceType, severity: policy.severity }
  });
  store.save();
  return policy;
}

function findValidWaiverForPlan(store, envSlug, planSha256, nowMs = Date.now()) {
  return store.state.waivers.find((w) => {
    if (w.status !== 'approved') return false;
    if (w.envSlug !== envSlug) return false;
    if (w.planSha256 !== planSha256) return false;
    if (w.expiresAt && Date.parse(w.expiresAt) <= nowMs) return false;
    return true;
  }) || null;
}

function evaluatePreApplyGateLogic(store, env, analysis, nowMs = Date.now()) {
  const reasons = [];

  // Check active change freeze
  const freezeStillActive = env.changeFreezeActive && (!env.freezeUntil || Date.parse(env.freezeUntil) > nowMs);
  if (freezeStillActive) {
    reasons.push({
      code: 'CHANGE_FREEZE_ACTIVE',
      message: `Environment "${env.slug}" is under an active change freeze: ${env.freezeReason || 'Freeze active'}`
    });
  }

  if (analysis.severityCounts.critical > 0) {
    reasons.push({
      code: 'CRITICAL_POLICY_VIOLATIONS',
      message: `${analysis.severityCounts.critical} critical CIS/SOC2 policy violation(s) detected`
    });
  }

  if (env.blockOnHighViolations && analysis.severityCounts.high > 0) {
    reasons.push({
      code: 'HIGH_POLICY_VIOLATIONS',
      message: `${analysis.severityCounts.high} high policy violation(s) blocked by production policy`
    });
  }

  if (env.tier === 'tier0_prod' && analysis.destructiveStatefulCount > 0) {
    reasons.push({
      code: 'DESTRUCTIVE_STATEFUL_PROD_CHANGE',
      message: `${analysis.destructiveStatefulCount} destructive delete/replace action(s) on stateful production resources`
    });
  }

  if (analysis.riskScore > env.maxRiskScore) {
    reasons.push({
      code: 'RISK_SCORE_EXCEEDED',
      message: `Plan risk score ${analysis.riskScore} exceeds environment limit ${env.maxRiskScore}`
    });
  }

  const waiver = findValidWaiverForPlan(store, env.slug, analysis.planSha256, nowMs);
  if (reasons.length === 0) {
    return { decision: 'ALLOW', blocked: false, waived: false, waiverId: null, reasons: [] };
  }
  if (waiver) {
    return {
      decision: 'ALLOW_WITH_WAIVER',
      blocked: false,
      waived: true,
      waiverId: waiver.id,
      waiverCertId: waiver.certificateId || null,
      reasons
    };
  }
  return {
    decision: 'BLOCK',
    blocked: true,
    waived: false,
    waiverId: null,
    reasons
  };
}

function submitAndAnalyzePlan(store, { envSlug, plan, gitCommit = null, prNumber = null, branch = 'main', submittedBy = 'ci-bot' }) {
  const env = getEnvironmentBySlug(store, envSlug);
  const analysis = analyzeIaCPlan(plan, {
    envTier: env.tier,
    customPolicies: store.state.customPolicies
  });
  const gate = evaluatePreApplyGateLogic(store, env, analysis);

  const record = {
    id: randomId('pln'),
    envSlug: env.slug,
    envTier: env.tier,
    gitCommit: gitCommit ? String(gitCommit).slice(0, 64) : null,
    prNumber: prNumber ? String(prNumber).slice(0, 32) : null,
    branch: String(branch || 'main').slice(0, 80),
    submittedBy,
    createdAt: new Date().toISOString(),
    status: gate.blocked ? 'blocked' : 'gate_passed',
    approvedAt: null,
    approvedBy: null,
    approvalCertificateId: null,
    approvalCertificateToken: null,
    gate,
    analysis
  };

  store.state.plans.push(record);
  store.appendAudit({
    action: gate.blocked ? 'plan.blocked' : 'plan.analyzed',
    actor: submittedBy,
    resourceType: 'plan',
    resourceId: record.id,
    details: {
      envSlug: env.slug,
      planSha256: analysis.planSha256,
      riskScore: analysis.riskScore,
      grade: analysis.grade,
      decision: gate.decision,
      criticalViolations: analysis.severityCounts.critical
    }
  });
  store.save();
  return record;
}

function evaluateCiPlanGate(store, { envSlug, plan, planId = null, actor = 'ci-bot' }) {
  const env = getEnvironmentBySlug(store, envSlug);
  let analysis;
  if (planId) {
    const existing = store.state.plans.find((p) => p.id === planId && p.envSlug === env.slug);
    if (!existing) {
      throw createError(`Plan "${planId}" not found in environment "${env.slug}"`, 404, 'PLAN_NOT_FOUND');
    }
    analysis = existing.analysis;
  } else {
    analysis = analyzeIaCPlan(plan, {
      envTier: env.tier,
      customPolicies: store.state.customPolicies
    });
  }

  const gate = evaluatePreApplyGateLogic(store, env, analysis);
  store.appendAudit({
    action: 'ci_gate.evaluated',
    actor,
    resourceType: 'environment',
    resourceId: env.slug,
    details: { planSha256: analysis.planSha256, decision: gate.decision, riskScore: analysis.riskScore, waived: gate.waived }
  });
  store.save();

  return {
    envSlug: env.slug,
    envTier: env.tier,
    planSha256: analysis.planSha256,
    riskScore: analysis.riskScore,
    grade: analysis.grade,
    complianceScore: analysis.complianceScore,
    severityCounts: analysis.severityCounts,
    destructiveStatefulCount: analysis.destructiveStatefulCount,
    gate
  };
}

function approvePlanForApply(store, planId, actor = 'platform@acme.example') {
  const planRecord = store.state.plans.find((p) => p.id === planId);
  if (!planRecord) {
    throw createError(`Plan "${planId}" not found`, 404, 'PLAN_NOT_FOUND');
  }
  const env = getEnvironmentBySlug(store, planRecord.envSlug);
  const gate = evaluatePreApplyGateLogic(store, env, planRecord.analysis);
  planRecord.gate = gate;

  if (gate.blocked) {
    store.save();
    throw createError(
      `Plan "${planId}" is blocked by Pre-Apply Gate (${gate.reasons.map((r) => r.code).join(', ')}). Obtain a Dual-Control Waiver (DFWA1) bound to planSha256 ${planRecord.analysis.planSha256.slice(0, 16)}... first.`,
      409,
      'PLAN_GATE_BLOCKED',
      { gate, planId, planSha256: planRecord.analysis.planSha256 }
    );
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate(
    'DFPA1',
    {
      workspaceId: store.state.workspace.id,
      workspaceName: store.state.workspace.name,
      planId: planRecord.id,
      envSlug: env.slug,
      envTier: env.tier,
      planSha256: planRecord.analysis.planSha256,
      riskScore: planRecord.analysis.riskScore,
      grade: planRecord.analysis.grade,
      complianceScore: planRecord.analysis.complianceScore,
      decision: gate.decision,
      waiverId: gate.waiverId,
      approvedBy: actor
    },
    signingKey
  );
  store.recordCertificate(cert, { planId: planRecord.id, envSlug: env.slug });

  planRecord.status = 'approved_for_apply';
  planRecord.approvedAt = new Date().toISOString();
  planRecord.approvedBy = actor;
  planRecord.approvalCertificateId = cert.certId;
  planRecord.approvalCertificateToken = cert.token;

  store.appendAudit({
    action: 'plan.approved_for_apply',
    actor,
    resourceType: 'plan',
    resourceId: planRecord.id,
    details: { envSlug: env.slug, certId: cert.certId, waiverId: gate.waiverId, planSha256: planRecord.analysis.planSha256 }
  });
  store.save();

  return { plan: planRecord, certificate: cert };
}

function requestWaiver(store, { planId, justification, rollbackPlan, ttlHours = 24, requestedBy }) {
  const planRecord = store.state.plans.find((p) => p.id === planId);
  if (!planRecord) {
    throw createError(`Plan "${planId}" not found`, 404, 'PLAN_NOT_FOUND');
  }
  if (!justification || String(justification).trim().length < 10) {
    throw createError('Business justification (min 10 chars) is required for a waiver', 400, 'INVALID_JUSTIFICATION');
  }
  if (!rollbackPlan || String(rollbackPlan).trim().length < 10) {
    throw createError('Rollback plan (min 10 chars) is required for a waiver', 400, 'INVALID_ROLLBACK_PLAN');
  }
  const safeTtlHours = Math.max(1, Math.min(168, Number(ttlHours) || 24));
  const expiresAt = new Date(Date.now() + safeTtlHours * 3_600_000).toISOString();

  const waiver = {
    id: randomId('wvr'),
    planId: planRecord.id,
    envSlug: planRecord.envSlug,
    planSha256: planRecord.analysis.planSha256,
    riskScore: planRecord.analysis.riskScore,
    criticalViolations: planRecord.analysis.severityCounts.critical,
    justification: String(justification).trim().slice(0, 600),
    rollbackPlan: String(rollbackPlan).trim().slice(0, 600),
    requestedBy: String(requestedBy || 'engineer@acme.example').trim().toLowerCase(),
    requestedAt: new Date().toISOString(),
    expiresAt,
    status: 'pending',
    reviewedBy: null,
    reviewedAt: null,
    reviewNotes: null,
    certificateId: null,
    certificateToken: null
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor: waiver.requestedBy,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { planId: waiver.planId, envSlug: waiver.envSlug, planSha256: waiver.planSha256, expiresAt }
  });
  store.save();
  return waiver;
}

function reviewWaiver(store, waiverId, { decision, notes = '', reviewerEmail }) {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    throw createError(`Waiver "${waiverId}" not found`, 404, 'WAIVER_NOT_FOUND');
  }
  if (waiver.status !== 'pending') {
    throw createError(`Waiver "${waiverId}" is already ${waiver.status}`, 409, 'WAIVER_ALREADY_RESOLVED');
  }
  const normalizedReviewer = String(reviewerEmail || '').trim().toLowerCase();
  if (!normalizedReviewer) {
    throw createError('Reviewer email (X-Actor-Email or body.reviewerEmail) is required for SoD audit', 400, 'REVIEWER_EMAIL_REQUIRED');
  }
  if (normalizedReviewer === waiver.requestedBy.toLowerCase()) {
    throw createError(
      `Dual-Control Segregation of Duties violation: requestor "${waiver.requestedBy}" cannot approve or reject their own waiver`,
      409,
      'SELF_APPROVAL_FORBIDDEN'
    );
  }

  const action = String(decision || '').toLowerCase();
  if (action !== 'approve' && action !== 'reject') {
    throw createError('Decision must be "approve" or "reject"', 400, 'INVALID_DECISION');
  }

  waiver.reviewedBy = normalizedReviewer;
  waiver.reviewedAt = new Date().toISOString();
  waiver.reviewNotes = String(notes || '').slice(0, 400);

  let cert = null;
  if (action === 'approve') {
    waiver.status = 'approved';
    const signingKey = store.getActiveSigningKey();
    cert = signEd25519Certificate(
      'DFWA1',
      {
        workspaceId: store.state.workspace.id,
        waiverId: waiver.id,
        planId: waiver.planId,
        envSlug: waiver.envSlug,
        planSha256: waiver.planSha256,
        requestedBy: waiver.requestedBy,
        approvedBy: normalizedReviewer,
        expiresAt: waiver.expiresAt
      },
      signingKey
    );
    store.recordCertificate(cert, { waiverId: waiver.id, envSlug: waiver.envSlug });
    waiver.certificateId = cert.certId;
    waiver.certificateToken = cert.token;

    // Re-evaluate associated plan gate status so dashboard reflects unblocked state
    const planRecord = store.state.plans.find((p) => p.id === waiver.planId);
    if (planRecord) {
      const env = getEnvironmentBySlug(store, planRecord.envSlug);
      planRecord.gate = evaluatePreApplyGateLogic(store, env, planRecord.analysis);
      if (!planRecord.gate.blocked && planRecord.status === 'blocked') {
        planRecord.status = 'waived_ready';
      }
    }
  } else {
    waiver.status = 'rejected';
  }

  store.appendAudit({
    action: action === 'approve' ? 'waiver.approved' : 'waiver.rejected',
    actor: normalizedReviewer,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { planId: waiver.planId, envSlug: waiver.envSlug, certId: cert ? cert.certId : null }
  });
  store.save();

  return { waiver, certificate: cert };
}

function ingestDriftScan(store, { envSlug, liveSnapshot, desiredSnapshot = null, scannedBy = 'drift-scanner', detectedAt = null }) {
  const env = getEnvironmentBySlug(store, envSlug);
  const desired = desiredSnapshot || env.desiredBaseline || [];
  const diff = compareSnapshots(desired, liveSnapshot, {
    envTier: env.tier,
    customPolicies: store.state.customPolicies
  });

  const nowIso = detectedAt || new Date().toISOString();
  env.lastDriftScanAt = nowIso;
  env.lastDriftStatus = diff.status;
  env.updatedAt = nowIso;

  const driftRecord = {
    id: randomId('drf'),
    envSlug: env.slug,
    envTier: env.tier,
    scannedBy,
    detectedAt: nowIso,
    status: diff.status === 'clean' ? 'reconciled' : 'open',
    snapshotSha256: diff.snapshotSha256,
    counts: diff.counts,
    severityCounts: diff.severityCounts,
    driftScore: diff.driftScore,
    driftedItems: diff.driftedItems,
    policyRegressions: diff.policyRegressions,
    remediationAction: null,
    remediationCommitSha: null,
    reconciledBy: diff.status === 'clean' ? scannedBy : null,
    reconciledAt: diff.status === 'clean' ? nowIso : null,
    certificateId: null,
    certificateToken: null
  };

  store.state.drifts.push(driftRecord);
  store.appendAudit({
    action: diff.status === 'clean' ? 'drift.scan_clean' : 'drift.detected',
    actor: scannedBy,
    resourceType: 'drift',
    resourceId: driftRecord.id,
    details: {
      envSlug: env.slug,
      driftScore: diff.driftScore,
      driftedCount: diff.driftedItems.length,
      criticalCount: diff.severityCounts.critical
    }
  });
  store.save();
  return driftRecord;
}

function reconcileDrift(store, driftId, { action = 'terraform_apply', commitSha = null, notes = '', actor = 'sre@acme.example' }) {
  const drift = store.state.drifts.find((d) => d.id === driftId);
  if (!drift) {
    throw createError(`Drift event "${driftId}" not found`, 404, 'DRIFT_NOT_FOUND');
  }
  if (drift.status === 'reconciled') {
    throw createError(`Drift event "${driftId}" is already reconciled`, 409, 'DRIFT_ALREADY_RECONCILED');
  }
  const env = getEnvironmentBySlug(store, drift.envSlug);

  drift.status = 'reconciled';
  drift.remediationAction = String(action || 'terraform_apply');
  drift.remediationCommitSha = commitSha ? String(commitSha).slice(0, 64) : null;
  drift.remediationNotes = String(notes || '').slice(0, 400);
  drift.reconciledBy = actor;
  drift.reconciledAt = new Date().toISOString();

  // Check if any other open drifts remain for this environment
  const stillOpen = store.state.drifts.some((d) => d.envSlug === env.slug && d.status !== 'reconciled');
  if (!stillOpen) {
    env.lastDriftStatus = 'clean';
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate(
    'DFDR1',
    {
      workspaceId: store.state.workspace.id,
      driftId: drift.id,
      envSlug: env.slug,
      snapshotSha256: drift.snapshotSha256,
      driftedItemsCount: drift.driftedItems.length,
      remediationAction: drift.remediationAction,
      remediationCommitSha: drift.remediationCommitSha,
      reconciledBy: actor,
      reconciledAt: drift.reconciledAt
    },
    signingKey
  );
  store.recordCertificate(cert, { driftId: drift.id, envSlug: env.slug });
  drift.certificateId = cert.certId;
  drift.certificateToken = cert.token;

  store.appendAudit({
    action: 'drift.reconciled',
    actor,
    resourceType: 'drift',
    resourceId: drift.id,
    details: { envSlug: env.slug, action: drift.remediationAction, certId: cert.certId }
  });
  store.save();

  return { drift, certificate: cert };
}

function issueWorkspacePostureCertificate(store, actor = 'system') {
  const envs = store.state.environments;
  const openDrifts = store.state.drifts.filter((d) => d.status !== 'reconciled');
  const criticalOpenDrifts = openDrifts.filter((d) => d.severityCounts.critical > 0).length;
  const approvedPlans = store.state.plans.filter((p) => p.status === 'approved_for_apply' || p.status === 'gate_passed').length;
  const blockedPlans = store.state.plans.filter((p) => p.status === 'blocked').length;
  const auditStatus = store.verifyAuditChain();

  const postureScore = Math.max(
    0,
    100 - criticalOpenDrifts * 20 - (openDrifts.length - criticalOpenDrifts) * 8 - blockedPlans * 5
  );

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate(
    'DFPS1',
    {
      workspaceId: store.state.workspace.id,
      workspaceName: store.state.workspace.name,
      environmentCount: envs.length,
      openDriftCount: openDrifts.length,
      criticalOpenDriftCount: criticalOpenDrifts,
      approvedPlansCount: approvedPlans,
      blockedPlansCount: blockedPlans,
      postureScore,
      auditChainValid: auditStatus.valid,
      auditHeadHash: auditStatus.headHash,
      issuedBy: actor
    },
    signingKey
  );
  store.recordCertificate(cert, { scope: 'workspace_posture' });
  store.appendAudit({
    action: 'posture_certificate.issued',
    actor,
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { postureScore, openDriftCount: openDrifts.length }
  });
  store.save();
  return cert;
}

function createEnvironmentPortal(store, { envSlug, audienceName, pin, ttlDays = 30, createdBy = 'system' }) {
  const env = getEnvironmentBySlug(store, envSlug);
  const rawPin = String(pin || '').trim();
  if (rawPin.length < 4) {
    throw createError('Portal access PIN must be at least 4 characters', 400, 'INVALID_PORTAL_PIN');
  }
  const portalId = randomId('prtl');
  const ttlSec = Math.max(1, Math.min(365, Number(ttlDays) || 30)) * 86400;
  const signed = signToken(
    {
      portalId,
      envSlug: env.slug,
      audienceName: String(audienceName || 'External SOC2 Auditor').slice(0, 100)
    },
    store.state.workspace.portalSigningSecret,
    ttlSec,
    'DFEP1'
  );

  const record = {
    id: portalId,
    envSlug: env.slug,
    audienceName: String(audienceName || 'External SOC2 Auditor').slice(0, 100),
    pinHash: hashPin(rawPin),
    jti: signed.payload.jti,
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    revoked: false,
    createdBy,
    createdAt: new Date().toISOString()
  };

  store.state.portals.push(record);
  store.appendAudit({
    action: 'portal.created',
    actor: createdBy,
    resourceType: 'portal',
    resourceId: portalId,
    details: { envSlug: env.slug, audienceName: record.audienceName, jti: record.jti }
  });
  store.save();

  return {
    portal: {
      id: record.id,
      envSlug: record.envSlug,
      audienceName: record.audienceName,
      jti: record.jti,
      expiresAt: record.expiresAt,
      revoked: record.revoked,
      createdAt: record.createdAt
    },
    token: signed.token
  };
}

function revokeEnvironmentPortal(store, portalId, actor = 'system') {
  const portal = store.state.portals.find((p) => p.id === portalId);
  if (!portal) {
    throw createError(`Portal "${portalId}" not found`, 404, 'PORTAL_NOT_FOUND');
  }
  portal.revoked = true;
  portal.revokedAt = new Date().toISOString();
  store.revokeJti(portal.jti, actor, `portal_${portalId}_revoked`);
  return portal;
}

/**
 * Zero-Leakage Environment Change Audit Portal payload:
 * Exposes ONLY the single scoped environment's sanitized posture, plans, drifts, and Ed25519 certs.
 * NEVER exposes apiKeys, vaultKeys, signingKeys private PEMs, other environments, webhook secrets, or raw sensitive attributes.
 */
function authenticateAndBuildPortalView(store, { token, pin }) {
  const verified = verifyToken(token, store.state.workspace.portalSigningSecret, store.state.revokedJtis, 'DFEP1');
  if (!verified.valid) {
    throw createError(verified.error, 401, verified.code);
  }
  const portal = store.state.portals.find((p) => p.id === verified.payload.portalId);
  if (!portal || portal.revoked) {
    throw createError('Portal link has been revoked', 401, 'TOKEN_REVOKED');
  }
  if (!verifyPin(pin, portal.pinHash)) {
    throw createError('Invalid portal access PIN', 401, 'PORTAL_PIN_INVALID');
  }
  const env = getEnvironmentBySlug(store, portal.envSlug);

  const envPlans = store.state.plans
    .filter((p) => p.envSlug === env.slug)
    .map((p) => ({
      id: p.id,
      gitCommit: p.gitCommit,
      branch: p.branch,
      status: p.status,
      createdAt: p.createdAt,
      approvedAt: p.approvedAt,
      riskScore: p.analysis.riskScore,
      grade: p.analysis.grade,
      complianceScore: p.analysis.complianceScore,
      actionCounts: p.analysis.actionCounts,
      severityCounts: p.analysis.severityCounts,
      planSha256: p.analysis.planSha256,
      approvalCertificateId: p.approvalCertificateId,
      approvalCertificateToken: p.approvalCertificateToken
    }));

  const envDrifts = store.state.drifts
    .filter((d) => d.envSlug === env.slug)
    .map((d) => ({
      id: d.id,
      detectedAt: d.detectedAt,
      status: d.status,
      driftScore: d.driftScore,
      counts: d.counts,
      severityCounts: d.severityCounts,
      remediationAction: d.remediationAction,
      reconciledAt: d.reconciledAt,
      certificateId: d.certificateId,
      certificateToken: d.certificateToken
    }));

  const envWaivers = store.state.waivers
    .filter((w) => w.envSlug === env.slug && w.status === 'approved')
    .map((w) => ({
      id: w.id,
      planId: w.planId,
      planSha256: w.planSha256,
      status: w.status,
      expiresAt: w.expiresAt,
      reviewedAt: w.reviewedAt,
      certificateId: w.certificateId
    }));

  return {
    workspaceName: store.state.workspace.name,
    audienceName: portal.audienceName,
    environment: {
      slug: env.slug,
      name: env.name,
      cloudProvider: env.cloudProvider,
      region: env.region,
      tier: env.tier,
      complianceFrameworks: env.complianceFrameworks,
      changeFreezeActive: env.changeFreezeActive,
      freezeReason: env.freezeReason,
      lastDriftScanAt: env.lastDriftScanAt,
      lastDriftStatus: env.lastDriftStatus
    },
    summary: {
      totalPlans: envPlans.length,
      approvedPlans: envPlans.filter((p) => p.status === 'approved_for_apply' || p.status === 'gate_passed').length,
      openDrifts: envDrifts.filter((d) => d.status !== 'reconciled').length,
      reconciledDrifts: envDrifts.filter((d) => d.status === 'reconciled').length,
      activeWaivers: envWaivers.length
    },
    plans: envPlans,
    drifts: envDrifts,
    waivers: envWaivers,
    jwksUrl: '/.well-known/driftforge-keys.json'
  };
}

module.exports = {
  createError,
  registerEnvironment,
  getEnvironmentBySlug,
  setChangeFreeze,
  updateEnvironmentBaseline,
  createCustomPolicy,
  findValidWaiverForPlan,
  evaluatePreApplyGateLogic,
  submitAndAnalyzePlan,
  evaluateCiPlanGate,
  approvePlanForApply,
  requestWaiver,
  reviewWaiver,
  ingestDriftScan,
  reconcileDrift,
  issueWorkspacePostureCertificate,
  createEnvironmentPortal,
  revokeEnvironmentPortal,
  authenticateAndBuildPortalView
};
