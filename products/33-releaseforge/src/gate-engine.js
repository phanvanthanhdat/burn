'use strict';

const { randomId, sha256Hex, signEd25519Certificate } = require('./security');
const { evaluateFreezeStatus } = require('./freeze-engine');

const CHANGE_TYPE_WEIGHT = {
  standard: 5,
  feature: 12,
  hotfix: 18,
  db_migration: 25,
  infra_security: 28
};

const BLAST_RADIUS_WEIGHT = {
  single_service: 5,
  multi_service: 15,
  core_platform: 25
};

const ENV_WEIGHT = {
  dev: 0,
  staging: 6,
  production: 24
};

function computeReleaseRisk(release, service = null, historicalReleases = []) {
  let score = 0;
  const factors = [];

  const envPts = ENV_WEIGHT[release.environment] ?? 15;
  score += envPts;
  factors.push({ factor: `environment:${release.environment}`, points: envPts });

  const typePts = CHANGE_TYPE_WEIGHT[release.changeType] ?? 12;
  score += typePts;
  factors.push({ factor: `changeType:${release.changeType}`, points: typePts });

  const blastPts = BLAST_RADIUS_WEIGHT[release.blastRadius] ?? 10;
  score += blastPts;
  factors.push({ factor: `blastRadius:${release.blastRadius}`, points: blastPts });

  const linesChanged = Math.max(0, Number(release.linesChanged) || 0);
  let sizePts = 0;
  if (linesChanged > 2000) sizePts = 14;
  else if (linesChanged > 500) sizePts = 8;
  else if (linesChanged > 100) sizePts = 4;
  if (sizePts > 0) {
    score += sizePts;
    factors.push({ factor: `diffSize:${linesChanged}`, points: sizePts });
  }

  if (release.breakingChange) {
    score += 12;
    factors.push({ factor: 'breakingChange', points: 12 });
  }

  if (service && service.tier === 'tier0_critical') {
    score += 10;
    factors.push({ factor: 'serviceTier:tier0_critical', points: 10 });
  }

  if (!release.rollbackPlan || String(release.rollbackPlan).trim().length < 10) {
    score += 12;
    factors.push({ factor: 'missingRollbackPlan', points: 12 });
  }

  const svcHistory = historicalReleases.filter(
    (r) => r.serviceId === release.serviceId && r.id !== release.id && ['deployed', 'failed', 'rolled_back'].includes(r.status)
  );
  if (svcHistory.length >= 2) {
    const failures = svcHistory.filter((r) => r.status === 'failed' || r.status === 'rolled_back' || r.causedIncident).length;
    const failRate = failures / svcHistory.length;
    if (failRate >= 0.3) {
      score += 10;
      factors.push({ factor: 'serviceRecentFailureRate>=30%', points: 10 });
    }
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  let tier = 'low';
  if (score >= 75) tier = 'critical';
  else if (score >= 50) tier = 'high';
  else if (score >= 25) tier = 'medium';

  const policy = {
    low: { minApprovals: 1, requireSecurityReview: false, requireQaSignOff: false, requireRollbackPlan: false },
    medium: { minApprovals: 1, requireSecurityReview: false, requireQaSignOff: false, requireRollbackPlan: true },
    high: { minApprovals: 2, requireSecurityReview: true, requireQaSignOff: false, requireRollbackPlan: true },
    critical: { minApprovals: 2, requireSecurityReview: true, requireQaSignOff: true, requireRollbackPlan: true }
  }[tier];

  return {
    score,
    tier,
    factors,
    policy
  };
}

function buildDefaultChecklist(changeType = 'feature', environment = 'production') {
  const items = [
    { id: randomId('chk'), key: 'ci_tests', title: 'Automated CI unit & integration tests passing', required: true, status: 'pending', updatedAt: null, updatedBy: null, evidenceUrl: '' },
    { id: randomId('chk'), key: 'sast_scan', title: 'SAST & dependency vulnerability scan clean (0 critical)', required: environment === 'production', status: 'pending', updatedAt: null, updatedBy: null, evidenceUrl: '' },
    { id: randomId('chk'), key: 'staging_smoke', title: 'Staging smoke verification completed', required: environment === 'production', status: 'pending', updatedAt: null, updatedBy: null, evidenceUrl: '' },
    { id: randomId('chk'), key: 'rollback_runbook', title: 'Rollback procedure & feature kill-switch verified', required: environment === 'production', status: 'pending', updatedAt: null, updatedBy: null, evidenceUrl: '' }
  ];
  if (changeType === 'db_migration') {
    items.push({
      id: randomId('chk'),
      key: 'db_backward_compat',
      title: 'Expand-and-contract backward-compatible DB migration verified',
      required: true,
      status: 'pending',
      updatedAt: null,
      updatedBy: null,
      evidenceUrl: ''
    });
  }
  return items;
}

function computeCabQuorum(release, risk) {
  const activeVotes = (release.cabApprovals || []).filter((v) => v.revision === release.revision);
  const approvals = activeVotes.filter((v) => v.decision === 'approved');
  const rejections = activeVotes.filter((v) => v.decision === 'rejected');

  const uniqueApprovers = new Set(approvals.map((a) => String(a.approverEmail || a.approver).toLowerCase()));
  const hasSecurity = approvals.some((a) => a.approverRole === 'security' || a.approverRole === 'cab_security');
  const hasQa = approvals.some((a) => a.approverRole === 'qa' || a.approverRole === 'cab_qa');

  const missing = [];
  if (rejections.length > 0) {
    missing.push(`CAB rejected by ${rejections.map((r) => r.approverEmail || r.approver).join(', ')}`);
  }
  if (uniqueApprovers.size < risk.policy.minApprovals) {
    missing.push(`Need ${risk.policy.minApprovals} distinct CAB approvals (have ${uniqueApprovers.size})`);
  }
  if (risk.policy.requireSecurityReview && !hasSecurity) {
    missing.push('Missing mandatory Security CAB reviewer sign-off');
  }
  if (risk.policy.requireQaSignOff && !hasQa) {
    missing.push('Missing mandatory QA CAB reviewer sign-off');
  }

  return {
    revision: release.revision,
    requiredApprovals: risk.policy.minApprovals,
    receivedApprovals: uniqueApprovers.size,
    requireSecurityReview: risk.policy.requireSecurityReview,
    hasSecurityReview: hasSecurity,
    requireQaSignOff: risk.policy.requireQaSignOff,
    hasQaSignOff: hasQa,
    rejectionsCount: rejections.length,
    quorumMet: missing.length === 0,
    missing
  };
}

function recordCabDecision(state, release, { approver, approverEmail, approverRole = 'engineering', decision, comment = '' }) {
  const normEmail = String(approverEmail || approver || '').trim().toLowerCase();
  const authorEmail = String(release.authorEmail || release.createdBy || '').trim().toLowerCase();
  if (!normEmail) {
    const err = new Error('Approver identity is required');
    err.statusCode = 400;
    err.code = 'APPROVER_REQUIRED';
    throw err;
  }
  if (normEmail === authorEmail) {
    const err = new Error('SOC2 CC8.1 Segregation of Duties violation: release author cannot self-approve');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (decision !== 'approved' && decision !== 'rejected') {
    const err = new Error('CAB decision must be "approved" or "rejected"');
    err.statusCode = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }
  if (!Array.isArray(release.cabApprovals)) release.cabApprovals = [];
  const dup = release.cabApprovals.find(
    (v) => v.revision === release.revision && String(v.approverEmail || v.approver).toLowerCase() === normEmail
  );
  if (dup) {
    const err = new Error(`Approver ${normEmail} already submitted a CAB vote for revision ${release.revision}`);
    err.statusCode = 409;
    err.code = 'DUPLICATE_APPROVER';
    throw err;
  }

  const vote = {
    id: randomId('cab'),
    revision: release.revision,
    approver: String(approver || normEmail),
    approverEmail: normEmail,
    approverRole: String(approverRole || 'engineering'),
    decision,
    comment: String(comment || '').trim(),
    decidedAt: new Date().toISOString()
  };
  release.cabApprovals.push(vote);

  const service = (state.services || []).find((s) => s.id === release.serviceId) || null;
  const risk = computeReleaseRisk(release, service, state.releases || []);
  release.risk = risk;
  const cabStatus = computeCabQuorum(release, risk);

  if (decision === 'rejected') {
    release.status = 'changes_requested';
    release.certificate = null;
  } else if (cabStatus.quorumMet && ['draft', 'pending_cab', 'changes_requested'].includes(release.status)) {
    release.status = 'approved';
    release.approvedAt = new Date().toISOString();
    release.certificate = issueReleaseCertificate(state, release, risk, cabStatus);
  } else if (release.status === 'draft') {
    release.status = 'pending_cab';
  }
  release.updatedAt = new Date().toISOString();

  return { vote, cabStatus, certificate: release.certificate };
}

function issueReleaseCertificate(state, release, risk, cabStatus) {
  const activeKey = (state.signingKeys || [])[0];
  if (!activeKey) return null;
  const checklistDigest = sha256Hex(
    JSON.stringify((release.checklist || []).map((c) => ({ key: c.key, required: c.required, status: c.status })))
  );
  const approvers = (release.cabApprovals || [])
    .filter((v) => v.revision === release.revision && v.decision === 'approved')
    .map((v) => ({ email: v.approverEmail, role: v.approverRole, decidedAt: v.decidedAt }));

  const payload = {
    iss: state.workspace?.name || 'ReleaseForge',
    releaseId: release.id,
    serviceId: release.serviceId,
    version: release.version,
    commitSha: release.commitSha,
    environment: release.environment,
    revision: release.revision,
    riskScore: risk.score,
    riskTier: risk.tier,
    authorEmail: release.authorEmail,
    approvers,
    quorumMet: cabStatus.quorumMet,
    checklistDigest,
    issuedAt: new Date().toISOString()
  };
  const signed = signEd25519Certificate(payload, activeKey, 'RFGR1');
  return {
    ...signed,
    payload
  };
}

function evaluateReleaseGate(state, release, { at = null, ciRunId = null } = {}) {
  const service = (state.services || []).find((s) => s.id === release.serviceId) || null;
  const risk = computeReleaseRisk(release, service, state.releases || []);
  release.risk = risk;

  const freezeStatus = evaluateFreezeStatus(state, {
    environment: release.environment,
    serviceId: release.serviceId,
    releaseId: release.id,
    at
  });
  const cabStatus = computeCabQuorum(release, risk);

  const checklist = release.checklist || [];
  const requiredItems = checklist.filter((i) => i.required);
  const failedItems = requiredItems.filter((i) => i.status === 'failed');
  const pendingItems = requiredItems.filter((i) => i.status !== 'passed');

  const blockers = [];
  const warnings = [];

  if (['cancelled', 'changes_requested', 'failed', 'rolled_back'].includes(release.status)) {
    blockers.push({ code: 'RELEASE_STATUS_BLOCKED', message: `Release status "${release.status}" is not deployable` });
  }
  if (freezeStatus.frozen) {
    blockers.push({
      code: 'DEPLOYMENT_FREEZE_ACTIVE',
      message: `Active deployment freeze: ${freezeStatus.hardFreezes.map((f) => f.name).join(', ')}`
    });
  } else if (freezeStatus.bypassedByOverride) {
    warnings.push({
      code: 'FREEZE_BREAK_GLASS_ACTIVE',
      message: `Freeze bypassed via Admin break-glass override (${freezeStatus.activeOverride.incidentRef})`
    });
  }
  if (freezeStatus.softFreezes.length > 0) {
    warnings.push({
      code: 'SOFT_FREEZE_WARNING',
      message: `Soft freeze active: ${freezeStatus.softFreezes.map((f) => f.name).join(', ')}`
    });
  }

  if (failedItems.length > 0) {
    blockers.push({
      code: 'CHECKLIST_FAILED',
      message: `Failed mandatory readiness checks: ${failedItems.map((i) => i.key).join(', ')}`
    });
  } else if (pendingItems.length > 0) {
    blockers.push({
      code: 'CHECKLIST_INCOMPLETE',
      message: `Pending mandatory readiness checks: ${pendingItems.map((i) => i.key).join(', ')}`
    });
  }

  if (risk.policy.requireRollbackPlan && (!release.rollbackPlan || String(release.rollbackPlan).trim().length < 10)) {
    blockers.push({
      code: 'ROLLBACK_PLAN_REQUIRED',
      message: `Risk tier "${risk.tier}" requires a documented rollback plan (>= 10 chars)`
    });
  }

  if (!cabStatus.quorumMet) {
    blockers.push({
      code: 'CAB_QUORUM_NOT_MET',
      message: cabStatus.missing.join('; ')
    });
  }

  if (service && service.incidentLock) {
    blockers.push({
      code: 'SERVICE_INCIDENT_LOCK',
      message: `Service "${service.name}" is locked due to an active production incident`
    });
  }

  const allowed = blockers.length === 0;
  if (allowed && !release.certificate) {
    release.certificate = issueReleaseCertificate(state, release, risk, cabStatus);
  }

  const evaluation = {
    id: randomId('gte'),
    evaluatedAt: (at ? new Date(at) : new Date()).toISOString(),
    releaseId: release.id,
    serviceId: release.serviceId,
    version: release.version,
    environment: release.environment,
    ciRunId: ciRunId || null,
    decision: allowed ? 'ALLOW' : 'BLOCK',
    allowed,
    exitCode: allowed ? 0 : 1,
    risk,
    cabStatus,
    freezeStatus,
    checklistSummary: {
      total: checklist.length,
      required: requiredItems.length,
      passedRequired: requiredItems.filter((i) => i.status === 'passed').length,
      pendingRequired: pendingItems.length,
      failedRequired: failedItems.length
    },
    blockers,
    warnings,
    certificateFingerprint: release.certificate ? release.certificate.fingerprint : null
  };

  if (!Array.isArray(state.gateEvaluations)) state.gateEvaluations = [];
  state.gateEvaluations.push({
    id: evaluation.id,
    evaluatedAt: evaluation.evaluatedAt,
    releaseId: release.id,
    serviceId: release.serviceId,
    environment: release.environment,
    decision: evaluation.decision,
    blockerCodes: blockers.map((b) => b.code),
    ciRunId: evaluation.ciRunId
  });
  if (state.gateEvaluations.length > 500) {
    state.gateEvaluations.splice(0, state.gateEvaluations.length - 500);
  }

  return evaluation;
}

module.exports = {
  computeReleaseRisk,
  buildDefaultChecklist,
  computeCabQuorum,
  recordCabDecision,
  issueReleaseCertificate,
  evaluateReleaseGate
};
