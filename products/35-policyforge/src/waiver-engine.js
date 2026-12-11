'use strict';

const { randomId, sanitizeObject, signEd25519Certificate } = require('./security');
const { getActiveEd25519Key } = require('./attestation-engine');

const VALID_RISK_LEVELS = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const MAX_TTL_DAYS = {
  LOW: 365,
  MEDIUM: 365,
  HIGH: 180,
  CRITICAL: 90
};

function requestWaiver(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const policy = (state.policies || []).find((p) => p.id === clean.policyId || p.slug === clean.policySlug);
  if (!policy) {
    const err = new Error('Target policy not found');
    err.statusCode = 404;
    throw err;
  }
  const requesterEmail = String(clean.requesterEmail || actor || '').trim().toLowerCase();
  if (!requesterEmail || !requesterEmail.includes('@')) {
    throw new Error('Valid requesterEmail is required');
  }
  const riskLevel = String(clean.riskLevel || 'MEDIUM').toUpperCase();
  if (!VALID_RISK_LEVELS.has(riskLevel)) {
    throw new Error(`Invalid riskLevel: ${riskLevel}`);
  }
  const justification = String(clean.justification || '').trim();
  if (justification.length < 10) {
    throw new Error('Justification must be at least 10 characters');
  }
  const compensatingControls = Array.isArray(clean.compensatingControls)
    ? clean.compensatingControls.map((c) => String(c).trim()).filter(Boolean)
    : [];
  if (compensatingControls.length === 0) {
    throw new Error('At least one compensating control is required for a policy exception');
  }

  const maxDays = MAX_TTL_DAYS[riskLevel];
  const requestedDays = Math.max(1, Number(clean.durationDays) || (riskLevel === 'HIGH' || riskLevel === 'CRITICAL' ? 90 : 180));
  if (requestedDays > maxDays) {
    const err = new Error(`Waiver duration ${requestedDays}d exceeds maximum allowed ${maxDays}d for ${riskLevel} risk`);
    err.statusCode = 422;
    err.code = 'WAIVER_TTL_EXCEEDED';
    throw err;
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = clean.expiresAt
    ? new Date(clean.expiresAt).toISOString()
    : new Date(nowMs + requestedDays * 86400000).toISOString();

  const spanDays = Math.ceil((Date.parse(expiresAt) - nowMs) / 86400000);
  if (spanDays <= 0 || spanDays > maxDays) {
    const err = new Error(`Waiver expiry must be between 1 and ${maxDays} days from now for ${riskLevel} risk`);
    err.statusCode = 422;
    err.code = 'WAIVER_TTL_EXCEEDED';
    throw err;
  }

  const requiresDualControl = riskLevel === 'HIGH' || riskLevel === 'CRITICAL';
  const waiver = {
    id: randomId('wav'),
    policyId: policy.id,
    policySlug: policy.slug,
    policyTitle: policy.title,
    policyVersion: policy.currentVersion || '1.0.0',
    requesterEmail,
    scope: String(clean.scope || 'INDIVIDUAL').toUpperCase(),
    scopeTarget: String(clean.scopeTarget || requesterEmail).trim(),
    riskLevel,
    requiresDualControl,
    requiredApprovals: requiresDualControl ? 2 : 1,
    justification,
    compensatingControls,
    internalRiskNotes: String(clean.internalRiskNotes || '').trim(),
    status: 'PENDING',
    approvals: [],
    rejectionReason: null,
    revocationReason: null,
    createdAt: nowIso,
    updatedAt: nowIso,
    approvedAt: null,
    expiresAt,
    expiredAt: null,
    revokedAt: null,
    certificate: null,
    certificateFingerprint: null,
    certificateKid: null
  };

  state.waivers.push(waiver);
  return waiver;
}

function decideWaiver(state, waiverId, input, actorEmail, actorRole = 'admin') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Exception waiver not found');
    err.statusCode = 404;
    throw err;
  }
  if (!['PENDING', 'PENDING_SECOND_APPROVAL'].includes(waiver.status)) {
    const err = new Error(`Waiver is already in terminal state: ${waiver.status}`);
    err.statusCode = 409;
    throw err;
  }

  const clean = sanitizeObject(input || {});
  const decision = String(clean.decision || '').toUpperCase();
  if (!['APPROVE', 'REJECT'].includes(decision)) {
    throw new Error('decision must be APPROVE or REJECT');
  }

  const approver = String(clean.approverEmail || actorEmail || '').trim().toLowerCase();
  if (!approver || !approver.includes('@')) {
    throw new Error('Valid approverEmail is required');
  }

  // Strict SOC2 Segregation of Duties: requester cannot approve own exception
  if (decision === 'APPROVE' && approver === waiver.requesterEmail) {
    const err = new Error('Segregation of Duties violation: requester cannot approve their own policy exception');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowIso = new Date().toISOString();

  if (decision === 'REJECT') {
    waiver.status = 'REJECTED';
    waiver.rejectionReason = String(clean.reason || 'Risk not accepted').trim();
    waiver.rejectedBy = approver;
    waiver.rejectedAt = nowIso;
    waiver.updatedAt = nowIso;
    return { waiver, certificate: null };
  }

  // Prevent duplicate approval by same approver in dual-control workflow
  if (waiver.approvals.some((a) => a.approverEmail === approver)) {
    const err = new Error('Dual-control violation: second approval must come from a different distinct approver');
    err.statusCode = 409;
    err.code = 'DUPLICATE_APPROVER_FORBIDDEN';
    throw err;
  }

  waiver.approvals.push({
    approverEmail: approver,
    approverRole: actorRole,
    note: String(clean.note || 'Approved with compensating controls verified').trim(),
    approvedAt: nowIso
  });

  if (waiver.approvals.length < waiver.requiredApprovals) {
    waiver.status = 'PENDING_SECOND_APPROVAL';
    waiver.updatedAt = nowIso;
    return { waiver, certificate: null };
  }

  // Fully approved -> seal Ed25519 PFEX1 Exception Waiver Certificate
  waiver.status = 'APPROVED';
  waiver.approvedAt = nowIso;
  waiver.updatedAt = nowIso;

  const certPayload = {
    waiverId: waiver.id,
    workspace: state.workspace?.name || 'PolicyForge',
    policyId: waiver.policyId,
    policySlug: waiver.policySlug,
    policyTitle: waiver.policyTitle,
    policyVersion: waiver.policyVersion,
    requesterEmail: waiver.requesterEmail,
    scope: waiver.scope,
    scopeTarget: waiver.scopeTarget,
    riskLevel: waiver.riskLevel,
    compensatingControls: waiver.compensatingControls,
    approvals: waiver.approvals.map((a) => ({ approverEmail: a.approverEmail, approvedAt: a.approvedAt })),
    approvedAt: waiver.approvedAt,
    expiresAt: waiver.expiresAt
  };
  const activeKey = getActiveEd25519Key(state);
  const signed = signEd25519Certificate(certPayload, activeKey, 'PFEX1');
  waiver.certificate = signed.certificate;
  waiver.certificateFingerprint = signed.fingerprint;
  waiver.certificateKid = signed.kid;

  return { waiver, certificate: signed };
}

function revokeWaiver(state, waiverId, reason, actorEmail) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Exception waiver not found');
    err.statusCode = 404;
    throw err;
  }
  if (waiver.status === 'REVOKED') {
    return waiver;
  }
  const nowIso = new Date().toISOString();
  waiver.status = 'REVOKED';
  waiver.revocationReason = String(reason || 'Revoked by compliance administration').trim();
  waiver.revokedBy = String(actorEmail || 'admin').trim().toLowerCase();
  waiver.revokedAt = nowIso;
  waiver.updatedAt = nowIso;
  return waiver;
}

module.exports = {
  VALID_RISK_LEVELS,
  MAX_TTL_DAYS,
  requestWaiver,
  decideWaiver,
  revokeWaiver
};
