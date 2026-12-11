'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
} = require('./security');

const MAX_PII_WAIVER_DAYS = 30;

function requestWaiver(store, {
  blueprintId,
  tenantId,
  kind = 'unmasked_pii',
  reason,
  maxRowsOverride = null,
  ttlDays = 7,
  actor = 'system',
}) {
  const bp = store.state.blueprints.find((b) => b.id === blueprintId);
  if (!bp) {
    const err = new Error('Blueprint not found');
    err.statusCode = 404;
    err.code = 'BLUEPRINT_NOT_FOUND';
    throw err;
  }
  if (!tenantId || !String(tenantId).trim()) {
    const err = new Error('tenantId is required for a waiver');
    err.statusCode = 400;
    err.code = 'MISSING_TENANT_ID';
    throw err;
  }
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 10) {
    const err = new Error('Waiver justification must be at least 10 characters');
    err.statusCode = 400;
    err.code = 'WAIVER_REASON_TOO_SHORT';
    throw err;
  }
  if (!['unmasked_pii', 'row_limit_override'].includes(kind)) {
    const err = new Error('Waiver kind must be unmasked_pii or row_limit_override');
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_KIND';
    throw err;
  }
  const days = Math.min(MAX_PII_WAIVER_DAYS, Math.max(1, Number(ttlDays) || 7));
  const now = new Date();
  const expiresAt = new Date(now.getTime() + days * 86400 * 1000).toISOString();

  const waiver = {
    id: randomId('wvr', 6),
    blueprintId: bp.id,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    tenantId: String(tenantId).trim(),
    kind,
    maxRowsOverride: kind === 'row_limit_override' ? Math.max(bp.maxRows + 1, Number(maxRowsOverride) || bp.maxRows * 5) : null,
    reason: cleanReason,
    status: 'pending',
    requestedBy: actorLabel(actor),
    requestedAt: now.toISOString(),
    expiresAt,
    decidedBy: null,
    decidedAt: null,
    decisionNotes: '',
    certificate: null,
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { blueprintId: bp.id, tenantId: waiver.tenantId, kind, expiresAt },
  });
  store.save();
  return waiver;
}

function decideWaiver(store, waiverId, { decision, notes = '', actor = 'system' }) {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'pending') {
    const err = new Error(`Waiver is already ${waiver.status}`);
    err.statusCode = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver === waiver.requestedBy) {
    const err = new Error('Segregation of Duties violation: requester cannot approve or decide their own waiver');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const cleanDecision = String(decision || '').toLowerCase();
  if (!['approve', 'reject'].includes(cleanDecision)) {
    const err = new Error('Decision must be approve or reject');
    err.statusCode = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }

  waiver.decidedBy = approver;
  waiver.decidedAt = new Date().toISOString();
  waiver.decisionNotes = String(notes || '').trim();

  if (cleanDecision === 'approve') {
    waiver.status = 'approved';
    waiver.certificate = signCertificate(
      'EXWA1',
      {
        waiverId: waiver.id,
        blueprintId: waiver.blueprintId,
        blueprintVersionSha256: waiver.blueprintVersionSha256,
        tenantId: waiver.tenantId,
        kind: waiver.kind,
        maxRowsOverride: waiver.maxRowsOverride,
        requestedBy: waiver.requestedBy,
        approvedBy: approver,
        expiresAt: waiver.expiresAt,
      },
      store.state.signingKeys.active
    );
  } else {
    waiver.status = 'rejected';
  }

  store.appendAudit({
    action: `waiver.${waiver.status}`,
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { blueprintId: waiver.blueprintId, tenantId: waiver.tenantId, kind: waiver.kind, certId: waiver.certificate ? waiver.certificate.certId : null },
  });
  store.save();
  return waiver;
}

function revokeWaiver(store, waiverId, { reason = 'Revoked by steward', actor = 'system' } = {}) {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'revoked';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actorLabel(actor);
  waiver.revokeReason = String(reason || '');
  store.appendAudit({
    action: 'waiver.revoked',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { reason: waiver.revokeReason },
  });
  store.save();
  return waiver;
}

function findActiveWaiver(store, { blueprintId, blueprintVersionSha256, tenantId, kind }) {
  const nowMs = Date.now();
  return store.state.waivers.find((w) => (
    w.status === 'approved' &&
    w.blueprintId === blueprintId &&
    w.blueprintVersionSha256 === blueprintVersionSha256 &&
    w.tenantId === tenantId &&
    w.kind === kind &&
    new Date(w.expiresAt).getTime() > nowMs
  )) || null;
}

module.exports = {
  requestWaiver,
  decideWaiver,
  revokeWaiver,
  findActiveWaiver,
};
