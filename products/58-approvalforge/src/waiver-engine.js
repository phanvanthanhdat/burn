'use strict';

const {
  randomId,
  sanitizeObject,
  scrubSecretsDeep,
  signEd25519Certificate,
  actorLabel,
} = require('./security');

const VALID_WAIVER_TYPES = new Set(['budget_override', 'variance_override', 'emergency_spend']);

function requestWaiver(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const waiverType = String(input.waiverType || 'budget_override').trim().toLowerCase();
  if (!VALID_WAIVER_TYPES.has(waiverType)) {
    return { ok: false, status: 400, code: 'INVALID_WAIVER_TYPE', error: `Unsupported waiverType "${waiverType}"` };
  }

  const costCenter = String(input.costCenter || '').trim().toUpperCase();
  if (!costCenter) {
    return { ok: false, status: 400, code: 'MISSING_COST_CENTER', error: 'costCenter is required for waiver' };
  }

  const extraCents = input.extraCents === undefined ? 0 : Number(input.extraCents);
  if (!Number.isInteger(extraCents) || extraCents < 0) {
    return { ok: false, status: 400, code: 'INVALID_EXTRA_CENTS', error: 'extraCents must be a non-negative integer' };
  }

  const justification = scrubSecretsDeep(String(input.justification || '')).value.trim();
  if (!justification) {
    return { ok: false, status: 400, code: 'MISSING_JUSTIFICATION', error: 'justification is required' };
  }

  const expiresAt = input.expiresAt
    ? new Date(input.expiresAt).toISOString()
    : new Date(Date.now() + 14 * 86400000).toISOString();

  const now = new Date().toISOString();
  const waiver = {
    id: randomId('wav', 6),
    waiverType,
    costCenter,
    department: String(input.department || '').trim().toLowerCase(),
    requisitionId: input.requisitionId ? String(input.requisitionId).trim() : null,
    matchId: input.matchId ? String(input.matchId).trim() : null,
    extraCents,
    justification,
    requestedBy: actorLabel(actor),
    status: 'pending',
    decidedBy: null,
    decisionNote: null,
    certificate: null,
    expiresAt,
    createdAt: now,
    updatedAt: now,
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { waiverType, costCenter, extraCents, requisitionId: waiver.requisitionId },
  });

  return { ok: true, waiver };
}

function decideWaiver(store, waiverId, rawInput, actor = 'system') {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    return { ok: false, status: 404, code: 'WAIVER_NOT_FOUND', error: `Waiver "${waiverId}" not found` };
  }
  if (waiver.status !== 'pending') {
    return { ok: false, status: 409, code: 'WAIVER_ALREADY_DECIDED', error: `Waiver is already "${waiver.status}"` };
  }

  const input = sanitizeObject(rawInput || {});
  const decision = String(input.decision || '').trim().toLowerCase();
  if (!['approve', 'reject'].includes(decision)) {
    return { ok: false, status: 400, code: 'INVALID_DECISION', error: 'decision must be "approve" or "reject"' };
  }

  const decider = actorLabel(actor);
  if (decision === 'approve' && decider.toLowerCase() === String(waiver.requestedBy || '').toLowerCase()) {
    return {
      ok: false,
      status: 409,
      code: 'SELF_APPROVAL_FORBIDDEN',
      error: 'Dual-Control SoD violation: waiver requester cannot self-approve their own CFO budget waiver',
    };
  }

  const now = new Date().toISOString();
  waiver.decidedBy = decider;
  waiver.decisionNote = scrubSecretsDeep(String(input.note || '')).value;
  waiver.updatedAt = now;

  if (decision === 'reject') {
    waiver.status = 'rejected';
    store.appendAudit({
      action: 'waiver.rejected',
      actor,
      resourceType: 'waiver',
      resourceId: waiver.id,
      details: { costCenter: waiver.costCenter, note: waiver.decisionNote },
    });
    return { ok: true, waiver };
  }

  waiver.status = 'approved';
  waiver.certificate = signEd25519Certificate('AFWA1', {
    waiverId: waiver.id,
    waiverType: waiver.waiverType,
    costCenter: waiver.costCenter,
    requisitionId: waiver.requisitionId,
    extraCents: waiver.extraCents,
    requestedBy: waiver.requestedBy,
    approvedBy: decider,
    expiresAt: waiver.expiresAt,
  }, store.state.signingKeys.active);

  // Release any matching budget_hold requisition into pending_approval
  if (waiver.requisitionId) {
    const req = store.state.requisitions.find((r) => r.id === waiver.requisitionId && r.status === 'budget_hold');
    if (req) {
      req.status = 'pending_approval';
      req.waiverId = waiver.id;
      req.updatedAt = now;
    }
  }

  store.appendAudit({
    action: 'waiver.approved',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { costCenter: waiver.costCenter, extraCents: waiver.extraCents, certKid: waiver.certificate.kid },
  });

  return { ok: true, waiver };
}

module.exports = {
  requestWaiver,
  decideWaiver,
};
