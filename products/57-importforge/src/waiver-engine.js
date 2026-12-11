'use strict';

const {
  randomId,
  sanitizeObject,
  signEd25519Certificate,
  parseIsoTimestampMs,
} = require('./security');

function actorIdOf(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.id || actor.label || 'system');
}

function requestWaiver(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const session = store.state.sessions.find((s) => s.id === input.sessionId);
  if (!session) {
    return { ok: false, status: 404, code: 'SESSION_NOT_FOUND', error: `Import session "${input.sessionId}" not found` };
  }
  const reason = String(input.reason || '').trim();
  if (reason.length < 5) {
    return { ok: false, status: 400, code: 'WAIVER_REASON_REQUIRED', error: 'Waiver justification reason (>= 5 chars) is required' };
  }
  const expiresHours = Math.max(1, Math.min(720, Number(input.expiresInHours) || 24));
  const nowMs = Date.now();
  const expiresAt = input.expiresAt && parseIsoTimestampMs(input.expiresAt)
    ? new Date(parseIsoTimestampMs(input.expiresAt)).toISOString()
    : new Date(nowMs + expiresHours * 3600 * 1000).toISOString();

  const waiver = {
    id: randomId('wav', 8),
    sessionId: session.id,
    blueprintKey: session.blueprintKey,
    sessionPayloadSha256: session.payloadSha256,
    waiverType: String(input.waiverType || 'governance_threshold'),
    reason,
    status: 'pending',
    requestedBy: actorIdOf(actor),
    requestedByLabel: typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system'),
    requestedAt: new Date(nowMs).toISOString(),
    expiresAt,
    decidedBy: null,
    decidedAt: null,
    decisionNotes: null,
    certificate: null,
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { sessionId: session.id, blueprintKey: session.blueprintKey, waiverType: waiver.waiverType },
  });
  return { ok: true, waiver };
}

function decideWaiver(store, waiverId, decision, notes, actor = 'system') {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    return { ok: false, status: 404, code: 'WAIVER_NOT_FOUND', error: `Waiver "${waiverId}" not found` };
  }
  if (waiver.status !== 'pending') {
    return { ok: false, status: 409, code: 'WAIVER_ALREADY_DECIDED', error: `Waiver is already "${waiver.status}"` };
  }
  const deciderId = actorIdOf(actor);
  if (decision === 'approved' && deciderId === waiver.requestedBy) {
    return {
      ok: false,
      status: 409,
      code: 'SELF_APPROVAL_FORBIDDEN',
      error: 'Strict Dual-Control SoD: requester cannot approve their own governance waiver',
    };
  }
  const now = new Date().toISOString();
  waiver.status = decision === 'approved' ? 'approved' : 'rejected';
  waiver.decidedBy = deciderId;
  waiver.decidedByLabel = typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system');
  waiver.decidedAt = now;
  waiver.decisionNotes = String(notes || '').trim();

  if (waiver.status === 'approved') {
    const keyRecord = store.getActiveSigningKey();
    const cert = signEd25519Certificate('IFWA1', {
      waiverId: waiver.id,
      sessionId: waiver.sessionId,
      blueprintKey: waiver.blueprintKey,
      sessionPayloadSha256: waiver.sessionPayloadSha256,
      waiverType: waiver.waiverType,
      requestedBy: waiver.requestedBy,
      approvedBy: waiver.decidedBy,
      expiresAt: waiver.expiresAt,
      reason: waiver.reason,
    }, keyRecord);
    waiver.certificate = cert;
    store.state.certificates.push(cert);
  }

  store.appendAudit({
    action: waiver.status === 'approved' ? 'waiver.approved' : 'waiver.rejected',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { sessionId: waiver.sessionId, certId: waiver.certificate?.id || null },
  });
  return { ok: true, waiver };
}

function findActiveWaiverForSession(store, session, nowMs = Date.now()) {
  return (store.state.waivers || []).find((w) => {
    if (w.status !== 'approved') return false;
    if (w.sessionId !== session.id) return false;
    if (w.sessionPayloadSha256 !== session.payloadSha256) return false;
    const expMs = parseIsoTimestampMs(w.expiresAt);
    return expMs !== null && expMs > nowMs;
  }) || null;
}

function expireElapsedWaivers(store, nowMs = Date.now()) {
  const expired = [];
  for (const w of store.state.waivers || []) {
    if (w.status !== 'approved') continue;
    const expMs = parseIsoTimestampMs(w.expiresAt);
    if (expMs !== null && expMs <= nowMs) {
      w.status = 'expired';
      w.expiredAt = new Date(nowMs).toISOString();
      expired.push(w);
    }
  }
  if (expired.length > 0) {
    store.appendAudit({
      action: 'waiver.auto_expired',
      actor: 'radar_sweep',
      resourceType: 'waiver',
      resourceId: expired.map((e) => e.id).join(','),
      details: { count: expired.length },
    });
  }
  return expired;
}

module.exports = {
  requestWaiver,
  decideWaiver,
  findActiveWaiverForSession,
  expireElapsedWaivers,
};
