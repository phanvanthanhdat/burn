'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  parseIsoTimestampMs,
  signCertificate,
} = require('./security');

const VALID_WAIVER_TYPES = new Set(['schema_breaking', 'freshness_sla', 'quality_threshold']);

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.label || actor.id || actor.role || 'system';
}

function getActiveWaiver(store, datasetKey, waiverType = null, contractVersionSha256 = null, nowMs = Date.now()) {
  return (store.state.waivers || []).find((w) => {
    if (w.datasetKey !== datasetKey) return false;
    if (w.status !== 'approved') return false;
    if (waiverType && w.waiverType !== waiverType) return false;
    if (contractVersionSha256 && w.contractVersionSha256 !== contractVersionSha256) return false;
    const expMs = parseIsoTimestampMs(w.expiresAt);
    if (expMs !== null && nowMs >= expMs) return false;
    return true;
  }) || null;
}

function requestWaiver(store, input, actor = 'data_engineer') {
  const clean = sanitizeObject(input || {});
  const datasetKey = String(clean.datasetKey || '').trim().toLowerCase();
  const contract = store.state.contracts.find((c) => c.datasetKey === datasetKey);
  if (!contract) {
    const err = new Error(`Data contract "${datasetKey}" not found`);
    err.statusCode = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }

  const waiverType = String(clean.waiverType || 'schema_breaking').toLowerCase();
  if (!VALID_WAIVER_TYPES.has(waiverType)) {
    const err = new Error(`Invalid waiverType "${waiverType}"`);
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }

  const reason = String(clean.reason || '').trim();
  if (reason.length < 8) {
    const err = new Error('Waiver reason must be at least 8 characters');
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_REASON';
    throw err;
  }

  const ticketRef = String(clean.ticketRef || '').trim();
  if (!ticketRef) {
    const err = new Error('ticketRef (e.g. DATA-412 / CAB-88) is required for auditability');
    err.statusCode = 400;
    err.code = 'MISSING_TICKET_REF';
    throw err;
  }

  const nowMs = Date.now();
  const expiresMs = clean.expiresAt
    ? parseIsoTimestampMs(clean.expiresAt)
    : nowMs + (Number(clean.durationHours || 72) * 3600 * 1000);
  if (!expiresMs || expiresMs <= nowMs) {
    const err = new Error('expiresAt must be a valid future timestamp');
    err.statusCode = 400;
    err.code = 'INVALID_EXPIRY';
    throw err;
  }

  const requester = actorLabel(actor);
  const payloadHash = sha256Hex(
    canonicalJson({
      datasetKey,
      contractVersionSha256: contract.contractVersionSha256,
      waiverType,
      reason,
      ticketRef,
      expiresAt: new Date(expiresMs).toISOString(),
    })
  );

  const waiver = {
    id: randomId('wav', 8),
    datasetKey,
    domain: contract.domain,
    contractVersion: contract.version,
    contractVersionSha256: contract.contractVersionSha256,
    waiverType,
    reason,
    ticketRef,
    waiverPayloadSha256: payloadHash,
    status: 'pending_approval',
    requestedBy: requester,
    requestedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(expiresMs).toISOString(),
    approvedBy: null,
    approvedAt: null,
    rejectedBy: null,
    rejectedAt: null,
    rejectionReason: null,
    revokedBy: null,
    revokedAt: null,
    revocationReason: null,
    certificate: null,
  };

  store.state.waivers.unshift(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor: requester,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: {
      datasetKey,
      waiverType,
      ticketRef,
      contractVersionSha256: contract.contractVersionSha256,
    },
  });
  store.save();
  return waiver;
}

function approveWaiver(store, waiverId, actor = 'data_governance', note = '') {
  const waiver = (store.state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'pending_approval') {
    const err = new Error(`Cannot approve waiver in status "${waiver.status}"`);
    err.statusCode = 409;
    err.code = 'INVALID_WAIVER_STATE';
    throw err;
  }

  const approver = actorLabel(actor);
  if (approver.toLowerCase() === String(waiver.requestedBy).toLowerCase()) {
    const err = new Error('Dual-Control SoD Violation: requester cannot self-approve their own data contract waiver');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowIso = new Date().toISOString();
  waiver.status = 'approved';
  waiver.approvedBy = approver;
  waiver.approvedAt = nowIso;
  waiver.approvalNote = String(note || '').trim();

  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'DFWA1',
    {
      waiverId: waiver.id,
      datasetKey: waiver.datasetKey,
      domain: waiver.domain,
      waiverType: waiver.waiverType,
      ticketRef: waiver.ticketRef,
      contractVersionSha256: waiver.contractVersionSha256,
      waiverPayloadSha256: waiver.waiverPayloadSha256,
      requestedBy: waiver.requestedBy,
      approvedBy: approver,
      expiresAt: waiver.expiresAt,
    },
    signingKey
  );
  waiver.certificate = cert;
  store.state.certificates.unshift(cert);

  store.appendAudit({
    action: 'waiver.approved',
    actor: approver,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: {
      datasetKey: waiver.datasetKey,
      waiverType: waiver.waiverType,
      certId: cert.certId,
      contractVersionSha256: waiver.contractVersionSha256,
    },
  });
  store.save();
  return waiver;
}

function rejectWaiver(store, waiverId, actor = 'data_governance', reason = 'Rejected by governance') {
  const waiver = (store.state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'pending_approval') {
    const err = new Error(`Cannot reject waiver in status "${waiver.status}"`);
    err.statusCode = 409;
    err.code = 'INVALID_WAIVER_STATE';
    throw err;
  }
  const rejector = actorLabel(actor);
  waiver.status = 'rejected';
  waiver.rejectedBy = rejector;
  waiver.rejectedAt = new Date().toISOString();
  waiver.rejectionReason = String(reason || 'Rejected').trim();
  store.appendAudit({
    action: 'waiver.rejected',
    actor: rejector,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { datasetKey: waiver.datasetKey, reason: waiver.rejectionReason },
  });
  store.save();
  return waiver;
}

function revokeWaiver(store, waiverId, actor = 'admin', reason = 'Revoked') {
  const waiver = (store.state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'approved') {
    const err = new Error(`Cannot revoke waiver in status "${waiver.status}"`);
    err.statusCode = 409;
    err.code = 'INVALID_WAIVER_STATE';
    throw err;
  }
  const revoker = actorLabel(actor);
  waiver.status = 'revoked';
  waiver.revokedBy = revoker;
  waiver.revokedAt = new Date().toISOString();
  waiver.revocationReason = String(reason || 'Revoked').trim();
  store.appendAudit({
    action: 'waiver.revoked',
    actor: revoker,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { datasetKey: waiver.datasetKey, reason: waiver.revocationReason },
  });
  store.save();
  return waiver;
}

function expireWaivers(store, nowMs = Date.now()) {
  const expired = [];
  for (const waiver of store.state.waivers || []) {
    if (waiver.status !== 'approved') continue;
    const expMs = parseIsoTimestampMs(waiver.expiresAt);
    if (expMs !== null && nowMs >= expMs) {
      waiver.status = 'expired';
      waiver.expiredAt = new Date(nowMs).toISOString();
      expired.push(waiver);
      store.appendAudit({
        action: 'waiver.expired',
        actor: 'radar_sweep',
        resourceType: 'waiver',
        resourceId: waiver.id,
        details: { datasetKey: waiver.datasetKey, waiverType: waiver.waiverType },
      });
    }
  }
  if (expired.length > 0) store.save();
  return expired;
}

module.exports = {
  VALID_WAIVER_TYPES,
  getActiveWaiver,
  requestWaiver,
  approveWaiver,
  rejectWaiver,
  revokeWaiver,
  expireWaivers,
};
