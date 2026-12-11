'use strict';

const {
  randomId,
  signToken,
  signCertificate,
  minutesToHours
} = require('./security');
const { getActivePeriod } = require('./retainer-engine');

function createOverageRequest(state, input, options = {}) {
  const retainer = (state.retainers || []).find((r) => r.id === input.retainerId);
  if (!retainer) {
    throw Object.assign(new Error('Retainer not found'), { statusCode: 404, code: 'RETAINER_NOT_FOUND' });
  }
  const period = input.periodId
    ? (state.periods || []).find((p) => p.id === input.periodId && p.retainerId === retainer.id)
    : getActivePeriod(state, retainer.id);

  if (!period) {
    throw Object.assign(new Error('Retainer period not found'), { statusCode: 404, code: 'PERIOD_NOT_FOUND' });
  }
  if (period.status === 'closed') {
    throw Object.assign(new Error('Cannot request overage on a closed period'), { statusCode: 409, code: 'PERIOD_LOCKED' });
  }

  const requestedMinutes = Math.round(Number(input.requestedMinutes ?? (Number(input.requestedHours || 0) * 60)));
  if (!Number.isFinite(requestedMinutes) || requestedMinutes < 15 || requestedMinutes > 60000) {
    throw Object.assign(new Error('requestedMinutes must be between 15 and 60000'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const rateCentsPerHour = Math.round(Number(input.rateCentsPerHour ?? retainer.overageRateCentsPerHour));
  if (!Number.isFinite(rateCentsPerHour) || rateCentsPerHour < 0) {
    throw Object.assign(new Error('Invalid rateCentsPerHour'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const reason = String(input.reason || '').trim();
  if (!reason) {
    throw Object.assign(new Error('Overage reason / scope justification is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const estimatedTotalCents = Math.round((requestedMinutes * rateCentsPerHour) / 60);
  const nowMs = options.nowMs || Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresInHours = Math.max(1, Math.min(720, Number(input.expiresInHours ?? 72)));
  const expiresAt = new Date(nowMs + expiresInHours * 3600 * 1000).toISOString();

  const requestId = input.id || randomId('ovr');
  const signed = signToken(
    {
      overageId: requestId,
      retainerId: retainer.id,
      periodId: period.id,
      scope: 'overage_approval'
    },
    state.workspace.tokenSecret,
    expiresInHours * 3600,
    'RFOA1'
  );

  const reqRecord = {
    id: requestId,
    retainerId: retainer.id,
    periodId: period.id,
    periodLabel: period.label,
    requestedMinutes,
    rateCentsPerHour,
    estimatedTotalCents,
    currency: retainer.currency,
    reason,
    scopeSummary: String(input.scopeSummary || ''),
    internalNote: String(input.internalNote || ''),
    status: 'pending',
    magicTokenJti: signed.payload.jti,
    approvalToken: signed.token,
    createdBy: options.actor || 'admin',
    createdAt: nowIso,
    expiresAt,
    decidedAt: null,
    decidedByName: null,
    decidedByEmail: null,
    poNumber: null,
    declineReason: null,
    approvalCertificate: null
  };

  if (!Array.isArray(state.overageRequests)) state.overageRequests = [];
  state.overageRequests.push(reqRecord);

  return {
    request: reqRecord,
    approvalToken: signed.token,
    portalPath: `/portal?overageToken=${encodeURIComponent(signed.token)}`
  };
}

function decideOverageRequest(state, overageId, decision, input = {}, options = {}) {
  const reqRecord = (state.overageRequests || []).find((o) => o.id === overageId);
  if (!reqRecord) {
    throw Object.assign(new Error('Overage request not found'), { statusCode: 404, code: 'OVERAGE_NOT_FOUND' });
  }
  if (reqRecord.status !== 'pending') {
    throw Object.assign(
      new Error(`Overage request already finalized with status: ${reqRecord.status}`),
      { statusCode: 409, code: 'OVERAGE_ALREADY_DECIDED' }
    );
  }

  const nowMs = options.nowMs || Date.now();
  const nowIso = new Date(nowMs).toISOString();
  if (Date.parse(reqRecord.expiresAt) < nowMs) {
    reqRecord.status = 'expired';
    throw Object.assign(new Error('Overage pre-approval request has expired'), { statusCode: 410, code: 'OVERAGE_EXPIRED' });
  }

  const retainer = (state.retainers || []).find((r) => r.id === reqRecord.retainerId);
  const period = (state.periods || []).find((p) => p.id === reqRecord.periodId);
  if (!retainer || !period) {
    throw Object.assign(new Error('Associated retainer or period not found'), { statusCode: 404, code: 'PERIOD_NOT_FOUND' });
  }
  if (period.status === 'closed') {
    throw Object.assign(new Error('Cannot approve overage on a closed period'), { statusCode: 409, code: 'PERIOD_LOCKED' });
  }

  if (decision === 'approve') {
    const signerName = String(input.signerName || '').trim();
    const signerEmail = String(input.signerEmail || '').trim();
    if (!signerName || !signerEmail) {
      throw Object.assign(new Error('signerName and signerEmail are required to approve overage'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }
    if (input.consentAccepted !== true) {
      throw Object.assign(new Error('Explicit billing consentAccepted=true is required'), { statusCode: 400, code: 'CONSENT_REQUIRED' });
    }

    const activeKey = (state.signingKeys || []).find((k) => k.status === 'active');
    if (!activeKey) {
      throw Object.assign(new Error('No active Ed25519 signing key available'), { statusCode: 500, code: 'SIGNING_KEY_MISSING' });
    }

    const certificate = signCertificate(
      {
        certificateId: randomId('oac'),
        overageId: reqRecord.id,
        workspaceId: state.workspace.id,
        workspaceName: state.workspace.name,
        retainerId: retainer.id,
        retainerSlug: retainer.slug,
        clientName: retainer.clientName,
        retainerName: retainer.name,
        periodId: period.id,
        periodLabel: period.label,
        approvedMinutes: reqRecord.requestedMinutes,
        approvedHours: minutesToHours(reqRecord.requestedMinutes),
        rateCentsPerHour: reqRecord.rateCentsPerHour,
        approvedTotalCents: reqRecord.estimatedTotalCents,
        currency: reqRecord.currency,
        reason: reqRecord.reason,
        signerName,
        signerEmail,
        poNumber: String(input.poNumber || '').trim() || null,
        approvedAt: nowIso
      },
      activeKey,
      'RFOAC1'
    );

    reqRecord.status = 'approved';
    reqRecord.decidedAt = nowIso;
    reqRecord.decidedByName = signerName;
    reqRecord.decidedByEmail = signerEmail;
    reqRecord.poNumber = String(input.poNumber || '').trim() || null;
    reqRecord.approvalCertificate = certificate;

    // Atomically expand period's approved overage cap
    period.approvedOverageMinutes = Math.round(Number(period.approvedOverageMinutes || 0)) + reqRecord.requestedMinutes;

    return { request: reqRecord, period, retainer, certificate };
  }

  if (decision === 'decline') {
    const signerName = String(input.signerName || 'Client').trim();
    const signerEmail = String(input.signerEmail || '').trim();
    reqRecord.status = 'declined';
    reqRecord.decidedAt = nowIso;
    reqRecord.decidedByName = signerName;
    reqRecord.decidedByEmail = signerEmail || null;
    reqRecord.declineReason = String(input.declineReason || 'Declined by client').trim();
    return { request: reqRecord, period, retainer, certificate: null };
  }

  if (decision === 'cancel') {
    reqRecord.status = 'cancelled';
    reqRecord.decidedAt = nowIso;
    reqRecord.declineReason = String(input.reason || 'Cancelled by agency').trim();
    if (reqRecord.magicTokenJti && !state.revokedJtis.includes(reqRecord.magicTokenJti)) {
      state.revokedJtis.push(reqRecord.magicTokenJti);
    }
    return { request: reqRecord, period, retainer, certificate: null };
  }

  throw Object.assign(new Error('Invalid overage decision'), { statusCode: 400, code: 'VALIDATION_ERROR' });
}

function sweepExpiredOverages(state, nowMs = Date.now()) {
  const expired = [];
  for (const req of state.overageRequests || []) {
    if (req.status === 'pending' && Date.parse(req.expiresAt) <= nowMs) {
      req.status = 'expired';
      req.decidedAt = new Date(nowMs).toISOString();
      if (req.magicTokenJti && !state.revokedJtis.includes(req.magicTokenJti)) {
        state.revokedJtis.push(req.magicTokenJti);
      }
      expired.push(req);
    }
  }
  return expired;
}

module.exports = {
  createOverageRequest,
  decideOverageRequest,
  sweepExpiredOverages
};
