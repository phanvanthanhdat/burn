'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  actorLabel,
  signCertificate,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  appendAudit,
} = require('./security');
const { ensureMid, computeMidVampMetrics, listAllVampMetrics } = require('./vamp-engine');

const ROLE_PREFIX_MAP = {
  admin: 'cb_adm_',
  risk_manager: 'cb_rsk_',
  finance: 'cb_fin_',
  analyst: 'cb_ops_',
  acquirer: 'cb_acq_',
  observer: 'cb_obs_',
};

function requestWaiver(state, { merchantId, waiverType = 'VAMP_EXCESSIVE_OVERRIDE', reason, ttlHours = 72 }, actor) {
  if (!merchantId || !reason || String(reason).trim().length < 8) {
    const err = new Error('Waiver request requires merchantId and justification reason (>= 8 chars).');
    err.status = 400;
    err.code = 'INVALID_WAIVER_INPUT';
    throw err;
  }
  ensureMid(state, merchantId);
  const hours = Math.min(720, Math.max(1, Number(ttlHours) || 72));
  const waiver = {
    id: randomId('wvr', 6),
    merchantId: String(merchantId),
    waiverType: String(waiverType).toUpperCase(),
    reason: String(reason).trim(),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: new Date(Date.now() + hours * 3600000).toISOString(),
    certId: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    actor,
    action: 'GOVERNANCE_WAIVER_REQUESTED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { merchantId: waiver.merchantId, waiverType: waiver.waiverType },
  });
  return waiver;
}

function approveWaiver(state, waiverId, { approvalNotes = '' }, actor) {
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is already in status ${waiver.status}.`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approver = actorLabel(actor);
  if (waiver.requestedBy === approver) {
    const err = new Error('Strict Segregation of Duties (SoD): requester cannot self-approve a VAMP/Dispute waiver.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'CBWA1', {
    waiverId: waiver.id,
    merchantId: waiver.merchantId,
    waiverType: waiver.waiverType,
    reason: waiver.reason,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
    expiresAt: waiver.expiresAt,
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvedAt = new Date().toISOString();
  waiver.approvalNotes = String(approvalNotes || '');
  waiver.certId = cert.certId;

  appendAudit(state, {
    actor,
    action: 'GOVERNANCE_WAIVER_APPROVED',
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { merchantId: waiver.merchantId, approvedBy: approver, certId: cert.certId },
  });

  return { waiver, certificate: cert };
}

function setProcessingFreeze(state, { scope = 'GLOBAL', merchantId = null, frozen, reason = '' }, actor) {
  const isFrozen = Boolean(frozen);
  if (scope === 'MID' || merchantId) {
    const mid = ensureMid(state, merchantId);
    mid.frozen = isFrozen;
    mid.frozenReason = isFrozen ? String(reason || 'Manual MID VAMP kill-switch freeze') : null;
    appendAudit(state, {
      actor,
      action: isFrozen ? 'MID_PROCESSING_FROZEN' : 'MID_PROCESSING_UNFROZEN',
      resourceType: 'mid',
      resourceId: mid.merchantId,
      details: { frozen: isFrozen, reason: mid.frozenReason },
    });
    return { scope: 'MID', merchantId: mid.merchantId, frozen: mid.frozen, reason: mid.frozenReason };
  }

  state.freeze.globalFrozen = isFrozen;
  state.freeze.reason = isFrozen ? String(reason || 'Global ChargebackForge emergency processing freeze') : null;
  state.freeze.updatedAt = new Date().toISOString();
  state.freeze.updatedBy = actorLabel(actor);
  appendAudit(state, {
    actor,
    action: isFrozen ? 'GLOBAL_PROCESSING_FROZEN' : 'GLOBAL_PROCESSING_UNFROZEN',
    resourceType: 'workspace',
    resourceId: 'global',
    details: { frozen: isFrozen, reason: state.freeze.reason },
  });
  return { scope: 'GLOBAL', ...state.freeze };
}

function getActiveWaiversForMid(state, merchantId) {
  const nowMs = Date.now();
  return state.waivers.filter(
    (w) =>
      w.merchantId === merchantId &&
      w.status === 'APPROVED' &&
      Date.parse(w.expiresAt) > nowMs
  );
}

/**
 * Evaluates MID payment/payout compliance gate (ALLOW vs BLOCK).
 */
function evaluateMidRiskGate(state, { merchantId = null } = {}) {
  const nowMs = Date.now();
  const blockers = [];
  const warnings = [];

  if (state.freeze.globalFrozen) {
    blockers.push({
      code: 'GLOBAL_PROCESSING_FROZEN',
      merchantId: 'GLOBAL',
      message: state.freeze.reason || 'Global processing freeze is active.',
    });
  }

  const targetMids = merchantId ? [ensureMid(state, merchantId)] : state.mids;
  const metricsList = targetMids.map((m) => computeMidVampMetrics(m));

  for (const m of targetMids) {
    const metrics = metricsList.find((x) => x.merchantId === m.merchantId);
    const activeWaivers = getActiveWaiversForMid(state, m.merchantId);
    const hasVampWaiver = activeWaivers.some((w) => w.waiverType === 'VAMP_EXCESSIVE_OVERRIDE');

    if (m.frozen) {
      blockers.push({
        code: 'MID_PROCESSING_FROZEN',
        merchantId: m.merchantId,
        message: m.frozenReason || `MID ${m.merchantId} is frozen.`,
      });
    }

    if (metrics.visa.zone === 'EXCESSIVE_VAMP') {
      if (hasVampWaiver) {
        warnings.push({
          code: 'VAMP_EXCESSIVE_WAIVED',
          merchantId: m.merchantId,
          netVampRatioBps: metrics.visa.netVampRatioBps,
          message: `MID ${m.merchantId} exceeds VAMP (${metrics.visa.netVampRatioBps} bps) but active CBWA1 waiver exists.`,
        });
      } else {
        blockers.push({
          code: 'VAMP_EXCESSIVE_BREACH',
          merchantId: m.merchantId,
          netVampRatioBps: metrics.visa.netVampRatioBps,
          message: `MID ${m.merchantId} net Visa VAMP ratio (${metrics.visa.netVampRatioBps} bps) breaches excessive threshold (${metrics.visa.excessiveThresholdBps} bps).`,
        });
      }
    } else if (metrics.visa.zone === 'EARLY_WARNING') {
      warnings.push({
        code: 'VAMP_EARLY_WARNING',
        merchantId: m.merchantId,
        netVampRatioBps: metrics.visa.netVampRatioBps,
        message: `MID ${m.merchantId} is in Visa VAMP Early Warning (${metrics.visa.netVampRatioBps} bps).`,
      });
    }

    if (metrics.visa.enumerationAlert && !hasVampWaiver) {
      blockers.push({
        code: 'VISA_ENUMERATION_ATTACK',
        merchantId: m.merchantId,
        enumerationRatioBps: metrics.visa.enumerationRatioBps,
        message: `MID ${m.merchantId} Visa enumeration rate (${metrics.visa.enumerationRatioBps} bps) exceeds 2000 bps.`,
      });
    }

    if ((metrics.mastercard.zone === 'ECM_EXCESSIVE' || metrics.mastercard.zone === 'HECM_HIGH_EXCESSIVE') && !hasVampWaiver) {
      blockers.push({
        code: 'MASTERCARD_ECM_BREACH',
        merchantId: m.merchantId,
        netEcmRatioBps: metrics.mastercard.netEcmRatioBps,
        message: `MID ${m.merchantId} Mastercard ratio (${metrics.mastercard.netEcmRatioBps} bps) breaches ${metrics.mastercard.zone}.`,
      });
    }

    const overdue = state.disputes.filter(
      (d) =>
        d.merchantId === m.merchantId &&
        ['NEEDS_RESPONSE', 'EVIDENCE_DRAFTING', 'PENDING_APPROVAL'].includes(d.status) &&
        Date.parse(d.respondByAt) < nowMs
    );
    if (overdue.length > 0 && !activeWaivers.some((w) => w.waiverType === 'DISPUTE_SLA_OVERRIDE')) {
      blockers.push({
        code: 'OVERDUE_DISPUTE_RESPONSE',
        merchantId: m.merchantId,
        overdueCount: overdue.length,
        message: `MID ${m.merchantId} has ${overdue.length} overdue open dispute(s) past network deadline.`,
      });
    }
  }

  const decision = blockers.length === 0 ? 'ALLOW' : 'BLOCK';
  return {
    decision,
    evaluatedAt: new Date().toISOString(),
    scopeMerchantId: merchantId || 'ALL',
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
    vampSummary: metricsList.map((m) => ({
      merchantId: m.merchantId,
      netVampRatioBps: m.visa.netVampRatioBps,
      visaZone: m.visa.zone,
      mcEcmRatioBps: m.mastercard.netEcmRatioBps,
      mcZone: m.mastercard.zone,
    })),
  };
}

function createPortalInvite(state, { merchantId, acquirerName, acquirerEmail, pin, ttlHours = 48 }, actor) {
  if (!merchantId || !acquirerName || !pin || String(pin).length < 4) {
    const err = new Error('Portal invite requires merchantId, acquirerName, and PIN (>= 4 chars).');
    err.status = 400;
    err.code = 'INVALID_PORTAL_INVITE';
    throw err;
  }
  ensureMid(state, merchantId);
  const invite = {
    id: randomId('pinv', 6),
    merchantId: String(merchantId),
    acquirerName: String(acquirerName).trim(),
    acquirerEmail: String(acquirerEmail || '').trim(),
    pinHash: hashPin(pin),
    active: true,
    expiresAt: new Date(Date.now() + Math.min(720, Math.max(1, Number(ttlHours) || 48)) * 3600000).toISOString(),
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
    lastSessionJti: null,
  };
  state.portalInvites.push(invite);
  appendAudit(state, {
    actor,
    action: 'ACQUIRER_PORTAL_INVITE_CREATED',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    details: { merchantId: invite.merchantId, acquirerName: invite.acquirerName },
  });
  return {
    id: invite.id,
    merchantId: invite.merchantId,
    acquirerName: invite.acquirerName,
    acquirerEmail: invite.acquirerEmail,
    expiresAt: invite.expiresAt,
    portalPath: `/portal?inviteId=${invite.id}`,
  };
}

function authenticatePortalInvite(state, { inviteId, pin }) {
  const invite = state.portalInvites.find((i) => i.id === inviteId);
  if (!invite || !invite.active) {
    const err = new Error('Acquirer portal invite not found or revoked.');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (Date.parse(invite.expiresAt) <= Date.now()) {
    const err = new Error('Acquirer portal invite has expired.');
    err.status = 401;
    err.code = 'PORTAL_INVITE_EXPIRED';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid Acquirer Portal PIN.');
    err.status = 401;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }

  const session = signPortalToken(
    state,
    {
      inviteId: invite.id,
      merchantId: invite.merchantId,
      acquirerName: invite.acquirerName,
      scope: 'acquirer_readonly_review',
    },
    7200
  );
  invite.lastSessionJti = session.jti;
  appendAudit(state, {
    actor: `acquirer:${invite.acquirerName}`,
    action: 'ACQUIRER_PORTAL_SESSION_ISSUED',
    resourceType: 'portal_invite',
    resourceId: invite.id,
    details: { merchantId: invite.merchantId, jti: session.jti },
  });
  return {
    token: session.token,
    jti: session.jti,
    expiresAt: session.expiresAt,
    merchantId: invite.merchantId,
    acquirerName: invite.acquirerName,
  };
}

function revokePortalToken(state, { jti, inviteId }, actor) {
  let targetJti = jti;
  if (!targetJti && inviteId) {
    const inv = state.portalInvites.find((i) => i.id === inviteId);
    if (inv) {
      inv.active = false;
      targetJti = inv.lastSessionJti;
    }
  }
  if (!targetJti) {
    const err = new Error('Must supply jti or inviteId with an active session to revoke.');
    err.status = 400;
    err.code = 'JTI_REQUIRED';
    throw err;
  }
  state.revokedJtis[targetJti] = {
    revokedAt: new Date().toISOString(),
    revokedBy: actorLabel(actor),
  };
  appendAudit(state, {
    actor,
    action: 'ACQUIRER_PORTAL_TOKEN_REVOKED',
    resourceType: 'portal_session',
    resourceId: targetJti,
    details: { inviteId: inviteId || null },
  });
  return { revoked: true, jti: targetJti };
}

function getZeroLeakageAcquirerPortalView(state, tokenPayload) {
  const mid = ensureMid(state, tokenPayload.merchantId);
  const metrics = computeMidVampMetrics(mid);
  const disputes = state.disputes
    .filter((d) => d.merchantId === mid.merchantId)
    .map((d) => ({
      id: d.id,
      externalDisputeId: d.externalDisputeId,
      network: d.network,
      reasonCode: d.reasonCode,
      reasonTitle: d.reasonTitle,
      disputedAmountCents: d.disputedAmountCents,
      currency: d.currency,
      cardLast4: d.cardLast4,
      status: d.status,
      respondByAt: d.respondByAt,
      submittedAt: d.submittedAt,
      representmentCertId: d.representmentCertId,
      evidencePackSha256: d.evidencePackSha256 || null,
      ce3Qualified: Boolean(d.ce3Result && d.ce3Result.qualified),
      ce3CertId: d.ce3Result ? d.ce3Result.certId : null,
      liabilityShift: Boolean(d.threeDsShift && d.threeDsShift.liabilityShift),
      evidenceSummary: d.evidenceItems.map((e) => ({
        type: e.type,
        summary: e.summary,
        sha256: e.sha256,
        attachedAt: e.attachedAt,
      })),
      acquirerNotes: d.acquirerNotes || [],
    }));

  const certificates = state.certificates
    .filter((c) => c.payload && c.payload.merchantId === mid.merchantId)
    .map((c) => ({
      certId: c.certId,
      version: c.version,
      kid: c.kid,
      issuedAt: c.issuedAt,
      payloadSha256: c.payloadSha256,
    }));

  return {
    portalVersion: 'CBAP1',
    acquirerName: tokenPayload.acquirerName,
    merchant: {
      merchantId: mid.merchantId,
      dbaName: mid.dbaName,
      mcc: mid.mcc,
      acquirerName: mid.acquirerName,
      vampZone: metrics.visa.zone,
      netVampRatioBps: metrics.visa.netVampRatioBps,
      mcZone: metrics.mastercard.zone,
      netMcRatioBps: metrics.mastercard.netEcmRatioBps,
    },
    disputes,
    certificates,
  };
}

function addAcquirerPortalNote(state, tokenPayload, disputeId, { note }) {
  if (!note || String(note).trim().length < 3) {
    const err = new Error('Acquirer note must be at least 3 characters.');
    err.status = 400;
    err.code = 'INVALID_NOTE';
    throw err;
  }
  const dispute = state.disputes.find(
    (d) => d.id === disputeId && d.merchantId === tokenPayload.merchantId
  );
  if (!dispute) {
    const err = new Error('Dispute not found within scoped merchant.');
    err.status = 404;
    err.code = 'DISPUTE_NOT_FOUND';
    throw err;
  }
  const entry = {
    id: randomId('anot', 5),
    author: tokenPayload.acquirerName,
    note: String(note).trim(),
    createdAt: new Date().toISOString(),
  };
  dispute.acquirerNotes.push(entry);
  appendAudit(state, {
    actor: `acquirer:${tokenPayload.acquirerName}`,
    action: 'ACQUIRER_PORTAL_NOTE_POSTED',
    resourceType: 'dispute',
    resourceId: dispute.id,
    details: { noteId: entry.id },
  });
  return entry;
}

function createApiKey(state, { name, role = 'analyst', merchantScopes = ['*'] }, actor) {
  const normRole = String(role).toLowerCase();
  const prefix = ROLE_PREFIX_MAP[normRole];
  if (!prefix) {
    const err = new Error(`Unknown role: ${role}. Allowed: ${Object.keys(ROLE_PREFIX_MAP).join(', ')}`);
    err.status = 400;
    err.code = 'INVALID_ROLE';
    throw err;
  }
  const rawKey = `${prefix}${crypto.randomBytes(18).toString('hex')}`;
  const keyHash = crypto.createHash('sha256').update(rawKey).digest('hex');
  const record = {
    id: randomId('key', 5),
    name: String(name || `${normRole}-key`),
    role: normRole,
    prefix: rawKey.slice(0, 12),
    keyHash,
    merchantScopes: Array.isArray(merchantScopes) && merchantScopes.length > 0 ? merchantScopes.map(String) : ['*'],
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  state.apiKeys.push(record);
  appendAudit(state, {
    actor,
    action: 'API_KEY_CREATED',
    resourceType: 'api_key',
    resourceId: record.id,
    details: { role: record.role, merchantScopes: record.merchantScopes },
  });
  return { ...record, key: rawKey };
}

module.exports = {
  ROLE_PREFIX_MAP,
  requestWaiver,
  approveWaiver,
  setProcessingFreeze,
  evaluateMidRiskGate,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalToken,
  verifyPortalToken,
  getZeroLeakageAcquirerPortalView,
  addAcquirerPortalNote,
  createApiKey,
  listAllVampMetrics,
};
