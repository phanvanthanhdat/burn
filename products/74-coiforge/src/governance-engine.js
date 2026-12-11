'use strict';

const crypto = require('node:crypto');
const {
  appendAudit,
  sha256Hex,
  signCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  ensureSigningKeys,
  actorLabel,
} = require('./security');
const { evaluateVendorCompliance, getPortfolioSummary, submitCoi } = require('./coi-engine');

/**
 * AP Payment Release Gate — blocks Accounts Payable disbursement with HTTP 451
 * when a vendor's COI is lapsed, missing coverage/endorsements, or on AP hold.
 */
function evaluatePaymentGate(state, input, actor = 'system') {
  if (state.governance && state.governance.globalApFreeze) {
    const err = new Error(`Global AP compliance freeze is active: ${state.governance.globalApFreezeReason || 'Audit Hold'}`);
    err.status = 423;
    err.code = 'AP_FREEZE_ACTIVE';
    throw err;
  }

  const vendorId = String(input.vendorId || '').trim();
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error(`Vendor not found: ${vendorId}`);
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }

  const requireVerifiedSeal = Boolean(input.requireVerifiedSeal);
  const evaluation = evaluateVendorCompliance(state, vendorId, { asOfDate: input.asOfDate });
  const blockers = [];

  if (vendor.apHold) {
    blockers.push({ code: 'VENDOR_AP_HOLD', message: vendor.apHoldReason || 'Vendor placed on AP compliance hold' });
  }
  if (evaluation.status === 'EXPIRED_LAPSED' || evaluation.status === 'NON_COMPLIANT') {
    for (const f of evaluation.findings.filter((x) => !x.waived && x.severity === 'CRITICAL')) {
      blockers.push({ code: f.code, message: f.message });
    }
  }
  if (requireVerifiedSeal && !evaluation.verifiedSeal) {
    blockers.push({ code: 'UNVERIFIED_COI_SEAL', message: 'COI requires Dual-Control CIVR1 verification seal before AP release' });
  }

  const invoiceId = input.invoiceId ? String(input.invoiceId).trim() : null;
  const amountCents = Number(input.amountCents || 0);

  if (blockers.length > 0) {
    appendAudit(state, {
      action: 'gate.ap_payment_blocked',
      actor,
      entityId: vendor.entityId,
      targetId: vendor.id,
      details: {
        invoiceId,
        amountCents,
        status: evaluation.status,
        blockerCodes: blockers.map((b) => b.code),
        uninsuredExposureCents: evaluation.uninsuredExposureCents,
      },
    });
    const err = new Error(`AP payment blocked for vendor ${vendor.name}: ${blockers.map((b) => b.code).join(', ')}`);
    err.status = 451;
    err.code = 'COI_PAYMENT_GATE_BLOCKED';
    err.details = {
      allowed: false,
      vendorId: vendor.id,
      vendorName: vendor.name,
      invoiceId,
      amountCents,
      complianceStatus: evaluation.status,
      uninsuredExposureCents: evaluation.uninsuredExposureCents,
      blockers,
    };
    throw err;
  }

  const cert = signCertificate(state, 'CIGT1', {
    vendorId: vendor.id,
    entityId: vendor.entityId,
    invoiceId,
    amountCents,
    coiId: evaluation.coiId,
    coiPayloadSha256: evaluation.coiPayloadSha256,
    complianceStatus: evaluation.status,
    complianceScoreBps: evaluation.complianceScoreBps,
    waivedFindingsCount: evaluation.waivedFindingsCount,
    evaluatedBy: actorLabel(actor),
  });

  appendAudit(state, {
    action: 'gate.ap_payment_allowed',
    actor,
    entityId: vendor.entityId,
    targetId: vendor.id,
    details: { invoiceId, amountCents, kid: cert.kid, complianceStatus: evaluation.status },
  });

  return {
    allowed: true,
    vendorId: vendor.id,
    vendorName: vendor.name,
    entityId: vendor.entityId,
    invoiceId,
    amountCents,
    complianceStatus: evaluation.status,
    complianceScoreBps: evaluation.complianceScoreBps,
    cert,
  };
}

function setVendorApHold(state, vendorId, hold, reason, actor = 'system') {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error(`Vendor not found: ${vendorId}`);
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  vendor.apHold = Boolean(hold);
  vendor.apHoldReason = vendor.apHold ? String(reason || 'Manual compliance AP hold') : null;
  appendAudit(state, {
    action: 'vendor.ap_hold_updated',
    actor,
    entityId: vendor.entityId,
    targetId: vendor.id,
    details: { apHold: vendor.apHold, reason: vendor.apHoldReason },
  });
  return vendor;
}

function setGlobalApFreeze(state, freeze, reason, actor = 'system') {
  if (!state.governance) state.governance = {};
  state.governance.globalApFreeze = Boolean(freeze);
  state.governance.globalApFreezeReason = state.governance.globalApFreeze ? String(reason || 'Executive Compliance Freeze') : null;
  appendAudit(state, {
    action: 'governance.ap_freeze_updated',
    actor,
    targetId: 'global_ap_freeze',
    details: { globalApFreeze: state.governance.globalApFreeze, reason: state.governance.globalApFreezeReason },
  });
  return {
    globalApFreeze: state.governance.globalApFreeze,
    globalApFreezeReason: state.governance.globalApFreezeReason,
  };
}

/**
 * Dual-Control Segregation of Duties Exception Waiver Workflow (CIWA1).
 */
function requestWaiver(state, input, actor = 'system') {
  const vendorId = String(input.vendorId || '').trim();
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error(`Vendor not found: ${vendorId}`);
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const findingCode = String(input.findingCode || '').trim();
  if (!findingCode) {
    const err = new Error('findingCode is required');
    err.status = 400;
    err.code = 'MISSING_FINDING_CODE';
    throw err;
  }
  const durationDays = Number(input.durationDays || 30);
  if (!Number.isInteger(durationDays) || durationDays < 1 || durationDays > 90) {
    const err = new Error('Waiver durationDays must be an integer between 1 and 90');
    err.status = 422;
    err.code = 'INVALID_WAIVER_DURATION';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 8) {
    const err = new Error('Waiver justification must be at least 8 characters');
    err.status = 422;
    err.code = 'MISSING_JUSTIFICATION';
    throw err;
  }

  if (!Array.isArray(state.waivers)) state.waivers = [];
  const waiver = {
    id: `wvr_${crypto.randomBytes(5).toString('hex')}`,
    vendorId,
    entityId: vendor.entityId,
    findingCode,
    justification,
    compensatingControl: String(input.compensatingControl || 'Contractual indemnity + 30-day broker cure').trim(),
    durationDays,
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: null,
    ciwa1Cert: null,
  };
  waiver.payloadSha256 = sha256Hex({
    vendorId: waiver.vendorId,
    findingCode: waiver.findingCode,
    justification: waiver.justification,
    compensatingControl: waiver.compensatingControl,
    durationDays: waiver.durationDays,
  });

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    entityId: vendor.entityId,
    targetId: waiver.id,
    details: { vendorId, findingCode, durationDays },
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor = 'system', options = {}) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is not pending approval (current status: ${waiver.status})`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver === waiver.requestedBy) {
    const err = new Error('Segregation of Duties violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const baseMs = options.nowMs || Date.now();
  const expiresAt = new Date(baseMs + waiver.durationDays * 86400 * 1000).toISOString();
  const cert = signCertificate(state, 'CIWA1', {
    waiverId: waiver.id,
    vendorId: waiver.vendorId,
    entityId: waiver.entityId,
    findingCode: waiver.findingCode,
    payloadSha256: waiver.payloadSha256,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
    expiresAt,
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvedAt = cert.issuedAt;
  waiver.expiresAt = expiresAt;
  waiver.ciwa1Cert = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { vendorId: waiver.vendorId, findingCode: waiver.findingCode, expiresAt, kid: cert.kid },
  });
  return { waiver, cert };
}

function revokeWaiver(state, waiverId, actor = 'system', reason = '') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedBy = actorLabel(actor);
  waiver.revokedAt = new Date().toISOString();
  waiver.revokeReason = String(reason || 'Manual revocation');
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { vendorId: waiver.vendorId, reason: waiver.revokeReason },
  });
  return waiver;
}

/**
 * 24-Hour Cooldown Portfolio COI Expiry & Compliance Radar Sweep (CIPS1).
 */
function runRadarSweep(state, input = {}, actor = 'system') {
  if (!state.governance) state.governance = {};
  if (!state.governance.radarLastSweepByEntity) state.governance.radarLastSweepByEntity = {};
  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];

  const entityKey = input.entityId || 'ALL';
  const force = Boolean(input.force);
  const nowMs = Date.now();
  const lastIso = state.governance.radarLastSweepByEntity[entityKey];
  if (!force && lastIso) {
    const elapsedMs = nowMs - Date.parse(lastIso);
    if (elapsedMs < 24 * 3600 * 1000) {
      const err = new Error(`Radar sweep cooldown active for ${entityKey} (24h window); pass force=true to override`);
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      throw err;
    }
  }

  // Auto-expire overdue approved waivers
  let expiredWaivers = 0;
  for (const w of state.waivers || []) {
    if (w.status === 'APPROVED' && Date.parse(w.expiresAt) < nowMs) {
      w.status = 'EXPIRED';
      expiredWaivers++;
    }
  }

  const summary = getPortfolioSummary(state, { entityId: input.entityId || undefined, asOfDate: input.asOfDate });
  const autoHeldVendors = [];
  if (input.autoHoldOnLapse) {
    for (const ev of summary.vendors) {
      if (ev.status === 'EXPIRED_LAPSED') {
        const v = (state.vendors || []).find((x) => x.id === ev.vendorId);
        if (v && !v.apHold) {
          v.apHold = true;
          v.apHoldReason = 'Auto-AP Hold: Lapsed COI detected during Radar Sweep';
          autoHeldVendors.push(v.id);
        }
      }
    }
  }

  const cert = signCertificate(state, 'CIPS1', {
    entityId: entityKey,
    asOfDate: summary.asOfDate,
    vendorCount: summary.vendorCount,
    compliantCount: summary.compliantCount,
    expiringSoonCount: summary.expiringSoonCount,
    nonCompliantCount: summary.nonCompliantCount,
    expiredLapsedCount: summary.expiredLapsedCount,
    complianceRateBps: summary.complianceRateBps,
    totalUninsuredExposureCents: summary.totalUninsuredExposureCents,
    expiredWaivers,
    sweptBy: actorLabel(actor),
  });

  const record = {
    id: `rad_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entityKey,
    ts: cert.issuedAt,
    summary: {
      vendorCount: summary.vendorCount,
      compliantCount: summary.compliantCount,
      expiringSoonCount: summary.expiringSoonCount,
      nonCompliantCount: summary.nonCompliantCount,
      expiredLapsedCount: summary.expiredLapsedCount,
      complianceRateBps: summary.complianceRateBps,
      totalUninsuredExposureCents: summary.totalUninsuredExposureCents,
    },
    expiredWaivers,
    autoHeldVendors,
    cips1Cert: cert,
  };

  state.governance.radarLastSweepByEntity[entityKey] = cert.issuedAt;
  state.radarHistory.unshift(record);
  if (state.radarHistory.length > 50) state.radarHistory = state.radarHistory.slice(0, 50);

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    entityId: input.entityId || null,
    targetId: record.id,
    details: {
      complianceRateBps: summary.complianceRateBps,
      totalUninsuredExposureCents: summary.totalUninsuredExposureCents,
      autoHeldVendors,
      kid: cert.kid,
    },
  });

  return record;
}

/**
 * Zero-Leakage Salted-Scrypt PIN-Gated Broker/Vendor Renewal Portal (CIBP1).
 */
function createBrokerInvite(state, input, actor = 'system') {
  const vendorId = String(input.vendorId || '').trim();
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error(`Vendor not found: ${vendorId}`);
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const pin = String(input.pin || String(crypto.randomInt(100000, 999999)));
  if (pin.length < 6) {
    const err = new Error('Broker portal PIN must be at least 6 characters');
    err.status = 422;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }
  if (!Array.isArray(state.brokerInvites)) state.brokerInvites = [];
  const invite = {
    id: input.id || `inv_${crypto.randomBytes(5).toString('hex')}`,
    vendorId,
    entityId: vendor.entityId,
    brokerEmail: String(input.brokerEmail || vendor.brokerEmail || 'broker@agency.example').trim(),
    brokerName: String(input.brokerName || vendor.brokerName || 'Assigned Broker').trim(),
    pinHash: hashPin(pin),
    active: true,
    expiresAt: new Date(Date.now() + Number(input.ttlDays || 30) * 86400 * 1000).toISOString(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    issuedJtis: [],
  };
  state.brokerInvites.push(invite);
  appendAudit(state, {
    action: 'portal.invite_created',
    actor,
    entityId: vendor.entityId,
    targetId: invite.id,
    details: { vendorId, brokerEmail: invite.brokerEmail },
  });
  return {
    id: invite.id,
    vendorId: invite.vendorId,
    brokerEmail: invite.brokerEmail,
    brokerName: invite.brokerName,
    pin,
    expiresAt: invite.expiresAt,
  };
}

function authenticateBrokerInvite(state, inviteId, pin) {
  const invite = (state.brokerInvites || []).find((i) => i.id === inviteId);
  if (!invite || !invite.active) {
    const err = new Error('Invalid or inactive broker invite');
    err.status = 401;
    err.code = 'INVALID_BROKER_CREDENTIALS';
    throw err;
  }
  if (Date.parse(invite.expiresAt) < Date.now()) {
    const err = new Error('Broker invite has expired');
    err.status = 401;
    err.code = 'BROKER_INVITE_EXPIRED';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid broker portal PIN');
    err.status = 401;
    err.code = 'INVALID_BROKER_CREDENTIALS';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    vendorId: invite.vendorId,
    entityId: invite.entityId,
    brokerEmail: invite.brokerEmail,
  });
  if (!Array.isArray(invite.issuedJtis)) invite.issuedJtis = [];
  invite.issuedJtis.push(issued.jti);
  appendAudit(state, {
    action: 'portal.broker_authenticated',
    actor: `broker:${invite.brokerEmail}`,
    entityId: invite.entityId,
    targetId: invite.id,
    details: { vendorId: invite.vendorId, jti: issued.jti },
  });
  return {
    token: issued.token,
    jti: issued.jti,
    expiresAt: issued.expiresAt,
    vendorId: invite.vendorId,
  };
}

function getBrokerPortalView(state, portalClaims) {
  const vendor = (state.vendors || []).find((v) => v.id === portalClaims.vendorId);
  if (!vendor) {
    const err = new Error('Vendor not found');
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const template = (state.templates || []).find((t) => t.id === vendor.templateId);
  const evaluation = evaluateVendorCompliance(state, vendor.id);
  // Zero-Leakage: NEVER return annualSpendCents, internalRiskNotes, other vendors, or internal keys!
  return {
    vendorId: vendor.id,
    vendorName: vendor.name,
    requiredCertificateHolderName: vendor.expectedCertificateHolderName,
    requirementSummary: {
      templateName: template.name,
      minAmBestRating: template.minAmBestRating,
      allowUmbrellaStacking: template.allowUmbrellaStacking,
      requiredLines: template.requiredLines,
      requiredEndorsements: template.requiredEndorsements,
      cureWindowDays: template.cureWindowDays,
    },
    complianceStatus: evaluation.status,
    complianceScoreBps: evaluation.complianceScoreBps,
    coiId: evaluation.coiId,
    coiRevision: evaluation.coiRevision,
    verifiedSeal: evaluation.verifiedSeal,
    civr1Token: evaluation.civr1Token,
    lineEvaluations: evaluation.lineEvaluations,
    deficiencies: evaluation.findings
      .filter((f) => !f.waived)
      .map((f) => ({ code: f.code, line: f.line, severity: f.severity, message: f.message })),
    cureInstructions: evaluation.cureInstructions,
  };
}

function submitBrokerRenewalCoi(state, portalClaims, input) {
  // Enforce strict vendor scope from portal token
  const result = submitCoi(
    state,
    {
      ...input,
      vendorId: portalClaims.vendorId,
      producerEmail: input.producerEmail || portalClaims.brokerEmail,
    },
    `broker:${portalClaims.brokerEmail}`,
    'BROKER_RENEWAL_PORTAL'
  );
  return {
    coiId: result.coi.id,
    revision: result.coi.revision,
    complianceStatus: result.evaluation.status,
    complianceScoreBps: result.evaluation.complianceScoreBps,
    blockingFindingsCount: result.evaluation.blockingFindingsCount,
    deficiencies: result.evaluation.findings
      .filter((f) => !f.waived)
      .map((f) => ({ code: f.code, line: f.line, severity: f.severity, message: f.message })),
  };
}

function revokeBrokerToken(state, jti, actor = 'system', inviteId = null) {
  const sec = ensureSigningKeys(state);
  if (jti && !sec.revokedPortalJtis.includes(jti)) {
    sec.revokedPortalJtis.push(jti);
  }
  if (inviteId) {
    const inv = (state.brokerInvites || []).find((i) => i.id === inviteId);
    if (inv) {
      inv.active = false;
      for (const oldJti of inv.issuedJtis || []) {
        if (!sec.revokedPortalJtis.includes(oldJti)) sec.revokedPortalJtis.push(oldJti);
      }
    }
  }
  appendAudit(state, {
    action: 'portal.token_revoked',
    actor,
    targetId: jti || inviteId || 'unknown',
    details: { jti: jti || null, inviteId: inviteId || null },
  });
  return { revoked: true, jti: jti || null, inviteId: inviteId || null };
}

module.exports = {
  evaluatePaymentGate,
  setVendorApHold,
  setGlobalApFreeze,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  runRadarSweep,
  createBrokerInvite,
  authenticateBrokerInvite,
  verifyPortalToken,
  getBrokerPortalView,
  submitBrokerRenewalCoi,
  revokeBrokerToken,
};
