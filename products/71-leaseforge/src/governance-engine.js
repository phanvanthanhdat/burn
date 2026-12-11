'use strict';

const crypto = require('node:crypto');
const { ensureEntity } = require('./schedule-engine');
const { compileFootnoteDisclosures } = require('./ledger-engine');
const {
  signCertificate,
  hashPin,
  verifyPin,
  hashApiKey,
  issuePortalToken,
  appendAudit,
  actorLabel,
  ensureSigningKeys,
} = require('./security');

const VALID_WAIVER_TYPES = new Set([
  'LOCKED_PERIOD_REOPEN',
  'COVENANT_CAP_EXCEPTION',
  'CLOSE_GATE_OVERRIDE',
]);

const VALID_ROLES = new Set(['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);

function requestWaiver(state, input, actor = 'system') {
  ensureEntity(state, input.entityId);
  const waiverType = String(input.waiverType || '').toUpperCase();
  if (!VALID_WAIVER_TYPES.has(waiverType)) {
    const err = new Error(`Invalid waiverType: ${waiverType}`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 8) {
    const err = new Error('Waiver justification must be at least 8 characters');
    err.status = 400;
    err.code = 'WEAK_WAIVER_JUSTIFICATION';
    throw err;
  }
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const ttlHours = Math.min(720, Math.max(1, Number(input.ttlHours || 72)));
  const waiver = {
    id: `wav_${crypto.randomBytes(5).toString('hex')}`,
    entityId: input.entityId,
    waiverType,
    periodYm: input.periodYm || null,
    justification,
    status: 'PENDING',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000).toISOString(),
    certificate: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { waiverType, periodYm: waiver.periodYm },
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor = 'system') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING') {
    const err = new Error(`Waiver is already ${waiver.status}`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver === waiver.requestedBy) {
    const err = new Error('Strict Separation of Duties: requester cannot self-approve a governance waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = signCertificate(state, 'LFWA1', {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    waiverType: waiver.waiverType,
    periodYm: waiver.periodYm,
    requestedBy: waiver.requestedBy,
    approvedBy: waiver.approvedBy,
    expiresAt: waiver.expiresAt,
  });

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { waiverType: waiver.waiverType, approvedBy: approver },
  });
  return waiver;
}

function evaluateCloseGate(state, entityId, periodYm) {
  const entity = ensureEntity(state, entityId);
  const targetYm = String(periodYm || '2026-12');
  const now = Date.now();
  const activeWaivers = (state.waivers || []).filter(
    (w) => w.entityId === entityId && w.status === 'APPROVED' && (!w.expiresAt || Date.parse(w.expiresAt) > now)
  );
  const hasOverride = activeWaivers.some(
    (w) => w.waiverType === 'CLOSE_GATE_OVERRIDE' && (!w.periodYm || w.periodYm === targetYm)
  );
  const hasCovenantWaiver = activeWaivers.some((w) => w.waiverType === 'COVENANT_CAP_EXCEPTION');

  const blockers = [];

  // 1. Check Period Close Lock
  const closeRec = (state.periodCloses || []).find(
    (c) => c.entityId === entityId && c.periodYm === targetYm
  );
  if (!closeRec || closeRec.status !== 'LOCKED') {
    blockers.push({
      code: 'PERIOD_NOT_LOCKED',
      message: `Period ${targetYm} has not been approved and locked with Dual-Control LFJE1 certificate`,
    });
  }

  // 2. Check Pending Material Modifications
  for (const lease of state.leases || []) {
    if (lease.entityId !== entityId) continue;
    for (const mod of lease.modifications || []) {
      if (mod.status === 'PENDING_APPROVAL' && mod.effectivePeriodYm <= targetYm) {
        blockers.push({
          code: 'PENDING_MATERIAL_MODIFICATION',
          leaseId: lease.id,
          modificationId: mod.id,
          message: `Lease ${lease.contractCode} has unapproved ${mod.modificationType} effective ${mod.effectivePeriodYm}`,
        });
      }
    }
  }

  // 3. Check Lease Liability Covenant Cap
  const footnotes = compileFootnoteDisclosures(state, entityId, targetYm);
  const totalLiab = footnotes.balanceSheetSummary.totalLeaseLiabilityCents;
  const cap = Number(entity.leaseLiabilityCovenantCapCents || 0);
  if (cap > 0 && totalLiab > cap && !hasCovenantWaiver) {
    blockers.push({
      code: 'COVENANT_CAP_EXCEEDED',
      totalLeaseLiabilityCents: totalLiab,
      covenantCapCents: cap,
      message: `Total Lease Liability (${totalLiab}) exceeds entity covenant cap (${cap})`,
    });
  }

  const allowed = blockers.length === 0 || hasOverride;
  return {
    decision: allowed ? 'ALLOW' : 'BLOCK',
    allowed,
    entityId,
    entityName: entity.name,
    periodYm: targetYm,
    waiverApplied: blockers.length > 0 && hasOverride,
    blockers,
    summary: {
      totalRouAssetCents: footnotes.balanceSheetSummary.totalRouAssetCents,
      totalLeaseLiabilityCents: totalLiab,
      reconcilesExactToBalanceSheet: footnotes.maturityAnalysis.reconcilesExactToBalanceSheet,
      closeCertificateKid: closeRec && closeRec.certificate ? closeRec.certificate.kid : null,
    },
    evaluatedAt: new Date().toISOString(),
  };
}

function createPortalInvite(state, input, actor = 'system') {
  const entity = ensureEntity(state, input.entityId);
  const pin = String(input.pin || '');
  if (pin.length < 4 || pin.length > 32) {
    const err = new Error('CPA portal PIN must be between 4 and 32 characters');
    err.status = 400;
    err.code = 'INVALID_PORTAL_PIN';
    throw err;
  }
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  const inviteCode = `cpa_${crypto.randomBytes(6).toString('hex')}`;
  const ttlHours = Math.min(720, Math.max(1, Number(input.ttlHours || 168)));
  const invite = {
    id: `inv_${crypto.randomBytes(5).toString('hex')}`,
    inviteCode,
    entityId: entity.id,
    auditorFirm: String(input.auditorFirm || 'External CPA Audit Firm').trim(),
    auditorEmail: String(input.auditorEmail || 'audit@cpa-firm.example').trim(),
    asOfPeriodYm: String(input.asOfPeriodYm || '2026-12'),
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000).toISOString(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    comments: [],
  };
  state.portalInvites.push(invite);
  appendAudit(state, {
    action: 'portal.invite_created',
    actor,
    entityId: entity.id,
    targetId: invite.id,
    details: { auditorFirm: invite.auditorFirm, asOfPeriodYm: invite.asOfPeriodYm },
  });
  return {
    id: invite.id,
    inviteCode: invite.inviteCode,
    entityId: invite.entityId,
    auditorFirm: invite.auditorFirm,
    auditorEmail: invite.auditorEmail,
    asOfPeriodYm: invite.asOfPeriodYm,
    status: invite.status,
    expiresAt: invite.expiresAt,
    portalUrl: `/portal?code=${encodeURIComponent(invite.inviteCode)}`,
  };
}

function authenticatePortalInvite(state, inviteCode, pin) {
  const invite = (state.portalInvites || []).find((i) => i.inviteCode === inviteCode);
  if (!invite || invite.status !== 'ACTIVE') {
    const err = new Error('Invalid or revoked CPA portal invite');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (Date.now() > Date.parse(invite.expiresAt)) {
    const err = new Error('CPA portal invite has expired');
    err.status = 401;
    err.code = 'PORTAL_INVITE_EXPIRED';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Incorrect CPA portal PIN');
    err.status = 401;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    entityId: invite.entityId,
    auditorFirm: invite.auditorFirm,
    auditorEmail: invite.auditorEmail,
    asOfPeriodYm: invite.asOfPeriodYm,
  });
  appendAudit(state, {
    action: 'portal.authenticated',
    actor: `cpa:${invite.auditorEmail}`,
    entityId: invite.entityId,
    targetId: invite.id,
    details: { jti: issued.jti },
  });
  return {
    token: issued.token,
    jti: issued.jti,
    expiresAt: issued.expiresAt,
    entityId: invite.entityId,
    auditorFirm: invite.auditorFirm,
    asOfPeriodYm: invite.asOfPeriodYm,
  };
}

function revokePortalToken(state, jti, actor = 'system') {
  const sec = ensureSigningKeys(state);
  if (!sec.revokedPortalJtis.includes(jti)) {
    sec.revokedPortalJtis.push(jti);
  }
  appendAudit(state, {
    action: 'portal.token_revoked',
    actor,
    targetId: jti,
    details: { jti },
  });
  return { revoked: true, jti };
}

function getZeroLeakageCpaPortalView(state, claims) {
  const entity = ensureEntity(state, claims.entityId);
  const invite = (state.portalInvites || []).find((i) => i.id === claims.inviteId);
  const asOfPeriodYm = claims.asOfPeriodYm || '2026-12';
  const footnotes = compileFootnoteDisclosures(state, entity.id, asOfPeriodYm);

  // Zero-Leakage: strictly scoped to claims.entityId; NO API keys, NO webhook secrets, NO vault ciphertexts/KEKs, NO other entities, NO pending unapproved draft notes
  const leases = (state.leases || [])
    .filter((l) => l.entityId === entity.id)
    .map((l) => ({
      id: l.id,
      contractCode: l.contractCode,
      name: l.name,
      lessorName: l.lessorName,
      assetClass: l.assetClass,
      standard: l.standard,
      classification: l.classification,
      onBalanceSheet: l.onBalanceSheet,
      status: l.status,
      version: l.version,
      commencementDate: l.commencementDate,
      endYm: l.endYm,
      termMonths: l.termMonths,
      ibrBps: l.ibrBps,
      initialLiabilityCents: l.initialLiabilityCents,
      initialRouAssetCents: l.initialRouAssetCents,
      scheduleSha256: l.scheduleSha256,
      scheduleCertificateToken: l.scheduleCertificate ? l.scheduleCertificate.token : null,
      appliedModifications: (l.modifications || [])
        .filter((m) => m.status === 'APPLIED')
        .map((m) => ({
          id: m.id,
          modificationType: m.modificationType,
          effectivePeriodYm: m.effectivePeriodYm,
          liabilityAdjustmentCents: m.liabilityAdjustmentCents,
          rouAdjustmentCents: m.rouAdjustmentCents,
          gainLossCents: m.gainLossCents,
          approvedBy: m.approvedBy,
          certificateToken: m.certificate ? m.certificate.token : null,
        })),
    }));

  const lockedCloses = (state.periodCloses || [])
    .filter((c) => c.entityId === entity.id && c.status === 'LOCKED')
    .map((c) => ({
      id: c.id,
      periodYm: c.periodYm,
      entryCount: c.entryCount,
      grandTotalDebitCents: c.grandTotalDebitCents,
      grandTotalCreditCents: c.grandTotalCreditCents,
      batchSha256: c.batchSha256,
      preparedBy: c.preparedBy,
      approvedBy: c.approvedBy,
      lockedAt: c.lockedAt,
      certificateToken: c.certificate ? c.certificate.token : null,
    }));

  const vaultManifest = (state.vault && Array.isArray(state.vault.artifacts) ? state.vault.artifacts : [])
    .filter((a) => a.entityId === entity.id && !a.shredded)
    .map((a) => ({
      id: a.id,
      leaseId: a.leaseId,
      category: a.category,
      filename: a.filename,
      plaintextSha256: a.plaintextSha256,
      legalHold: a.legalHold,
      createdAt: a.createdAt,
    }));

  return {
    portalMode: 'ZERO_LEAKAGE_CPA_WORKPAPER',
    auditorFirm: claims.auditorFirm,
    auditorEmail: claims.auditorEmail,
    entity: {
      id: entity.id,
      name: entity.name,
      currency: entity.currency,
      defaultStandard: entity.defaultStandard,
      fiscalYearEndMonth: entity.fiscalYearEndMonth,
    },
    asOfPeriodYm,
    footnotes,
    leases,
    lockedCloses,
    vaultManifest,
    pbcComments: invite ? invite.comments : [],
  };
}

function addCpaPortalComment(state, claims, message) {
  const invite = (state.portalInvites || []).find((i) => i.id === claims.inviteId);
  if (!invite) {
    const err = new Error('CPA invite not found');
    err.status = 404;
    err.code = 'PORTAL_INVITE_NOT_FOUND';
    throw err;
  }
  const text = String(message || '').trim();
  if (!text || text.length > 2000) {
    const err = new Error('Comment must be 1..2000 characters');
    err.status = 400;
    err.code = 'INVALID_COMMENT';
    throw err;
  }
  const comment = {
    id: `pbc_${crypto.randomBytes(4).toString('hex')}`,
    author: claims.auditorEmail,
    firm: claims.auditorFirm,
    message: text,
    ts: new Date().toISOString(),
  };
  invite.comments.push(comment);
  appendAudit(state, {
    action: 'portal.pbc_comment_added',
    actor: `cpa:${claims.auditorEmail}`,
    entityId: claims.entityId,
    targetId: comment.id,
    details: { inviteId: invite.id },
  });
  return comment;
}

function createApiKey(state, input, actor = 'system') {
  const role = String(input.role || 'readonly').toLowerCase();
  if (!VALID_ROLES.has(role)) {
    const err = new Error(`Invalid RBAC role: ${role}`);
    err.status = 400;
    err.code = 'INVALID_ROLE';
    throw err;
  }
  if (!Array.isArray(state.apiKeys)) state.apiKeys = [];
  const prefixMap = {
    admin: 'lf_adm_',
    cfo: 'lf_cfo_',
    controller: 'lf_ctl_',
    accountant: 'lf_acc_',
    auditor: 'lf_aud_',
    readonly: 'lf_ro_',
  };
  const rawKey = `${prefixMap[role]}${crypto.randomBytes(16).toString('hex')}`;
  const rec = {
    id: `key_${crypto.randomBytes(5).toString('hex')}`,
    name: String(input.name || `${role}-key`).trim(),
    role,
    entityIds: Array.isArray(input.entityIds) ? input.entityIds : [],
    keyPrefix: rawKey.slice(0, 12),
    keyHash: hashApiKey(rawKey),
    revoked: false,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.apiKeys.push(rec);
  appendAudit(state, {
    action: 'api_key.created',
    actor,
    targetId: rec.id,
    details: { name: rec.name, role: rec.role, entityIds: rec.entityIds },
  });
  return {
    id: rec.id,
    name: rec.name,
    role: rec.role,
    entityIds: rec.entityIds,
    keyPrefix: rec.keyPrefix,
    apiKey: rawKey,
    createdAt: rec.createdAt,
  };
}

module.exports = {
  VALID_WAIVER_TYPES,
  VALID_ROLES,
  requestWaiver,
  approveWaiver,
  evaluateCloseGate,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalToken,
  getZeroLeakageCpaPortalView,
  addCpaPortalComment,
  createApiKey,
};
