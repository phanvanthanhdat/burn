'use strict';

const crypto = require('node:crypto');
const {
  appendAudit,
  signCertificate,
  sha256Hex,
  actorLabel,
  hashPin,
  verifyPin,
  issuePortalToken,
} = require('./security');
const { computeEliminationAndNetting, computePortfolioSummary } = require('./tp-engine');
const { computeCbcrSummary } = require('./entity-engine');

function ensureGovernance(state) {
  if (!state.governance) {
    state.governance = {
      globalAuditFreeze: false,
      freezeReason: null,
      frozenBy: null,
      frozenAt: null,
      lastRadarAt: null,
      radarCooldownSeconds: 86400,
    };
  }
  if (!Array.isArray(state.localFiles)) state.localFiles = [];
  if (!Array.isArray(state.waivers)) state.waivers = [];
  if (!Array.isArray(state.radarSweeps)) state.radarSweeps = [];
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  if (!Array.isArray(state.idrRequests)) state.idrRequests = [];
  return state.governance;
}

function toggleGlobalAuditFreeze(state, frozen, reason = '', actor = 'system') {
  const gov = ensureGovernance(state);
  gov.globalAuditFreeze = Boolean(frozen);
  gov.freezeReason = gov.globalAuditFreeze ? String(reason || 'Tax Authority Audit Hold') : null;
  gov.frozenBy = gov.globalAuditFreeze ? actorLabel(actor) : null;
  gov.frozenAt = gov.globalAuditFreeze ? new Date().toISOString() : null;
  appendAudit(state, {
    action: gov.globalAuditFreeze ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_released',
    actor,
    targetId: 'global_audit_freeze',
    details: { globalAuditFreeze: gov.globalAuditFreeze, reason: gov.freezeReason },
  });
  return {
    globalAuditFreeze: gov.globalAuditFreeze,
    freezeReason: gov.freezeReason,
    frozenBy: gov.frozenBy,
    frozenAt: gov.frozenAt,
  };
}

function submitLocalFileForReview(state, period, actor = 'system', notes = '') {
  ensureGovernance(state);
  if (state.governance.globalAuditFreeze) {
    const err = new Error('Global Tax Audit Freeze is active');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const existing = state.localFiles.find((lf) => lf.period === period);
  if (existing && existing.status === 'CERTIFIED_LOCKED') {
    const err = new Error(`Local File for period ${period} is already certified and locked`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
  const elim = computeEliminationAndNetting(state, period);
  if (elim.transactionCount === 0) {
    const err = new Error(`No intercompany transactions recorded for period ${period}`);
    err.status = 400;
    err.code = 'EMPTY_PERIOD';
    throw err;
  }
  const preparer = actorLabel(actor);
  const dossierHash = sha256Hex({
    period,
    totalGrossVolumeUsdCents: elim.totalGrossVolumeUsdCents,
    totalDebitsUsdCents: elim.totalDebitsUsdCents,
    totalCreditsUsdCents: elim.totalCreditsUsdCents,
    journalEntries: elim.journalEntries,
  });

  if (existing) {
    existing.status = 'PENDING_CERTIFICATION';
    existing.preparedBy = preparer;
    existing.preparedAt = new Date().toISOString();
    existing.notes = String(notes || '');
    existing.dossierSha256 = dossierHash;
    existing.unwaivedBlockingCount = elim.unwaivedBlockingCount;
    existing.zeroDrift = elim.zeroDrift;
    return existing;
  }

  const record = {
    id: `lf_${period.replace(/[^A-Za-z0-9]/g, '_')}_${crypto.randomBytes(3).toString('hex')}`,
    period,
    status: 'PENDING_CERTIFICATION',
    preparedBy: preparer,
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    notes: String(notes || ''),
    dossierSha256: dossierHash,
    unwaivedBlockingCount: elim.unwaivedBlockingCount,
    zeroDrift: elim.zeroDrift,
    certificate: null,
  };
  state.localFiles.push(record);
  appendAudit(state, {
    action: 'local_file.submitted',
    actor,
    targetId: record.id,
    details: { period, dossierSha256: dossierHash, unwaivedBlockingCount: elim.unwaivedBlockingCount },
  });
  return record;
}

function certifyAndLockLocalFile(state, period, actor = 'system', notes = '') {
  ensureGovernance(state);
  if (state.governance.globalAuditFreeze) {
    const err = new Error('Global Tax Audit Freeze is active');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  let lf = state.localFiles.find((x) => x.period === period);
  if (!lf) {
    const err = new Error(`Local File for period ${period} must be submitted by preparer before certification`);
    err.status = 404;
    err.code = 'LOCAL_FILE_NOT_SUBMITTED';
    throw err;
  }
  if (lf.status === 'CERTIFIED_LOCKED') {
    const err = new Error(`Period ${period} is already certified and locked`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const certifier = actorLabel(actor);
  if (lf.preparedBy === certifier) {
    const err = new Error('Dual-control Separation of Duties violation: Local File preparer cannot self-certify');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const elim = computeEliminationAndNetting(state, period);
  if (!elim.zeroDrift || elim.unwaivedBlockingCount > 0) {
    const err = new Error('Cannot certify OECD Local File with unresolved transfer pricing deficiencies or elimination drift');
    err.status = 409;
    err.code = 'UNRESOLVED_TP_DEFICIENCIES';
    err.details = {
      zeroDrift: elim.zeroDrift,
      unwaivedBlockingCount: elim.unwaivedBlockingCount,
      deficiencies: elim.deficiencies.filter((d) => !d.waived),
    };
    throw err;
  }

  const dossierSha256 = sha256Hex({
    period,
    totalGrossVolumeUsdCents: elim.totalGrossVolumeUsdCents,
    totalDebitsUsdCents: elim.totalDebitsUsdCents,
    totalCreditsUsdCents: elim.totalCreditsUsdCents,
    journalEntries: elim.journalEntries,
  });

  const cert = signCertificate(state, 'TPLC1', {
    localFileId: lf.id,
    period,
    transactionCount: elim.transactionCount,
    totalGrossVolumeUsdCents: elim.totalGrossVolumeUsdCents,
    totalNetSettlementUsdCents: elim.totalNetSettlementUsdCents,
    totalWhtUsdCents: elim.totalWhtUsdCents,
    zeroDrift: true,
    dossierSha256,
    preparedBy: lf.preparedBy,
    certifiedBy: certifier,
    notes: String(notes || 'OECD BEPS Action 13 Local File & Elimination Ledger Certified'),
  });

  lf.status = 'CERTIFIED_LOCKED';
  lf.certifiedBy = certifier;
  lf.certifiedAt = cert.issuedAt;
  lf.dossierSha256 = dossierSha256;
  lf.unwaivedBlockingCount = 0;
  lf.zeroDrift = true;
  lf.certificate = cert;

  appendAudit(state, {
    action: 'local_file.certified_locked',
    actor,
    targetId: lf.id,
    details: { period, kid: cert.kid, dossierSha256 },
  });
  return lf;
}

function evaluateCloseGate(state, period, actor = 'system') {
  ensureGovernance(state);
  if (state.governance.globalAuditFreeze) {
    return {
      decision: 'BLOCK',
      httpStatus: 423,
      code: 'AUDIT_FREEZE_ACTIVE',
      period,
      reasons: [state.governance.freezeReason || 'Global Tax Audit Freeze active'],
    };
  }
  const elim = computeEliminationAndNetting(state, period);
  const lf = state.localFiles.find((x) => x.period === period);
  const reasons = [];
  if (elim.transactionCount === 0) reasons.push(`No intercompany transactions found for ${period}`);
  if (!elim.zeroDrift) reasons.push(`Intercompany elimination imbalance detected (${elim.totalEliminationDriftUsdCents} USD cents)`);
  if (elim.unwaivedBlockingCount > 0) {
    for (const d of elim.deficiencies.filter((x) => !x.waived && (x.severity === 'CRITICAL' || x.severity === 'HIGH'))) {
      reasons.push(`${d.code}: ${d.detail}`);
    }
  }

  const allowed = reasons.length === 0;
  const result = {
    decision: allowed ? 'ALLOW' : 'BLOCK',
    httpStatus: allowed ? 200 : 451,
    code: allowed ? 'TP_GATE_CLEARED' : 'TP_GATE_BLOCKED',
    period,
    certifiedLocked: Boolean(lf && lf.status === 'CERTIFIED_LOCKED'),
    transactionCount: elim.transactionCount,
    totalGrossVolumeUsdCents: elim.totalGrossVolumeUsdCents,
    totalNetSettlementUsdCents: elim.totalNetSettlementUsdCents,
    zeroDrift: elim.zeroDrift,
    taxExposureUsdCents: elim.totalTaxExposureUsdCents,
    reasons,
    evaluatedAt: new Date().toISOString(),
  };

  appendAudit(state, {
    action: 'gate.evaluated',
    actor,
    targetId: period,
    details: { decision: result.decision, code: result.code, reasonCount: reasons.length },
  });
  return result;
}

function requestWaiver(state, input, actor = 'system') {
  ensureGovernance(state);
  const reason = String(input.reason || '').trim();
  const period = String(input.period || '').trim();
  if (!reason || !period) {
    const err = new Error('period and reason are required for transfer pricing exception waiver');
    err.status = 400;
    err.code = 'INVALID_WAIVER_INPUT';
    throw err;
  }
  const expiresAt = input.expiresAt || new Date(Date.now() + 90 * 86400 * 1000).toISOString();
  const waiver = {
    id: `waiv_${crypto.randomBytes(5).toString('hex')}`,
    period,
    agreementId: input.agreementId || null,
    targetTxId: input.targetTxId || null,
    oecdBasis: String(input.oecdBasis || 'OECD_PARA_1_149_MARKET_PENETRATION').toUpperCase(),
    reason,
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt,
    certificate: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    targetId: waiver.id,
    details: { period, agreementId: waiver.agreementId, targetTxId: waiver.targetTxId, oecdBasis: waiver.oecdBasis },
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor = 'system', notes = '') {
  ensureGovernance(state);
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  const approver = actorLabel(actor);
  if (waiver.requestedBy === approver) {
    const err = new Error('Dual-control Separation of Duties violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const cert = signCertificate(state, 'TPWA1', {
    waiverId: waiver.id,
    period: waiver.period,
    agreementId: waiver.agreementId,
    targetTxId: waiver.targetTxId,
    oecdBasis: waiver.oecdBasis,
    reason: waiver.reason,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
    expiresAt: waiver.expiresAt,
    notes: String(notes || ''),
  });
  waiver.status = 'ACTIVE';
  waiver.approvedBy = approver;
  waiver.approvedAt = cert.issuedAt;
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    targetId: waiver.id,
    details: { kid: cert.kid, period: waiver.period, expiresAt: waiver.expiresAt },
  });
  return waiver;
}

function revokeWaiver(state, waiverId, actor = 'system', reason = '') {
  ensureGovernance(state);
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedBy = actorLabel(actor);
  waiver.revokedAt = new Date().toISOString();
  waiver.revokeReason = String(reason || 'Revoked by governance');
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    targetId: waiver.id,
    details: { reason: waiver.revokeReason },
  });
  return waiver;
}

function runRadarSweep(state, actor = 'system', options = {}) {
  const gov = ensureGovernance(state);
  const nowMs = Date.now();
  const force = Boolean(options.force);
  if (!force && gov.lastRadarAt) {
    const elapsedSec = (nowMs - Date.parse(gov.lastRadarAt)) / 1000;
    if (elapsedSec < gov.radarCooldownSeconds) {
      const retryAfterSeconds = Math.ceil(gov.radarCooldownSeconds - elapsedSec);
      const err = new Error(`Posture radar sweep is on 24-hour cooldown (${retryAfterSeconds}s remaining)`);
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.details = { retryAfterSeconds };
      throw err;
    }
  }

  const summary = computePortfolioSummary(state);
  const sweepId = `rdr_${crypto.randomBytes(5).toString('hex')}`;
  const cert = signCertificate(state, 'TPPS1', {
    sweepId,
    entityCount: summary.entityCount,
    agreementCount: summary.agreementCount,
    transactionCount: summary.transactionCount,
    armsLengthCount: summary.armsLengthCount,
    outOfRangeCount: summary.outOfRangeCount,
    staleBenchmarksCount: summary.staleBenchmarksCount,
    complianceScoreBps: summary.complianceScoreBps,
    totalTaxExposureUsdCents: summary.totalTaxExposureUsdCents,
    totalPenaltyExposureUsdCents: summary.totalPenaltyExposureUsdCents,
    globalAuditFreeze: summary.globalAuditFreeze,
    executedBy: actorLabel(actor),
  });

  const record = {
    id: sweepId,
    ts: cert.issuedAt,
    executedBy: actorLabel(actor),
    complianceScoreBps: summary.complianceScoreBps,
    outOfRangeCount: summary.outOfRangeCount,
    staleBenchmarksCount: summary.staleBenchmarksCount,
    totalTaxExposureUsdCents: summary.totalTaxExposureUsdCents,
    totalPenaltyExposureUsdCents: summary.totalPenaltyExposureUsdCents,
    certificate: cert,
  };
  state.radarSweeps.unshift(record);
  if (state.radarSweeps.length > 50) state.radarSweeps = state.radarSweeps.slice(0, 50);
  gov.lastRadarAt = cert.issuedAt;

  appendAudit(state, {
    action: 'radar.sweep_executed',
    actor,
    targetId: sweepId,
    details: { kid: cert.kid, complianceScoreBps: summary.complianceScoreBps, outOfRangeCount: summary.outOfRangeCount },
  });
  return record;
}

// Zero-Leakage PIN-Gated External Tax Auditor / Big-4 Portal (TPAP1)
function createPortalInvite(state, input, actor = 'system') {
  ensureGovernance(state);
  const auditorName = String(input.auditorName || '').trim();
  const auditorFirm = String(input.auditorFirm || 'External Tax Authority / Big-4').trim();
  const period = String(input.period || '').trim();
  const pin = String(input.pin || '').trim();
  const entityIds = Array.isArray(input.entityIds) && input.entityIds.length > 0 ? input.entityIds : [];

  if (!auditorName || !period || pin.length < 6 || entityIds.length === 0) {
    const err = new Error('auditorName, period, entityIds[], and PIN (>= 6 chars) are required');
    err.status = 400;
    err.code = 'INVALID_PORTAL_INVITE';
    throw err;
  }

  const invite = {
    id: `inv_${crypto.randomBytes(5).toString('hex')}`,
    auditorName,
    auditorFirm,
    period,
    entityIds,
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    issuedJtis: [],
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    expiresAt: input.expiresAt || new Date(Date.now() + 14 * 86400 * 1000).toISOString(),
  };

  state.portalInvites.push(invite);
  appendAudit(state, {
    action: 'portal.invite_created',
    actor,
    targetId: invite.id,
    details: { auditorName, auditorFirm, period, entityIds },
  });
  return {
    id: invite.id,
    auditorName: invite.auditorName,
    auditorFirm: invite.auditorFirm,
    period: invite.period,
    entityIds: invite.entityIds,
    status: invite.status,
    expiresAt: invite.expiresAt,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  ensureGovernance(state);
  const invite = state.portalInvites.find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    const err = new Error('Tax auditor invite is invalid or revoked');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (Date.now() > Date.parse(invite.expiresAt)) {
    const err = new Error('Tax auditor invite has expired');
    err.status = 401;
    err.code = 'PORTAL_INVITE_EXPIRED';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid auditor PIN');
    err.status = 401;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    auditorName: invite.auditorName,
    auditorFirm: invite.auditorFirm,
    period: invite.period,
    entityIds: invite.entityIds,
  });
  invite.issuedJtis.push(issued.jti);
  appendAudit(state, {
    action: 'portal.authenticated',
    actor: `${invite.auditorName} (${invite.auditorFirm})`,
    targetId: invite.id,
    details: { period: invite.period, jti: issued.jti },
  });
  return {
    token: issued.token,
    expiresAt: issued.expiresAt,
    auditorName: invite.auditorName,
    auditorFirm: invite.auditorFirm,
    period: invite.period,
    entityIds: invite.entityIds,
  };
}

function revokePortalInvite(state, inviteId, actor = 'system') {
  ensureGovernance(state);
  const invite = state.portalInvites.find((i) => i.id === inviteId);
  if (!invite) {
    const err = new Error(`Portal invite not found: ${inviteId}`);
    err.status = 404;
    err.code = 'PORTAL_INVITE_NOT_FOUND';
    throw err;
  }
  invite.status = 'REVOKED';
  invite.revokedAt = new Date().toISOString();
  if (!state.security.revokedPortalJtis) state.security.revokedPortalJtis = [];
  for (const jti of invite.issuedJtis || []) {
    if (!state.security.revokedPortalJtis.includes(jti)) {
      state.security.revokedPortalJtis.push(jti);
    }
  }
  appendAudit(state, {
    action: 'portal.invite_revoked',
    actor,
    targetId: invite.id,
    details: { revokedJtiCount: (invite.issuedJtis || []).length },
  });
  return { id: invite.id, status: invite.status, revokedJtis: (invite.issuedJtis || []).length };
}

function buildAuditorPortalDossier(state, claims) {
  const scope = claims.entityIds || [];
  const period = claims.period;
  const entities = (state.entities || [])
    .filter((e) => scope.includes(e.id))
    .map((e) => ({
      id: e.id,
      name: e.name,
      country: e.country,
      functionalProfile: e.functionalProfile,
      currency: e.currency,
      citRateBps: e.citRateBps,
      regime: e.regime,
    }));

  const agreements = (state.agreements || [])
    .filter((a) => scope.includes(a.providerEntityId) || scope.includes(a.recipientEntityId))
    .map((a) => ({
      id: a.id,
      title: a.title,
      providerEntityId: a.providerEntityId,
      recipientEntityId: a.recipientEntityId,
      txType: a.txType,
      method: a.method,
      contractedRateBps: a.contractedRateBps,
      whtRateBps: a.whtRateBps,
      benchmarkId: a.benchmarkId,
      effectiveFrom: a.effectiveFrom,
      effectiveTo: a.effectiveTo,
    }));

  const benchmarkIds = new Set(agreements.map((a) => a.benchmarkId));
  const benchmarks = (state.benchmarks || [])
    .filter((b) => benchmarkIds.has(b.id))
    .map((b) => ({
      id: b.id,
      title: b.title,
      method: b.method,
      databaseSource: b.databaseSource,
      studyDate: b.studyDate,
      validUntil: b.validUntil,
      status: b.status,
      q1Bps: b.stats.q1Bps,
      medianBps: b.stats.medianBps,
      q3Bps: b.stats.q3Bps,
      acceptedCount: b.stats.acceptedCount,
      sealToken: b.sealCert ? b.sealCert.token : null,
    }));

  const elimination = computeEliminationAndNetting(state, period, scope);
  const cbcr = computeCbcrSummary(state, period, scope);
  const localFile = (state.localFiles || []).find((lf) => lf.period === period);
  const idrRequests = (state.idrRequests || []).filter((q) => q.inviteId === claims.inviteId);

  return {
    portalScope: {
      auditorName: claims.auditorName,
      auditorFirm: claims.auditorFirm,
      period,
      entityIds: scope,
    },
    localFileStatus: localFile
      ? {
          id: localFile.id,
          status: localFile.status,
          certifiedBy: localFile.certifiedBy,
          certifiedAt: localFile.certifiedAt,
          dossierSha256: localFile.dossierSha256,
          certificateToken: localFile.certificate ? localFile.certificate.token : null,
        }
      : { status: 'NOT_SUBMITTED' },
    entities,
    agreements,
    benchmarks,
    elimination,
    cbcr,
    idrRequests,
  };
}

function submitIdrQuestion(state, claims, input) {
  ensureGovernance(state);
  const subject = String(input.subject || '').trim();
  const question = String(input.question || '').trim();
  if (!subject || !question) {
    const err = new Error('subject and question are required for IDR submission');
    err.status = 400;
    err.code = 'INVALID_IDR_INPUT';
    throw err;
  }
  const idr = {
    id: `idr_${crypto.randomBytes(5).toString('hex')}`,
    inviteId: claims.inviteId,
    period: claims.period,
    auditorName: claims.auditorName,
    auditorFirm: claims.auditorFirm,
    subject,
    question,
    status: 'OPEN',
    response: null,
    respondedBy: null,
    respondedAt: null,
    createdAt: new Date().toISOString(),
  };
  state.idrRequests.push(idr);
  appendAudit(state, {
    action: 'portal.idr_submitted',
    actor: `${claims.auditorName} (${claims.auditorFirm})`,
    targetId: idr.id,
    details: { period: claims.period, subject },
  });
  return idr;
}

function respondIdrQuestion(state, idrId, responseText, actor = 'system') {
  ensureGovernance(state);
  const idr = state.idrRequests.find((q) => q.id === idrId);
  if (!idr) {
    const err = new Error(`IDR question not found: ${idrId}`);
    err.status = 404;
    err.code = 'IDR_NOT_FOUND';
    throw err;
  }
  idr.response = String(responseText || '').trim();
  if (!idr.response) {
    const err = new Error('Response text cannot be empty');
    err.status = 400;
    err.code = 'EMPTY_IDR_RESPONSE';
    throw err;
  }
  idr.status = 'ANSWERED';
  idr.respondedBy = actorLabel(actor);
  idr.respondedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'portal.idr_answered',
    actor,
    targetId: idr.id,
    details: { period: idr.period },
  });
  return idr;
}

module.exports = {
  ensureGovernance,
  toggleGlobalAuditFreeze,
  submitLocalFileForReview,
  certifyAndLockLocalFile,
  evaluateCloseGate,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  runRadarSweep,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  buildAuditorPortalDossier,
  submitIdrQuestion,
  respondIdrQuestion,
};
