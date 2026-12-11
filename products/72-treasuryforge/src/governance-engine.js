'use strict';

const crypto = require('node:crypto');
const {
  hashPin,
  verifyPin,
  hashApiKey,
  issuePortalToken,
  signCertificate,
  appendAudit,
  ensureSigningKeys,
  actorLabel,
} = require('./security');
const { summarizeCashPosition } = require('./cash-ledger-engine');
const { analyzeConcentration } = require('./concentration-engine');
const { build13WeekForecast, buildScenarioMatrix } = require('./forecast-engine');
const { evaluateCovenants } = require('./covenant-engine');

const ROLE_PERMISSIONS = {
  ADMIN: new Set(['*']),
  CFO: new Set([
    'read',
    'account:write',
    'ledger:write',
    'sweep:propose',
    'sweep:approve',
    'forecast:write',
    'covenant:write',
    'covenant:submit',
    'covenant:certify',
    'waiver:propose',
    'waiver:approve',
    'radar:run',
    'vault:read',
    'vault:write',
    'vault:admin',
    'portal:admin',
    'webhook:admin',
    'export:read',
  ]),
  TREASURER: new Set([
    'read',
    'account:write',
    'ledger:write',
    'sweep:propose',
    'sweep:approve',
    'forecast:write',
    'covenant:submit',
    'waiver:propose',
    'radar:run',
    'vault:read',
    'vault:write',
    'export:read',
  ]),
  CONTROLLER: new Set([
    'read',
    'ledger:write',
    'sweep:approve',
    'forecast:write',
    'covenant:submit',
    'covenant:certify',
    'waiver:propose',
    'vault:read',
    'export:read',
  ]),
  AUDITOR: new Set(['read', 'vault:read', 'export:read']),
  LENDER_VIEWER: new Set(['read', 'export:read']),
};

function authenticateApiKey(state, rawKey) {
  if (!rawKey) return null;
  const keyHash = hashApiKey(rawKey);
  const found = (state.apiKeys || []).find((k) => k.active && k.keyHash === keyHash);
  if (!found) return null;
  return {
    id: found.id,
    name: found.name,
    role: found.role,
    entityIds: Array.isArray(found.entityIds) ? found.entityIds : [],
  };
}

function hasPermission(actor, permission) {
  if (!actor || !actor.role) return false;
  const perms = ROLE_PERMISSIONS[actor.role];
  if (!perms) return false;
  return perms.has('*') || perms.has(permission);
}

function canAccessEntity(actor, entityId) {
  if (!actor) return false;
  if (!entityId || entityId === 'ALL') return true;
  if (actor.role === 'ADMIN') return true;
  if (!Array.isArray(actor.entityIds) || actor.entityIds.length === 0) return true;
  return actor.entityIds.includes(entityId);
}

function createApiKeyRecord(state, input, actor = 'system') {
  const role = String(input.role || 'AUDITOR').toUpperCase();
  if (!ROLE_PERMISSIONS[role]) {
    const err = new Error(`Invalid RBAC role: ${role}`);
    err.status = 400;
    err.code = 'INVALID_ROLE';
    throw err;
  }
  const rawKey = input.rawKey || `tf_${role.toLowerCase().slice(0, 3)}_${crypto.randomBytes(16).toString('hex')}`;
  const rec = {
    id: `key_${crypto.randomBytes(4).toString('hex')}`,
    name: String(input.name || `${role} Key`).trim(),
    role,
    entityIds: Array.isArray(input.entityIds) ? input.entityIds : [],
    prefix: rawKey.slice(0, 12),
    keyHash: hashApiKey(rawKey),
    active: true,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.apiKeys)) state.apiKeys = [];
  state.apiKeys.push(rec);
  appendAudit(state, {
    action: 'api_key.created',
    actor,
    targetId: rec.id,
    details: { role: rec.role, name: rec.name, entityIds: rec.entityIds },
  });
  return {
    id: rec.id,
    name: rec.name,
    role: rec.role,
    entityIds: rec.entityIds,
    prefix: rec.prefix,
    apiKey: rawKey,
    createdAt: rec.createdAt,
  };
}

function proposeWaiver(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  const category = String(input.category || 'CONCENTRATION_LIMIT').toUpperCase();
  if (!['CONCENTRATION_LIMIT', 'FDIC_UNINSURED_CAP', 'COVENANT_GRACE'].includes(category)) {
    const err = new Error(`Invalid waiver category: ${category}`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_CATEGORY';
    throw err;
  }
  const expiresInDays = Number(input.expiresInDays || 30);
  if (!Number.isFinite(expiresInDays) || expiresInDays < 1 || expiresInDays > 180) {
    const err = new Error('expiresInDays must be between 1 and 180');
    err.status = 400;
    err.code = 'INVALID_WAIVER_EXPIRY';
    throw err;
  }

  const waiver = {
    id: `wav_${crypto.randomBytes(5).toString('hex')}`,
    entityId,
    category,
    targetCharterId: input.targetCharterId || null,
    targetCovenantId: input.targetCovenantId || null,
    reason: String(input.reason || 'Temporary treasury exception').trim(),
    expiresAt: new Date(Date.now() + expiresInDays * 86400 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    proposedBy: actorLabel(actor),
    proposedById: typeof actor === 'object' && actor.id ? actor.id : actorLabel(actor),
    proposedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };

  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);

  appendAudit(state, {
    action: 'waiver.proposed',
    actor,
    entityId,
    targetId: waiver.id,
    details: { category: waiver.category, targetCharterId: waiver.targetCharterId, targetCovenantId: waiver.targetCovenantId },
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
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is already ${waiver.status}`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approverId = typeof actor === 'object' && actor.id ? actor.id : actorLabel(actor);
  const approverName = actorLabel(actor);
  if (approverId === waiver.proposedById || approverName === waiver.proposedBy) {
    const err = new Error('Dual-control SoD violation: proposer cannot approve own treasury waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'TFWA1', {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    category: waiver.category,
    targetCharterId: waiver.targetCharterId,
    targetCovenantId: waiver.targetCovenantId,
    reason: waiver.reason,
    expiresAt: waiver.expiresAt,
    proposedBy: waiver.proposedBy,
    approvedBy: approverName,
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = approverName;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { category: waiver.category, kid: cert.kid },
  });

  return waiver;
}

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function runRadarSweep(state, options = {}, actor = 'system') {
  const entityId = options.entityId || null;
  const force = Boolean(options.force);
  const scopeKey = entityId || 'ALL';
  if (!state.radarLastRunByScope) state.radarLastRunByScope = {};

  const lastRunIso = state.radarLastRunByScope[scopeKey];
  if (lastRunIso && !force) {
    const elapsed = Date.now() - new Date(lastRunIso).getTime();
    if (elapsed < RADAR_COOLDOWN_MS) {
      const err = new Error('Treasury posture radar sweep cooldown (24h) is active');
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.retryAfterSeconds = Math.ceil((RADAR_COOLDOWN_MS - elapsed) / 1000);
      throw err;
    }
  }

  const cash = summarizeCashPosition(state, entityId);
  const conc = analyzeConcentration(state, entityId);
  const forecast = build13WeekForecast(state, { entityId, scenario: 'BASE' });
  const covenants = evaluateCovenants(state, entityId);

  let postureGrade = 'A';
  let postureScore = 100;
  if (covenants.hardBreachCount > 0) postureScore -= 40;
  else if (covenants.breachCount > 0) postureScore -= 25;
  if (conc.breachCount > 0) postureScore -= 20;
  if (conc.insuredRatioBps < 7500) postureScore -= 10;
  if (forecast.runwayMonths < 6) postureScore -= 25;
  else if (forecast.runwayMonths < 12) postureScore -= 10;
  postureScore = Math.max(0, postureScore);

  if (postureScore >= 90) postureGrade = 'A';
  else if (postureScore >= 80) postureGrade = 'B';
  else if (postureScore >= 65) postureGrade = 'C';
  else if (postureScore >= 50) postureGrade = 'D';
  else postureGrade = 'F';

  const sweepId = `rad_${crypto.randomBytes(5).toString('hex')}`;
  const cert = signCertificate(state, 'TFPS1', {
    sweepId,
    entityId: scopeKey,
    postureScore,
    postureGrade,
    totalUsdCents: cash.totalUsdCents,
    unrestrictedUsdCents: cash.unrestrictedUsdCents,
    totalUninsuredUsdCents: conc.totalUninsuredUsdCents,
    insuredRatioBps: conc.insuredRatioBps,
    weightedAverageYieldBps: cash.weightedAverageYieldBps,
    runwayMonths: forecast.runwayMonths,
    covenantStatus: covenants.overallStatus,
    covenantBreaches: covenants.breachCount,
    concentrationBreaches: conc.breachCount,
    recommendationCount: conc.recommendations.length,
  });

  const record = {
    id: sweepId,
    entityId: scopeKey,
    postureScore,
    postureGrade,
    totalUsdCents: cash.totalUsdCents,
    unrestrictedUsdCents: cash.unrestrictedUsdCents,
    totalUninsuredUsdCents: conc.totalUninsuredUsdCents,
    insuredRatioBps: conc.insuredRatioBps,
    weightedAverageYieldBps: cash.weightedAverageYieldBps,
    runwayMonths: forecast.runwayMonths,
    covenantStatus: covenants.overallStatus,
    covenantBreaches: covenants.breachCount,
    concentrationBreaches: conc.breachCount,
    recommendations: conc.recommendations,
    triggeredBy: actorLabel(actor),
    ts: new Date().toISOString(),
    certificate: cert,
  };

  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];
  state.radarHistory.unshift(record);
  if (state.radarHistory.length > 50) state.radarHistory = state.radarHistory.slice(0, 50);
  state.radarLastRunByScope[scopeKey] = record.ts;

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    entityId: entityId || null,
    targetId: record.id,
    details: { postureGrade, postureScore, covenantBreaches: covenants.breachCount, concentrationBreaches: conc.breachCount },
  });

  return record;
}

function createPortalInvite(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  const pin = String(input.pin || String(100000 + crypto.randomInt(899999))).trim();
  if (pin.length < 6) {
    const err = new Error('Portal PIN must be at least 6 characters');
    err.status = 400;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }
  const invite = {
    id: input.id || `inv_${crypto.randomBytes(5).toString('hex')}`,
    entityId,
    recipientName: String(input.recipientName || 'Board / Lender Representative').trim(),
    recipientOrg: String(input.recipientOrg || 'Venture Debt Lender').trim(),
    recipientEmail: String(input.recipientEmail || 'covenants@lender.example').trim(),
    pinHash: hashPin(pin),
    active: true,
    expiresAt:
      input.expiresAt ||
      new Date(Date.now() + Number(input.expiresInDays || 30) * 86400 * 1000).toISOString(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);

  appendAudit(state, {
    action: 'portal.invite_created',
    actor,
    entityId,
    targetId: invite.id,
    details: { recipientOrg: invite.recipientOrg, recipientName: invite.recipientName },
  });

  return {
    id: invite.id,
    entityId: invite.entityId,
    recipientName: invite.recipientName,
    recipientOrg: invite.recipientOrg,
    recipientEmail: invite.recipientEmail,
    pin, // shown once on creation
    expiresAt: invite.expiresAt,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || !invite.active) {
    const err = new Error('Invalid or inactive portal invite');
    err.status = 401;
    err.code = 'PORTAL_AUTH_FAILED';
    throw err;
  }
  if (new Date(invite.expiresAt).getTime() <= Date.now()) {
    const err = new Error('Portal invite has expired');
    err.status = 401;
    err.code = 'PORTAL_INVITE_EXPIRED';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid portal PIN');
    err.status = 401;
    err.code = 'PORTAL_AUTH_FAILED';
    throw err;
  }

  const session = issuePortalToken(state, {
    inviteId: invite.id,
    entityId: invite.entityId,
    recipientName: invite.recipientName,
    recipientOrg: invite.recipientOrg,
  });

  appendAudit(state, {
    action: 'portal.session_authenticated',
    actor: `${invite.recipientName} (${invite.recipientOrg})`,
    entityId: invite.entityId,
    targetId: session.jti,
    details: { inviteId: invite.id },
  });

  return {
    token: session.token,
    jti: session.jti,
    expiresAt: session.expiresAt,
    entityId: invite.entityId,
    recipientName: invite.recipientName,
    recipientOrg: invite.recipientOrg,
  };
}

function revokePortalSession(state, jti, actor = 'system') {
  const sec = ensureSigningKeys(state);
  if (!jti || typeof jti !== 'string') {
    const err = new Error('jti is required');
    err.status = 400;
    err.code = 'MISSING_JTI';
    throw err;
  }
  if (!sec.revokedPortalJtis.includes(jti)) {
    sec.revokedPortalJtis.push(jti);
  }
  appendAudit(state, {
    action: 'portal.session_revoked',
    actor,
    targetId: jti,
    details: { jti },
  });
  return { revoked: true, jti };
}

/**
 * Zero-Leakage Board & Lender Covenant Package — strictly scoped to claims.entityId.
 * Never exposes API keys, webhook secrets, vault KEKs/ciphertexts, raw bank account numbers,
 * or other legal entities.
 */
function buildPortalPackage(state, claims) {
  const entityId = claims.entityId;
  const entity = (state.entities || []).find((e) => e.id === entityId);
  const cash = summarizeCashPosition(state, entityId);
  const conc = analyzeConcentration(state, entityId);
  const forecast = build13WeekForecast(state, { entityId, scenario: 'BASE' });
  const scenarios = buildScenarioMatrix(state, entityId);
  const covenants = evaluateCovenants(state, entityId);

  const certifiedPackages = (state.covenantCertifications || [])
    .filter((c) => c.entityId === entityId && c.status === 'CERTIFIED')
    .map((c) => ({
      id: c.id,
      periodYm: c.periodYm,
      facilityId: c.facilityId,
      overallStatus: c.overallStatus,
      unrestrictedUsdCents: c.unrestrictedUsdCents,
      insuredRatioBps: c.insuredRatioBps,
      certifiedBy: c.certifiedBy,
      certifiedAt: c.certifiedAt,
      certificateToken: c.certificate ? c.certificate.token : null,
    }));

  const comments = (state.portalComments || []).filter((cm) => cm.entityId === entityId);

  return {
    scope: 'BOARD_LENDER_COVENANT_PORTAL',
    viewer: {
      recipientName: claims.recipientName,
      recipientOrg: claims.recipientOrg,
      jti: claims.jti,
    },
    entity: entity
      ? { id: entity.id, name: entity.name, jurisdiction: entity.jurisdiction, functionalCurrency: entity.functionalCurrency }
      : { id: entityId },
    liquiditySummary: {
      asOf: cash.asOf,
      totalUsdCents: cash.totalUsdCents,
      unrestrictedUsdCents: cash.unrestrictedUsdCents,
      restrictedUsdCents: cash.restrictedUsdCents,
      weightedAverageYieldBps: cash.weightedAverageYieldBps,
      annualizedInterestIncomeUsdCents: cash.annualizedInterestIncomeUsdCents,
      accountCount: cash.accountCount,
    },
    concentrationSummary: {
      totalInsuredUsdCents: conc.totalInsuredUsdCents,
      totalUninsuredUsdCents: conc.totalUninsuredUsdCents,
      insuredRatioBps: conc.insuredRatioBps,
      maxBankShareBps: conc.maxBankShareBps,
      breachCount: conc.breachCount,
      exposures: conc.exposures.map((e) => ({
        institutionName: e.institutionName,
        creditRating: e.creditRating,
        totalUsdCents: e.totalUsdCents,
        insuredUsdCents: e.insuredUsdCents,
        uninsuredUsdCents: e.uninsuredUsdCents,
        portfolioShareBps: e.portfolioShareBps,
        status: e.status,
      })),
    },
    runwaySummary: {
      runwayMonths: forecast.runwayMonths,
      runwayWeeks: forecast.runwayWeeks,
      runwayStatus: forecast.runwayStatus,
      avgMonthlyNetBurnCents: forecast.avgMonthlyNetBurnCents,
      lowestCashCents: forecast.lowestCashCents,
      lowestCashWeek: forecast.lowestCashWeek,
      scenarios,
    },
    covenantSummary: covenants,
    certifiedPackages,
    comments,
  };
}

function addPortalComment(state, claims, message) {
  const text = String(message || '').trim();
  if (!text) {
    const err = new Error('Comment message cannot be empty');
    err.status = 400;
    err.code = 'EMPTY_COMMENT';
    throw err;
  }
  const comment = {
    id: `pcm_${crypto.randomBytes(5).toString('hex')}`,
    entityId: claims.entityId,
    inviteId: claims.inviteId,
    authorName: claims.recipientName,
    authorOrg: claims.recipientOrg,
    message: text.slice(0, 1000),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalComments)) state.portalComments = [];
  state.portalComments.push(comment);
  appendAudit(state, {
    action: 'portal.comment_posted',
    actor: `${claims.recipientName} (${claims.recipientOrg})`,
    entityId: claims.entityId,
    targetId: comment.id,
    details: { length: comment.message.length },
  });
  return comment;
}

module.exports = {
  ROLE_PERMISSIONS,
  RADAR_COOLDOWN_MS,
  authenticateApiKey,
  hasPermission,
  canAccessEntity,
  createApiKeyRecord,
  proposeWaiver,
  approveWaiver,
  runRadarSweep,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalSession,
  buildPortalPackage,
  addPortalComment,
};
