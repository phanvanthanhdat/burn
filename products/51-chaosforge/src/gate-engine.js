'use strict';

const {
  randomId,
  normalizeSlug,
  parseIsoTimestampMs,
  signEd25519Certificate,
} = require('./security');

function makeError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  err.error = message;
  Object.assign(err, extra);
  return err;
}

function actorEmail(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.email || actor.name || actor.id || 'system');
}

function requestBlastRadiusWaiver(store, input = {}, actor = 'system') {
  const gd = store.state.gameDays.find((g) => g.id === input.gameDayId);
  if (!gd) {
    throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${input.gameDayId}" not found`);
  }

  const justification = String(input.justification || '').trim();
  if (justification.length < 10) {
    throw makeError(
      400,
      'INVALID_WAIVER_JUSTIFICATION',
      'Waiver justification must be at least 10 characters'
    );
  }

  const ttlHours = Math.max(1, Math.min(720, Number(input.ttlHours ?? 48) || 48));
  const nowMs = Date.now();
  const requestedAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlHours * 3600 * 1000).toISOString();
  const requesterEmail = actorEmail(actor);

  const waiver = {
    id: randomId('wav', 8),
    gameDayId: gd.id,
    referenceCode: gd.referenceCode,
    serviceSlug: gd.serviceSlug,
    planSha256: gd.planSha256,
    blastRadiusPct: gd.blastRadius ? gd.blastRadius.effectiveBlastRadiusPct : 0,
    riskLevel: gd.blastRadius ? gd.blastRadius.riskLevel : 'HIGH',
    justification,
    ttlHours,
    expiresAt,
    status: 'pending',
    requestedByEmail: requesterEmail,
    requestedByRole: actor && typeof actor === 'object' ? actor.role || 'unknown' : 'system',
    requestedAt,
    decidedByEmail: null,
    decidedByRole: null,
    decidedAt: null,
    decisionNotes: null,
    certId: null,
    certToken: null,
  };

  store.state.waivers.push(waiver);
  store.appendAudit('WAIVER_REQUESTED', requesterEmail, {
    waiverId: waiver.id,
    gameDayId: waiver.gameDayId,
    serviceSlug: waiver.serviceSlug,
    planSha256: waiver.planSha256,
    expiresAt: waiver.expiresAt,
  });
  store.save();

  return waiver;
}

function decideBlastRadiusWaiver(store, waiverId, input = {}, actor = 'system') {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
  }
  if (waiver.status !== 'pending') {
    throw makeError(
      409,
      'WAIVER_ALREADY_DECIDED',
      `Waiver "${waiverId}" has already been decided (${waiver.status})`
    );
  }

  const deciderEmail = actorEmail(actor);
  if (
    String(deciderEmail).trim().toLowerCase() ===
    String(waiver.requestedByEmail || '').trim().toLowerCase()
  ) {
    throw makeError(
      409,
      'SELF_APPROVAL_FORBIDDEN',
      'Dual-Control SoD violation: requester cannot approve or decide their own blast-radius waiver'
    );
  }

  const decision = String(input.decision || '').trim().toLowerCase();
  if (decision !== 'approved' && decision !== 'rejected') {
    throw makeError(
      400,
      'INVALID_WAIVER_DECISION',
      'Waiver decision must be "approved" or "rejected"'
    );
  }

  waiver.status = decision;
  waiver.decidedByEmail = deciderEmail;
  waiver.decidedByRole = actor && typeof actor === 'object' ? actor.role || 'unknown' : 'system';
  waiver.decidedAt = new Date().toISOString();
  waiver.decisionNotes = String(input.decisionNotes || input.notes || '').trim();

  let certificate = null;
  if (decision === 'approved') {
    const signingKey = store.getActiveSigningKey();
    certificate = signEd25519Certificate(
      'CFWA1',
      {
        waiverId: waiver.id,
        gameDayId: waiver.gameDayId,
        serviceSlug: waiver.serviceSlug,
        planSha256: waiver.planSha256,
        requestedByEmail: waiver.requestedByEmail,
        decidedByEmail: deciderEmail,
        expiresAt: waiver.expiresAt,
        justification: waiver.justification,
      },
      signingKey,
      { expiresAt: waiver.expiresAt }
    );
    store.recordCertificate(certificate);
    waiver.certId = certificate.certId;
    waiver.certToken = certificate.token;
  }

  store.appendAudit('WAIVER_DECIDED', deciderEmail, {
    waiverId: waiver.id,
    gameDayId: waiver.gameDayId,
    serviceSlug: waiver.serviceSlug,
    decision,
    requestedByEmail: waiver.requestedByEmail,
    decidedByEmail: deciderEmail,
    certId: certificate ? certificate.certId : null,
  });
  store.save();

  return { waiver, certificate };
}

function evaluateResilienceGate(store, input = {}, actor = 'system') {
  const serviceSlug = normalizeSlug(input.serviceSlug);
  const service = store.state.services.find((s) => s.slug === serviceSlug);
  if (!service) {
    throw makeError(404, 'SERVICE_NOT_FOUND', `Service "${input.serviceSlug}" not found`);
  }

  const nowMs = Number(input.nowMs) || Date.now();
  const workspace = store.state.workspace;
  const defaultCadence =
    service.tier === 'tier-0'
      ? workspace.defaultTier0CadenceDays
      : service.tier === 'tier-1'
        ? workspace.defaultTier1CadenceDays
        : workspace.defaultTier2CadenceDays;
  const cadenceDays = Number(input.maxAgeDays) > 0 ? Number(input.maxAgeDays) : defaultCadence;
  const requireZeroCriticalFindings = input.requireZeroCriticalFindings !== false;

  const verifiedGameDays = store.state.gameDays
    .filter(
      (gd) =>
        gd.serviceSlug === service.slug &&
        gd.status === 'completed' &&
        gd.steadyStateRecovered === true &&
        gd.rollbackVerified === true &&
        Boolean(gd.completionCertId)
    )
    .sort((a, b) => (parseIsoTimestampMs(b.completedAt) || 0) - (parseIsoTimestampMs(a.completedAt) || 0));

  const latestGd = verifiedGameDays[0] || null;
  const latestCompletedMs = latestGd ? parseIsoTimestampMs(latestGd.completedAt) : null;
  const daysSinceLastGameDay =
    latestCompletedMs !== null
      ? Math.max(0, Math.round(((nowMs - latestCompletedMs) / 86400000) * 100) / 100)
      : null;

  const reasons = [];
  if (!latestGd || daysSinceLastGameDay === null || daysSinceLastGameDay > cadenceDays) {
    reasons.push('MISSING_OR_STALE_GAMEDAY_EVIDENCE');
  }

  const openCriticalFindings = store.state.actionItems.filter(
    (a) =>
      a.serviceSlug === service.slug &&
      a.status === 'open' &&
      (a.severity === 'critical' || a.severity === 'high')
  );
  if (requireZeroCriticalFindings && openCriticalFindings.length > 0) {
    reasons.push('OPEN_CRITICAL_RESILIENCE_FINDINGS');
  }

  if (input.failOnKillSwitch === true && workspace.globalKillSwitchActive) {
    reasons.push('GLOBAL_KILL_SWITCH_ACTIVE');
  }

  const evaluator = actorEmail(actor);
  const evaluation = {
    id: randomId('gate', 8),
    serviceSlug: service.slug,
    serviceTier: service.tier,
    environment: service.environment,
    decision: reasons.length === 0 ? 'PASS' : 'BLOCKED',
    passed: reasons.length === 0,
    reasons,
    cadenceDays,
    daysSinceLastGameDay,
    latestGameDayId: latestGd ? latestGd.id : null,
    latestGameDayCertId: latestGd ? latestGd.completionCertId : null,
    openCriticalFindingsCount: openCriticalFindings.length,
    openCriticalFindingIds: openCriticalFindings.map((a) => a.id),
    globalKillSwitchActive: Boolean(workspace.globalKillSwitchActive),
    evaluatedBy: evaluator,
    evaluatedAt: new Date(nowMs).toISOString(),
  };

  store.state.gateEvaluations.push(evaluation);
  store.appendAudit('RESILIENCE_GATE_EVALUATED', evaluator, {
    evaluationId: evaluation.id,
    serviceSlug: service.slug,
    decision: evaluation.decision,
    reasons: evaluation.reasons,
    enforce: Boolean(input.enforce),
  });
  store.save();

  if (reasons.length > 0 && input.enforce === true) {
    throw makeError(
      409,
      'RESILIENCE_GATE_BLOCKED',
      'Service failed DORA/SOC2 resilience compliance gate',
      { evaluation }
    );
  }

  return evaluation;
}

module.exports = {
  requestBlastRadiusWaiver,
  decideBlastRadiusWaiver,
  evaluateResilienceGate,
};
