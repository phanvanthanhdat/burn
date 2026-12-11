'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  canonicalJson,
  normalizeSlug,
  parseIsoTimestampMs,
  signEd25519Certificate,
} = require('./security');
const { computeBlastRadius, checkActiveFreezeWindow } = require('./topology-engine');

const FAULT_TYPES = Object.freeze([
  'latency_injection',
  'packet_loss',
  'pod_kill',
  'az_failover',
  'db_failover',
  'dependency_blackhole',
  'cpu_stress',
  'dns_timeout',
]);

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);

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

function createScenario(store, input = {}, actor = 'system') {
  const name = String(input.name || '').trim();
  if (!name) {
    throw makeError(400, 'INVALID_SCENARIO_NAME', 'Scenario name is required');
  }

  const faultType = String(input.faultType || '').trim();
  if (!FAULT_TYPES.includes(faultType)) {
    throw makeError(
      400,
      'INVALID_FAULT_TYPE',
      `faultType must be one of: ${FAULT_TYPES.join(', ')}`
    );
  }

  const creator = actorEmail(actor);
  const code = String(
    input.code || normalizeSlug(name).toUpperCase().replace(/-/g, '_')
  ).trim();

  const scenario = {
    id: randomId('scn', 8),
    code,
    name,
    faultType,
    targetTier: String(input.targetTier || 'tier-1').toLowerCase(),
    defaultParameters: sanitizeObject(input.defaultParameters || {}),
    hypothesisTemplate: String(
      input.hypothesisTemplate ||
        'Service maintains steady-state SLOs and recovers automatically within RTO/RPO targets.'
    ).trim(),
    rollbackRunbookTemplate: String(
      input.rollbackRunbookTemplate ||
        '1. Halt fault injection agent. 2. Restore normal traffic routing. 3. Verify error rate and p99 latency return to baseline.'
    ).trim(),
    doraControls:
      Array.isArray(input.doraControls) && input.doraControls.length > 0
        ? input.doraControls.map(String)
        : ['DORA-ART24', 'SOC2-A1.3'],
    createdBy: creator,
    createdAt: new Date().toISOString(),
  };

  store.state.scenarios.push(scenario);
  store.appendAudit('SCENARIO_CREATED', creator, {
    scenarioId: scenario.id,
    code: scenario.code,
    faultType: scenario.faultType,
  });
  store.save();

  return scenario;
}

function createGameDay(store, input = {}, actor = 'system') {
  const serviceSlug = normalizeSlug(input.serviceSlug);
  const service = store.state.services.find((s) => s.slug === serviceSlug);
  if (!service) {
    throw makeError(404, 'SERVICE_NOT_FOUND', `Service "${input.serviceSlug}" not found`);
  }

  let scenario = null;
  if (input.scenarioId) {
    scenario = store.state.scenarios.find((s) => s.id === input.scenarioId) || null;
    if (!scenario) {
      throw makeError(404, 'SCENARIO_NOT_FOUND', `Scenario "${input.scenarioId}" not found`);
    }
  }

  const faultType = String(input.faultType || (scenario && scenario.faultType) || '').trim();
  if (!FAULT_TYPES.includes(faultType)) {
    throw makeError(
      400,
      'INVALID_FAULT_TYPE',
      `faultType must be one of: ${FAULT_TYPES.join(', ')}`
    );
  }

  const title = String(input.title || `${service.name} — ${faultType} GameDay`).trim();
  if (!title) {
    throw makeError(400, 'INVALID_GAMEDAY_TITLE', 'GameDay title is required');
  }

  const faultParameters = sanitizeObject(
    input.faultParameters !== undefined
      ? input.faultParameters
      : scenario
        ? scenario.defaultParameters
        : {}
  );

  const injectedPct = Math.min(100, Math.max(1, Number(input.injectedPct ?? 25) || 25));

  const steadyStateHypothesis = String(
    input.steadyStateHypothesis !== undefined
      ? input.steadyStateHypothesis
      : scenario
        ? scenario.hypothesisTemplate
        : 'Steady-state error rate, p99 latency, and availability remain within defined guardrails.'
  ).trim();

  const rollbackRunbook =
    input.rollbackRunbook !== undefined
      ? String(input.rollbackRunbook).trim()
      : scenario
        ? scenario.rollbackRunbookTemplate
        : '';

  const rawGuardrails = input.guardrails || {};
  const guardrails = {
    maxErrorRatePct: Number(rawGuardrails.maxErrorRatePct ?? 2.0),
    maxP99LatencyMs: Number(rawGuardrails.maxP99LatencyMs ?? 800),
    minAvailabilityPct: Number(rawGuardrails.minAvailabilityPct ?? 99.5),
    maxDurationMinutes: Number(rawGuardrails.maxDurationMinutes ?? 30),
  };

  const doraControls =
    Array.isArray(input.doraControls) && input.doraControls.length > 0
      ? input.doraControls.map(String)
      : scenario && Array.isArray(scenario.doraControls) && scenario.doraControls.length > 0
        ? [...scenario.doraControls]
        : ['DORA-ART24', 'DORA-ART25', 'SOC2-A1.3'];

  const scheduledMs = input.scheduledAt ? parseIsoTimestampMs(input.scheduledAt) : Date.now();
  const scheduledAt = new Date(scheduledMs || Date.now()).toISOString();

  const blastRadius = computeBlastRadius(store, service.slug, injectedPct);
  const planSha256 = sha256Hex(
    canonicalJson({
      serviceSlug: service.slug,
      faultType,
      faultParameters,
      injectedPct,
      guardrails,
      rollbackRunbook,
    })
  );

  const requiresDualControlWaiver = Boolean(
    blastRadius.riskLevel === 'HIGH' ||
      blastRadius.riskLevel === 'CRITICAL' ||
      blastRadius.effectiveBlastRadiusPct > store.state.workspace.maxUnwaivedBlastRadiusPct ||
      (service.environment === 'production' && service.tier === 'tier-0')
  );

  const creator = actorEmail(actor);
  const nowIso = new Date().toISOString();
  const seqNum = String(store.state.gameDays.length + 1).padStart(4, '0');
  const referenceCode = `GD-${new Date().getUTCFullYear()}-${seqNum}`;

  const gameDay = {
    id: randomId('gd', 8),
    referenceCode,
    serviceSlug: service.slug,
    serviceName: service.name,
    tier: service.tier,
    environment: service.environment,
    scenarioId: scenario ? scenario.id : null,
    title,
    faultType,
    faultParameters,
    injectedPct,
    steadyStateHypothesis,
    rollbackRunbook,
    guardrails,
    doraControls,
    scheduledAt,
    blastRadius,
    planSha256,
    requiresDualControlWaiver,
    status: 'scheduled',
    telemetrySamples: [],
    auditorObservations: [],
    breakGlassOverride: false,
    breakGlassJustification: null,
    approvedWaiverId: null,
    startedAt: null,
    startedBy: null,
    completedAt: null,
    completedBy: null,
    abortedAt: null,
    abortedBy: null,
    abortTrigger: null,
    abortReason: null,
    mttdSeconds: null,
    mttrSeconds: null,
    steadyStateRecovered: null,
    rollbackVerified: null,
    summary: null,
    completionCertId: null,
    completionCertToken: null,
    abortCertId: null,
    abortCertToken: null,
    createdBy: creator,
    createdAt: nowIso,
  };

  store.state.gameDays.push(gameDay);
  store.appendAudit('GAMEDAY_CREATED', creator, {
    gameDayId: gameDay.id,
    referenceCode: gameDay.referenceCode,
    serviceSlug: gameDay.serviceSlug,
    faultType: gameDay.faultType,
    riskLevel: blastRadius.riskLevel,
    effectiveBlastRadiusPct: blastRadius.effectiveBlastRadiusPct,
    requiresDualControlWaiver,
    planSha256,
  });
  store.save();

  return gameDay;
}

function evaluatePreFlightSafetyGate(store, gameDayId, opts = {}) {
  const gd = store.state.gameDays.find((g) => g.id === gameDayId);
  if (!gd) {
    throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${gameDayId}" not found`);
  }

  const nowMs = Number(opts.nowMs) || Date.now();
  const blastRadius = computeBlastRadius(store, gd.serviceSlug, gd.injectedPct);
  const reasons = [];

  if (store.state.workspace.globalKillSwitchActive) {
    reasons.push('GLOBAL_KILL_SWITCH_ACTIVE');
  }

  const activeFreeze = checkActiveFreezeWindow(store, gd.environment, nowMs);
  if (activeFreeze) {
    reasons.push('ACTIVE_FREEZE_WINDOW');
  }

  if (!gd.rollbackRunbook || gd.rollbackRunbook.trim().length < 10) {
    reasons.push('MISSING_ROLLBACK_RUNBOOK');
  }

  let approvedWaiverId = null;
  if (gd.requiresDualControlWaiver) {
    const approvedWaiver =
      store.state.waivers.find((w) => {
        if (w.status !== 'approved') return false;
        if (w.gameDayId !== gd.id) return false;
        if (w.planSha256 !== gd.planSha256) return false;
        if (w.expiresAt) {
          const expMs = parseIsoTimestampMs(w.expiresAt);
          if (expMs !== null && expMs <= nowMs) {
            return false;
          }
        }
        return true;
      }) || null;

    if (approvedWaiver) {
      approvedWaiverId = approvedWaiver.id;
    } else {
      reasons.push('DUAL_CONTROL_WAIVER_REQUIRED');
    }
  }

  return {
    gameDayId: gd.id,
    serviceSlug: gd.serviceSlug,
    decision: reasons.length === 0 ? 'PASS' : 'BLOCKED',
    reasons,
    blastRadius,
    approvedWaiverId,
    activeFreezeWindow: activeFreeze,
    globalKillSwitchActive: Boolean(store.state.workspace.globalKillSwitchActive),
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function startGameDay(store, gameDayId, input = {}, actor = 'system') {
  const gd = store.state.gameDays.find((g) => g.id === gameDayId);
  if (!gd) {
    throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${gameDayId}" not found`);
  }

  if (gd.status !== 'scheduled') {
    throw makeError(
      409,
      'INVALID_GAMEDAY_STATE',
      `GameDay must be in "scheduled" state to start (current: "${gd.status}")`
    );
  }

  const gate = evaluatePreFlightSafetyGate(store, gameDayId, { nowMs: input.nowMs });
  let usedBreakGlass = false;
  let breakGlassJustification = null;

  if (gate.decision === 'BLOCKED') {
    if (gate.reasons.includes('GLOBAL_KILL_SWITCH_ACTIVE')) {
      throw makeError(
        409,
        'GAMEDAY_SAFETY_GATE_BLOCKED',
        'Pre-flight safety gate blocked GameDay launch: global kill-switch is active and cannot be overridden',
        { gate }
      );
    }

    const isAdmin = actor && typeof actor === 'object' && actor.role === 'admin';
    const justification = String(input.breakGlassJustification || '').trim();
    const canBypass =
      isAdmin && input.breakGlassOverride === true && justification.length >= 10;

    if (!canBypass) {
      throw makeError(
        409,
        'GAMEDAY_SAFETY_GATE_BLOCKED',
        'Pre-flight safety gate blocked GameDay launch',
        { gate }
      );
    }

    usedBreakGlass = true;
    breakGlassJustification = justification;
  }

  const starter = actorEmail(actor);
  gd.status = 'running';
  gd.startedAt = new Date().toISOString();
  gd.startedBy = starter;
  gd.approvedWaiverId = gate.approvedWaiverId;
  gd.breakGlassOverride = usedBreakGlass;
  gd.breakGlassJustification = breakGlassJustification;

  store.appendAudit('GAMEDAY_STARTED', starter, {
    gameDayId: gd.id,
    referenceCode: gd.referenceCode,
    serviceSlug: gd.serviceSlug,
    gateDecision: gate.decision,
    approvedWaiverId: gate.approvedWaiverId,
    breakGlassOverride: usedBreakGlass,
    breakGlassJustification,
  });
  store.save();

  return { gameDay: gd, gate };
}

function executeAbort(store, gd, input = {}, actor = 'system') {
  const operator = actorEmail(actor);
  gd.status = 'aborted';
  gd.abortedAt = new Date().toISOString();
  gd.abortedBy = operator;
  gd.abortTrigger = String(input.abortTrigger || 'MANUAL_KILL_SWITCH');
  gd.abortReason = String(input.reason || 'Operator triggered emergency kill-switch');
  gd.rollbackVerified = input.rollbackVerified !== false;

  const signingKey = store.getActiveSigningKey();
  const certificate = signEd25519Certificate(
    'CFAB1',
    {
      gameDayId: gd.id,
      referenceCode: gd.referenceCode,
      serviceSlug: gd.serviceSlug,
      environment: gd.environment,
      abortTrigger: gd.abortTrigger,
      abortReason: gd.abortReason,
      rollbackVerified: gd.rollbackVerified,
      abortedBy: gd.abortedBy,
      planSha256: gd.planSha256,
      blastRadiusPct: gd.blastRadius ? gd.blastRadius.effectiveBlastRadiusPct : 0,
    },
    signingKey
  );

  store.recordCertificate(certificate);
  gd.abortCertId = certificate.certId;
  gd.abortCertToken = certificate.token;

  store.appendAudit('GAMEDAY_ABORTED', operator, {
    gameDayId: gd.id,
    referenceCode: gd.referenceCode,
    serviceSlug: gd.serviceSlug,
    abortTrigger: gd.abortTrigger,
    abortReason: gd.abortReason,
    rollbackVerified: gd.rollbackVerified,
    certId: certificate.certId,
  });
  store.save();

  return { gameDay: gd, certificate };
}

function abortGameDay(store, gameDayId, input = {}, actor = 'system') {
  const gd = store.state.gameDays.find((g) => g.id === gameDayId);
  if (!gd) {
    throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${gameDayId}" not found`);
  }
  if (gd.status !== 'running') {
    throw makeError(
      409,
      'INVALID_GAMEDAY_STATE',
      `GameDay must be in "running" state to abort (current: "${gd.status}")`
    );
  }
  return executeAbort(store, gd, input, actor);
}

function createActionItem(store, input = {}, actor = 'system') {
  const title = String(input.title || '').trim();
  if (!title) {
    throw makeError(400, 'INVALID_ACTION_ITEM', 'Action item title is required');
  }

  const severity = String(input.severity || 'medium').toLowerCase();
  if (!VALID_SEVERITIES.has(severity)) {
    throw makeError(
      400,
      'INVALID_SEVERITY',
      'Severity must be critical, high, medium, or low'
    );
  }

  let serviceSlug = input.serviceSlug ? normalizeSlug(input.serviceSlug) : null;
  const gameDayId = input.gameDayId || null;
  if (!serviceSlug && gameDayId) {
    const linked = store.state.gameDays.find((g) => g.id === gameDayId);
    if (linked) {
      serviceSlug = linked.serviceSlug;
    }
  }

  const creator = actorEmail(actor);
  const item = {
    id: randomId('act', 8),
    gameDayId,
    serviceSlug,
    severity,
    status: 'open',
    title,
    description: String(input.description || '').trim(),
    ownerEmail: String(input.ownerEmail || creator).trim(),
    remediationNotes: null,
    createdBy: creator,
    createdAt: new Date().toISOString(),
    resolvedAt: null,
    resolvedBy: null,
  };

  store.state.actionItems.push(item);
  store.appendAudit('ACTION_ITEM_CREATED', creator, {
    actionItemId: item.id,
    gameDayId: item.gameDayId,
    serviceSlug: item.serviceSlug,
    severity: item.severity,
    title: item.title,
  });
  store.save();

  return item;
}

function resolveActionItem(store, actionItemId, input = {}, actor = 'system') {
  const item = store.state.actionItems.find((a) => a.id === actionItemId);
  if (!item) {
    throw makeError(404, 'ACTION_ITEM_NOT_FOUND', `Action item "${actionItemId}" not found`);
  }
  if (item.status === 'resolved') {
    throw makeError(
      409,
      'ACTION_ITEM_ALREADY_RESOLVED',
      `Action item "${actionItemId}" is already resolved`
    );
  }

  const resolver = actorEmail(actor);
  item.status = 'resolved';
  item.remediationNotes = String(
    input.remediationNotes || input.notes || 'Remediated and verified'
  ).trim();
  item.resolvedAt = new Date().toISOString();
  item.resolvedBy = resolver;

  store.appendAudit('ACTION_ITEM_RESOLVED', resolver, {
    actionItemId: item.id,
    serviceSlug: item.serviceSlug,
    severity: item.severity,
    remediationNotes: item.remediationNotes,
  });
  store.save();

  return item;
}

function ingestTelemetrySample(store, gameDayId, sampleInput = {}, actor = 'system') {
  const gd = store.state.gameDays.find((g) => g.id === gameDayId);
  if (!gd) {
    throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${gameDayId}" not found`);
  }
  if (gd.status !== 'running' && gd.status !== 'scheduled') {
    throw makeError(
      409,
      'INVALID_GAMEDAY_STATE',
      `Cannot ingest telemetry for GameDay in "${gd.status}" state`
    );
  }

  const sample = {
    id: randomId('tel', 8),
    timestamp: sampleInput.timestamp || new Date().toISOString(),
    phase: sampleInput.phase || (gd.status === 'running' ? 'injection' : 'baseline'),
    errorRatePct: Number(sampleInput.errorRatePct ?? 0),
    p99LatencyMs: Number(sampleInput.p99LatencyMs ?? 0),
    availabilityPct: Number(sampleInput.availabilityPct ?? 100),
    saturationPct: Number(sampleInput.saturationPct ?? 0),
    note: String(sampleInput.note || ''),
  };

  gd.telemetrySamples.push(sample);

  const breachedGuardrails = [];
  if (gd.status === 'running') {
    if (sample.errorRatePct > gd.guardrails.maxErrorRatePct) {
      breachedGuardrails.push('ERROR_RATE_BREACH');
    }
    if (sample.p99LatencyMs > gd.guardrails.maxP99LatencyMs) {
      breachedGuardrails.push('P99_LATENCY_BREACH');
    }
    if (sample.availabilityPct < gd.guardrails.minAvailabilityPct) {
      breachedGuardrails.push('AVAILABILITY_BREACH');
    }

    if (breachedGuardrails.length > 0) {
      const { certificate } = executeAbort(
        store,
        gd,
        {
          abortTrigger: 'AUTO_GUARDRAIL_BREACH',
          rollbackVerified: true,
          reason: `Automated guardrail abort: ${breachedGuardrails.join(', ')}`,
        },
        actor
      );

      const actionItem = createActionItem(
        store,
        {
          gameDayId: gd.id,
          serviceSlug: gd.serviceSlug,
          severity: 'high',
          title: `Guardrail breach in ${gd.referenceCode}: ${breachedGuardrails.join(', ')}`,
          description: `Telemetry sample ${sample.id} exceeded safety thresholds (errorRate=${sample.errorRatePct}%, p99Latency=${sample.p99LatencyMs}ms, availability=${sample.availabilityPct}%).`,
        },
        actor
      );

      return {
        sample,
        autoAborted: true,
        breachedGuardrails,
        gameDay: gd,
        certificate,
        actionItem,
      };
    }
  }

  store.save();
  return {
    sample,
    autoAborted: false,
    breachedGuardrails: [],
    gameDay: gd,
  };
}

function activateGlobalKillSwitch(store, input = {}, actor = 'system') {
  const operator = actorEmail(actor);
  const reason = String(input.reason || 'Global emergency panic kill-switch activated').trim();
  const updatedAt = new Date().toISOString();

  store.state.workspace.globalKillSwitchActive = true;
  store.state.workspace.globalKillSwitchReason = reason;
  store.state.workspace.globalKillSwitchUpdatedAt = updatedAt;

  const runningGameDays = store.state.gameDays.filter((g) => g.status === 'running');
  const abortedGameDays = [];
  const certificates = [];

  for (const gd of runningGameDays) {
    const result = executeAbort(
      store,
      gd,
      {
        abortTrigger: 'GLOBAL_PANIC_KILL_SWITCH',
        rollbackVerified: true,
        reason,
      },
      actor
    );
    abortedGameDays.push(result.gameDay);
    certificates.push(result.certificate);
  }

  store.appendAudit('GLOBAL_KILL_SWITCH_ACTIVATED', operator, {
    reason,
    abortedCount: abortedGameDays.length,
    abortedGameDayIds: abortedGameDays.map((g) => g.id),
  });
  store.save();

  return {
    globalKillSwitchActive: true,
    reason,
    updatedAt,
    abortedGameDays,
    certificates,
  };
}

function releaseGlobalKillSwitch(store, input = {}, actor = 'system') {
  const operator = actorEmail(actor);
  const reason = String(input.reason || 'Cleared by operator').trim();
  const updatedAt = new Date().toISOString();

  store.state.workspace.globalKillSwitchActive = false;
  store.state.workspace.globalKillSwitchReason = reason;
  store.state.workspace.globalKillSwitchUpdatedAt = updatedAt;

  store.appendAudit('GLOBAL_KILL_SWITCH_RELEASED', operator, {
    reason,
    updatedAt,
  });
  store.save();

  return {
    globalKillSwitchActive: false,
    reason,
    updatedAt,
  };
}

function completeGameDay(store, gameDayId, input = {}, actor = 'system') {
  const gd = store.state.gameDays.find((g) => g.id === gameDayId);
  if (!gd) {
    throw makeError(404, 'GAMEDAY_NOT_FOUND', `GameDay "${gameDayId}" not found`);
  }
  if (gd.status !== 'running') {
    throw makeError(
      409,
      'INVALID_GAMEDAY_STATE',
      `GameDay must be in "running" state to complete (current: "${gd.status}")`
    );
  }

  const operator = actorEmail(actor);
  gd.mttdSeconds = Math.max(0, Number(input.mttdSeconds ?? 45));
  gd.mttrSeconds = Math.max(0, Number(input.mttrSeconds ?? 180));
  gd.steadyStateRecovered = input.steadyStateRecovered !== false;
  gd.rollbackVerified = input.rollbackVerified !== false;
  gd.summary = String(
    input.summary || 'Steady-state hypothesis validated; service recovered cleanly within RTO/RPO.'
  ).trim();
  gd.status = 'completed';
  gd.completedAt = new Date().toISOString();
  gd.completedBy = operator;

  const signingKey = store.getActiveSigningKey();
  const certificate = signEd25519Certificate(
    'CFGD1',
    {
      gameDayId: gd.id,
      referenceCode: gd.referenceCode,
      serviceSlug: gd.serviceSlug,
      tier: gd.tier,
      environment: gd.environment,
      faultType: gd.faultType,
      planSha256: gd.planSha256,
      blastRadiusPct: gd.blastRadius ? gd.blastRadius.effectiveBlastRadiusPct : 0,
      mttdSeconds: gd.mttdSeconds,
      mttrSeconds: gd.mttrSeconds,
      steadyStateRecovered: gd.steadyStateRecovered,
      rollbackVerified: gd.rollbackVerified,
      doraControls: gd.doraControls,
      completedBy: gd.completedBy,
      breakGlassOverride: Boolean(gd.breakGlassOverride),
    },
    signingKey
  );

  store.recordCertificate(certificate);
  gd.completionCertId = certificate.certId;
  gd.completionCertToken = certificate.token;

  const service = store.state.services.find((s) => s.slug === gd.serviceSlug);
  if (service) {
    service.lastVerifiedGameDayAt = gd.completedAt;
    service.lastGameDayId = gd.id;
    service.lastGameDayCertId = certificate.certId;
  }

  store.appendAudit('GAMEDAY_COMPLETED', operator, {
    gameDayId: gd.id,
    referenceCode: gd.referenceCode,
    serviceSlug: gd.serviceSlug,
    mttdSeconds: gd.mttdSeconds,
    mttrSeconds: gd.mttrSeconds,
    steadyStateRecovered: gd.steadyStateRecovered,
    rollbackVerified: gd.rollbackVerified,
    certId: certificate.certId,
  });
  store.save();

  return { gameDay: gd, certificate };
}

module.exports = {
  FAULT_TYPES,
  createScenario,
  createGameDay,
  evaluatePreFlightSafetyGate,
  startGameDay,
  ingestTelemetrySample,
  abortGameDay,
  completeGameDay,
  activateGlobalKillSwitch,
  releaseGlobalKillSwitch,
  createActionItem,
  resolveActionItem,
};
