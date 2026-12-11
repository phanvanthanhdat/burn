'use strict';

const {
  randomId,
  normalizeSlug,
  isValidSlug,
  parseIsoTimestampMs,
  signEd25519Certificate
} = require('./security');

const DEFAULT_MWMBR_TIERS = [
  {
    id: 'tier1_fast_page',
    name: 'Fast Burn (1h/5m @ 14.4x)',
    severity: 'CRITICAL',
    action: 'PAGE',
    longWindowMinutes: 60,
    shortWindowMinutes: 5,
    burnRateThreshold: 14.4,
    budgetConsumptionPercent: 2
  },
  {
    id: 'tier2_medium_page',
    name: 'Medium Burn (6h/30m @ 6.0x)',
    severity: 'HIGH',
    action: 'PAGE',
    longWindowMinutes: 360,
    shortWindowMinutes: 30,
    burnRateThreshold: 6.0,
    budgetConsumptionPercent: 5
  },
  {
    id: 'tier3_slow_ticket',
    name: 'Slow Burn (24h/2h @ 3.0x)',
    severity: 'MEDIUM',
    action: 'TICKET',
    longWindowMinutes: 1440,
    shortWindowMinutes: 120,
    burnRateThreshold: 3.0,
    budgetConsumptionPercent: 10
  },
  {
    id: 'tier4_sustained_ticket',
    name: 'Sustained Burn (72h/6h @ 1.0x)',
    severity: 'LOW',
    action: 'TICKET',
    longWindowMinutes: 4320,
    shortWindowMinutes: 360,
    burnRateThreshold: 1.0,
    budgetConsumptionPercent: 10
  }
];

function roundTo(num, decimals = 4) {
  if (!Number.isFinite(num)) return 0;
  const f = 10 ** decimals;
  return Math.round(num * f) / f;
}

function createService(
  store,
  { slug, name, tier = 'tier-1', ownerTeam = 'platform-sre', onCallEmail = 'oncall@company.com', description = '', actor = 'system' }
) {
  const normSlug = normalizeSlug(slug || name);
  if (!isValidSlug(normSlug)) {
    const err = new Error('Valid service slug is required (lowercase alphanumeric and hyphens)');
    err.statusCode = 400;
    err.code = 'INVALID_SERVICE_SLUG';
    throw err;
  }
  if (store.state.services.some((s) => s.slug === normSlug)) {
    const err = new Error(`Service "${normSlug}" already exists`);
    err.statusCode = 409;
    err.code = 'SERVICE_EXISTS';
    throw err;
  }
  const validTiers = ['tier-0', 'tier-1', 'tier-2', 'tier-3'];
  const svc = {
    id: randomId('svc'),
    slug: normSlug,
    name: String(name || normSlug).trim().slice(0, 100),
    tier: validTiers.includes(tier) ? tier : 'tier-1',
    ownerTeam: String(ownerTeam || 'platform-sre').trim().slice(0, 80),
    onCallEmail: String(onCallEmail || 'oncall@company.com').trim().slice(0, 120),
    description: String(description || '').trim().slice(0, 240),
    manualFreeze: false,
    manualFreezeReason: null,
    manualFreezeBy: null,
    manualFreezeAt: null,
    createdBy: actor,
    createdAt: new Date().toISOString()
  };
  store.state.services.push(svc);
  store.appendAudit({
    action: 'service.created',
    actor,
    resourceType: 'service',
    resourceId: svc.slug,
    details: { name: svc.name, tier: svc.tier, ownerTeam: svc.ownerTeam }
  });
  store.save();
  return svc;
}

function setServiceManualFreeze(store, serviceSlug, { frozen, reason = '', actor = 'system' }) {
  const svc = store.state.services.find((s) => s.slug === serviceSlug);
  if (!svc) {
    const err = new Error(`Service "${serviceSlug}" not found`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }
  svc.manualFreeze = Boolean(frozen);
  svc.manualFreezeReason = svc.manualFreeze ? String(reason || 'Manual SRE release freeze').slice(0, 240) : null;
  svc.manualFreezeBy = svc.manualFreeze ? actor : null;
  svc.manualFreezeAt = svc.manualFreeze ? new Date().toISOString() : null;
  store.appendAudit({
    action: svc.manualFreeze ? 'service.manual_freeze_enabled' : 'service.manual_freeze_cleared',
    actor,
    resourceType: 'service',
    resourceId: svc.slug,
    details: { frozen: svc.manualFreeze, reason: svc.manualFreezeReason }
  });
  store.save();
  return svc;
}

function normalizeMwmbrTiers(customTiers) {
  if (!Array.isArray(customTiers) || customTiers.length === 0) {
    return DEFAULT_MWMBR_TIERS.map((t) => ({ ...t }));
  }
  return customTiers.map((t, idx) => ({
    id: String(t.id || `tier_${idx + 1}`).slice(0, 48),
    name: String(t.name || `Burn Tier ${idx + 1}`).slice(0, 80),
    severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(String(t.severity || '').toUpperCase())
      ? String(t.severity).toUpperCase()
      : 'HIGH',
    action: String(t.action || 'PAGE').toUpperCase() === 'TICKET' ? 'TICKET' : 'PAGE',
    longWindowMinutes: Math.max(5, Number(t.longWindowMinutes) || 60),
    shortWindowMinutes: Math.max(1, Number(t.shortWindowMinutes) || 5),
    burnRateThreshold: Math.max(0.1, Number(t.burnRateThreshold) || 14.4),
    budgetConsumptionPercent: Math.max(0.1, Number(t.budgetConsumptionPercent) || 2)
  }));
}

function createSlo(
  store,
  {
    serviceSlug,
    name,
    sliType = 'availability',
    targetPercent = 99.9,
    windowDays = 30,
    budgetingMethod = 'occurrences',
    latencyThresholdMs = null,
    freezeThresholdPercent = 0,
    warningThresholdPercent = 20,
    blocking = true,
    description = '',
    mwmbrTiers = null,
    actor = 'system'
  }
) {
  const svc = store.state.services.find((s) => s.slug === serviceSlug);
  if (!svc) {
    const err = new Error(`Service "${serviceSlug}" not found`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }
  const target = Number(targetPercent);
  if (!Number.isFinite(target) || target <= 0 || target >= 100) {
    const err = new Error('targetPercent must be strictly between 0 and 100 (e.g. 99.9 or 99.95)');
    err.statusCode = 400;
    err.code = 'INVALID_SLO_TARGET';
    throw err;
  }
  const winDays = Number(windowDays);
  if (!Number.isFinite(winDays) || winDays < 1 || winDays > 365) {
    const err = new Error('windowDays must be between 1 and 365');
    err.statusCode = 400;
    err.code = 'INVALID_WINDOW_DAYS';
    throw err;
  }
  const validSliTypes = ['availability', 'latency', 'freshness', 'throughput', 'custom_ratio'];
  const validMethods = ['occurrences', 'timeslices'];
  const slo = {
    id: randomId('slo'),
    serviceSlug: svc.slug,
    name: String(name || `${svc.slug} ${sliType} SLO`).trim().slice(0, 120),
    sliType: validSliTypes.includes(sliType) ? sliType : 'availability',
    targetPercent: roundTo(target, 4),
    windowDays: Math.round(winDays),
    budgetingMethod: validMethods.includes(budgetingMethod) ? budgetingMethod : 'occurrences',
    latencyThresholdMs: latencyThresholdMs !== null && latencyThresholdMs !== undefined ? Number(latencyThresholdMs) : null,
    freezeThresholdPercent: Math.max(0, Math.min(99, Number(freezeThresholdPercent) || 0)),
    warningThresholdPercent: Math.max(1, Math.min(99, Number(warningThresholdPercent) || 20)),
    blocking: blocking !== false,
    description: String(description || '').trim().slice(0, 280),
    mwmbrTiers: normalizeMwmbrTiers(mwmbrTiers),
    budgetResetAt: null,
    createdBy: actor,
    createdAt: new Date().toISOString()
  };

  store.state.slos.push(slo);
  store.appendAudit({
    action: 'slo.created',
    actor,
    resourceType: 'slo',
    resourceId: slo.id,
    details: {
      serviceSlug: slo.serviceSlug,
      name: slo.name,
      targetPercent: slo.targetPercent,
      windowDays: slo.windowDays,
      budgetingMethod: slo.budgetingMethod
    }
  });
  store.save();
  return slo;
}

function importOpenSloSpec(store, spec, actor = 'system') {
  if (!spec || typeof spec !== 'object' || spec.kind !== 'SLO' || !spec.spec) {
    const err = new Error('Invalid OpenSLO document: expected kind "SLO" and spec block');
    err.statusCode = 400;
    err.code = 'INVALID_OPENSLO_SPEC';
    throw err;
  }
  const serviceSlug = normalizeSlug(spec.spec.service || (spec.metadata && spec.metadata.labels && spec.metadata.labels.service));
  if (!isValidSlug(serviceSlug)) {
    const err = new Error('OpenSLO spec.service must be a valid service slug');
    err.statusCode = 400;
    err.code = 'INVALID_OPENSLO_SERVICE';
    throw err;
  }
  if (!store.state.services.some((s) => s.slug === serviceSlug)) {
    createService(store, {
      slug: serviceSlug,
      name: serviceSlug,
      tier: 'tier-1',
      ownerTeam: (spec.metadata && spec.metadata.labels && spec.metadata.labels.team) || 'platform-sre',
      actor
    });
  }
  const objective = Array.isArray(spec.spec.objectives) && spec.spec.objectives[0] ? spec.spec.objectives[0] : {};
  let targetPercent = Number(objective.targetPercent);
  if (!Number.isFinite(targetPercent) && Number.isFinite(Number(objective.target))) {
    targetPercent = Number(objective.target) * 100;
  }
  if (!Number.isFinite(targetPercent)) targetPercent = 99.9;

  let windowDays = 30;
  const tw = Array.isArray(spec.spec.timeWindow) && spec.spec.timeWindow[0] ? spec.spec.timeWindow[0] : null;
  if (tw && typeof tw.duration === 'string') {
    const dayMatch = /^(\d+)d$/i.exec(tw.duration.trim());
    if (dayMatch) windowDays = Number(dayMatch[1]);
  }
  const method = String(spec.spec.budgetingMethod || 'Occurrences').toLowerCase() === 'timeslices' ? 'timeslices' : 'occurrences';
  return createSlo(store, {
    serviceSlug,
    name: (spec.metadata && (spec.metadata.displayName || spec.metadata.name)) || `${serviceSlug} OpenSLO`,
    sliType: (spec.metadata && spec.metadata.labels && spec.metadata.labels.sliType) || 'availability',
    targetPercent,
    windowDays,
    budgetingMethod: method,
    description: spec.spec.description || 'Imported from OpenSLO v1 specification',
    actor
  });
}

function createMaintenanceWindow(
  store,
  { serviceSlug, sloIds = [], title, startAt, endAt, reason = '', actor = 'system' }
) {
  const svc = store.state.services.find((s) => s.slug === serviceSlug);
  if (!svc) {
    const err = new Error(`Service "${serviceSlug}" not found`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }
  const startMs = parseIsoTimestampMs(startAt);
  const endMs = parseIsoTimestampMs(endAt);
  if (startMs === null || endMs === null || endMs <= startMs) {
    const err = new Error('Maintenance window requires valid ISO startAt and endAt with endAt > startAt');
    err.statusCode = 400;
    err.code = 'INVALID_MAINTENANCE_WINDOW';
    throw err;
  }
  const win = {
    id: randomId('mnt'),
    serviceSlug: svc.slug,
    sloIds: Array.isArray(sloIds) ? sloIds.map(String) : [],
    title: String(title || 'Scheduled Maintenance').trim().slice(0, 120),
    startAt: new Date(startMs).toISOString(),
    endAt: new Date(endMs).toISOString(),
    reason: String(reason || '').trim().slice(0, 240),
    createdBy: actor,
    createdAt: new Date().toISOString()
  };
  store.state.maintenanceWindows.push(win);
  store.appendAudit({
    action: 'maintenance.scheduled',
    actor,
    resourceType: 'maintenance_window',
    resourceId: win.id,
    details: { serviceSlug: win.serviceSlug, startAt: win.startAt, endAt: win.endAt, title: win.title }
  });
  store.save();
  return win;
}

function isSampleInMaintenance(store, slo, sampleMs) {
  const windows = store.state.maintenanceWindows || [];
  for (const w of windows) {
    if (w.serviceSlug !== slo.serviceSlug) continue;
    if (w.sloIds.length > 0 && !w.sloIds.includes(slo.id)) continue;
    const s = parseIsoTimestampMs(w.startAt);
    const e = parseIsoTimestampMs(w.endAt);
    if (s !== null && e !== null && sampleMs >= s && sampleMs <= e) {
      return w;
    }
  }
  return null;
}

function ingestSliSamples(store, sloId, samplesInput, { actor = 'system', nowMs = Date.now() } = {}) {
  const slo = store.state.slos.find((s) => s.id === sloId);
  if (!slo) {
    const err = new Error(`SLO "${sloId}" not found`);
    err.statusCode = 404;
    err.code = 'SLO_NOT_FOUND';
    throw err;
  }
  const arr = Array.isArray(samplesInput) ? samplesInput : [samplesInput];
  if (arr.length === 0) {
    const err = new Error('At least one SLI sample is required');
    err.statusCode = 400;
    err.code = 'SLI_SAMPLES_EMPTY';
    throw err;
  }
  if (arr.length > 5000) {
    const err = new Error('Maximum 5,000 samples per batch');
    err.statusCode = 400;
    err.code = 'SLI_BATCH_TOO_LARGE';
    throw err;
  }

  const inserted = [];
  for (const raw of arr) {
    if (!raw || typeof raw !== 'object') continue;
    const total = Number(raw.totalEvents);
    let good = raw.goodEvents !== undefined ? Number(raw.goodEvents) : NaN;
    let bad = raw.badEvents !== undefined ? Number(raw.badEvents) : NaN;

    if (!Number.isFinite(total) || total < 0 || !Number.isInteger(total)) {
      const err = new Error('totalEvents must be a non-negative integer');
      err.statusCode = 400;
      err.code = 'INVALID_SLI_COUNTS';
      throw err;
    }
    if (Number.isFinite(good) && !Number.isFinite(bad)) {
      bad = total - good;
    } else if (Number.isFinite(bad) && !Number.isFinite(good)) {
      good = total - bad;
    }
    if (!Number.isInteger(good) || !Number.isInteger(bad) || good < 0 || bad < 0 || good + bad !== total) {
      const err = new Error('goodEvents and badEvents must be non-negative integers summing to totalEvents');
      err.statusCode = 400;
      err.code = 'INVALID_SLI_COUNTS';
      throw err;
    }
    const tsMs = raw.timestamp ? parseIsoTimestampMs(raw.timestamp) : nowMs;
    if (tsMs === null) {
      const err = new Error('Invalid sample timestamp');
      err.statusCode = 400;
      err.code = 'INVALID_SLI_TIMESTAMP';
      throw err;
    }

    const sample = {
      id: randomId('sli'),
      sloId: slo.id,
      serviceSlug: slo.serviceSlug,
      timestamp: new Date(tsMs).toISOString(),
      timestampMs: tsMs,
      goodEvents: good,
      badEvents: bad,
      totalEvents: total,
      p95Ms: raw.p95Ms !== undefined && raw.p95Ms !== null ? Number(raw.p95Ms) : null,
      p99Ms: raw.p99Ms !== undefined && raw.p99Ms !== null ? Number(raw.p99Ms) : null,
      deploySha: raw.deploySha ? String(raw.deploySha).slice(0, 64) : null,
      source: String(raw.source || 'api').slice(0, 48)
    };
    store.state.sliSamples.push(sample);
    inserted.push(sample);
  }

  // Keep memory bounded per workspace while preserving full rolling windows
  if (store.state.sliSamples.length > 50000) {
    store.state.sliSamples = store.state.sliSamples.slice(-50000);
  }

  const evaluation = evaluateSloFull(store, slo, nowMs);
  const alertSync = syncMwmbrAlerts(store, slo, evaluation, nowMs);

  store.appendAudit({
    action: 'sli.samples_ingested',
    actor,
    resourceType: 'slo',
    resourceId: slo.id,
    details: {
      count: inserted.length,
      serviceSlug: slo.serviceSlug,
      currentSliPercent: evaluation.budget.currentSliPercent,
      budgetRemainingPercent: evaluation.budget.budgetRemainingPercent,
      firingTiers: evaluation.mwmbr.firingTiers.map((t) => t.id)
    }
  });
  store.save();

  return {
    ingestedCount: inserted.length,
    evaluation,
    alertSync
  };
}

function aggregateSamples(samples, targetPercent, budgetingMethod) {
  let goodEvents = 0;
  let badEvents = 0;
  let totalEvents = 0;
  let goodSlices = 0;
  let totalSlices = 0;
  let maxP95Ms = null;
  let maxP99Ms = null;

  for (const s of samples) {
    goodEvents += s.goodEvents;
    badEvents += s.badEvents;
    totalEvents += s.totalEvents;
    if (s.totalEvents > 0) {
      totalSlices += 1;
      const sliceSli = (s.goodEvents / s.totalEvents) * 100;
      if (sliceSli >= targetPercent) goodSlices += 1;
    }
    if (s.p95Ms !== null && Number.isFinite(s.p95Ms)) {
      maxP95Ms = maxP95Ms === null ? s.p95Ms : Math.max(maxP95Ms, s.p95Ms);
    }
    if (s.p99Ms !== null && Number.isFinite(s.p99Ms)) {
      maxP99Ms = maxP99Ms === null ? s.p99Ms : Math.max(maxP99Ms, s.p99Ms);
    }
  }

  let currentSliPercent = 100;
  let errorRate = 0;
  if (budgetingMethod === 'timeslices') {
    if (totalSlices > 0) {
      currentSliPercent = (goodSlices / totalSlices) * 100;
      errorRate = (totalSlices - goodSlices) / totalSlices;
    }
  } else if (totalEvents > 0) {
    currentSliPercent = (goodEvents / totalEvents) * 100;
    errorRate = badEvents / totalEvents;
  }

  return {
    sampleCount: samples.length,
    goodEvents,
    badEvents,
    totalEvents,
    goodSlices,
    totalSlices,
    currentSliPercent: roundTo(currentSliPercent, 4),
    errorRate: roundTo(errorRate, 8),
    maxP95Ms,
    maxP99Ms
  };
}

function evaluateSloFull(store, slo, nowMs = Date.now()) {
  const windowMs = slo.windowDays * 86_400_000;
  const resetMs = slo.budgetResetAt ? parseIsoTimestampMs(slo.budgetResetAt) : null;
  const effectiveStartMs = resetMs ? Math.max(nowMs - windowMs, resetMs) : nowMs - windowMs;

  const sloSamples = (store.state.sliSamples || []).filter((s) => {
    if (s.sloId !== slo.id) return false;
    const ms = s.timestampMs || parseIsoTimestampMs(s.timestamp);
    return ms !== null && ms >= effectiveStartMs && ms <= nowMs + 60_000;
  });

  const activeSamples = [];
  let excludedMaintenanceSamples = 0;
  let excludedMaintenanceEvents = 0;
  let excludedMaintenanceBadEvents = 0;

  for (const s of sloSamples) {
    const ms = s.timestampMs || parseIsoTimestampMs(s.timestamp);
    if (isSampleInMaintenance(store, slo, ms)) {
      excludedMaintenanceSamples += 1;
      excludedMaintenanceEvents += s.totalEvents;
      excludedMaintenanceBadEvents += s.badEvents;
    } else {
      activeSamples.push(s);
    }
  }

  const agg = aggregateSamples(activeSamples, slo.targetPercent, slo.budgetingMethod);
  const allowedErrorRate = Math.max(1e-9, (100 - slo.targetPercent) / 100);
  const windowMinutes = slo.windowDays * 1440;
  const budgetMinutesTotal = roundTo(windowMinutes * allowedErrorRate, 2);

  let budgetConsumedPercent = 0;
  let allowedBadUnits = 0;
  let actualBadUnits = 0;

  if (slo.budgetingMethod === 'timeslices') {
    allowedBadUnits = agg.totalSlices * allowedErrorRate;
    actualBadUnits = agg.totalSlices - agg.goodSlices;
  } else {
    allowedBadUnits = agg.totalEvents * allowedErrorRate;
    actualBadUnits = agg.badEvents;
  }

  if (allowedBadUnits > 0) {
    budgetConsumedPercent = (actualBadUnits / allowedBadUnits) * 100;
  }

  const budgetRemainingPercent = Math.max(0, 100 - budgetConsumedPercent);
  const overburnPercent = Math.max(0, budgetConsumedPercent - 100);
  const budgetMinutesRemaining = roundTo(budgetMinutesTotal * (budgetRemainingPercent / 100), 2);

  // MWMBR evaluation across all tiers
  const tiers = slo.mwmbrTiers && slo.mwmbrTiers.length > 0 ? slo.mwmbrTiers : DEFAULT_MWMBR_TIERS;
  const tierResults = [];
  const firingTiers = [];

  for (const tier of tiers) {
    const longStart = Math.max(effectiveStartMs, nowMs - tier.longWindowMinutes * 60_000);
    const shortStart = Math.max(effectiveStartMs, nowMs - tier.shortWindowMinutes * 60_000);

    const longSamples = activeSamples.filter((s) => (s.timestampMs || parseIsoTimestampMs(s.timestamp)) >= longStart);
    const shortSamples = activeSamples.filter((s) => (s.timestampMs || parseIsoTimestampMs(s.timestamp)) >= shortStart);

    const longAgg = aggregateSamples(longSamples, slo.targetPercent, slo.budgetingMethod);
    const shortAgg = aggregateSamples(shortSamples, slo.targetPercent, slo.budgetingMethod);

    const hasLongData = slo.budgetingMethod === 'timeslices' ? longAgg.totalSlices > 0 : longAgg.totalEvents > 0;
    const hasShortData = slo.budgetingMethod === 'timeslices' ? shortAgg.totalSlices > 0 : shortAgg.totalEvents > 0;

    const longBurnRate = hasLongData ? longAgg.errorRate / allowedErrorRate : 0;
    const shortBurnRate = hasShortData ? shortAgg.errorRate / allowedErrorRate : 0;

    // Google SRE Dual-Window Rule: BOTH long and short windows must exceed threshold
    const firing =
      hasLongData &&
      hasShortData &&
      longBurnRate >= tier.burnRateThreshold &&
      shortBurnRate >= tier.burnRateThreshold;

    const result = {
      id: tier.id,
      name: tier.name,
      severity: tier.severity,
      action: tier.action,
      longWindowMinutes: tier.longWindowMinutes,
      shortWindowMinutes: tier.shortWindowMinutes,
      burnRateThreshold: tier.burnRateThreshold,
      longBurnRate: roundTo(longBurnRate, 2),
      shortBurnRate: roundTo(shortBurnRate, 2),
      longEvents: longAgg.totalEvents,
      shortEvents: shortAgg.totalEvents,
      firing
    };
    tierResults.push(result);
    if (firing) firingTiers.push(result);
  }

  // Time-to-exhaustion projection using 1h or 6h burn rate
  const oneHourTier = tierResults[0];
  const sixHourTier = tierResults[1];
  const currentBurnRate =
    oneHourTier && oneHourTier.longBurnRate > 0
      ? oneHourTier.longBurnRate
      : sixHourTier && sixHourTier.longBurnRate > 0
        ? sixHourTier.longBurnRate
        : agg.errorRate / allowedErrorRate;

  let timeToExhaustionHours = null;
  if (budgetRemainingPercent <= 0) {
    timeToExhaustionHours = 0;
  } else if (currentBurnRate > 0.01) {
    const totalWindowHours = slo.windowDays * 24;
    timeToExhaustionHours = roundTo((totalWindowHours * (budgetRemainingPercent / 100)) / currentBurnRate, 2);
  }

  let status = 'HEALTHY';
  const hasData = slo.budgetingMethod === 'timeslices' ? agg.totalSlices > 0 : agg.totalEvents > 0;
  if (!hasData) {
    status = 'NO_DATA';
  } else if (budgetRemainingPercent <= slo.freezeThresholdPercent) {
    status = 'EXHAUSTED';
  } else if (firingTiers.some((t) => t.severity === 'CRITICAL' || t.severity === 'HIGH')) {
    status = 'BURNING';
  } else if (budgetRemainingPercent <= slo.warningThresholdPercent || firingTiers.length > 0) {
    status = 'WARNING';
  }

  return {
    sloId: slo.id,
    serviceSlug: slo.serviceSlug,
    name: slo.name,
    sliType: slo.sliType,
    targetPercent: slo.targetPercent,
    windowDays: slo.windowDays,
    budgetingMethod: slo.budgetingMethod,
    blocking: slo.blocking,
    budgetResetAt: slo.budgetResetAt,
    evaluatedAt: new Date(nowMs).toISOString(),
    budget: {
      status,
      hasData,
      currentSliPercent: agg.currentSliPercent,
      errorRate: agg.errorRate,
      allowedErrorRate: roundTo(allowedErrorRate, 8),
      goodEvents: agg.goodEvents,
      badEvents: agg.badEvents,
      totalEvents: agg.totalEvents,
      goodSlices: agg.goodSlices,
      totalSlices: agg.totalSlices,
      allowedBadUnits: roundTo(allowedBadUnits, 2),
      actualBadUnits,
      budgetConsumedPercent: roundTo(budgetConsumedPercent, 2),
      budgetRemainingPercent: roundTo(budgetRemainingPercent, 2),
      overburnPercent: roundTo(overburnPercent, 2),
      budgetMinutesTotal,
      budgetMinutesRemaining,
      currentBurnRate: roundTo(currentBurnRate, 2),
      timeToExhaustionHours,
      maxP95Ms: agg.maxP95Ms,
      maxP99Ms: agg.maxP99Ms,
      excludedMaintenanceSamples,
      excludedMaintenanceEvents,
      excludedMaintenanceBadEvents,
      exhausted: hasData && budgetRemainingPercent <= slo.freezeThresholdPercent
    },
    mwmbr: {
      tiers: tierResults,
      firingTiers,
      highestSeverity: firingTiers.length > 0 ? firingTiers[0].severity : null
    }
  };
}

function syncMwmbrAlerts(store, slo, evaluation, nowMs = Date.now()) {
  const opened = [];
  const resolved = [];
  const nowIso = new Date(nowMs).toISOString();

  for (const tierRes of evaluation.mwmbr.tiers) {
    const existing = store.state.burnAlerts.find(
      (a) => a.sloId === slo.id && a.tierId === tierRes.id && a.status !== 'RESOLVED'
    );

    if (tierRes.firing) {
      if (existing) {
        existing.longBurnRate = tierRes.longBurnRate;
        existing.shortBurnRate = tierRes.shortBurnRate;
        existing.budgetRemainingPercent = evaluation.budget.budgetRemainingPercent;
        existing.lastEvaluatedAt = nowIso;
      } else {
        const alert = {
          id: randomId('alrt'),
          sloId: slo.id,
          sloName: slo.name,
          serviceSlug: slo.serviceSlug,
          tierId: tierRes.id,
          tierName: tierRes.name,
          severity: tierRes.severity,
          action: tierRes.action,
          status: 'FIRING',
          longWindowMinutes: tierRes.longWindowMinutes,
          shortWindowMinutes: tierRes.shortWindowMinutes,
          burnRateThreshold: tierRes.burnRateThreshold,
          longBurnRate: tierRes.longBurnRate,
          shortBurnRate: tierRes.shortBurnRate,
          budgetRemainingPercent: evaluation.budget.budgetRemainingPercent,
          firedAt: nowIso,
          lastEvaluatedAt: nowIso,
          acknowledgedAt: null,
          acknowledgedBy: null,
          resolvedAt: null,
          resolvedBy: null
        };
        store.state.burnAlerts.push(alert);
        opened.push(alert);
      }
    } else if (existing) {
      existing.status = 'RESOLVED';
      existing.resolvedAt = nowIso;
      existing.resolvedBy = 'auto_mwmbr_recovery';
      existing.lastEvaluatedAt = nowIso;
      existing.longBurnRate = tierRes.longBurnRate;
      existing.shortBurnRate = tierRes.shortBurnRate;
      resolved.push(existing);
    }
  }

  return { opened, resolved };
}

function acknowledgeBurnAlert(store, alertId, { actor = 'system', note = '' }) {
  const alert = store.state.burnAlerts.find((a) => a.id === alertId);
  if (!alert) {
    const err = new Error(`Burn alert "${alertId}" not found`);
    err.statusCode = 404;
    err.code = 'ALERT_NOT_FOUND';
    throw err;
  }
  if (alert.status === 'RESOLVED') {
    const err = new Error('Cannot acknowledge an already resolved alert');
    err.statusCode = 409;
    err.code = 'ALERT_ALREADY_RESOLVED';
    throw err;
  }
  alert.status = 'ACKNOWLEDGED';
  alert.acknowledgedBy = actor;
  alert.acknowledgedAt = new Date().toISOString();
  alert.ackNote = String(note || '').slice(0, 240);

  store.appendAudit({
    action: 'burn_alert.acknowledged',
    actor,
    resourceType: 'burn_alert',
    resourceId: alert.id,
    details: { sloId: alert.sloId, serviceSlug: alert.serviceSlug, tierId: alert.tierId, note: alert.ackNote }
  });
  store.save();
  return alert;
}

function resolveBurnAlert(store, alertId, { actor = 'system', note = '' }) {
  const alert = store.state.burnAlerts.find((a) => a.id === alertId);
  if (!alert) {
    const err = new Error(`Burn alert "${alertId}" not found`);
    err.statusCode = 404;
    err.code = 'ALERT_NOT_FOUND';
    throw err;
  }
  alert.status = 'RESOLVED';
  alert.resolvedBy = actor;
  alert.resolvedAt = new Date().toISOString();
  alert.resolutionNote = String(note || '').slice(0, 240);

  store.appendAudit({
    action: 'burn_alert.resolved',
    actor,
    resourceType: 'burn_alert',
    resourceId: alert.id,
    details: { sloId: alert.sloId, serviceSlug: alert.serviceSlug, tierId: alert.tierId, note: alert.resolutionNote }
  });
  store.save();
  return alert;
}

function resetSloBaseline(store, sloId, { reason = 'Post-incident remediation verified', actor = 'system', nowMs = Date.now() }) {
  const slo = store.state.slos.find((s) => s.id === sloId);
  if (!slo) {
    const err = new Error(`SLO "${sloId}" not found`);
    err.statusCode = 404;
    err.code = 'SLO_NOT_FOUND';
    throw err;
  }
  const beforeEval = evaluateSloFull(store, slo, nowMs);
  const resetIso = new Date(nowMs).toISOString();
  slo.budgetResetAt = resetIso;

  // Auto-resolve open burn alerts for this SLO on baseline reset
  for (const a of store.state.burnAlerts) {
    if (a.sloId === slo.id && a.status !== 'RESOLVED') {
      a.status = 'RESOLVED';
      a.resolvedAt = resetIso;
      a.resolvedBy = actor;
      a.resolutionNote = `SLO baseline reset: ${reason}`;
    }
  }

  const cert = signEd25519Certificate(
    'SLBR1',
    {
      workspaceId: store.state.workspace.id,
      sloId: slo.id,
      serviceSlug: slo.serviceSlug,
      sloName: slo.name,
      previousBudgetRemainingPercent: beforeEval.budget.budgetRemainingPercent,
      previousSliPercent: beforeEval.budget.currentSliPercent,
      resetAt: resetIso,
      reason: String(reason || '').slice(0, 240),
      authorizedBy: actor
    },
    store.getActiveSigningKey()
  );

  store.recordCertificate(cert, { sloId: slo.id, serviceSlug: slo.serviceSlug });
  store.appendAudit({
    action: 'slo.baseline_reset',
    actor,
    resourceType: 'slo',
    resourceId: slo.id,
    details: {
      serviceSlug: slo.serviceSlug,
      resetAt: resetIso,
      reason,
      certId: cert.certId
    }
  });
  store.save();
  return { slo, certificate: cert, previousEvaluation: beforeEval };
}

module.exports = {
  DEFAULT_MWMBR_TIERS,
  roundTo,
  createService,
  setServiceManualFreeze,
  createSlo,
  importOpenSloSpec,
  createMaintenanceWindow,
  isSampleInMaintenance,
  ingestSliSamples,
  evaluateSloFull,
  syncMwmbrAlerts,
  acknowledgeBurnAlert,
  resolveBurnAlert,
  resetSloBaseline
};
