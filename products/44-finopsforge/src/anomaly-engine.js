'use strict';

const {
  randomId,
  sanitizeObject,
  signEd25519Certificate
} = require('./security');
const { resolveItemAllocations } = require('./allocation-engine');

function computeStats(values) {
  if (!values || values.length === 0) {
    return { count: 0, mean: 0, stdDev: 0, median: 0, q1: 0, q3: 0, iqr: 0 };
  }
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const mean = sorted.reduce((a, b) => a + b, 0) / n;
  const variance = n > 1
    ? sorted.reduce((acc, v) => acc + ((v - mean) ** 2), 0) / (n - 1)
    : 0;
  const stdDev = Math.sqrt(variance);
  const quantile = (p) => {
    const pos = (n - 1) * p;
    const base = Math.floor(pos);
    const rest = pos - base;
    if (sorted[base + 1] !== undefined) {
      return sorted[base] + rest * (sorted[base + 1] - sorted[base]);
    }
    return sorted[base];
  };
  const q1 = quantile(0.25);
  const median = quantile(0.5);
  const q3 = quantile(0.75);
  return { count: n, mean, stdDev, median, q1, q3, iqr: q3 - q1 };
}

/**
 * Rolling baseline Z-Score + IQR statistical spend anomaly detector.
 * Scans daily spend grouped by service, costCenter, tenantId, and aiModel.
 */
function detectCostAnomalies(store, {
  zScoreThreshold = null,
  minDeltaMicros = null,
  minPctIncrease = null,
  actorEmail = 'system'
} = {}) {
  const zThresh = Number(zScoreThreshold ?? store.state.workspace.anomalyZScoreThreshold ?? 2.5);
  const minDelta = Number(minDeltaMicros ?? store.state.workspace.anomalyMinDeltaMicros ?? 50_000_000);
  const minPct = Number(minPctIncrease ?? store.state.workspace.anomalyMinPctIncrease ?? 35);

  const resolved = resolveItemAllocations(store.state);
  const seriesMap = new Map();

  const addSample = (scopeType, scopeKey, chargeDate, micros) => {
    if (!scopeKey) return;
    const mapKey = `${scopeType}::${scopeKey}`;
    if (!seriesMap.has(mapKey)) {
      seriesMap.set(mapKey, { scopeType, scopeKey, daily: new Map() });
    }
    const bucket = seriesMap.get(mapKey);
    bucket.daily.set(chargeDate, (bucket.daily.get(chargeDate) || 0) + micros);
  };

  for (const item of resolved) {
    addSample('service', `${item.provider}:${item.serviceName}`, item.chargeDate, item.effectiveCostMicros);
    addSample('cost_center', item.effectiveCostCenter, item.chargeDate, item.effectiveCostMicros);
    if (item.effectiveTenantId) {
      addSample('tenant', item.effectiveTenantId, item.chargeDate, item.effectiveCostMicros);
    }
    if (item.aiModel) {
      addSample('ai_model', item.aiModel, item.chargeDate, item.effectiveCostMicros);
    }
  }

  const newlyDetected = [];

  for (const series of seriesMap.values()) {
    const dates = Array.from(series.daily.keys()).sort();
    if (dates.length < 4) continue;
    const latestDate = dates[dates.length - 1];
    const baselineDates = dates.slice(0, -1);
    const baselineVals = baselineDates.map((d) => series.daily.get(d));
    const actualMicros = series.daily.get(latestDate);
    const stats = computeStats(baselineVals);

    const baselineMeanMicros = Math.round(stats.mean);
    const deltaMicros = actualMicros - baselineMeanMicros;
    const pctIncrease = baselineMeanMicros > 0
      ? Number(((deltaMicros / baselineMeanMicros) * 100).toFixed(2))
      : (deltaMicros > 0 ? 100 : 0);

    // Handle flat baseline (stdDev === 0) safely via relative & IQR check
    const zScore = stats.stdDev > 0
      ? Number(((actualMicros - stats.mean) / stats.stdDev).toFixed(2))
      : (deltaMicros > 0 && pctIncrease >= minPct ? 9.99 : 0);

    const iqrFence = stats.q3 + 1.5 * Math.max(stats.iqr, stats.median * 0.1);
    const statisticalSpike = zScore >= zThresh || actualMicros > iqrFence;

    if (statisticalSpike && deltaMicros >= minDelta && pctIncrease >= minPct) {
      const fingerprint = `${series.scopeType}|${series.scopeKey}|${latestDate}`;
      const existing = store.state.anomalies.find((a) => a.fingerprint === fingerprint);
      if (existing) continue;

      let severity = 'MEDIUM';
      if (zScore >= 5 || deltaMicros >= 500_000_000 || pctIncrease >= 150) {
        severity = 'CRITICAL';
      } else if (zScore >= 3.5 || deltaMicros >= 150_000_000 || pctIncrease >= 80) {
        severity = 'HIGH';
      }

      const anomaly = {
        id: randomId('anom'),
        fingerprint,
        scopeType: series.scopeType,
        scopeKey: series.scopeKey,
        chargeDate: latestDate,
        actualMicros,
        baselineMeanMicros,
        baselineMedianMicros: Math.round(stats.median),
        baselineStdDevMicros: Math.round(stats.stdDev),
        deltaMicros,
        pctIncrease,
        zScore,
        estimatedMonthlyRunRateImpactMicros: deltaMicros * 30,
        severity,
        status: 'OPEN',
        rootCause: null,
        acknowledgedBy: null,
        resolvedBy: null,
        detectedAt: new Date().toISOString()
      };
      store.state.anomalies.push(anomaly);
      newlyDetected.push(anomaly);
    }
  }

  if (newlyDetected.length > 0) {
    store.appendAudit({
      action: 'anomaly.scan.detected',
      actor: actorEmail,
      resourceType: 'anomaly',
      resourceId: newlyDetected[0].id,
      details: { count: newlyDetected.length, ids: newlyDetected.map((a) => a.id) }
    });
    store.save();
  }

  return {
    scannedSeries: seriesMap.size,
    newlyDetectedCount: newlyDetected.length,
    newlyDetected,
    totalOpen: store.state.anomalies.filter((a) => a.status === 'OPEN').length
  };
}

function scopeMatchesItem(budget, item) {
  const st = budget.scopeType || 'workspace';
  const sk = budget.scopeKey || '*';
  if (st === 'workspace' || sk === '*') return true;
  if (st === 'cost_center') return item.effectiveCostCenter === sk;
  if (st === 'tenant') return item.effectiveTenantId === sk;
  if (st === 'provider') return String(item.provider).toLowerCase() === String(sk).toLowerCase();
  if (st === 'service') {
    const full = `${item.provider}:${item.serviceName}`;
    return full.toLowerCase() === String(sk).toLowerCase() || String(item.serviceName).toLowerCase() === String(sk).toLowerCase();
  }
  if (st === 'ai_model') return String(item.aiModel || '').toLowerCase() === String(sk).toLowerCase();
  return false;
}

function evaluateBudget(state, budget, resolvedItems = null) {
  const resolved = resolvedItems || resolveItemAllocations(state);
  const matching = resolved.filter((item) => {
    if (budget.periodMonth && !String(item.chargeDate).startsWith(budget.periodMonth)) return false;
    return scopeMatchesItem(budget, item);
  });

  const actualMicros = matching.reduce((acc, item) => acc + item.effectiveCostMicros, 0);
  const distinctDays = new Set(matching.map((m) => m.chargeDate));
  const elapsedDays = Math.max(1, distinctDays.size);
  const periodDays = budget.periodType === 'daily' ? 1 : 30;
  const dailyBurnRateMicros = Math.round(actualMicros / elapsedDays);
  const forecastMicros = budget.periodType === 'daily'
    ? actualMicros
    : dailyBurnRateMicros * periodDays;

  const limitMicros = Math.max(1, Math.trunc(Number(budget.limitMicros) || 1));
  const utilizationPct = Number(((actualMicros / limitMicros) * 100).toFixed(2));
  const forecastPct = Number(((forecastMicros / limitMicros) * 100).toFixed(2));
  const remainingMicros = limitMicros - actualMicros;

  const softPct = Number(budget.softThresholdPct ?? 80);
  const hardPct = Number(budget.hardKillSwitchPct ?? 100);

  const nowIso = new Date().toISOString();
  const overrideActive = Boolean(
    budget.override &&
    budget.override.approvedAt &&
    (!budget.override.expiresAt || budget.override.expiresAt > nowIso)
  );

  let status = 'HEALTHY';
  let killSwitchState = budget.killSwitchEnabled ? 'ARMED' : 'DISABLED';

  if (overrideActive) {
    status = utilizationPct >= hardPct ? 'OVERRIDE_EXCEEDED' : 'OVERRIDE_ACTIVE';
    killSwitchState = 'OVERRIDE_ACTIVE';
  } else if (utilizationPct >= hardPct) {
    status = 'BREACHED';
    killSwitchState = budget.killSwitchEnabled ? 'TRIGGERED_HARD_STOP' : 'EXCEEDED_ALERT_ONLY';
  } else if (utilizationPct >= softPct || forecastPct >= hardPct) {
    status = 'WARNING';
    killSwitchState = budget.killSwitchEnabled ? 'SOFT_THROTTLED' : 'WARNING_ALERT_ONLY';
  }

  return {
    budgetId: budget.id,
    name: budget.name,
    scopeType: budget.scopeType,
    scopeKey: budget.scopeKey,
    periodType: budget.periodType || 'monthly',
    periodMonth: budget.periodMonth || null,
    limitMicros,
    actualMicros,
    remainingMicros,
    dailyBurnRateMicros,
    forecastMicros,
    utilizationPct,
    forecastPct,
    softThresholdPct: softPct,
    hardKillSwitchPct: hardPct,
    killSwitchEnabled: Boolean(budget.killSwitchEnabled),
    status,
    killSwitchState,
    overrideActive,
    override: budget.override || null,
    approvalCertificate: budget.approvalCertificate || null
  };
}

function evaluateAllBudgets(state) {
  const resolved = resolveItemAllocations(state);
  return (state.budgets || []).map((b) => evaluateBudget(state, b, resolved));
}

/**
 * Deterministic CI/CD and runtime API budget gate.
 * Returns ALLOW | WARN | BLOCK with exact budget breach details.
 */
function evaluateBudgetGate(state, {
  scopeType = null,
  scopeKey = null,
  costCenter = null,
  tenantId = null,
  aiModel = null,
  estimatedAdditionalMicros = 0,
  strictWarn = false
} = {}) {
  const resolved = resolveItemAllocations(state);
  const evaluations = [];
  const blockingReasons = [];
  const warnings = [];
  const extraMicros = Math.max(0, Math.trunc(Number(estimatedAdditionalMicros) || 0));

  for (const budget of state.budgets || []) {
    const matchesTarget =
      budget.scopeType === 'workspace' ||
      (scopeType && scopeKey && budget.scopeType === scopeType && budget.scopeKey === scopeKey) ||
      (costCenter && budget.scopeType === 'cost_center' && budget.scopeKey === costCenter) ||
      (tenantId && budget.scopeType === 'tenant' && budget.scopeKey === tenantId) ||
      (aiModel && budget.scopeType === 'ai_model' && budget.scopeKey === aiModel);

    if (!matchesTarget) continue;

    const evalRes = evaluateBudget(state, budget, resolved);
    const projectedActual = evalRes.actualMicros + extraMicros;
    const projectedPct = Number(((projectedActual / evalRes.limitMicros) * 100).toFixed(2));
    const entry = {
      ...evalRes,
      projectedActualMicros: projectedActual,
      projectedUtilizationPct: projectedPct
    };
    evaluations.push(entry);

    if (evalRes.overrideActive) continue;

    if (budget.killSwitchEnabled && projectedPct >= evalRes.hardKillSwitchPct) {
      blockingReasons.push({
        budgetId: budget.id,
        budgetName: budget.name,
        scopeType: budget.scopeType,
        scopeKey: budget.scopeKey,
        projectedUtilizationPct: projectedPct,
        hardKillSwitchPct: evalRes.hardKillSwitchPct,
        code: 'BUDGET_KILL_SWITCH_TRIGGERED'
      });
    } else if (projectedPct >= evalRes.softThresholdPct || evalRes.status === 'WARNING') {
      warnings.push({
        budgetId: budget.id,
        budgetName: budget.name,
        scopeType: budget.scopeType,
        scopeKey: budget.scopeKey,
        projectedUtilizationPct: projectedPct,
        softThresholdPct: evalRes.softThresholdPct,
        code: 'BUDGET_SOFT_THRESHOLD_WARNING'
      });
    }
  }

  let decision = 'ALLOW';
  if (blockingReasons.length > 0) {
    decision = 'BLOCK';
  } else if (warnings.length > 0) {
    decision = strictWarn ? 'BLOCK' : 'WARN';
  }

  return {
    decision,
    allowed: decision !== 'BLOCK',
    evaluatedBudgets: evaluations.length,
    blockingReasons,
    warnings,
    evaluations,
    evaluatedAt: new Date().toISOString()
  };
}

function createBudget(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  if (!clean.name) throw new Error('Budget requires a name');
  const limitMicros = Math.trunc(Number(clean.limitMicros) || 0);
  if (limitMicros <= 0) throw new Error('Budget limitMicros must be > 0');

  const budget = {
    id: randomId('bdg'),
    name: String(clean.name),
    scopeType: clean.scopeType || 'cost_center',
    scopeKey: clean.scopeKey || '*',
    periodType: clean.periodType || 'monthly',
    periodMonth: clean.periodMonth || store.state.workspace.fiscalMonth || null,
    limitMicros,
    softThresholdPct: Number(clean.softThresholdPct ?? 80),
    hardKillSwitchPct: Number(clean.hardKillSwitchPct ?? 100),
    killSwitchEnabled: clean.killSwitchEnabled !== false,
    ownerEmail: clean.ownerEmail || actorEmail,
    override: null,
    approvalCertificate: null,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.budgets.push(budget);
  store.appendAudit({
    action: 'budget.created',
    actor: actorEmail,
    resourceType: 'budget',
    resourceId: budget.id,
    details: { name: budget.name, scopeType: budget.scopeType, scopeKey: budget.scopeKey, limitMicros }
  });
  store.save();
  return budget;
}

/**
 * Dual-Control Break-Glass Budget Override / Approval.
 * Enforces strict Segregation of Duties: approverEmail !== requesterEmail (409 SELF_APPROVAL_FORBIDDEN).
 * Issues signed Ed25519 FFBG1 certificate.
 */
function approveBudgetOverride(store, budgetId, {
  requesterEmail,
  approverEmail,
  newLimitMicros = null,
  reason = '',
  ttlHours = 24
}) {
  const budget = store.state.budgets.find((b) => b.id === budgetId);
  if (!budget) {
    const err = new Error('Budget not found');
    err.status = 404;
    err.code = 'BUDGET_NOT_FOUND';
    throw err;
  }

  const reqEmail = String(requesterEmail || budget.ownerEmail || budget.createdBy || '').trim().toLowerCase();
  const appEmail = String(approverEmail || '').trim().toLowerCase();
  if (!appEmail) {
    const err = new Error('Approver email is required for dual-control override');
    err.status = 400;
    err.code = 'APPROVER_REQUIRED';
    throw err;
  }
  if (reqEmail && appEmail === reqEmail) {
    const err = new Error('Segregation of Duties violation: requester cannot self-approve a budget override or kill-switch bypass');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const previousLimitMicros = budget.limitMicros;
  if (newLimitMicros && Number(newLimitMicros) > 0) {
    budget.limitMicros = Math.trunc(Number(newLimitMicros));
  }

  const approvedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + Math.max(1, Number(ttlHours) || 24) * 3600 * 1000).toISOString();
  const signingKey = store.getActiveSigningKey();

  const cert = signEd25519Certificate('FFBG1', {
    workspaceId: store.state.workspace.id,
    workspaceName: store.state.workspace.name,
    budgetId: budget.id,
    budgetName: budget.name,
    scopeType: budget.scopeType,
    scopeKey: budget.scopeKey,
    previousLimitMicros,
    approvedLimitMicros: budget.limitMicros,
    requesterEmail: reqEmail,
    approverEmail: appEmail,
    reason: String(reason || 'CFO Dual-Control Break-Glass Override'),
    expiresAt
  }, signingKey);

  budget.override = {
    requesterEmail: reqEmail,
    approverEmail: appEmail,
    reason: String(reason || 'CFO Dual-Control Break-Glass Override'),
    approvedAt,
    expiresAt,
    certId: cert.certId
  };
  budget.approvalCertificate = cert;
  store.state.certificates.push(cert);

  store.appendAudit({
    action: 'budget.override.approved',
    actor: appEmail,
    resourceType: 'budget',
    resourceId: budget.id,
    details: {
      requesterEmail: reqEmail,
      approverEmail: appEmail,
      previousLimitMicros,
      approvedLimitMicros: budget.limitMicros,
      certId: cert.certId
    }
  });
  store.save();

  return { budget, certificate: cert };
}

module.exports = {
  computeStats,
  detectCostAnomalies,
  evaluateBudget,
  evaluateAllBudgets,
  evaluateBudgetGate,
  createBudget,
  approveBudgetOverride
};
