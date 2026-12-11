'use strict';

const {
  randomId,
  parseIsoTimestampMs,
  signCertificate,
} = require('./security');
const { expireWaivers } = require('./waiver-engine');
const { computeBlastRadius } = require('./lineage-engine');

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.label || actor.id || actor.role || 'system';
}

function addRadarAlert(store, { dedupKey, severity, category, datasetKey, message, details, nowMs, cooldownHours = 24 }) {
  const existing = (store.state.radarAlerts || []).find((a) => {
    if (a.dedupKey !== dedupKey) return false;
    const prevMs = parseIsoTimestampMs(a.createdAt);
    if (prevMs === null) return false;
    return nowMs - prevMs < cooldownHours * 3600 * 1000;
  });
  if (existing) {
    return { alert: existing, deduplicated: true };
  }
  const alert = {
    id: randomId('ral', 8),
    dedupKey,
    severity,
    category,
    datasetKey,
    message,
    details,
    createdAt: new Date(nowMs).toISOString(),
  };
  store.state.radarAlerts.unshift(alert);
  if (store.state.radarAlerts.length > 300) store.state.radarAlerts.length = 300;
  return { alert, deduplicated: false };
}

function getWorkspaceSummary(store, nowMs = Date.now()) {
  const contracts = store.state.contracts || [];
  const openIncidents = (store.state.incidents || []).filter((i) => i.status !== 'resolved');
  const activeWaivers = (store.state.waivers || []).filter((w) => {
    if (w.status !== 'approved') return false;
    const exp = parseIsoTimestampMs(w.expiresAt);
    return exp === null || nowMs < exp;
  });

  let healthyCount = 0;
  let warnCount = 0;
  let failingCount = 0;
  let waivedCount = 0;
  let staleCount = 0;
  let totalHealth = 0;

  for (const c of contracts) {
    const st = c.latestHealth?.status || 'UNKNOWN';
    if (st === 'PASS' || st === 'UNKNOWN') healthyCount += 1;
    else if (st === 'WARN') warnCount += 1;
    else if (st === 'WAIVED') waivedCount += 1;
    else if (st === 'FAIL') failingCount += 1;
    totalHealth += Number(c.latestHealth?.healthScore ?? 100);

    const lastLoadedMs = parseIsoTimestampMs(c.latestHealth?.lastLoadedAt);
    if (lastLoadedMs !== null && (nowMs - lastLoadedMs) / 60000 > c.freshnessSlaMinutes) {
      staleCount += 1;
    }
  }

  const avgHealthScore = contracts.length > 0 ? Math.round(totalHealth / contracts.length) : 100;
  const totalProtectedArrCents = (store.state.lineageEdges || []).reduce(
    (sum, e) => sum + (e.customerImpactArrCents || 0),
    0
  );

  return {
    workspaceName: store.state.workspace.name,
    workspaceSlug: store.state.workspace.slug,
    frozen: Boolean(store.state.workspace.frozen),
    freezeReason: store.state.workspace.freezeReason,
    totalContracts: contracts.length,
    tier0Contracts: contracts.filter((c) => c.tier === 'tier0').length,
    healthyCount,
    warnCount,
    waivedCount,
    failingCount,
    staleCount,
    avgHealthScore,
    openIncidents: openIncidents.length,
    criticalIncidents: openIncidents.filter((i) => i.severity === 'critical').length,
    activeWaivers: activeWaivers.length,
    totalLineageEdges: (store.state.lineageEdges || []).length,
    totalQualityRuns: (store.state.qualityRuns || []).length,
    totalProtectedArrCents,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function runRadarSweep(store, opts = {}, actor = 'radar_sweep') {
  const nowMs = opts.now ? (parseIsoTimestampMs(opts.now) || Date.now()) : Date.now();
  const expiredWaivers = expireWaivers(store, nowMs);
  const newAlerts = [];
  let deduplicatedCount = 0;

  for (const c of store.state.contracts || []) {
    const lastLoadedMs = parseIsoTimestampMs(c.latestHealth?.lastLoadedAt);
    if (lastLoadedMs !== null) {
      const lagMinutes = Number(((nowMs - lastLoadedMs) / 60000).toFixed(2));
      if (lagMinutes > c.freshnessSlaMinutes) {
        const res = addRadarAlert(store, {
          dedupKey: `stale:${c.datasetKey}`,
          severity: c.tier === 'tier0' ? 'critical' : 'high',
          category: 'freshness_stale',
          datasetKey: c.datasetKey,
          message: `Dataset "${c.datasetKey}" is stale (${lagMinutes}m lag vs ${c.freshnessSlaMinutes}m SLA)`,
          details: { lagMinutes, freshnessSlaMinutes: c.freshnessSlaMinutes, tier: c.tier },
          nowMs,
        });
        if (res.deduplicated) deduplicatedCount += 1;
        else newAlerts.push(res.alert);
      }
    } else if (c.tier === 'tier0') {
      const res = addRadarAlert(store, {
        dedupKey: `uncovered:${c.datasetKey}`,
        severity: 'high',
        category: 'uncovered_tier0',
        datasetKey: c.datasetKey,
        message: `Tier-0 dataset "${c.datasetKey}" has no recorded quality runs`,
        details: { tier: c.tier },
        nowMs,
      });
      if (res.deduplicated) deduplicatedCount += 1;
      else newAlerts.push(res.alert);
    }
  }

  for (const w of store.state.waivers || []) {
    if (w.status !== 'approved') continue;
    const expMs = parseIsoTimestampMs(w.expiresAt);
    if (expMs !== null && expMs - nowMs > 0 && expMs - nowMs <= 72 * 3600 * 1000) {
      const hoursLeft = Number(((expMs - nowMs) / 3600000).toFixed(1));
      const res = addRadarAlert(store, {
        dedupKey: `waiver_expiring:${w.id}`,
        severity: 'medium',
        category: 'waiver_expiring',
        datasetKey: w.datasetKey,
        message: `Waiver ${w.id} (${w.waiverType}) on "${w.datasetKey}" expires in ${hoursLeft}h`,
        details: { waiverId: w.id, hoursLeft, expiresAt: w.expiresAt },
        nowMs,
      });
      if (res.deduplicated) deduplicatedCount += 1;
      else newAlerts.push(res.alert);
    }
  }

  const summary = getWorkspaceSummary(store, nowMs);
  store.appendAudit({
    action: 'radar.sweep_executed',
    actor: actorLabel(actor),
    resourceType: 'radar',
    resourceId: store.state.workspace.slug,
    details: {
      expiredWaiversCount: expiredWaivers.length,
      newAlertsCount: newAlerts.length,
      deduplicatedCount,
      avgHealthScore: summary.avgHealthScore,
    },
  });
  store.save();

  return {
    sweptAt: new Date(nowMs).toISOString(),
    expiredWaiversCount: expiredWaivers.length,
    expiredWaiverIds: expiredWaivers.map((w) => w.id),
    newAlertsCount: newAlerts.length,
    deduplicatedCount,
    newAlerts,
    summary,
  };
}

function certifyMonthlySla(store, opts = {}, actor = 'data_governance') {
  const period = String(opts.period || new Date().toISOString().slice(0, 7));
  const datasetKey = opts.datasetKey ? String(opts.datasetKey).trim().toLowerCase() : null;
  const runs = (store.state.qualityRuns || []).filter((r) => !datasetKey || r.datasetKey === datasetKey);
  const totalRuns = runs.length;
  const passedRuns = runs.filter((r) => r.status === 'PASS' || r.status === 'WARN' || r.status === 'WAIVED').length;
  const freshnessPassRuns = runs.filter((r) => {
    const fc = (r.checkResults || []).find((c) => c.checkId === 'freshness_sla');
    return !fc || fc.status !== 'FAIL';
  }).length;
  const slaAttainmentPct = totalRuns > 0 ? Number(((passedRuns / totalRuns) * 100).toFixed(2)) : 100;
  const freshnessAttainmentPct = totalRuns > 0 ? Number(((freshnessPassRuns / totalRuns) * 100).toFixed(2)) : 100;

  const blast = datasetKey ? computeBlastRadius(store, datasetKey) : null;
  const summary = getWorkspaceSummary(store);
  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'DFSL1',
    {
      workspaceSlug: store.state.workspace.slug,
      period,
      datasetKey: datasetKey || 'ALL_DATASETS',
      totalRuns,
      passedRuns,
      slaAttainmentPct,
      freshnessAttainmentPct,
      protectedArrCents: blast ? blast.totalCustomerImpactArrCents : summary.totalProtectedArrCents,
      openIncidents: summary.openIncidents,
      certifiedBy: actorLabel(actor),
    },
    signingKey
  );
  store.state.certificates.unshift(cert);
  store.appendAudit({
    action: 'sla.certified',
    actor: actorLabel(actor),
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { period, datasetKey: datasetKey || 'ALL', slaAttainmentPct },
  });
  store.save();
  return cert;
}

function certifyWorkspacePosture(store, actor = 'data_governance') {
  const summary = getWorkspaceSummary(store);
  const auditStatus = store.verifyAuditChain();
  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'DFPS1',
    {
      workspaceSlug: summary.workspaceSlug,
      workspaceName: summary.workspaceName,
      totalContracts: summary.totalContracts,
      tier0Contracts: summary.tier0Contracts,
      healthyCount: summary.healthyCount,
      failingCount: summary.failingCount,
      avgHealthScore: summary.avgHealthScore,
      openIncidents: summary.openIncidents,
      activeWaivers: summary.activeWaivers,
      totalProtectedArrCents: summary.totalProtectedArrCents,
      auditChainValid: auditStatus.valid,
      auditChainHeadHash: auditStatus.headHash,
      certifiedBy: actorLabel(actor),
    },
    signingKey
  );
  store.state.certificates.unshift(cert);
  store.appendAudit({
    action: 'posture.certified',
    actor: actorLabel(actor),
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { avgHealthScore: summary.avgHealthScore, auditChainValid: auditStatus.valid },
  });
  store.save();
  return cert;
}

module.exports = {
  getWorkspaceSummary,
  runRadarSweep,
  certifyMonthlySla,
  certifyWorkspacePosture,
};
