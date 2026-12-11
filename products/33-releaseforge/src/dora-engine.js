'use strict';

const { randomId } = require('./security');

function median(values) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

function percentile(values, p) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function classifyDeploymentFrequency(perDay) {
  if (perDay >= 1) return 'elite';
  if (perDay >= 1 / 7) return 'high';
  if (perDay >= 1 / 30) return 'medium';
  return 'low';
}

function classifyLeadTimeHours(hours) {
  if (hours === null) return 'low';
  if (hours < 24) return 'elite';
  if (hours < 168) return 'high';
  if (hours < 720) return 'medium';
  return 'low';
}

function classifyChangeFailureRate(pct) {
  if (pct <= 5) return 'elite';
  if (pct <= 10) return 'high';
  if (pct <= 15) return 'medium';
  return 'low';
}

function classifyMttrMinutes(mins) {
  if (mins === null) return 'elite';
  if (mins < 60) return 'elite';
  if (mins < 1440) return 'high';
  if (mins < 10080) return 'medium';
  return 'low';
}

const TIER_RANK = { elite: 4, high: 3, medium: 2, low: 1 };
const RANK_TO_TIER = { 4: 'elite', 3: 'high', 2: 'medium', 1: 'low' };

function computeDoraMetrics(state, { days = 30, serviceId = null, environment = 'production', now = null } = {}) {
  const windowDays = Math.max(1, Math.min(365, Number(days) || 30));
  const nowMs = now ? Date.parse(now) : Date.now();
  const cutoffMs = nowMs - windowDays * 86400 * 1000;

  const allReleases = (state.releases || []).filter((r) => {
    if (environment && environment !== 'all' && r.environment !== environment) return false;
    if (serviceId && r.serviceId !== serviceId) return false;
    const refTs = Date.parse(r.deployedAt || r.deployStartedAt || r.createdAt);
    return Number.isFinite(refTs) && refTs >= cutoffMs && refTs <= nowMs;
  });

  const executed = allReleases.filter((r) => ['deployed', 'failed', 'rolled_back'].includes(r.status));
  const successful = executed.filter((r) => r.status === 'deployed');
  const failedOrRolledBack = executed.filter((r) => r.status === 'failed' || r.status === 'rolled_back' || r.causedIncident);

  const deploysPerDay = round2(executed.length / windowDays);
  const deploysPerWeek = round2((executed.length / windowDays) * 7);
  const dfTier = classifyDeploymentFrequency(deploysPerDay);

  const leadTimesHours = [];
  for (const r of successful) {
    const startMs = Date.parse(r.firstCommitAt || r.createdAt);
    const endMs = Date.parse(r.deployedAt);
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      leadTimesHours.push((endMs - startMs) / 3600000);
    }
  }
  const medianLeadTimeHours = leadTimesHours.length ? round2(median(leadTimesHours)) : null;
  const p90LeadTimeHours = leadTimesHours.length ? round2(percentile(leadTimesHours, 90)) : null;
  const ltfcTier = classifyLeadTimeHours(medianLeadTimeHours);

  const changeFailureRatePct = executed.length > 0 ? round2((failedOrRolledBack.length / executed.length) * 100) : 0;
  const cfrTier = classifyChangeFailureRate(changeFailureRatePct);

  const restoreMinutes = [];
  for (const r of failedOrRolledBack) {
    const incidentStart = Date.parse(r.incidentDetectedAt || r.deployStartedAt || r.deployedAt);
    const restoreEnd = Date.parse(r.restoredAt || r.rollbackVerifiedAt);
    if (Number.isFinite(incidentStart) && Number.isFinite(restoreEnd) && restoreEnd >= incidentStart) {
      restoreMinutes.push((restoreEnd - incidentStart) / 60000);
    }
  }
  const medianMttrMinutes = restoreMinutes.length ? round2(median(restoreMinutes)) : null;
  const meanMttrMinutes = restoreMinutes.length
    ? round2(restoreMinutes.reduce((acc, v) => acc + v, 0) / restoreMinutes.length)
    : null;
  const mttrTier = classifyMttrMinutes(medianMttrMinutes);

  const avgRank = Math.round((TIER_RANK[dfTier] + TIER_RANK[ltfcTier] + TIER_RANK[cfrTier] + TIER_RANK[mttrTier]) / 4);
  const overallTier = RANK_TO_TIER[Math.max(1, Math.min(4, avgRank))];

  const certifiedDeploys = executed.filter((r) => Boolean(r.certificate && r.certificate.certificate)).length;
  const rollbacks = executed.filter((r) => r.status === 'rolled_back');
  const verifiedRollbacks = rollbacks.filter((r) => Boolean(r.rollbackVerifiedAt)).length;
  const soc2CompliancePct = executed.length > 0 ? round2((certifiedDeploys / executed.length) * 100) : 100;

  const byService = (state.services || []).map((svc) => {
    const svcExec = executed.filter((r) => r.serviceId === svc.id);
    const svcFail = svcExec.filter((r) => r.status === 'failed' || r.status === 'rolled_back' || r.causedIncident);
    const svcCfr = svcExec.length > 0 ? round2((svcFail.length / svcExec.length) * 100) : 0;
    const svcCert = svcExec.filter((r) => Boolean(r.certificate)).length;
    return {
      serviceId: svc.id,
      serviceName: svc.name,
      tier: svc.tier,
      deployments: svcExec.length,
      failures: svcFail.length,
      changeFailureRatePct: svcCfr,
      soc2CertifiedPct: svcExec.length > 0 ? round2((svcCert / svcExec.length) * 100) : 100
    };
  });

  return {
    windowDays,
    environment,
    serviceId,
    generatedAt: new Date(nowMs).toISOString(),
    totals: {
      totalReleasesInWindow: allReleases.length,
      executedDeployments: executed.length,
      successfulDeployments: successful.length,
      failedOrRolledBack: failedOrRolledBack.length,
      rollbacks: rollbacks.length,
      verifiedRollbacks
    },
    metrics: {
      deploymentFrequency: { perDay: deploysPerDay, perWeek: deploysPerWeek, tier: dfTier },
      leadTimeForChanges: { medianHours: medianLeadTimeHours, p90Hours: p90LeadTimeHours, tier: ltfcTier },
      changeFailureRate: { percentage: changeFailureRatePct, failedCount: failedOrRolledBack.length, totalCount: executed.length, tier: cfrTier },
      meanTimeToRestore: { medianMinutes: medianMttrMinutes, meanMinutes: meanMttrMinutes, incidentCount: restoreMinutes.length, tier: mttrTier }
    },
    overallTier,
    soc2Cc81: {
      certifiedDeployments: certifiedDeploys,
      totalDeployments: executed.length,
      compliancePct: soc2CompliancePct,
      rollbackVerificationPct: rollbacks.length > 0 ? round2((verifiedRollbacks / rollbacks.length) * 100) : 100
    },
    byService
  };
}

function runGovernanceSweep(state, { now = null, cabSlaHours = 24, cooldownHours = 24 } = {}) {
  const nowMs = now ? Date.parse(now) : Date.now();
  const cooldownMs = Math.max(1, Number(cooldownHours) || 24) * 3600 * 1000;
  if (!state.sweepCooldowns || typeof state.sweepCooldowns !== 'object') {
    state.sweepCooldowns = {};
  }

  const alerts = [];
  const emitted = [];
  const suppressed = [];

  function registerAlert(alertKey, severity, type, title, details) {
    const alert = { id: randomId('alr'), key: alertKey, severity, type, title, details, detectedAt: new Date(nowMs).toISOString() };
    alerts.push(alert);
    const lastSent = state.sweepCooldowns[alertKey];
    if (lastSent && nowMs - lastSent < cooldownMs) {
      suppressed.push(alertKey);
      return;
    }
    state.sweepCooldowns[alertKey] = nowMs;
    emitted.push(alert);
  }

  // 1. Stale pending CAB releases beyond SLA
  for (const rel of state.releases || []) {
    if (rel.status === 'pending_cab') {
      const ageHours = (nowMs - Date.parse(rel.createdAt)) / 3600000;
      if (ageHours >= cabSlaHours) {
        registerAlert(
          `stale_cab:${rel.id}`,
          'warning',
          'cab_sla_breach',
          `Release ${rel.version} waiting on CAB for ${round2(ageHours)}h`,
          { releaseId: rel.id, serviceId: rel.serviceId, version: rel.version, ageHours: round2(ageHours) }
        );
      }
    }
    if (rel.status === 'rolled_back' && !rel.rollbackVerifiedAt) {
      registerAlert(
        `unverified_rollback:${rel.id}`,
        'critical',
        'rollback_unverified',
        `Rolled-back release ${rel.version} missing post-rollback verification`,
        { releaseId: rel.id, serviceId: rel.serviceId, version: rel.version }
      );
    }
  }

  // 2. Upcoming scheduled freeze windows within 24h
  for (const fw of state.freezeWindows || []) {
    if (!fw.enabled || fw.type !== 'scheduled') continue;
    const startMs = Date.parse(fw.startAt);
    if (Number.isFinite(startMs) && startMs > nowMs && startMs - nowMs <= 24 * 3600 * 1000) {
      registerAlert(
        `upcoming_freeze:${fw.id}`,
        'info',
        'freeze_upcoming',
        `Deployment freeze "${fw.name}" starts within 24 hours`,
        { freezeId: fw.id, name: fw.name, startAt: fw.startAt, endAt: fw.endAt }
      );
    }
  }

  return {
    sweptAt: new Date(nowMs).toISOString(),
    totalDetected: alerts.length,
    emittedCount: emitted.length,
    suppressedCount: suppressed.length,
    emitted,
    suppressed
  };
}

module.exports = {
  computeDoraMetrics,
  runGovernanceSweep
};
