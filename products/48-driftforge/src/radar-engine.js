'use strict';

const { hoursSince } = require('./security');

const COOLDOWN_MS = 24 * 3_600_000;

function computeWorkspacePosture(store, nowMs = Date.now()) {
  const envs = store.state.environments;
  const plans = store.state.plans;
  const drifts = store.state.drifts;
  const waivers = store.state.waivers;

  const openDrifts = drifts.filter((d) => d.status !== 'reconciled');
  const criticalOpenDrifts = openDrifts.filter((d) => (d.severityCounts?.critical || 0) > 0);
  const blockedPlans = plans.filter((p) => p.status === 'blocked');
  const pendingWaivers = waivers.filter((w) => w.status === 'pending');
  const activeWaivers = waivers.filter((w) => w.status === 'approved' && (!w.expiresAt || Date.parse(w.expiresAt) > nowMs));
  const frozenEnvs = envs.filter((e) => e.changeFreezeActive && (!e.freezeUntil || Date.parse(e.freezeUntil) > nowMs));

  const staleEnvs = envs.filter((e) => !e.lastDriftScanAt || hoursSince(e.lastDriftScanAt, nowMs) > (e.scanCadenceHours || 24));
  const totalMonthlySpendUsd = envs.reduce((acc, e) => acc + (Number(e.monthlyInfraSpendUsd) || 0), 0);

  const postureScore = Math.max(
    0,
    Math.min(
      100,
      100 -
        criticalOpenDrifts.length * 22 -
        (openDrifts.length - criticalOpenDrifts.length) * 8 -
        blockedPlans.length * 5 -
        staleEnvs.length * 4
    )
  );

  let grade = 'A';
  if (postureScore < 50) grade = 'F';
  else if (postureScore < 65) grade = 'D';
  else if (postureScore < 80) grade = 'C';
  else if (postureScore < 90) grade = 'B';

  return {
    workspaceName: store.state.workspace.name,
    postureScore,
    grade,
    environmentsTotal: envs.length,
    frozenEnvironmentsCount: frozenEnvs.length,
    staleScanEnvironmentsCount: staleEnvs.length,
    plansTotal: plans.length,
    blockedPlansCount: blockedPlans.length,
    approvedPlansCount: plans.filter((p) => p.status === 'approved_for_apply' || p.status === 'gate_passed').length,
    openDriftsCount: openDrifts.length,
    criticalOpenDriftsCount: criticalOpenDrifts.length,
    reconciledDriftsCount: drifts.filter((d) => d.status === 'reconciled').length,
    pendingWaiversCount: pendingWaivers.length,
    activeWaiversCount: activeWaivers.length,
    totalMonthlySpendUsd,
    certificatesIssued: store.state.certificates.length,
    vaultDocumentsCount: store.state.vaultDocuments.length,
    auditLogCount: store.state.auditLog.length
  };
}

function runDriftRadarSweep(store, { force = false, nowMs = Date.now(), actor = 'radar-sweep' } = {}) {
  const alerts = [];
  const cooldowns = store.state.sweepState.cooldowns || {};
  const critSlaHours = store.state.workspace.criticalDriftSlaHours || 4;
  const highSlaHours = store.state.workspace.highDriftSlaHours || 24;

  const maybeEmit = (key, alertObj) => {
    const lastSent = cooldowns[key] ? Date.parse(cooldowns[key]) : 0;
    if (!force && lastSent && nowMs - lastSent < COOLDOWN_MS) {
      return;
    }
    cooldowns[key] = new Date(nowMs).toISOString();
    alerts.push({ key, ...alertObj });
  };

  // 1. Auto-expire elapsed approved/pending waivers
  let expiredWaiversCount = 0;
  for (const w of store.state.waivers) {
    if ((w.status === 'approved' || w.status === 'pending') && w.expiresAt && Date.parse(w.expiresAt) <= nowMs) {
      w.status = 'expired';
      expiredWaiversCount += 1;
      maybeEmit(`waiver_expired:${w.id}`, {
        type: 'WAIVER_EXPIRED',
        severity: 'medium',
        envSlug: w.envSlug,
        resourceId: w.id,
        message: `Plan waiver ${w.id} for "${w.envSlug}" has expired`
      });
    }
  }

  // 2. Check open drifts exceeding SLA
  for (const d of store.state.drifts) {
    if (d.status === 'reconciled') continue;
    const ageHours = hoursSince(d.detectedAt, nowMs);
    if ((d.severityCounts?.critical || 0) > 0 && ageHours >= critSlaHours) {
      maybeEmit(`drift_sla_crit:${d.id}`, {
        type: 'CRITICAL_DRIFT_SLA_BREACH',
        severity: 'critical',
        envSlug: d.envSlug,
        resourceId: d.id,
        ageHours: Math.round(ageHours * 10) / 10,
        message: `Critical drift ${d.id} in "${d.envSlug}" unresolved for ${ageHours.toFixed(1)}h (SLA: ${critSlaHours}h)`
      });
    } else if ((d.severityCounts?.high || 0) > 0 && ageHours >= highSlaHours) {
      maybeEmit(`drift_sla_high:${d.id}`, {
        type: 'HIGH_DRIFT_SLA_BREACH',
        severity: 'high',
        envSlug: d.envSlug,
        resourceId: d.id,
        ageHours: Math.round(ageHours * 10) / 10,
        message: `High drift ${d.id} in "${d.envSlug}" unresolved for ${ageHours.toFixed(1)}h (SLA: ${highSlaHours}h)`
      });
    }
  }

  // 3. Check environments with stale drift scans
  for (const env of store.state.environments) {
    const cadence = env.scanCadenceHours || 24;
    if (!env.lastDriftScanAt || hoursSince(env.lastDriftScanAt, nowMs) > cadence) {
      maybeEmit(`stale_scan:${env.slug}`, {
        type: 'STALE_DRIFT_SCAN',
        severity: env.tier === 'tier0_prod' ? 'high' : 'low',
        envSlug: env.slug,
        resourceId: env.slug,
        message: `Environment "${env.slug}" has not completed a live drift scan within ${cadence}h cadence`
      });
    }
  }

  store.state.sweepState.cooldowns = cooldowns;
  store.state.sweepState.lastSweepAt = new Date(nowMs).toISOString();
  store.appendAudit({
    action: 'radar.sweep_completed',
    actor,
    resourceType: 'radar',
    resourceId: store.state.workspace.id,
    details: { alertsEmitted: alerts.length, expiredWaiversCount, force }
  });
  store.save();

  return {
    sweptAt: store.state.sweepState.lastSweepAt,
    alertsEmitted: alerts.length,
    expiredWaiversCount,
    alerts,
    posture: computeWorkspacePosture(store, nowMs)
  };
}

module.exports = {
  computeWorkspacePosture,
  runDriftRadarSweep
};
