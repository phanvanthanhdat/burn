'use strict';

const { calendarDaysBetween } = require('./schedule-engine');
const { evaluatePlanHealth } = require('./health-engine');

function computeJainFairnessIndex(values = []) {
  const nums = values.map((v) => Math.max(0, Number(v || 0)));
  if (nums.length === 0) return 1;
  const sum = nums.reduce((a, b) => a + b, 0);
  if (sum === 0) return 1;
  const sumSq = nums.reduce((a, b) => a + b * b, 0);
  return Number(((sum * sum) / (nums.length * sumSq)).toFixed(4));
}

function computePortfolioAnalytics(state, workspaceId = null, options = {}) {
  const workspacesById = new Map((state.workspaces || []).map((w) => [w.id, w]));
  const plans = (state.plans || []).filter((p) => !workspaceId || p.workspaceId === workspaceId);
  const nowDate = String(options.nowDate || new Date().toISOString().slice(0, 10)).slice(0, 10);

  let activeCount = 0;
  let completedCount = 0;
  let onTimeCompletedCount = 0;
  let onboardingArrCents = 0;
  let atRiskArrCents = 0;
  let totalHealth = 0;
  let healthSampleCount = 0;

  const healthDistribution = { on_track: 0, watch: 0, at_risk: 0, critical: 0 };
  const ttvDaysList = [];
  const bottleneckCounts = { client: 0, vendor: 0, third_party: 0 };
  const csmMap = new Map();
  const playbookMap = new Map();

  for (const plan of plans) {
    const ws = workspacesById.get(plan.workspaceId) || {};
    const health = evaluatePlanHealth(plan, ws, { nowDate });

    if (plan.status === 'completed') {
      completedCount += 1;
      const completedIso = String(plan.completedAt || nowDate).slice(0, 10);
      const ttv = Math.max(0, calendarDaysBetween(plan.kickoffDate, completedIso));
      ttvDaysList.push(ttv);
      if (completedIso <= plan.targetGoLiveDate) {
        onTimeCompletedCount += 1;
      }
    } else if (plan.status !== 'archived') {
      activeCount += 1;
      onboardingArrCents += Number(plan.arrCents || 0);
      totalHealth += health.score;
      healthSampleCount += 1;
      healthDistribution[health.tier] = (healthDistribution[health.tier] || 0) + 1;
      if (health.tier === 'at_risk' || health.tier === 'critical') {
        atRiskArrCents += Number(plan.arrCents || 0);
      }
    }

    // Bottleneck attribution from overdue & blocked tasks
    for (const o of health.overdueTasks) {
      if (o.ownerRole === 'client') bottleneckCounts.client += 1;
      else bottleneckCounts.vendor += 1;
    }
    for (const b of health.blockedTasks) {
      const k = b.blockerOwner === 'vendor' ? 'vendor' : b.blockerOwner === 'third_party' ? 'third_party' : 'client';
      bottleneckCounts[k] += 1;
    }

    // CSM workload
    const csmKey = plan.csmEmail || plan.csmName || 'unassigned';
    if (!csmMap.has(csmKey)) {
      csmMap.set(csmKey, {
        csmName: plan.csmName,
        csmEmail: plan.csmEmail,
        activePlans: 0,
        completedPlans: 0,
        activeArrCents: 0,
        avgHealthScore: 0,
        _healthSum: 0
      });
    }
    const csm = csmMap.get(csmKey);
    if (plan.status === 'completed') {
      csm.completedPlans += 1;
    } else if (plan.status !== 'archived') {
      csm.activePlans += 1;
      csm.activeArrCents += Number(plan.arrCents || 0);
      csm._healthSum += health.score;
    }

    // Playbook breakdown
    const pbKey = plan.playbookId || 'custom';
    if (!playbookMap.has(pbKey)) {
      playbookMap.set(pbKey, {
        playbookId: pbKey,
        playbookName: plan.playbookName || 'Custom Plan',
        totalPlans: 0,
        completedPlans: 0,
        avgHealthScore: 0,
        _healthSum: 0
      });
    }
    const pb = playbookMap.get(pbKey);
    pb.totalPlans += 1;
    if (plan.status === 'completed') pb.completedPlans += 1;
    pb._healthSum += health.score;
  }

  ttvDaysList.sort((a, b) => a - b);
  const avgTtvDays =
    ttvDaysList.length > 0 ? Number((ttvDaysList.reduce((a, b) => a + b, 0) / ttvDaysList.length).toFixed(1)) : 0;
  const medianTtvDays =
    ttvDaysList.length > 0 ? ttvDaysList[Math.floor(ttvDaysList.length / 2)] : 0;
  const onTimeGoLiveRatePct =
    completedCount > 0 ? Number(((onTimeCompletedCount / completedCount) * 100).toFixed(1)) : 100;
  const avgHealthScore =
    healthSampleCount > 0 ? Number((totalHealth / healthSampleCount).toFixed(1)) : 100;

  const totalBottlenecks = bottleneckCounts.client + bottleneckCounts.vendor + bottleneckCounts.third_party;
  const bottleneckSharePct = {
    client: totalBottlenecks > 0 ? Number(((bottleneckCounts.client / totalBottlenecks) * 100).toFixed(1)) : 0,
    vendor: totalBottlenecks > 0 ? Number(((bottleneckCounts.vendor / totalBottlenecks) * 100).toFixed(1)) : 0,
    third_party: totalBottlenecks > 0 ? Number(((bottleneckCounts.third_party / totalBottlenecks) * 100).toFixed(1)) : 0
  };

  const csmWorkload = [...csmMap.values()].map((c) => ({
    csmName: c.csmName,
    csmEmail: c.csmEmail,
    activePlans: c.activePlans,
    completedPlans: c.completedPlans,
    activeArrCents: c.activeArrCents,
    avgHealthScore: c.activePlans > 0 ? Number((c._healthSum / c.activePlans).toFixed(1)) : 100
  }));

  const csmFairnessIndex = computeJainFairnessIndex(csmWorkload.map((c) => c.activePlans));

  const playbookBreakdown = [...playbookMap.values()].map((p) => ({
    playbookId: p.playbookId,
    playbookName: p.playbookName,
    totalPlans: p.totalPlans,
    completedPlans: p.completedPlans,
    avgHealthScore: p.totalPlans > 0 ? Number((p._healthSum / p.totalPlans).toFixed(1)) : 100
  }));

  return {
    totalPlans: plans.length,
    activePlans: activeCount,
    completedPlans: completedCount,
    onboardingArrCents,
    atRiskArrCents,
    avgHealthScore,
    avgTtvDays,
    medianTtvDays,
    onTimeGoLiveRatePct,
    healthDistribution,
    bottleneckCounts,
    bottleneckSharePct,
    csmFairnessIndex,
    csmWorkload,
    playbookBreakdown,
    totalSignOffs: (state.signOffs || []).filter((s) => !workspaceId || s.workspaceId === workspaceId).length,
    totalNudges: (state.nudges || []).filter((n) => !workspaceId || n.workspaceId === workspaceId).length
  };
}

module.exports = {
  computeJainFairnessIndex,
  computePortfolioAnalytics
};
