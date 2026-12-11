'use strict';

const { randomId } = require('./security');
const { computeCriticalPath, calendarDaysBetween } = require('./schedule-engine');

function evaluatePlanHealth(plan, workspace = {}, options = {}) {
  const nowIso = String(options.nowDate || new Date().toISOString().slice(0, 10)).slice(0, 10);
  const tasks = Array.isArray(plan.tasks) ? plan.tasks : [];

  if (plan.status === 'completed') {
    return {
      planId: plan.id,
      score: 100,
      tier: 'on_track',
      overdueTasks: [],
      blockedTasks: [],
      criticalOverdueCount: 0,
      slipDays: plan.slipDays || 0,
      clientInactivityDays: 0,
      progressPct: 100,
      factors: []
    };
  }

  const cpm = computeCriticalPath(plan, workspace);
  const criticalSet = new Set(cpm.criticalTaskIds);
  const completedTasks = tasks.filter((t) => t.status === 'completed' || t.status === 'skipped');
  const progressPct = tasks.length > 0 ? Math.round((completedTasks.length / tasks.length) * 100) : 0;

  const overdueTasks = [];
  const blockedTasks = [];
  let criticalOverdueCount = 0;

  for (const t of tasks) {
    if (t.status === 'completed' || t.status === 'skipped') continue;
    if (t.status === 'blocked') {
      blockedTasks.push({
        id: t.id,
        title: t.title,
        ownerRole: t.ownerRole,
        blockerOwner: t.blocker?.owner || 'client',
        reason: t.blocker?.reason || ''
      });
    }
    if (t.dueDate && t.dueDate < nowIso) {
      const daysOverdue = Math.max(1, calendarDaysBetween(t.dueDate, nowIso));
      const isCritical = criticalSet.has(t.id);
      if (isCritical) criticalOverdueCount += 1;
      overdueTasks.push({
        id: t.id,
        title: t.title,
        ownerRole: t.ownerRole,
        dueDate: t.dueDate,
        daysOverdue,
        isCritical
      });
    }
  }

  let score = 100;
  const factors = [];

  if (overdueTasks.length > 0) {
    const overduePenalty = Math.min(45, overdueTasks.length * 8 + criticalOverdueCount * 7);
    score -= overduePenalty;
    factors.push({
      code: 'OVERDUE_TASKS',
      penalty: overduePenalty,
      detail: `${overdueTasks.length} overdue task(s) (${criticalOverdueCount} on critical path)`
    });
  }

  if (blockedTasks.length > 0) {
    const blockedPenalty = Math.min(30, blockedTasks.length * 12);
    score -= blockedPenalty;
    factors.push({
      code: 'BLOCKED_TASKS',
      penalty: blockedPenalty,
      detail: `${blockedTasks.length} blocked task(s)`
    });
  }

  if (cpm.slipDays > 0) {
    const slipPenalty = Math.min(25, cpm.slipDays * 4);
    score -= slipPenalty;
    factors.push({
      code: 'GOLIVE_SLIP',
      penalty: slipPenalty,
      detail: `Projected Go-Live slipped by ${cpm.slipDays} business day(s)`
    });
  }

  const lastActivityDate = String(plan.lastClientActivityAt || plan.createdAt || nowIso).slice(0, 10);
  const clientInactivityDays = Math.max(0, calendarDaysBetween(lastActivityDate, nowIso));
  const stalledThreshold = Number(workspace.stalledDaysThreshold || 5);
  if (clientInactivityDays >= stalledThreshold) {
    const inactivityPenalty = Math.min(20, (clientInactivityDays - stalledThreshold + 1) * 4);
    score -= inactivityPenalty;
    factors.push({
      code: 'CLIENT_STALLED',
      penalty: inactivityPenalty,
      detail: `No client portal activity for ${clientInactivityDays} days`
    });
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  let tier = 'on_track';
  if (score < 35) tier = 'critical';
  else if (score < 60) tier = 'at_risk';
  else if (score < 80) tier = 'watch';

  return {
    planId: plan.id,
    score,
    tier,
    overdueTasks,
    blockedTasks,
    criticalOverdueCount,
    slipDays: cpm.slipDays,
    projectedGoLiveDate: cpm.projectedGoLiveDate,
    criticalTaskIds: cpm.criticalTaskIds,
    clientInactivityDays,
    progressPct,
    factors
  };
}

function runOverdueNudgeTick(state, options = {}) {
  const nowDate = String(options.nowDate || new Date().toISOString().slice(0, 10)).slice(0, 10);
  const nowMs = options.nowMs ? Number(options.nowMs) : Date.now();
  const cooldownHours = Math.max(1, Number(options.cooldownHours || 24));
  const dueSoonDays = Math.max(0, Number(options.dueSoonDays ?? 2));
  const filterWorkspaceId = options.workspaceId || null;

  if (!Array.isArray(state.nudges)) state.nudges = [];
  const workspacesById = new Map((state.workspaces || []).map((w) => [w.id, w]));

  const created = [];
  const skippedDedup = [];

  function hasRecentNudge(dedupKey) {
    const cutoff = nowMs - cooldownHours * 3600 * 1000;
    return state.nudges.some((n) => n.dedupKey === dedupKey && new Date(n.createdAt).getTime() >= cutoff);
  }

  for (const plan of state.plans || []) {
    if (filterWorkspaceId && plan.workspaceId !== filterWorkspaceId) continue;
    if (plan.status === 'completed' || plan.status === 'archived' || plan.status === 'draft') continue;

    const ws = workspacesById.get(plan.workspaceId) || {};
    const health = evaluatePlanHealth(plan, ws, { nowDate });

    for (const t of plan.tasks || []) {
      if (t.status === 'completed' || t.status === 'skipped') continue;
      if (!t.dueDate) continue;
      const daysUntilDue = calendarDaysBetween(nowDate, t.dueDate);

      if (daysUntilDue < 0) {
        const type = t.ownerRole === 'client' ? 'client_overdue' : 'vendor_overdue';
        const dedupKey = `${type}:${plan.id}:${t.id}`;
        if (hasRecentNudge(dedupKey)) {
          skippedDedup.push(dedupKey);
          continue;
        }
        const nudge = {
          id: randomId('ndg'),
          workspaceId: plan.workspaceId,
          planId: plan.id,
          planTitle: plan.title,
          clientName: plan.clientName,
          taskId: t.id,
          taskTitle: t.title,
          type,
          recipientRole: t.ownerRole,
          recipientEmail: t.ownerRole === 'client' ? plan.clientContactEmail : plan.csmEmail,
          daysOverdue: Math.abs(daysUntilDue),
          message: `Task "${t.title}" is overdue by ${Math.abs(daysUntilDue)} day(s) (due ${t.dueDate}).`,
          dedupKey,
          status: 'queued',
          createdAt: new Date(nowMs).toISOString()
        };
        state.nudges.unshift(nudge);
        created.push(nudge);
      } else if (daysUntilDue <= dueSoonDays && t.ownerRole === 'client') {
        const dedupKey = `client_due_soon:${plan.id}:${t.id}`;
        if (hasRecentNudge(dedupKey)) {
          skippedDedup.push(dedupKey);
          continue;
        }
        const nudge = {
          id: randomId('ndg'),
          workspaceId: plan.workspaceId,
          planId: plan.id,
          planTitle: plan.title,
          clientName: plan.clientName,
          taskId: t.id,
          taskTitle: t.title,
          type: 'client_due_soon',
          recipientRole: 'client',
          recipientEmail: plan.clientContactEmail,
          daysOverdue: 0,
          message: `Upcoming onboarding task "${t.title}" is due on ${t.dueDate}.`,
          dedupKey,
          status: 'queued',
          createdAt: new Date(nowMs).toISOString()
        };
        state.nudges.unshift(nudge);
        created.push(nudge);
      }
    }

    // Pending milestone sign-off nudge
    for (const ms of plan.milestones || []) {
      if (ms.status === 'awaiting_signoff' && ms.requiresSignOff && !ms.signOffId) {
        const dedupKey = `milestone_signoff_pending:${plan.id}:${ms.id}`;
        if (hasRecentNudge(dedupKey)) {
          skippedDedup.push(dedupKey);
          continue;
        }
        const nudge = {
          id: randomId('ndg'),
          workspaceId: plan.workspaceId,
          planId: plan.id,
          planTitle: plan.title,
          clientName: plan.clientName,
          milestoneId: ms.id,
          taskTitle: ms.title,
          type: 'milestone_signoff_pending',
          recipientRole: 'client',
          recipientEmail: plan.clientContactEmail,
          daysOverdue: 0,
          message: `Milestone "${ms.title}" is ready for your formal Go-Live sign-off.`,
          dedupKey,
          status: 'queued',
          createdAt: new Date(nowMs).toISOString()
        };
        state.nudges.unshift(nudge);
        created.push(nudge);
      }
    }

    // Go-live at risk escalation to CSM
    if (health.tier === 'at_risk' || health.tier === 'critical') {
      const dedupKey = `golive_at_risk:${plan.id}:${health.tier}`;
      if (!hasRecentNudge(dedupKey)) {
        const nudge = {
          id: randomId('ndg'),
          workspaceId: plan.workspaceId,
          planId: plan.id,
          planTitle: plan.title,
          clientName: plan.clientName,
          type: 'golive_at_risk',
          recipientRole: 'vendor',
          recipientEmail: plan.csmEmail,
          healthScore: health.score,
          message: `Plan "${plan.title}" health dropped to ${health.score}/100 (${health.tier.toUpperCase()}).`,
          dedupKey,
          status: 'queued',
          createdAt: new Date(nowMs).toISOString()
        };
        state.nudges.unshift(nudge);
        created.push(nudge);
      } else {
        skippedDedup.push(dedupKey);
      }
    }
  }

  if (state.nudges.length > 500) {
    state.nudges.length = 500;
  }

  return {
    nowDate,
    cooldownHours,
    createdCount: created.length,
    skippedDedupCount: skippedDedup.length,
    nudges: created
  };
}

module.exports = {
  evaluatePlanHealth,
  runOverdueNudgeTick
};
