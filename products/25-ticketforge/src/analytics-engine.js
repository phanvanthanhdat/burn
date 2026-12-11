'use strict';

/**
 * TicketForge Support Analytics, SLA Compliance & Agent Fairness Engine
 */

function computePercentile(sortedNums, p) {
  if (!sortedNums.length) return 0;
  const idx = Math.min(sortedNums.length - 1, Math.max(0, Math.ceil((p / 100) * sortedNums.length) - 1));
  return Math.round(sortedNums[idx] * 100) / 100;
}

function jainFairnessIndex(values) {
  const nums = values.filter((v) => Number.isFinite(v) && v >= 0);
  if (nums.length <= 1) return 1;
  const sum = nums.reduce((a, b) => a + b, 0);
  if (sum === 0) return 1;
  const sumSq = nums.reduce((a, b) => a + b * b, 0);
  return Math.round(((sum * sum) / (nums.length * sumSq)) * 1000) / 1000;
}

function computeWorkspaceAnalytics(state, workspaceId) {
  const tickets = state.tickets.filter((t) => t.workspaceId === workspaceId);
  const agents = state.agents.filter((a) => a.workspaceId === workspaceId);
  const articles = state.kbArticles.filter((a) => a.workspaceId === workspaceId);

  const byStatus = { open: 0, pending: 0, on_hold: 0, solved: 0, closed: 0 };
  const byPriority = { urgent: 0, high: 0, normal: 0, low: 0 };
  const byChannel = {};
  const byQueue = {};

  const frtSamples = [];
  const resSamples = [];
  let frtEvaluated = 0;
  let frtMetCount = 0;
  let frtBreachedCount = 0;
  let resEvaluated = 0;
  let resMetCount = 0;
  let resBreachedCount = 0;

  const csatRatings = [];
  const csatDistribution = { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };

  for (const t of tickets) {
    byStatus[t.status] = (byStatus[t.status] || 0) + 1;
    byPriority[t.priority] = (byPriority[t.priority] || 0) + 1;
    byChannel[t.channel || 'api'] = (byChannel[t.channel || 'api'] || 0) + 1;
    byQueue[t.queue || 'general'] = (byQueue[t.queue || 'general'] || 0) + 1;

    if (t.sla) {
      if (t.sla.firstResponseBusinessMinutes !== null && t.sla.firstResponseBusinessMinutes !== undefined) {
        frtSamples.push(t.sla.firstResponseBusinessMinutes);
      }
      if (t.sla.frtMet === true) {
        frtEvaluated += 1;
        frtMetCount += 1;
      } else if (t.sla.frtMet === false || t.sla.frtStatus === 'breached') {
        frtEvaluated += 1;
        frtBreachedCount += 1;
      }

      if (t.sla.resolutionBusinessMinutes !== null && t.sla.resolutionBusinessMinutes !== undefined) {
        resSamples.push(t.sla.resolutionBusinessMinutes);
      }
      if (t.sla.resolutionMet === true) {
        resEvaluated += 1;
        resMetCount += 1;
      } else if (t.sla.resolutionMet === false || t.sla.resolutionStatus === 'breached') {
        resEvaluated += 1;
        resBreachedCount += 1;
      }
    }

    if (t.csat && Number.isInteger(t.csat.rating)) {
      csatRatings.push(t.csat.rating);
      csatDistribution[t.csat.rating] = (csatDistribution[t.csat.rating] || 0) + 1;
    }
  }

  frtSamples.sort((a, b) => a - b);
  resSamples.sort((a, b) => a - b);

  const avgFrt = frtSamples.length ? Math.round((frtSamples.reduce((a, b) => a + b, 0) / frtSamples.length) * 100) / 100 : 0;
  const avgRes = resSamples.length ? Math.round((resSamples.reduce((a, b) => a + b, 0) / resSamples.length) * 100) / 100 : 0;
  const frtCompliancePct = frtEvaluated > 0 ? Math.round((frtMetCount / frtEvaluated) * 1000) / 10 : 100;
  const resCompliancePct = resEvaluated > 0 ? Math.round((resMetCount / resEvaluated) * 1000) / 10 : 100;

  const csatPositive = csatRatings.filter((r) => r >= 4).length;
  const csatScorePct = csatRatings.length > 0 ? Math.round((csatPositive / csatRatings.length) * 1000) / 10 : 0;
  const csatAvg = csatRatings.length > 0 ? Math.round((csatRatings.reduce((a, b) => a + b, 0) / csatRatings.length) * 100) / 100 : 0;

  const totalDeflections = articles.reduce((acc, a) => acc + (Number(a.deflectedCount) || 0), 0);
  const totalHelpful = articles.reduce((acc, a) => acc + (Number(a.helpfulCount) || 0), 0);
  const deflectionRatePct =
    tickets.length + totalDeflections > 0
      ? Math.round((totalDeflections / (tickets.length + totalDeflections)) * 1000) / 10
      : 0;

  const agentLeaderboard = agents.map((agent) => {
    const owned = tickets.filter((t) => t.assigneeId === agent.id);
    const activeOpen = owned.filter((t) => t.status === 'open' || t.status === 'pending' || t.status === 'on_hold').length;
    const solved = owned.filter((t) => t.status === 'solved' || t.status === 'closed').length;
    const agentFrts = owned
      .map((t) => t.sla?.firstResponseBusinessMinutes)
      .filter((v) => v !== null && v !== undefined);
    const agentCsats = owned.map((t) => t.csat?.rating).filter((v) => Number.isInteger(v));
    return {
      agentId: agent.id,
      name: agent.name,
      email: agent.email,
      queues: agent.queues || [],
      totalAssigned: owned.length,
      activeOpen,
      solved,
      avgFrtMinutes: agentFrts.length
        ? Math.round((agentFrts.reduce((a, b) => a + b, 0) / agentFrts.length) * 100) / 100
        : 0,
      csatAverage: agentCsats.length
        ? Math.round((agentCsats.reduce((a, b) => a + b, 0) / agentCsats.length) * 100) / 100
        : 0
    };
  });

  const fairnessIndex = jainFairnessIndex(agentLeaderboard.map((a) => a.totalAssigned));

  return {
    workspaceId,
    generatedAt: new Date().toISOString(),
    totals: {
      tickets: tickets.length,
      activeOpen: byStatus.open + byStatus.pending + byStatus.on_hold,
      solvedOrClosed: byStatus.solved + byStatus.closed,
      unassigned: tickets.filter((t) => !t.assigneeId && t.status !== 'closed').length
    },
    byStatus,
    byPriority,
    byChannel,
    byQueue,
    sla: {
      frtCompliancePct,
      frtEvaluated,
      frtMetCount,
      frtBreachedCount,
      avgFrtMinutes: avgFrt,
      p95FrtMinutes: computePercentile(frtSamples, 95),
      resolutionCompliancePct: resCompliancePct,
      resolutionEvaluated: resEvaluated,
      resolutionMetCount: resMetCount,
      resolutionBreachedCount: resBreachedCount,
      avgResolutionMinutes: avgRes,
      p95ResolutionMinutes: computePercentile(resSamples, 95)
    },
    csat: {
      responses: csatRatings.length,
      positivePct: csatScorePct,
      averageRating: csatAvg,
      distribution: csatDistribution
    },
    knowledgeBase: {
      articlesCount: articles.length,
      totalDeflections,
      totalHelpful,
      deflectionRatePct
    },
    fairnessIndex,
    agentLeaderboard
  };
}

module.exports = {
  jainFairnessIndex,
  computeWorkspaceAnalytics
};
