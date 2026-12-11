'use strict';

const { evaluateProposalPricing } = require('./cpq-engine');
const { summarizeProposalTelemetry } = require('./telemetry-engine');

function computeSalesAnalytics(state) {
  const proposals = state.proposals || [];
  const countsByStatus = {
    draft: 0,
    pending_approval: 0,
    approved: 0,
    sent: 0,
    viewed: 0,
    accepted: 0,
    declined: 0,
    expired: 0,
    revoked: 0
  };

  let openPipelineTcvCents = 0;
  let openPipelineAcvCents = 0;
  let wonTcvCents = 0;
  let wonAcvCents = 0;
  let wonMrrCents = 0;
  let totalDiscountGivenCents = 0;
  let totalListWonCents = 0;
  let marginWeightedNum = 0;
  let marginWeightedDen = 0;
  let closeHoursSum = 0;
  let closeHoursCount = 0;
  let optionalEligibleDeals = 0;
  let optionalAttachedDeals = 0;

  const repMap = new Map();
  const templateMap = new Map();
  const hotDeals = [];

  for (const p of proposals) {
    if (countsByStatus[p.status] !== undefined) countsByStatus[p.status] += 1;
    const pricing = evaluateProposalPricing(p, state.workspace);
    const active = pricing.active || {
      subtotalTcvCents: 0,
      grandTotalTcvCents: 0,
      acvCents: 0,
      mrrCents: 0,
      listTcvCents: 0,
      totalDiscountCents: 0,
      marginBps: 0,
      optionalAvailableCount: 0,
      optionalSelectedCount: 0
    };
    const tel = summarizeProposalTelemetry(state, p.id);

    const repKey = p.ownerEmail || p.ownerName || 'unassigned';
    const rep = repMap.get(repKey) || {
      ownerName: p.ownerName || repKey,
      ownerEmail: p.ownerEmail || '',
      totalProposals: 0,
      wonCount: 0,
      openCount: 0,
      wonTcvCents: 0,
      openPipelineTcvCents: 0
    };
    rep.totalProposals += 1;

    if (p.templateId) {
      const tpl = state.templates.find((t) => t.id === p.templateId);
      const tEntry = templateMap.get(p.templateId) || {
        templateId: p.templateId,
        templateName: tpl ? tpl.name : p.templateId,
        totalCount: 0,
        wonCount: 0,
        wonTcvCents: 0
      };
      tEntry.totalCount += 1;
      if (p.status === 'accepted') {
        tEntry.wonCount += 1;
        tEntry.wonTcvCents += active.grandTotalTcvCents;
      }
      templateMap.set(p.templateId, tEntry);
    }

    if (['sent', 'viewed'].includes(p.status)) {
      openPipelineTcvCents += active.grandTotalTcvCents;
      openPipelineAcvCents += active.acvCents;
      rep.openCount += 1;
      rep.openPipelineTcvCents += active.grandTotalTcvCents;

      if (tel.intentScore >= 40) {
        hotDeals.push({
          proposalId: p.id,
          number: p.number,
          title: p.title,
          clientCompany: p.clientCompany,
          status: p.status,
          grandTotalTcvCents: active.grandTotalTcvCents,
          intentScore: tel.intentScore,
          temperature: tel.temperature,
          uniqueStakeholders: tel.uniqueStakeholders,
          signals: tel.signals,
          lastViewedAt: tel.lastViewedAt
        });
      }
    }

    if (p.status === 'accepted') {
      wonTcvCents += active.grandTotalTcvCents;
      wonAcvCents += active.acvCents;
      wonMrrCents += active.mrrCents;
      totalDiscountGivenCents += active.totalDiscountCents;
      totalListWonCents += active.listTcvCents;
      rep.wonCount += 1;
      rep.wonTcvCents += active.grandTotalTcvCents;

      if (active.subtotalTcvCents > 0) {
        marginWeightedNum += active.marginBps * active.subtotalTcvCents;
        marginWeightedDen += active.subtotalTcvCents;
      }
      if (p.sentAt && p.acceptedAt) {
        const hrs = Math.max(0, (Date.parse(p.acceptedAt) - Date.parse(p.sentAt)) / 3600000);
        closeHoursSum += hrs;
        closeHoursCount += 1;
      }
      if (active.optionalAvailableCount > 0) {
        optionalEligibleDeals += 1;
        if (active.optionalSelectedCount > 0) optionalAttachedDeals += 1;
      }
    }

    repMap.set(repKey, rep);
  }

  const closedDecisions = countsByStatus.accepted + countsByStatus.declined + countsByStatus.expired;
  const winRatePct = closedDecisions > 0 ? Number(((countsByStatus.accepted / closedDecisions) * 100).toFixed(1)) : 0;
  const avgDealSizeCents = countsByStatus.accepted > 0 ? Math.round(wonTcvCents / countsByStatus.accepted) : 0;
  const avgGrossMarginBps = marginWeightedDen > 0 ? Math.round(marginWeightedNum / marginWeightedDen) : 0;
  const avgTimeToCloseHours = closeHoursCount > 0 ? Number((closeHoursSum / closeHoursCount).toFixed(1)) : 0;
  const addOnAttachRatePct = optionalEligibleDeals > 0
    ? Number(((optionalAttachedDeals / optionalEligibleDeals) * 100).toFixed(1))
    : 0;
  const avgDiscountErosionPct = totalListWonCents > 0
    ? Number(((totalDiscountGivenCents / totalListWonCents) * 100).toFixed(2))
    : 0;

  hotDeals.sort((a, b) => b.intentScore - a.intentScore);

  return {
    totalProposals: proposals.length,
    countsByStatus,
    pendingApprovals: countsByStatus.pending_approval,
    openPipelineTcvCents,
    openPipelineAcvCents,
    wonTcvCents,
    wonAcvCents,
    wonMrrCents,
    winRatePct,
    avgDealSizeCents,
    avgGrossMarginBps,
    avgGrossMarginPct: Number((avgGrossMarginBps / 100).toFixed(2)),
    avgTimeToCloseHours,
    addOnAttachRatePct,
    totalDiscountGivenCents,
    avgDiscountErosionPct,
    totalTelemetryEvents: (state.telemetry || []).length,
    hotDeals,
    repLeaderboard: Array.from(repMap.values()).sort((a, b) => b.wonTcvCents - a.wonTcvCents),
    templatePerformance: Array.from(templateMap.values()).sort((a, b) => b.wonTcvCents - a.wonTcvCents)
  };
}

module.exports = { computeSalesAnalytics };
