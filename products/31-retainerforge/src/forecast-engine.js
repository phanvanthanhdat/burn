'use strict';

const { computePeriodBurn, getActivePeriod } = require('./retainer-engine');
const { minutesToHours } = require('./security');

function computeBurnForecast(retainer, period, burn, nowMs = Date.now()) {
  const startMs = Date.parse(period.startDate);
  const endMs = Date.parse(period.endDate);
  const totalSpanMs = Math.max(86400000, endMs - startMs);
  const clampedNow = Math.max(startMs, Math.min(endMs, nowMs));
  const elapsedMs = Math.max(0, clampedNow - startMs);
  const remainingMs = Math.max(0, endMs - clampedNow);

  const totalDays = Math.max(1, totalSpanMs / 86400000);
  const elapsedDays = Math.max(1, elapsedMs / 86400000);
  const remainingDays = Math.max(0, remainingMs / 86400000);

  const elapsedPct = Math.round((elapsedMs / totalSpanMs) * 1000) / 10;
  const dailyBurnMinutes = Math.round((burn.billableMinutes / elapsedDays) * 10) / 10;
  const pacingDeltaPct = Math.round((burn.burnPctOfIncluded - elapsedPct) * 10) / 10;

  let pacingStatus = 'on_pace';
  if (burn.billableMinutes >= burn.includedCapacityMinutes) {
    pacingStatus = 'exhausted';
  } else if (pacingDeltaPct >= 15 || burn.burnPctOfIncluded >= 90) {
    pacingStatus = 'hot_burn';
  } else if (elapsedPct >= 40 && burn.burnPctOfIncluded < elapsedPct - 20) {
    pacingStatus = 'under_burning';
  }

  let estimatedExhaustionDate = null;
  let daysUntilExhaustion = null;
  if (burn.remainingIncludedMinutes <= 0) {
    estimatedExhaustionDate = new Date(clampedNow).toISOString();
    daysUntilExhaustion = 0;
  } else if (dailyBurnMinutes > 0) {
    const daysLeft = burn.remainingIncludedMinutes / dailyBurnMinutes;
    daysUntilExhaustion = Math.round(daysLeft * 10) / 10;
    estimatedExhaustionDate = new Date(clampedNow + daysLeft * 86400000).toISOString();
  }

  const projectedEndBillableMinutes = Math.round(dailyBurnMinutes * totalDays);
  const projectedEndBurnPct = burn.includedCapacityMinutes > 0
    ? Math.round((projectedEndBillableMinutes / burn.includedCapacityMinutes) * 1000) / 10
    : 0;
  const projectedOverageMinutes = Math.max(0, projectedEndBillableMinutes - burn.includedCapacityMinutes);
  const projectedOverageCents = Math.round((projectedOverageMinutes * retainer.overageRateCentsPerHour) / 60);

  const underUtilizationRisk = period.status === 'open' && elapsedPct >= 50 && burn.burnPctOfIncluded < 40;

  return {
    asOf: new Date(nowMs).toISOString(),
    totalDays: Math.round(totalDays * 10) / 10,
    elapsedDays: Math.round(elapsedDays * 10) / 10,
    remainingDays: Math.round(remainingDays * 10) / 10,
    elapsedPct,
    dailyBurnMinutes,
    dailyBurnHours: minutesToHours(dailyBurnMinutes),
    pacingDeltaPct,
    pacingStatus,
    daysUntilExhaustion,
    estimatedExhaustionDate,
    projectedEndBillableMinutes,
    projectedEndBurnPct,
    projectedOverageMinutes,
    projectedOverageCents,
    underUtilizationRisk
  };
}

/**
 * Jain Fairness Index: (sum x_i)^2 / (n * sum x_i^2) in (0, 1].
 * 1.0 = perfectly balanced workload across team members.
 */
function computeJainFairness(values = []) {
  const positive = values.map((v) => Math.max(0, Number(v || 0))).filter((v) => v > 0);
  if (positive.length <= 1) return 1;
  const sum = positive.reduce((a, b) => a + b, 0);
  const sumSq = positive.reduce((a, b) => a + b * b, 0);
  if (sumSq === 0) return 1;
  return Math.round(((sum * sum) / (positive.length * sumSq)) * 1000) / 1000;
}

function computePortfolioAnalytics(state, nowMs = Date.now()) {
  const activeRetainers = (state.retainers || []).filter((r) => r.status !== 'archived');
  let totalMrrCents = 0;
  let totalOverageRevenueCents = 0;
  let totalInternalCostCents = 0;
  let totalBillableMinutes = 0;
  let totalNonBillableMinutes = 0;
  let totalIncludedMinutes = 0;
  let hotBurnCount = 0;
  let exhaustedCount = 0;
  let underUtilizedCount = 0;

  const byClient = [];
  const memberMap = new Map();
  const roleMap = new Map();

  for (const r of activeRetainers) {
    const period = getActivePeriod(state, r.id);
    if (!period) continue;
    const burn = computePeriodBurn(state, r, period);
    const forecast = computeBurnForecast(r, period, burn, nowMs);

    if (r.status === 'active') {
      totalMrrCents += r.monthlyFeeCents;
    }
    totalOverageRevenueCents += burn.overageRevenueCents;
    totalInternalCostCents += burn.internalCostCents;
    totalBillableMinutes += burn.billableMinutes;
    totalNonBillableMinutes += burn.nonBillableMinutes;
    totalIncludedMinutes += burn.includedCapacityMinutes;

    if (forecast.pacingStatus === 'hot_burn') hotBurnCount += 1;
    if (forecast.pacingStatus === 'exhausted') exhaustedCount += 1;
    if (forecast.underUtilizationRisk) underUtilizedCount += 1;

    byClient.push({
      retainerId: r.id,
      slug: r.slug,
      clientName: r.clientName,
      retainerName: r.name,
      status: r.status,
      currency: r.currency,
      periodId: period.id,
      periodLabel: period.label,
      monthlyFeeCents: r.monthlyFeeCents,
      overageRevenueCents: burn.overageRevenueCents,
      totalRevenueCents: burn.totalRevenueCents,
      internalCostCents: burn.internalCostCents,
      grossProfitCents: burn.grossProfitCents,
      grossMarginPct: burn.grossMarginPct,
      effectiveHourlyRateCents: burn.effectiveHourlyRateCents,
      billableMinutes: burn.billableMinutes,
      nonBillableMinutes: burn.nonBillableMinutes,
      includedCapacityMinutes: burn.includedCapacityMinutes,
      remainingAuthorizedMinutes: burn.remainingAuthorizedMinutes,
      burnPctOfIncluded: burn.burnPctOfIncluded,
      pacingStatus: forecast.pacingStatus,
      estimatedExhaustionDate: forecast.estimatedExhaustionDate,
      underUtilizationRisk: forecast.underUtilizationRisk
    });

    for (const m of burn.byMember) {
      const key = m.memberName;
      if (!memberMap.has(key)) {
        memberMap.set(key, { memberId: m.memberId, memberName: key, billableMinutes: 0, nonBillableMinutes: 0, internalCostCents: 0 });
      }
      const agg = memberMap.get(key);
      agg.billableMinutes += m.billableMinutes;
      agg.nonBillableMinutes += m.nonBillableMinutes;
      agg.internalCostCents += m.internalCostCents;
    }

    for (const rl of burn.byRole) {
      const key = rl.roleName;
      if (!roleMap.has(key)) {
        roleMap.set(key, { roleId: rl.roleId, roleName: key, billableMinutes: 0, nonBillableMinutes: 0, internalCostCents: 0 });
      }
      const agg = roleMap.get(key);
      agg.billableMinutes += rl.billableMinutes;
      agg.nonBillableMinutes += rl.nonBillableMinutes;
      agg.internalCostCents += rl.internalCostCents;
    }
  }

  const totalRevenueCents = totalMrrCents + totalOverageRevenueCents;
  const totalGrossProfitCents = totalRevenueCents - totalInternalCostCents;
  const blendedGrossMarginPct = totalRevenueCents > 0
    ? Math.round((totalGrossProfitCents / totalRevenueCents) * 1000) / 10
    : 0;
  const totalLoggedMinutes = totalBillableMinutes + totalNonBillableMinutes;
  const blendedEffectiveHourlyRateCents = totalLoggedMinutes > 0
    ? Math.round((totalRevenueCents * 60) / totalLoggedMinutes)
    : 0;
  const portfolioUtilizationPct = totalIncludedMinutes > 0
    ? Math.round((totalBillableMinutes / totalIncludedMinutes) * 1000) / 10
    : 0;

  const teamMembers = Array.from(memberMap.values()).map((m) => {
    const total = m.billableMinutes + m.nonBillableMinutes;
    return {
      ...m,
      totalMinutes: total,
      billableRatioPct: total > 0 ? Math.round((m.billableMinutes / total) * 1000) / 10 : 0
    };
  }).sort((a, b) => b.totalMinutes - a.totalMinutes);

  const teamFairnessIndex = computeJainFairness(teamMembers.map((m) => m.totalMinutes));

  const pendingOverages = (state.overageRequests || []).filter((o) => o.status === 'pending');
  const approvedOverages = (state.overageRequests || []).filter((o) => o.status === 'approved');

  return {
    asOf: new Date(nowMs).toISOString(),
    summary: {
      activeRetainerCount: activeRetainers.filter((r) => r.status === 'active').length,
      totalMrrCents,
      totalOverageRevenueCents,
      totalRevenueCents,
      totalInternalCostCents,
      totalGrossProfitCents,
      blendedGrossMarginPct,
      blendedEffectiveHourlyRateCents,
      totalBillableMinutes,
      totalNonBillableMinutes,
      totalIncludedMinutes,
      portfolioUtilizationPct,
      hotBurnCount,
      exhaustedCount,
      underUtilizedCount,
      pendingOverageCount: pendingOverages.length,
      pendingOverageCents: pendingOverages.reduce((s, o) => s + o.estimatedTotalCents, 0),
      approvedOverageCount: approvedOverages.length,
      approvedOverageCents: approvedOverages.reduce((s, o) => s + o.estimatedTotalCents, 0),
      teamFairnessIndex
    },
    byClient,
    byRole: Array.from(roleMap.values()).sort((a, b) => b.billableMinutes - a.billableMinutes),
    byMember: teamMembers
  };
}

/**
 * STRICT ZERO-LEAKAGE CLIENT-SAFE PROJECTIONS
 * Strips internal cost rates, gross profits, gross margins, internal notes, and pinHash.
 */
function toClientSafeRetainer(retainer) {
  return {
    id: retainer.id,
    slug: retainer.slug,
    clientName: retainer.clientName,
    name: retainer.name,
    currency: retainer.currency,
    monthlyMinutes: retainer.monthlyMinutes,
    monthlyHours: minutesToHours(retainer.monthlyMinutes),
    monthlyFeeCents: retainer.monthlyFeeCents,
    overageRateCentsPerHour: retainer.overageRateCentsPerHour,
    rolloverMode: retainer.rolloverMode,
    rolloverCapMinutes: retainer.rolloverCapMinutes,
    rolloverExpiryPeriods: retainer.rolloverExpiryPeriods,
    overagePolicy: retainer.overagePolicy,
    watermarks: retainer.watermarks,
    pinProtected: Boolean(retainer.pinProtected),
    status: retainer.status
  };
}

function toClientSafeEntry(entry) {
  return {
    id: entry.id,
    workDate: entry.workDate,
    durationMinutes: entry.durationMinutes,
    durationHours: minutesToHours(entry.durationMinutes),
    billable: entry.billable,
    taskCategory: entry.taskCategory,
    roleName: entry.roleName,
    memberName: entry.memberName,
    description: entry.description,
    tags: entry.tags || [],
    status: entry.status,
    createdAt: entry.createdAt
  };
}

function toClientSafeOverage(req) {
  return {
    id: req.id,
    retainerId: req.retainerId,
    periodId: req.periodId,
    periodLabel: req.periodLabel,
    requestedMinutes: req.requestedMinutes,
    requestedHours: minutesToHours(req.requestedMinutes),
    rateCentsPerHour: req.rateCentsPerHour,
    estimatedTotalCents: req.estimatedTotalCents,
    currency: req.currency,
    reason: req.reason,
    scopeSummary: req.scopeSummary,
    status: req.status,
    createdAt: req.createdAt,
    expiresAt: req.expiresAt,
    decidedAt: req.decidedAt,
    decidedByName: req.decidedByName,
    poNumber: req.poNumber,
    declineReason: req.declineReason,
    approvalCertificate: req.approvalCertificate
      ? {
          format: req.approvalCertificate.format,
          kid: req.approvalCertificate.kid,
          fingerprint: req.approvalCertificate.fingerprint,
          certificate: req.approvalCertificate.certificate,
          contentHash: req.approvalCertificate.contentHash,
          claims: req.approvalCertificate.claims
        }
      : null
  };
}

function toClientSafePeriodView(state, retainer, period, nowMs = Date.now()) {
  const burn = computePeriodBurn(state, retainer, period);
  const forecast = computeBurnForecast(retainer, period, burn, nowMs);
  const entries = (state.timeEntries || [])
    .filter((e) => e.periodId === period.id && e.status !== 'voided' && e.billable)
    .map(toClientSafeEntry);
  const overages = (state.overageRequests || [])
    .filter((o) => o.periodId === period.id)
    .map(toClientSafeOverage);

  return {
    workspaceName: state.workspace.name,
    retainer: toClientSafeRetainer(retainer),
    period: {
      id: period.id,
      label: period.label,
      startDate: period.startDate,
      endDate: period.endDate,
      status: period.status,
      baseMinutes: burn.baseMinutes,
      rolloverInMinutes: burn.rolloverInMinutes,
      includedCapacityMinutes: burn.includedCapacityMinutes,
      approvedOverageMinutes: burn.approvedOverageMinutes,
      totalAuthorizedMinutes: burn.totalAuthorizedMinutes,
      billableMinutes: burn.billableMinutes,
      rolloverConsumedMinutes: burn.rolloverConsumedMinutes,
      baseConsumedMinutes: burn.baseConsumedMinutes,
      overageConsumedMinutes: burn.overageConsumedMinutes,
      remainingIncludedMinutes: burn.remainingIncludedMinutes,
      remainingAuthorizedMinutes: burn.remainingAuthorizedMinutes,
      burnPctOfIncluded: burn.burnPctOfIncluded,
      burnPctOfAuthorized: burn.burnPctOfAuthorized,
      bucketStatus: burn.bucketStatus,
      monthlyFeeCents: burn.monthlyFeeCents,
      overageRevenueCents: burn.overageRevenueCents,
      totalInvoiceCents: burn.totalRevenueCents,
      byCategory: burn.byCategory,
      closedAt: period.closedAt,
      closeSummary: period.closeSummary,
      statementCertificate: period.statementCertificate
    },
    forecast: {
      elapsedPct: forecast.elapsedPct,
      remainingDays: forecast.remainingDays,
      dailyBurnMinutes: forecast.dailyBurnMinutes,
      pacingStatus: forecast.pacingStatus,
      estimatedExhaustionDate: forecast.estimatedExhaustionDate,
      projectedEndBurnPct: forecast.projectedEndBurnPct,
      projectedOverageMinutes: forecast.projectedOverageMinutes,
      projectedOverageCents: forecast.projectedOverageCents
    },
    entries,
    overages
  };
}

function toObserverSafeRetainer(retainer) {
  const { pinHash, internalAccountNotes, ...rest } = retainer;
  return rest;
}

function toObserverSafeEntry(entry) {
  const { internalNote, internalCostCentsPerHour, internalCostCents, ...rest } = entry;
  return rest;
}

module.exports = {
  computeBurnForecast,
  computeJainFairness,
  computePortfolioAnalytics,
  toClientSafeRetainer,
  toClientSafeEntry,
  toClientSafeOverage,
  toClientSafePeriodView,
  toObserverSafeRetainer,
  toObserverSafeEntry
};
