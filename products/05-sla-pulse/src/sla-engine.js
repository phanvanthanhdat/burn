import { computeSlaCertificateHash } from './audit-chain.js';

export const DEFAULT_CREDIT_TIERS = [
  { belowPct: 99.9, creditPct: 10, label: 'Minor SLA Breach (< 99.9%)' },
  { belowPct: 99.0, creditPct: 25, label: 'Major SLA Breach (< 99.0%)' },
  { belowPct: 95.0, creditPct: 50, label: 'Severe Outage Credit (< 95.0%)' }
];

export function roundNum(value, decimals = 2) {
  const factor = 10 ** decimals;
  return Math.round((Number(value) + Number.EPSILON) * factor) / factor;
}

export function percentile(values, p) {
  const nums = values.filter((n) => typeof n === 'number' && Number.isFinite(n) && n >= 0).sort((a, b) => a - b);
  if (nums.length === 0) return 0;
  const idx = Math.min(nums.length - 1, Math.max(0, Math.ceil((p / 100) * nums.length) - 1));
  return roundNum(nums[idx], 1);
}

/**
 * Computes the overlap duration (ms) between [aStart, aEnd] and [bStart, bEnd].
 */
export function overlapMs(aStart, aEnd, bStart, bEnd) {
  const start = Math.max(aStart, bStart);
  const end = Math.min(aEnd, bEnd);
  return Math.max(0, end - start);
}

/**
 * Merges overlapping [start, end] millisecond intervals so double-counting never occurs.
 */
export function mergeIntervals(intervals) {
  const valid = intervals
    .filter(([s, e]) => Number.isFinite(s) && Number.isFinite(e) && e > s)
    .sort((a, b) => a[0] - b[0]);
  if (valid.length === 0) return [];
  const merged = [valid[0].slice()];
  for (let i = 1; i < valid.length; i += 1) {
    const [s, e] = valid[i];
    const last = merged[merged.length - 1];
    if (s <= last[1]) {
      last[1] = Math.max(last[1], e);
    } else {
      merged.push([s, e]);
    }
  }
  return merged;
}

/**
 * Subtracts merged exclusion intervals (e.g., maintenance windows) from merged incident intervals.
 */
export function subtractIntervals(primaryIntervals, exclusionIntervals) {
  const primary = mergeIntervals(primaryIntervals);
  const exclusions = mergeIntervals(exclusionIntervals);
  if (exclusions.length === 0) return primary;

  let current = primary;
  for (const [exS, exE] of exclusions) {
    const next = [];
    for (const [s, e] of current) {
      if (exE <= s || exS >= e) {
        next.push([s, e]);
      } else {
        if (s < exS) next.push([s, exS]);
        if (exE < e) next.push([exE, e]);
      }
    }
    current = next;
  }
  return current;
}

export function sumIntervalMs(intervals) {
  return intervals.reduce((acc, [s, e]) => acc + Math.max(0, e - s), 0);
}

export function isTimestampInMaintenance(timestampMs, maintenanceWindows, monitorId = null) {
  return maintenanceWindows.some((w) => {
    if (w.status === 'CANCELLED') return false;
    if (monitorId && Array.isArray(w.monitorIds) && w.monitorIds.length > 0 && !w.monitorIds.includes(monitorId)) {
      return false;
    }
    const start = Date.parse(w.startsAt);
    const end = Date.parse(w.endsAt);
    return Number.isFinite(start) && Number.isFinite(end) && timestampMs >= start && timestampMs <= end;
  });
}

export function evaluateCreditTier(achievedUptimePct, slaTargetPct, creditTiers = DEFAULT_CREDIT_TIERS, retainerMonthlyUsd = 0) {
  if (achievedUptimePct >= slaTargetPct) {
    return {
      breached: false,
      creditPct: 0,
      creditAmountUsd: 0,
      tierLabel: 'SLA Target Met'
    };
  }

  const tiers = Array.isArray(creditTiers) && creditTiers.length > 0 ? creditTiers : DEFAULT_CREDIT_TIERS;
  // Sort ascending by belowPct so the strictest (lowest threshold) match wins
  const sorted = [...tiers].sort((a, b) => Number(a.belowPct) - Number(b.belowPct));
  let matched = null;
  for (const tier of sorted) {
    if (achievedUptimePct < Number(tier.belowPct)) {
      matched = tier;
      break;
    }
  }

  // Fallback if achieved < slaTargetPct but above the highest custom tier threshold
  if (!matched) {
    const highest = sorted[sorted.length - 1];
    matched = highest || { creditPct: 10, label: 'SLA Breach' };
  }

  const creditPct = Math.max(0, Math.min(100, Number(matched.creditPct) || 0));
  const creditAmountUsd = roundNum((Number(retainerMonthlyUsd) || 0) * (creditPct / 100), 2);
  return {
    breached: true,
    creditPct,
    creditAmountUsd,
    tierLabel: matched.label || `SLA < ${matched.belowPct}%`
  };
}

/**
 * Calculates full SLA report for a client over [periodStartMs, periodEndMs].
 * Combines incident intervals (with planned maintenance excluded) + check telemetry.
 */
export function calculateClientSlaReport({
  client,
  monitors = [],
  checks = [],
  incidents = [],
  maintenanceWindows = [],
  periodDays = 30,
  nowMs = Date.now()
}) {
  const periodEndMs = nowMs;
  const periodStartMs = periodEndMs - periodDays * 24 * 60 * 60 * 1000;
  const totalPeriodMs = Math.max(1, periodEndMs - periodStartMs);
  const totalPeriodMinutes = totalPeriodMs / 60000;

  const monitorIds = new Set(monitors.map((m) => m.id));
  const clientChecks = checks.filter((c) => monitorIds.has(c.monitorId) && Date.parse(c.checkedAt) >= periodStartMs && Date.parse(c.checkedAt) <= periodEndMs);
  const clientIncidents = incidents.filter((inc) => inc.clientId === client.id && !inc.excludedFromSla);
  const clientMaint = maintenanceWindows.filter((w) => w.clientId === client.id && w.status !== 'CANCELLED');

  // Compute clamped incident intervals for major/critical/outage impact
  const rawDowntimeIntervals = [];
  const mttrMinutesList = [];

  for (const inc of clientIncidents) {
    if (inc.impact === 'MAINTENANCE' || inc.impact === 'INFO') continue;
    const start = Math.max(periodStartMs, Date.parse(inc.startedAt));
    const end = Math.min(periodEndMs, inc.resolvedAt ? Date.parse(inc.resolvedAt) : periodEndMs);
    if (Number.isFinite(start) && Number.isFinite(end) && end > start) {
      rawDowntimeIntervals.push([start, end]);
    }
    if (inc.resolvedAt) {
      const durMin = (Date.parse(inc.resolvedAt) - Date.parse(inc.startedAt)) / 60000;
      if (Number.isFinite(durMin) && durMin >= 0) mttrMinutesList.push(durMin);
    }
  }

  const maintIntervals = clientMaint
    .map((w) => [
      Math.max(periodStartMs, Date.parse(w.startsAt)),
      Math.min(periodEndMs, Date.parse(w.endsAt))
    ])
    .filter(([s, e]) => Number.isFinite(s) && Number.isFinite(e) && e > s);

  const mergedRawDowntime = mergeIntervals(rawDowntimeIntervals);
  const effectiveDowntimeIntervals = subtractIntervals(mergedRawDowntime, maintIntervals);

  const rawDowntimeMs = sumIntervalMs(mergedRawDowntime);
  const effectiveDowntimeMs = sumIntervalMs(effectiveDowntimeIntervals);
  const excludedMaintenanceMs = Math.max(0, rawDowntimeMs - effectiveDowntimeMs);

  const effectiveDowntimeMinutes = roundNum(effectiveDowntimeMs / 60000, 2);
  const excludedMaintenanceMinutes = roundNum(excludedMaintenanceMs / 60000, 2);
  const achievedUptimePct = roundNum(Math.max(0, Math.min(100, ((totalPeriodMs - effectiveDowntimeMs) / totalPeriodMs) * 100)), 4);

  const slaTargetPct = Number(client.slaTargetPct) || 99.9;
  const allowedDowntimeMinutes = roundNum(totalPeriodMinutes * ((100 - slaTargetPct) / 100), 2);
  const remainingBudgetMinutes = roundNum(Math.max(0, allowedDowntimeMinutes - effectiveDowntimeMinutes), 2);
  const errorBudgetRemainingPct = allowedDowntimeMinutes > 0
    ? roundNum(Math.max(0, Math.min(100, (remainingBudgetMinutes / allowedDowntimeMinutes) * 100)), 2)
    : (effectiveDowntimeMinutes === 0 ? 100 : 0);
  const errorBudgetBurnPct = roundNum(100 - errorBudgetRemainingPct, 2);

  const creditEval = evaluateCreditTier(
    achievedUptimePct,
    slaTargetPct,
    client.creditTiers,
    client.retainerMonthlyUsd
  );

  const latencies = clientChecks.map((c) => c.latencyMs).filter((n) => typeof n === 'number' && n >= 0);
  const avgLatencyMs = latencies.length > 0
    ? roundNum(latencies.reduce((a, b) => a + b, 0) / latencies.length, 1)
    : 0;
  const p50LatencyMs = percentile(latencies, 50);
  const p95LatencyMs = percentile(latencies, 95);
  const p99LatencyMs = percentile(latencies, 99);
  const mttrMinutes = mttrMinutesList.length > 0
    ? roundNum(mttrMinutesList.reduce((a, b) => a + b, 0) / mttrMinutesList.length, 1)
    : 0;

  const baseReport = {
    clientId: client.id,
    clientName: client.name,
    clientSlug: client.slug,
    periodDays,
    periodStart: new Date(periodStartMs).toISOString(),
    periodEnd: new Date(periodEndMs).toISOString(),
    slaTargetPct,
    achievedUptimePct,
    allowedDowntimeMinutes,
    effectiveDowntimeMinutes,
    excludedMaintenanceMinutes,
    remainingBudgetMinutes,
    errorBudgetRemainingPct,
    errorBudgetBurnPct,
    retainerMonthlyUsd: Number(client.retainerMonthlyUsd) || 0,
    slaBreached: creditEval.breached,
    creditPct: creditEval.creditPct,
    creditAmountUsd: creditEval.creditAmountUsd,
    creditTierLabel: creditEval.tierLabel,
    incidentCount: clientIncidents.filter((i) => Date.parse(i.startedAt) <= periodEndMs && (!i.resolvedAt || Date.parse(i.resolvedAt) >= periodStartMs)).length,
    openIncidents: clientIncidents.filter((i) => i.status !== 'RESOLVED').length,
    totalChecks: clientChecks.length,
    avgLatencyMs,
    p50LatencyMs,
    p95LatencyMs,
    p99LatencyMs,
    mttrMinutes
  };

  return {
    ...baseReport,
    certificateHash: computeSlaCertificateHash(baseReport)
  };
}

/**
 * Generates N daily uptime buckets (for 30-day status page uptime bars) for a single monitor.
 */
export function buildDailyUptimeBars({ monitor, checks = [], incidents = [], days = 30, nowMs = Date.now() }) {
  const dayMs = 24 * 60 * 60 * 1000;
  const bars = [];
  const monitorChecks = checks.filter((c) => c.monitorId === monitor.id);
  const monitorIncidents = incidents.filter((i) => i.monitorId === monitor.id && !i.excludedFromSla);

  for (let offset = days - 1; offset >= 0; offset -= 1) {
    const end = nowMs - offset * dayMs;
    const start = end - dayMs;
    const dayDate = new Date(end).toISOString().slice(0, 10);

    const dayChecks = monitorChecks.filter((c) => {
      const ts = Date.parse(c.checkedAt);
      return ts >= start && ts < end;
    });

    const dayIntervals = [];
    for (const inc of monitorIncidents) {
      const iStart = Math.max(start, Date.parse(inc.startedAt));
      const iEnd = Math.min(end, inc.resolvedAt ? Date.parse(inc.resolvedAt) : nowMs);
      if (iEnd > iStart) dayIntervals.push([iStart, iEnd]);
    }
    const downMs = sumIntervalMs(mergeIntervals(dayIntervals));
    const downMin = roundNum(downMs / 60000, 1);

    let uptimePct = 100;
    if (downMs > 0) {
      uptimePct = roundNum(((dayMs - downMs) / dayMs) * 100, 3);
    } else if (dayChecks.length > 0) {
      const okCount = dayChecks.filter((c) => c.status === 'UP' || c.status === 'DEGRADED').length;
      uptimePct = roundNum((okCount / dayChecks.length) * 100, 3);
    }

    let status = 'OPERATIONAL';
    if (uptimePct < 99.0 || downMin >= 15) status = 'OUTAGE';
    else if (uptimePct < 99.95 || dayChecks.some((c) => c.status === 'DEGRADED')) status = 'DEGRADED';

    bars.push({
      date: dayDate,
      uptimePct,
      downtimeMinutes: downMin,
      checks: dayChecks.length,
      status
    });
  }
  return bars;
}
