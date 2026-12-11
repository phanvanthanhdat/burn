'use strict';

const crypto = require('node:crypto');
const { summarizeCashPosition, convertToUsdCents } = require('./cash-ledger-engine');
const { appendAudit, actorLabel } = require('./security');

const SCENARIO_PRESETS = {
  BASE: {
    name: 'BASE',
    label: 'Base Operating Plan',
    inflowMultiplierBps: 10_000, // 100%
    outflowMultiplierBps: 10_000, // 100%
    arDelayWeeks: 0,
    liquidityHaircutBps: 0,
  },
  DOWNSIDE_CHURN: {
    name: 'DOWNSIDE_CHURN',
    label: 'Downside (-20% Collections / +10% Outflows)',
    inflowMultiplierBps: 8_000, // 80%
    outflowMultiplierBps: 11_000, // 110%
    arDelayWeeks: 1,
    liquidityHaircutBps: 0,
  },
  SEVERE_SHOCK: {
    name: 'SEVERE_SHOCK',
    label: 'Severe Liquidity Shock (-35% AR + 2-Wk Delay + 15% Bank Freeze)',
    inflowMultiplierBps: 6_500, // 65%
    outflowMultiplierBps: 11_500, // 115%
    arDelayWeeks: 2,
    liquidityHaircutBps: 1_500, // 15% temporary bank freeze haircut
  },
};

function scaleCentsBps(cents, bps) {
  const sign = cents < 0 ? -1n : 1n;
  const scaled = BigInt(Math.abs(cents)) * BigInt(bps);
  return Number(sign * ((scaled + 5000n) / 10_000n));
}

function addDaysIso(startDateIso, days) {
  const d = new Date(`${startDateIso}T00:00:00.000Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function addForecastItem(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  const direction = String(input.direction || '').toUpperCase();
  if (direction !== 'INFLOW' && direction !== 'OUTFLOW') {
    const err = new Error('direction must be INFLOW or OUTFLOW');
    err.status = 400;
    err.code = 'INVALID_DIRECTION';
    throw err;
  }
  const cadence = String(input.cadence || 'WEEKLY').toUpperCase();
  if (!['WEEKLY', 'BIWEEKLY', 'MONTHLY', 'ONE_TIME'].includes(cadence)) {
    const err = new Error('cadence must be WEEKLY, BIWEEKLY, MONTHLY, or ONE_TIME');
    err.status = 400;
    err.code = 'INVALID_CADENCE';
    throw err;
  }
  const amountCents = Number(input.amountCents);
  if (!Number.isSafeInteger(amountCents) || amountCents <= 0) {
    const err = new Error('amountCents must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_AMOUNT_CENTS';
    throw err;
  }
  const startWeek = Number(input.startWeek ?? 1);
  if (!Number.isInteger(startWeek) || startWeek < 1 || startWeek > 13) {
    const err = new Error('startWeek must be an integer between 1 and 13');
    err.status = 400;
    err.code = 'INVALID_START_WEEK';
    throw err;
  }
  const currency = String(input.currency || 'USD').toUpperCase();
  convertToUsdCents(amountCents, currency, state); // validate currency

  const item = {
    id: input.id || `fcf_${crypto.randomBytes(4).toString('hex')}`,
    entityId,
    label: String(input.label || 'Cash Flow Line').trim(),
    category: String(input.category || (direction === 'INFLOW' ? 'AR_COLLECTIONS' : 'OPERATING')).toUpperCase(),
    direction,
    cadence,
    startWeek,
    currency,
    amountCents,
    active: input.active !== false,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.forecastItems)) state.forecastItems = [];
  state.forecastItems.push(item);

  appendAudit(state, {
    action: 'forecast.item_added',
    actor,
    entityId,
    targetId: item.id,
    details: {
      label: item.label,
      direction: item.direction,
      cadence: item.cadence,
      amountCents: item.amountCents,
      currency: item.currency,
    },
  });

  return item;
}

function itemOccursInWeek(item, weekIndex) {
  if (!item.active) return false;
  if (weekIndex < item.startWeek) return false;
  if (item.cadence === 'ONE_TIME') return weekIndex === item.startWeek;
  if (item.cadence === 'WEEKLY') return true;
  if (item.cadence === 'BIWEEKLY') return (weekIndex - item.startWeek) % 2 === 0;
  if (item.cadence === 'MONTHLY') return (weekIndex - item.startWeek) % 4 === 0;
  return false;
}

/**
 * Generates an exact integer-cent 13-week rolling direct cash-flow schedule, runway projection,
 * and stress-scenario comparison.
 */
function build13WeekForecast(state, options = {}) {
  const entityId = options.entityId || null;
  const scenarioKey = String(options.scenario || 'BASE').toUpperCase();
  const preset = SCENARIO_PRESETS[scenarioKey] || SCENARIO_PRESETS.BASE;
  const startDate = String(options.startDate || '2026-12-07');
  const horizonWeeks = 13;

  const cashSummary = summarizeCashPosition(state, entityId);
  const rawOpeningUsdCents = cashSummary.unrestrictedUsdCents;
  const haircutCents = scaleCentsBps(rawOpeningUsdCents, preset.liquidityHaircutBps);
  const openingCashUsdCents = Math.max(0, rawOpeningUsdCents - haircutCents);

  const items = (state.forecastItems || []).filter((i) => i.active && (!entityId || i.entityId === entityId));

  let runningCashCents = openingCashUsdCents;
  let totalInflows13WkCents = 0;
  let totalOutflows13WkCents = 0;
  let lowestCashCents = openingCashUsdCents;
  let lowestCashWeek = 0;
  let firstNegativeWeek = null;

  const weeks = [];
  for (let w = 1; w <= horizonWeeks; w++) {
    const weekStart = addDaysIso(startDate, (w - 1) * 7);
    const weekEnd = addDaysIso(startDate, w * 7 - 1);
    const weekOpening = runningCashCents;
    let inflowsCents = 0;
    let outflowsCents = 0;
    const lineBreakdown = [];

    for (const item of items) {
      const effectiveSourceWeek = item.direction === 'INFLOW' ? w - preset.arDelayWeeks : w;
      if (effectiveSourceWeek < 1) continue;
      if (!itemOccursInWeek(item, effectiveSourceWeek)) continue;

      const baseUsd = convertToUsdCents(item.amountCents, item.currency, state);
      const adjustedUsd =
        item.direction === 'INFLOW'
          ? scaleCentsBps(baseUsd, preset.inflowMultiplierBps)
          : scaleCentsBps(baseUsd, preset.outflowMultiplierBps);

      if (item.direction === 'INFLOW') {
        inflowsCents += adjustedUsd;
      } else {
        outflowsCents += adjustedUsd;
      }
      lineBreakdown.push({
        itemId: item.id,
        label: item.label,
        category: item.category,
        direction: item.direction,
        usdCents: adjustedUsd,
      });
    }

    const netCashFlowCents = inflowsCents - outflowsCents;
    const closingCashCents = weekOpening + netCashFlowCents;

    totalInflows13WkCents += inflowsCents;
    totalOutflows13WkCents += outflowsCents;
    runningCashCents = closingCashCents;

    if (closingCashCents < lowestCashCents) {
      lowestCashCents = closingCashCents;
      lowestCashWeek = w;
    }
    if (closingCashCents < 0 && firstNegativeWeek === null) {
      firstNegativeWeek = w;
    }

    weeks.push({
      week: w,
      label: `W+${w}`,
      weekStart,
      weekEnd,
      openingCashCents: weekOpening,
      inflowsCents,
      outflowsCents,
      netCashFlowCents,
      closingCashCents,
      lines: lineBreakdown,
    });
  }

  const net13WeekChangeCents = totalInflows13WkCents - totalOutflows13WkCents;
  // Average weekly net burn (positive number = burning cash; <= 0 = cash-flow positive / default alive)
  const avgWeeklyNetBurnCents =
    net13WeekChangeCents < 0 ? Math.round(Math.abs(net13WeekChangeCents) / horizonWeeks) : 0;
  const avgMonthlyNetBurnCents = Math.round((avgWeeklyNetBurnCents * 52) / 12);

  let runwayWeeks = null;
  let runwayMonths = null;
  let runwayStatus = 'DEFAULT_ALIVE';

  if (avgWeeklyNetBurnCents > 0) {
    runwayWeeks = Math.floor(openingCashUsdCents / avgWeeklyNetBurnCents);
    runwayMonths = Number(((runwayWeeks * 12) / 52).toFixed(1));
    if (runwayMonths < 6) {
      runwayStatus = 'CRITICAL_RUNWAY';
    } else if (runwayMonths < 12) {
      runwayStatus = 'WATCH_RUNWAY';
    } else {
      runwayStatus = 'HEALTHY_RUNWAY';
    }
  } else {
    runwayWeeks = 999;
    runwayMonths = 999;
    runwayStatus = 'DEFAULT_ALIVE';
  }

  return {
    entityId: entityId || 'ALL',
    scenario: preset.name,
    scenarioLabel: preset.label,
    startDate,
    horizonWeeks,
    rawOpeningUnrestrictedUsdCents: rawOpeningUsdCents,
    liquidityHaircutCents: haircutCents,
    openingCashUsdCents,
    endingCashUsdCents: runningCashCents,
    totalInflows13WkCents,
    totalOutflows13WkCents,
    net13WeekChangeCents,
    avgWeeklyNetBurnCents,
    avgMonthlyNetBurnCents,
    lowestCashCents,
    lowestCashWeek,
    firstNegativeWeek,
    runwayWeeks,
    runwayMonths,
    runwayStatus,
    weeks,
  };
}

function buildScenarioMatrix(state, entityId = null, startDate = '2026-12-07') {
  const results = {};
  for (const key of Object.keys(SCENARIO_PRESETS)) {
    const f = build13WeekForecast(state, { entityId, scenario: key, startDate });
    results[key] = {
      scenario: f.scenario,
      scenarioLabel: f.scenarioLabel,
      openingCashUsdCents: f.openingCashUsdCents,
      endingCashUsdCents: f.endingCashUsdCents,
      lowestCashCents: f.lowestCashCents,
      lowestCashWeek: f.lowestCashWeek,
      avgMonthlyNetBurnCents: f.avgMonthlyNetBurnCents,
      runwayWeeks: f.runwayWeeks,
      runwayMonths: f.runwayMonths,
      runwayStatus: f.runwayStatus,
    };
  }
  return results;
}

/**
 * Computes Forecast-vs-Actual variance against posted ledger transactions for a given period.
 */
function computeForecastVariance(state, entityId, weekNumber = 1) {
  const forecast = build13WeekForecast(state, { entityId, scenario: 'BASE' });
  const targetWeek = forecast.weeks.find((w) => w.week === Number(weekNumber)) || forecast.weeks[0];
  const txs = (state.transactions || []).filter(
    (t) =>
      (!entityId || t.entityId === entityId) &&
      (t.type === 'DEPOSIT' || t.type === 'DISBURSEMENT' || t.type === 'INTEREST_ACCRUAL')
  );
  const actualInflowsCents = txs
    .filter((t) => t.type === 'DEPOSIT' || t.type === 'INTEREST_ACCRUAL')
    .reduce((s, t) => s + t.usdEquivalentCents, 0);
  const actualOutflowsCents = txs
    .filter((t) => t.type === 'DISBURSEMENT')
    .reduce((s, t) => s + t.usdEquivalentCents, 0);

  const actualNetCents = actualInflowsCents - actualOutflowsCents;
  const inflowVarianceCents = actualInflowsCents - targetWeek.inflowsCents;
  const outflowVarianceCents = actualOutflowsCents - targetWeek.outflowsCents;
  const netVarianceCents = actualNetCents - targetWeek.netCashFlowCents;

  return {
    entityId: entityId || 'ALL',
    week: targetWeek.week,
    forecastInflowsCents: targetWeek.inflowsCents,
    actualInflowsCents,
    inflowVarianceCents,
    forecastOutflowsCents: targetWeek.outflowsCents,
    actualOutflowsCents,
    outflowVarianceCents,
    forecastNetCents: targetWeek.netCashFlowCents,
    actualNetCents,
    netVarianceCents,
  };
}

module.exports = {
  SCENARIO_PRESETS,
  addForecastItem,
  build13WeekForecast,
  buildScenarioMatrix,
  computeForecastVariance,
};
