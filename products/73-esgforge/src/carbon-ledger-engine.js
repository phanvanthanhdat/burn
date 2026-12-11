'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');
const {
  getFactorByIdOrCode,
  calculateExactGrams,
  formatTonnes,
  MARKET_BOUNDARIES,
} = require('./factor-engine');

function ensureLedgerState(state) {
  if (!Array.isArray(state.entities)) state.entities = [];
  if (!Array.isArray(state.activities)) state.activities = [];
  if (!Array.isArray(state.recs)) state.recs = [];
  if (!Array.isArray(state.recRetirements)) state.recRetirements = [];
  if (!Array.isArray(state.periodLocks)) state.periodLocks = [];
  return state;
}

function getEntity(state, entityId) {
  ensureLedgerState(state);
  const ent = state.entities.find((e) => e.id === entityId);
  if (!ent) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  return ent;
}

function isPeriodLocked(state, entityId, period) {
  ensureLedgerState(state);
  return state.periodLocks.some(
    (l) =>
      l.entityId === entityId &&
      l.period === period &&
      (l.status === 'PENDING_ASSURANCE' || l.status === 'LOCKED')
  );
}

function createEntity(state, input, actor = 'system') {
  ensureLedgerState(state);
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Entity name is required');
    err.status = 400;
    err.code = 'MISSING_ENTITY_NAME';
    throw err;
  }
  const boundaryMethod = String(input.boundaryMethod || 'OPERATIONAL_CONTROL').toUpperCase();
  const allowedMethods = new Set(['OPERATIONAL_CONTROL', 'FINANCIAL_CONTROL', 'EQUITY_SHARE']);
  if (!allowedMethods.has(boundaryMethod)) {
    const err = new Error(`Invalid boundaryMethod: ${boundaryMethod}`);
    err.status = 400;
    err.code = 'INVALID_BOUNDARY_METHOD';
    throw err;
  }
  const equityShareBps =
    boundaryMethod === 'EQUITY_SHARE'
      ? Number(input.equityShareBps ?? 10000)
      : 10000;
  if (!Number.isInteger(equityShareBps) || equityShareBps <= 0 || equityShareBps > 10000) {
    const err = new Error('equityShareBps must be an integer between 1 and 10000');
    err.status = 400;
    err.code = 'INVALID_EQUITY_SHARE_BPS';
    throw err;
  }

  const entity = {
    id: input.id || `ent_${crypto.randomBytes(4).toString('hex')}`,
    name,
    country: String(input.country || 'US').toUpperCase(),
    marketBoundary: String(input.marketBoundary || 'US').toUpperCase(),
    boundaryMethod,
    equityShareBps,
    annualRevenueUsd: Number(input.annualRevenueUsd || 10000000),
    fteCount: Number(input.fteCount || 50),
    activeCustomers: Number(input.activeCustomers || 250),
    baseYear: String(input.baseYear || 'FY2024'),
    baseYearEmissionsGrams: Number(input.baseYearEmissionsGrams || 0),
    internalCarbonPriceCentsPerTonne: Number(input.internalCarbonPriceCentsPerTonne || 8500),
    createdAt: new Date().toISOString(),
  };

  state.entities.push(entity);
  appendAudit(state, {
    action: 'entity.created',
    actor,
    entityId: entity.id,
    targetId: entity.id,
    details: { name: entity.name, boundaryMethod: entity.boundaryMethod, equityShareBps: entity.equityShareBps },
  });
  return entity;
}

function recordActivity(state, input, actor = 'system') {
  ensureLedgerState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const period = String(input.period || 'FY2026').trim();
  if (!/^FY\d{4}(-Q[1-4])?$/.test(period)) {
    const err = new Error(`Invalid reporting period format (expected FY2026 or FY2026-Q1): ${period}`);
    err.status = 400;
    err.code = 'INVALID_PERIOD_FORMAT';
    throw err;
  }
  if (isPeriodLocked(state, entity.id, period)) {
    const err = new Error(`Reporting period ${period} for ${entity.id} is locked for assurance`);
    err.status = 423;
    err.code = 'REPORTING_PERIOD_LOCKED';
    throw err;
  }

  if (input.idempotencyKey) {
    const dup = state.activities.find(
      (a) => a.entityId === entity.id && a.idempotencyKey === String(input.idempotencyKey)
    );
    if (dup) {
      return { activity: dup, deduplicated: true };
    }
  }

  const factor = getFactorByIdOrCode(state, input.factorId || input.factorCode);
  if (!factor) {
    const err = new Error(`Emission factor not found: ${input.factorId || input.factorCode}`);
    err.status = 404;
    err.code = 'FACTOR_NOT_FOUND';
    throw err;
  }

  const quantity = Number(input.quantity);
  if (!Number.isFinite(quantity) || quantity <= 0) {
    const err = new Error('Activity quantity must be a positive number');
    err.status = 400;
    err.code = 'INVALID_QUANTITY';
    throw err;
  }

  const dqs = Number(input.dqs || factor.defaultDqs || 3);
  if (!Number.isInteger(dqs) || dqs < 1 || dqs > 5) {
    const err = new Error('dqs (Data Quality Score) must be an integer between 1 and 5');
    err.status = 400;
    err.code = 'INVALID_DQS';
    throw err;
  }

  // Optional supplier-specific primary intensity override (only valid for Scope 3 primary data)
  const effectiveFactorGrams =
    input.primaryFactorGramsPerUnit !== undefined && input.primaryFactorGramsPerUnit !== null
      ? Number(input.primaryFactorGramsPerUnit)
      : factor.gramsPerUnit;
  if (!Number.isInteger(effectiveFactorGrams) || effectiveFactorGrams < 0) {
    const err = new Error('primaryFactorGramsPerUnit must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_PRIMARY_FACTOR';
    throw err;
  }

  const shareBps = entity.boundaryMethod === 'EQUITY_SHARE' ? entity.equityShareBps : 10000;
  const locationGrams = calculateExactGrams(quantity, effectiveFactorGrams, shareBps);
  const residualFactorGrams =
    factor.scope === 'SCOPE_2'
      ? Number(factor.residualGramsPerUnit ?? factor.gramsPerUnit)
      : effectiveFactorGrams;
  const baseMarketGrams =
    factor.scope === 'SCOPE_2'
      ? calculateExactGrams(quantity, residualFactorGrams, shareBps)
      : locationGrams;

  const activity = {
    id: input.id || `act_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    period,
    activityDate: String(input.activityDate || new Date().toISOString().slice(0, 10)),
    scope: factor.scope,
    category: factor.category,
    description: String(input.description || factor.name).trim(),
    facility: String(input.facility || 'HQ').trim(),
    supplierId: input.supplierId || null,
    quantity,
    unit: factor.unit,
    equityShareBps: shareBps,
    dqs,
    evidenceArtifactId: input.evidenceArtifactId || null,
    idempotencyKey: input.idempotencyKey ? String(input.idempotencyKey) : null,
    // Frozen immutable factor snapshot so registry changes never alter historical ledger entries
    factorSnapshot: {
      id: factor.id,
      code: factor.code,
      version: factor.version,
      source: factor.source,
      region: factor.region,
      marketBoundary: factor.marketBoundary,
      gramsPerUnit: effectiveFactorGrams,
      residualGramsPerUnit: factor.scope === 'SCOPE_2' ? residualFactorGrams : null,
    },
    locationGrams,
    unmatchedMarketGrams: baseMarketGrams,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.activities.push(activity);
  appendAudit(state, {
    action: 'activity.recorded',
    actor,
    entityId: entity.id,
    targetId: activity.id,
    details: {
      period,
      scope: activity.scope,
      category: activity.category,
      quantity,
      unit: activity.unit,
      locationGrams,
      dqs,
    },
  });
  return { activity, deduplicated: false };
}

function registerRec(state, input, actor = 'system') {
  ensureLedgerState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const serialNumber = String(input.serialNumber || '').trim();
  if (!serialNumber) {
    const err = new Error('REC serialNumber is required');
    err.status = 400;
    err.code = 'MISSING_REC_SERIAL';
    throw err;
  }
  if (state.recs.some((r) => r.serialNumber === serialNumber)) {
    const err = new Error(`Duplicate REC serialNumber detected: ${serialNumber}`);
    err.status = 409;
    err.code = 'DUPLICATE_REC_SERIAL';
    throw err;
  }
  const marketBoundary = String(input.marketBoundary || entity.marketBoundary || 'US').toUpperCase();
  if (!MARKET_BOUNDARIES.has(marketBoundary) || marketBoundary === 'GLOBAL') {
    const err = new Error(`REC marketBoundary must be a specific market (US, EU, UK, APAC): ${marketBoundary}`);
    err.status = 400;
    err.code = 'INVALID_REC_MARKET_BOUNDARY';
    throw err;
  }
  const totalKwh = Number(input.totalKwh);
  const vintageYear = Number(input.vintageYear);
  if (!Number.isInteger(totalKwh) || totalKwh <= 0) {
    const err = new Error('totalKwh must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_REC_KWH';
    throw err;
  }
  if (!Number.isInteger(vintageYear) || vintageYear < 2015 || vintageYear > 2050) {
    const err = new Error('vintageYear must be a valid integer year');
    err.status = 400;
    err.code = 'INVALID_REC_VINTAGE';
    throw err;
  }

  const rec = {
    id: input.id || `rec_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    serialNumber,
    instrumentType: String(input.instrumentType || 'GREEN_E_REC').toUpperCase(), // GREEN_E_REC | EU_GO | I_REC | PPA
    energySource: String(input.energySource || 'WIND').toUpperCase(),
    registry: String(input.registry || 'M-RETS').trim(),
    marketBoundary,
    vintageYear,
    totalKwh,
    retiredKwh: 0,
    remainingKwh: totalKwh,
    evidenceArtifactId: input.evidenceArtifactId || null,
    registeredBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.recs.push(rec);
  appendAudit(state, {
    action: 'rec.registered',
    actor,
    entityId: entity.id,
    targetId: rec.id,
    details: { serialNumber: rec.serialNumber, marketBoundary, vintageYear, totalKwh },
  });
  return rec;
}

function retireRecToPeriod(state, input, actor = 'system') {
  ensureLedgerState(state);
  const rec = state.recs.find((r) => r.id === input.recId);
  if (!rec) {
    const err = new Error(`REC certificate not found: ${input.recId}`);
    err.status = 404;
    err.code = 'REC_NOT_FOUND';
    throw err;
  }
  const entityId = String(input.entityId || rec.entityId);
  const entity = getEntity(state, entityId);
  const period = String(input.period || 'FY2026').trim();
  if (isPeriodLocked(state, entity.id, period)) {
    const err = new Error(`Reporting period ${period} for ${entity.id} is locked`);
    err.status = 423;
    err.code = 'REPORTING_PERIOD_LOCKED';
    throw err;
  }

  const kwhToRetire = Number(input.kwh);
  if (!Number.isInteger(kwhToRetire) || kwhToRetire <= 0) {
    const err = new Error('kwh to retire must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_RETIRE_KWH';
    throw err;
  }

  // GHG Protocol Scope 2 Quality Criterion 1: Market Boundary Match
  const targetMarketBoundary = String(input.marketBoundary || entity.marketBoundary).toUpperCase();
  if (rec.marketBoundary !== targetMarketBoundary) {
    const err = new Error(
      `GHG Protocol Scope 2 market-boundary violation: REC market (${rec.marketBoundary}) does not match consumption market (${targetMarketBoundary})`
    );
    err.status = 422;
    err.code = 'REC_MARKET_BOUNDARY_MISMATCH';
    throw err;
  }

  // GHG Protocol Scope 2 Quality Criterion 2: Vintage Window Match (±1 year max)
  const yearMatch = period.match(/^FY(\d{4})/);
  const reportingYear = yearMatch ? Number(yearMatch[1]) : new Date().getUTCFullYear();
  if (Math.abs(rec.vintageYear - reportingYear) > 1) {
    const err = new Error(
      `GHG Protocol Scope 2 vintage violation: REC vintage ${rec.vintageYear} outside ±1 yr window of ${period}`
    );
    err.status = 422;
    err.code = 'REC_VINTAGE_MISMATCH';
    throw err;
  }

  // GHG Protocol Scope 2 Quality Criterion 3: Zero Double-Counting / Over-Allocation Guard
  if (kwhToRetire > rec.remainingKwh) {
    const err = new Error(
      `Cannot retire ${kwhToRetire} kWh: only ${rec.remainingKwh} kWh remains unretired on ${rec.serialNumber}`
    );
    err.status = 409;
    err.code = 'REC_OVERALLOCATION';
    throw err;
  }

  rec.retiredKwh += kwhToRetire;
  rec.remainingKwh -= kwhToRetire;

  const retirement = {
    id: `ret_${crypto.randomBytes(5).toString('hex')}`,
    recId: rec.id,
    serialNumber: rec.serialNumber,
    entityId: entity.id,
    period,
    marketBoundary: targetMarketBoundary,
    kwh: kwhToRetire,
    retiredBy: actorLabel(actor),
    retiredAt: new Date().toISOString(),
  };

  state.recRetirements.push(retirement);
  appendAudit(state, {
    action: 'rec.retired',
    actor,
    entityId: entity.id,
    targetId: retirement.id,
    details: { recId: rec.id, serialNumber: rec.serialNumber, period, kwh: kwhToRetire, remainingKwh: rec.remainingKwh },
  });
  return { retirement, rec };
}

function summarizeInventory(state, filter = {}) {
  ensureLedgerState(state);
  const entityFilter = filter.entityId || null;
  const periodFilter = filter.period || null;

  const entities = entityFilter
    ? state.entities.filter((e) => e.id === entityFilter)
    : state.entities;
  const entityIds = new Set(entities.map((e) => e.id));

  const acts = state.activities.filter((a) => {
    if (!entityIds.has(a.entityId)) return false;
    if (periodFilter && a.period !== periodFilter) return false;
    return true;
  });

  let scope1Grams = 0n;
  let scope2LocationGrams = 0n;
  let scope2RawResidualGrams = 0n;
  let scope2KwhTotal = 0n;
  let scope3Grams = 0n;
  let dqsWeightedNumerator = 0n;
  let totalLocationForDqs = 0n;
  let evidenceCoveredCount = 0;

  const scope3ByCategory = {};
  const scope2ByMarket = {};

  for (const a of acts) {
    const loc = BigInt(a.locationGrams);
    totalLocationForDqs += loc;
    dqsWeightedNumerator += loc * BigInt(a.dqs * 100); // scaled x100 (e.g., 250 = DQS 2.50)
    if (a.evidenceArtifactId) evidenceCoveredCount++;

    if (a.scope === 'SCOPE_1') {
      scope1Grams += loc;
    } else if (a.scope === 'SCOPE_2') {
      scope2LocationGrams += loc;
      const resid = BigInt(a.unmatchedMarketGrams);
      scope2RawResidualGrams += resid;
      const kwhInt = BigInt(Math.round(Number(a.quantity) * (a.equityShareBps / 10000)));
      scope2KwhTotal += kwhInt;

      const mb = a.factorSnapshot.marketBoundary || 'GLOBAL';
      if (!scope2ByMarket[mb]) {
        scope2ByMarket[mb] = { kwh: 0n, residualGrams: 0n, locationGrams: 0n };
      }
      scope2ByMarket[mb].kwh += kwhInt;
      scope2ByMarket[mb].residualGrams += resid;
      scope2ByMarket[mb].locationGrams += loc;
    } else if (a.scope === 'SCOPE_3') {
      scope3Grams += loc;
      scope3ByCategory[a.category] = (scope3ByCategory[a.category] || 0n) + loc;
    }
  }

  // Apply retired RECs per market boundary for exact Scope 2 Market-Based calculation
  const retirements = state.recRetirements.filter((r) => {
    if (!entityIds.has(r.entityId)) return false;
    if (periodFilter && r.period !== periodFilter) return false;
    return true;
  });
  const retiredByMarket = {};
  for (const r of retirements) {
    retiredByMarket[r.marketBoundary] = (retiredByMarket[r.marketBoundary] || 0n) + BigInt(r.kwh);
  }

  let scope2MarketGrams = 0n;
  let matchedRecKwhTotal = 0n;
  for (const [mb, bucket] of Object.entries(scope2ByMarket)) {
    const retiredKwh = retiredByMarket[mb] || 0n;
    const matchedKwh = retiredKwh > bucket.kwh ? bucket.kwh : retiredKwh;
    matchedRecKwhTotal += matchedKwh;
    const unmatchedKwh = bucket.kwh - matchedKwh;
    if (bucket.kwh > 0n) {
      // Exact proportional residual grams for unmatched kWh (matched kWh = 0 gCO2e under GHG Protocol Scope 2)
      const marketGrams = (bucket.residualGrams * unmatchedKwh + bucket.kwh / 2n) / bucket.kwh;
      scope2MarketGrams += marketGrams;
    }
  }

  const totalLocationGrams = scope1Grams + scope2LocationGrams + scope3Grams;
  const totalMarketGrams = scope1Grams + scope2MarketGrams + scope3Grams;

  const recCoverageBps =
    scope2KwhTotal > 0n
      ? Number((matchedRecKwhTotal * 10000n) / scope2KwhTotal)
      : 0;
  const weightedDqsX100 =
    totalLocationForDqs > 0n
      ? Number((dqsWeightedNumerator + totalLocationForDqs / 2n) / totalLocationForDqs)
      : 0;
  const evidenceCoverageBps =
    acts.length > 0 ? Math.round((evidenceCoveredCount * 10000) / acts.length) : 0;

  // Carbon Intensity metrics across selected entities
  const totalRevenueUsd = entities.reduce((acc, e) => acc + Number(e.annualRevenueUsd || 0), 0);
  const totalFte = entities.reduce((acc, e) => acc + Number(e.fteCount || 0), 0);
  const totalCustomers = entities.reduce((acc, e) => acc + Number(e.activeCustomers || 0), 0);

  const gramsPerMillionUsdArr =
    totalRevenueUsd > 0
      ? Number((totalMarketGrams * 1000000n) / BigInt(Math.round(totalRevenueUsd)))
      : 0;
  const gramsPerFte = totalFte > 0 ? Number(totalMarketGrams / BigInt(totalFte)) : 0;
  const gramsPerCustomer = totalCustomers > 0 ? Number(totalMarketGrams / BigInt(totalCustomers)) : 0;

  const scope3CategoriesOut = {};
  for (const [k, v] of Object.entries(scope3ByCategory)) {
    scope3CategoriesOut[k] = {
      grams: Number(v),
      tonnes: formatTonnes(Number(v)),
    };
  }

  return {
    entityId: entityFilter || 'CONSOLIDATED',
    period: periodFilter || 'ALL',
    activityCount: acts.length,
    scope1Grams: Number(scope1Grams),
    scope1Tonnes: formatTonnes(Number(scope1Grams)),
    scope2LocationGrams: Number(scope2LocationGrams),
    scope2LocationTonnes: formatTonnes(Number(scope2LocationGrams)),
    scope2MarketGrams: Number(scope2MarketGrams),
    scope2MarketTonnes: formatTonnes(Number(scope2MarketGrams)),
    scope2KwhTotal: Number(scope2KwhTotal),
    scope2MatchedRecKwh: Number(matchedRecKwhTotal),
    recCoverageBps,
    scope3Grams: Number(scope3Grams),
    scope3Tonnes: formatTonnes(Number(scope3Grams)),
    scope3ByCategory: scope3CategoriesOut,
    totalLocationGrams: Number(totalLocationGrams),
    totalLocationTonnes: formatTonnes(Number(totalLocationGrams)),
    totalMarketGrams: Number(totalMarketGrams),
    totalMarketTonnes: formatTonnes(Number(totalMarketGrams)),
    weightedDqsX100,
    weightedDqs: Number((weightedDqsX100 / 100).toFixed(2)),
    evidenceCoverageBps,
    intensity: {
      totalRevenueUsd,
      totalFte,
      totalCustomers,
      gramsPerMillionUsdArr,
      tonnesPerMillionUsdArr: formatTonnes(gramsPerMillionUsdArr),
      gramsPerFte,
      tonnesPerFte: formatTonnes(gramsPerFte),
      gramsPerCustomer,
    },
  };
}

module.exports = {
  ensureLedgerState,
  getEntity,
  isPeriodLocked,
  createEntity,
  recordActivity,
  registerRec,
  retireRecToPeriod,
  summarizeInventory,
};
