'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');
const { getEntity, summarizeInventory } = require('./carbon-ledger-engine');
const { formatTonnes } = require('./factor-engine');

function ensureTargetState(state) {
  if (!Array.isArray(state.targets)) state.targets = [];
  if (!Array.isArray(state.initiatives)) state.initiatives = [];
  if (!Array.isArray(state.suppliers)) state.suppliers = [];
  if (!Array.isArray(state.baseYearEvents)) state.baseYearEvents = [];
  return state;
}

/**
 * Evaluates SBTi 1.5°C linear trajectory (4.2% annual reduction default) + internal shadow carbon price.
 */
function evaluateSbtiTrajectory(state, entityId, period = 'FY2026') {
  ensureTargetState(state);
  const entity = getEntity(state, entityId);
  const summary = summarizeInventory(state, { entityId, period });
  const target = state.targets.find((t) => t.entityId === entityId) || {
    id: `tgt_default_${entityId}`,
    entityId,
    pathway: 'SBTI_1_5C_NEAR_TERM',
    baseYear: entity.baseYear || 'FY2024',
    baseYearGrams: entity.baseYearEmissionsGrams || summary.totalMarketGrams,
    annualReductionBps: 420, // 4.20% per year per SBTi 1.5C absolute contraction
    targetYear: 'FY2030',
    netZeroYear: 'FY2050',
  };

  const baseYrNum = Number(String(target.baseYear).replace(/^FY/, '')) || 2024;
  const curYrNum = Number(String(period).replace(/^FY/, '').slice(0, 4)) || 2026;
  const elapsedYears = Math.max(0, curYrNum - baseYrNum);
  const cumulativeReductionBps = Math.min(9000, elapsedYears * Number(target.annualReductionBps || 420));
  const baseGrams = BigInt(target.baseYearGrams || 0);
  const budgetGrams =
    baseGrams > 0n
      ? Number((baseGrams * BigInt(10000 - cumulativeReductionBps) + 5000n) / 10000n)
      : 0;
  const actualGrams = summary.totalMarketGrams;
  const varianceGrams = actualGrams - budgetGrams;
  const varianceBps = budgetGrams > 0 ? Math.round((varianceGrams * 10000) / budgetGrams) : 0;

  let status = 'ON_TRACK';
  if (budgetGrams > 0) {
    if (varianceBps > 500) status = 'OFF_TRACK';
    else if (varianceBps > 0) status = 'WATCH';
  }

  // Exact integer-cent internal shadow carbon price liability (grams * centsPerTonne / 1,000,000)
  const priceCents = BigInt(entity.internalCarbonPriceCentsPerTonne || 8500);
  const shadowCarbonLiabilityCents = Number(
    (BigInt(actualGrams) * priceCents + 500000n) / 1000000n
  );

  // Active abatement initiatives for entity
  const entityInitiatives = state.initiatives.filter((i) => i.entityId === entityId);
  const plannedAbatementGrams = entityInitiatives
    .filter((i) => i.status !== 'CANCELLED')
    .reduce((sum, i) => sum + Number(i.annualAbatementGrams || 0), 0);
  const realizedAbatementGrams = entityInitiatives
    .filter((i) => i.status === 'COMPLETED')
    .reduce((sum, i) => sum + Number(i.annualAbatementGrams || 0), 0);

  // Base-year recalculation materiality check (GHG Protocol Ch. 5: 5% = 500 bps threshold)
  const structEvents = state.baseYearEvents.filter((e) => e.entityId === entityId && !e.resolved);
  const structuralDeltaGrams = structEvents.reduce((s, e) => s + Math.abs(Number(e.impactGrams || 0)), 0);
  const structuralImpactBps =
    Number(target.baseYearGrams) > 0
      ? Math.round((structuralDeltaGrams * 10000) / Number(target.baseYearGrams))
      : 0;
  const baseYearRecalcRequired = structuralImpactBps >= 500;

  return {
    entityId,
    period,
    pathway: target.pathway,
    baseYear: target.baseYear,
    baseYearGrams: Number(target.baseYearGrams),
    baseYearTonnes: formatTonnes(Number(target.baseYearGrams)),
    elapsedYears,
    annualReductionBps: Number(target.annualReductionBps),
    cumulativeReductionBps,
    budgetGrams,
    budgetTonnes: formatTonnes(budgetGrams),
    actualMarketGrams: actualGrams,
    actualMarketTonnes: formatTonnes(actualGrams),
    varianceGrams,
    varianceTonnes: formatTonnes(varianceGrams),
    varianceBps,
    status,
    internalCarbonPriceCentsPerTonne: Number(entity.internalCarbonPriceCentsPerTonne || 8500),
    shadowCarbonLiabilityCents,
    plannedAbatementGrams,
    plannedAbatementTonnes: formatTonnes(plannedAbatementGrams),
    realizedAbatementGrams,
    projectedPostAbatementGrams: Math.max(0, actualGrams - (plannedAbatementGrams - realizedAbatementGrams)),
    structuralImpactBps,
    baseYearRecalcRequired,
  };
}

function recordBaseYearStructuralChange(state, input, actor = 'system') {
  ensureTargetState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const impactGrams = Number(input.impactGrams);
  if (!Number.isInteger(impactGrams) || impactGrams === 0) {
    const err = new Error('impactGrams must be a non-zero integer');
    err.status = 400;
    err.code = 'INVALID_IMPACT_GRAMS';
    throw err;
  }
  const ev = {
    id: `bye_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    changeType: String(input.changeType || 'ACQUISITION').toUpperCase(), // ACQUISITION | DIVESTITURE | METHODOLOGY_UPDATE
    description: String(input.description || 'Structural boundary change').trim(),
    impactGrams,
    resolved: false,
    recordedBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.baseYearEvents.push(ev);
  appendAudit(state, {
    action: 'base_year.structural_change_recorded',
    actor,
    entityId: entity.id,
    targetId: ev.id,
    details: { changeType: ev.changeType, impactGrams },
  });
  return {
    event: ev,
    trajectory: evaluateSbtiTrajectory(state, entity.id, input.period || 'FY2026'),
  };
}

function createInitiative(state, input, actor = 'system') {
  ensureTargetState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const title = String(input.title || '').trim();
  const annualAbatementGrams = Number(input.annualAbatementGrams);
  const costCents = Number(input.costCents || 0);
  if (!title || !Number.isInteger(annualAbatementGrams) || annualAbatementGrams <= 0) {
    const err = new Error('title and positive integer annualAbatementGrams are required');
    err.status = 400;
    err.code = 'INVALID_INITIATIVE';
    throw err;
  }
  if (!Number.isInteger(costCents)) {
    const err = new Error('costCents must be an integer (can be negative for net cost-saving initiatives)');
    err.status = 400;
    err.code = 'INVALID_COST_CENTS';
    throw err;
  }
  // Marginal Abatement Cost (cents per tonne CO2e)
  const macCentsPerTonne = Number((BigInt(costCents) * 1000000n) / BigInt(annualAbatementGrams));
  const init = {
    id: input.id || `ini_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    title,
    scope: String(input.scope || 'SCOPE_2').toUpperCase(),
    annualAbatementGrams,
    annualAbatementTonnes: formatTonnes(annualAbatementGrams),
    costCents,
    macCentsPerTonne,
    status: String(input.status || 'PLANNED').toUpperCase(), // PLANNED | IN_PROGRESS | COMPLETED | CANCELLED
    targetQuarter: String(input.targetQuarter || 'FY2026-Q4'),
    owner: String(input.owner || actorLabel(actor)),
    createdAt: new Date().toISOString(),
  };
  state.initiatives.push(init);
  appendAudit(state, {
    action: 'initiative.created',
    actor,
    entityId: entity.id,
    targetId: init.id,
    details: { title, annualAbatementGrams, macCentsPerTonne },
  });
  return init;
}

function registerSupplier(state, input, actor = 'system') {
  ensureTargetState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Supplier name is required');
    err.status = 400;
    err.code = 'MISSING_SUPPLIER_NAME';
    throw err;
  }
  const annualSpendUsd = Number(input.annualSpendUsd || 0);
  if (!Number.isFinite(annualSpendUsd) || annualSpendUsd < 0) {
    const err = new Error('annualSpendUsd must be non-negative');
    err.status = 400;
    err.code = 'INVALID_SPEND';
    throw err;
  }
  const status = String(input.dataStatus || 'SPEND_PROXY').toUpperCase();
  const validStatuses = new Set(['SPEND_PROXY', 'REQUESTED', 'PRIMARY_VERIFIED']);
  if (!validStatuses.has(status)) {
    const err = new Error(`Invalid supplier dataStatus: ${status}`);
    err.status = 400;
    err.code = 'INVALID_SUPPLIER_STATUS';
    throw err;
  }
  const supplier = {
    id: input.id || `sup_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    name,
    category: String(input.category || 'CAT_1_CLOUD_COMPUTE').toUpperCase(),
    annualSpendUsd,
    sbtiCommitted: Boolean(input.sbtiCommitted),
    cdpScore: String(input.cdpScore || 'NR').toUpperCase(),
    ecoVadisScore: input.ecoVadisScore !== undefined ? Number(input.ecoVadisScore) : null,
    dataStatus: status,
    primaryIntensityGramsPerUsd:
      input.primaryIntensityGramsPerUsd !== undefined && input.primaryIntensityGramsPerUsd !== null
        ? Number(input.primaryIntensityGramsPerUsd)
        : null,
    contactEmail: String(input.contactEmail || '').trim(),
    createdAt: new Date().toISOString(),
  };
  state.suppliers.push(supplier);
  appendAudit(state, {
    action: 'supplier.registered',
    actor,
    entityId: entity.id,
    targetId: supplier.id,
    details: { name, annualSpendUsd, dataStatus: status, sbtiCommitted: supplier.sbtiCommitted },
  });
  return supplier;
}

function updateSupplierPrimaryData(state, supplierId, input, actor = 'system') {
  ensureTargetState(state);
  const sup = state.suppliers.find((s) => s.id === supplierId);
  if (!sup) {
    const err = new Error(`Supplier not found: ${supplierId}`);
    err.status = 404;
    err.code = 'SUPPLIER_NOT_FOUND';
    throw err;
  }
  if (input.dataStatus) {
    const st = String(input.dataStatus).toUpperCase();
    if (!['SPEND_PROXY', 'REQUESTED', 'PRIMARY_VERIFIED'].includes(st)) {
      const err = new Error(`Invalid dataStatus: ${st}`);
      err.status = 400;
      err.code = 'INVALID_SUPPLIER_STATUS';
      throw err;
    }
    sup.dataStatus = st;
  }
  if (input.primaryIntensityGramsPerUsd !== undefined) {
    const val = Number(input.primaryIntensityGramsPerUsd);
    if (!Number.isInteger(val) || val < 0) {
      const err = new Error('primaryIntensityGramsPerUsd must be a non-negative integer');
      err.status = 400;
      err.code = 'INVALID_PRIMARY_INTENSITY';
      throw err;
    }
    sup.primaryIntensityGramsPerUsd = val;
  }
  if (input.sbtiCommitted !== undefined) sup.sbtiCommitted = Boolean(input.sbtiCommitted);
  if (input.cdpScore) sup.cdpScore = String(input.cdpScore).toUpperCase();
  if (input.ecoVadisScore !== undefined) sup.ecoVadisScore = Number(input.ecoVadisScore);
  sup.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'supplier.primary_data_updated',
    actor,
    entityId: sup.entityId,
    targetId: sup.id,
    details: { dataStatus: sup.dataStatus, primaryIntensityGramsPerUsd: sup.primaryIntensityGramsPerUsd },
  });
  return sup;
}

function summarizeSuppliers(state, entityId = null) {
  ensureTargetState(state);
  const list = entityId
    ? state.suppliers.filter((s) => s.entityId === entityId)
    : state.suppliers;
  let totalSpendUsd = 0;
  let primarySpendUsd = 0;
  let sbtiSpendUsd = 0;
  for (const s of list) {
    const spend = Number(s.annualSpendUsd || 0);
    totalSpendUsd += spend;
    if (s.dataStatus === 'PRIMARY_VERIFIED') primarySpendUsd += spend;
    if (s.sbtiCommitted) sbtiSpendUsd += spend;
  }
  const primarySpendCoverageBps =
    totalSpendUsd > 0 ? Math.round((primarySpendUsd * 10000) / totalSpendUsd) : 0;
  const sbtiSpendCoverageBps =
    totalSpendUsd > 0 ? Math.round((sbtiSpendUsd * 10000) / totalSpendUsd) : 0;
  return {
    supplierCount: list.length,
    totalSpendUsd,
    primarySpendUsd,
    primarySpendCoverageBps,
    sbtiSpendUsd,
    sbtiSpendCoverageBps,
    suppliers: list,
  };
}

module.exports = {
  ensureTargetState,
  evaluateSbtiTrajectory,
  recordBaseYearStructuralChange,
  createInitiative,
  registerSupplier,
  updateSupplierPrimaryData,
  summarizeSuppliers,
};
