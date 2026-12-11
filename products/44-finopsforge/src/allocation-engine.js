'use strict';

const { randomId, sanitizeObject } = require('./security');

/**
 * Exact Hamilton (Largest-Remainder) integer micro-dollar apportionment.
 * Guarantees sum(allocatedMicros) === totalMicros with ZERO micro-dollar drift.
 */
function apportionMicrosExact(totalMicros, weightsMap) {
  const total = Math.trunc(Number(totalMicros) || 0);
  const entries = Object.entries(weightsMap)
    .map(([key, weight]) => ({ key, weight: Math.max(0, Number(weight) || 0) }))
    .filter((e) => e.weight > 0);

  if (entries.length === 0 || total === 0) {
    const zeroOut = {};
    for (const k of Object.keys(weightsMap)) zeroOut[k] = 0;
    return zeroOut;
  }

  const weightSum = entries.reduce((acc, e) => acc + e.weight, 0);
  const quotas = entries.map((e) => {
    const exact = (total * e.weight) / weightSum;
    const floored = total >= 0 ? Math.floor(exact) : Math.ceil(exact);
    const remainder = Math.abs(exact - floored);
    return { key: e.key, floored, remainder };
  });

  const allocatedFloor = quotas.reduce((acc, q) => acc + q.floored, 0);
  let remaining = total - allocatedFloor;
  const step = remaining >= 0 ? 1 : -1;

  // Deterministic tie-breaking by descending remainder, then lexicographical key
  quotas.sort((a, b) => (b.remainder - a.remainder) || a.key.localeCompare(b.key));
  for (let i = 0; i < Math.abs(remaining); i += 1) {
    quotas[i % quotas.length].floored += step;
  }

  const result = {};
  for (const k of Object.keys(weightsMap)) result[k] = 0;
  for (const q of quotas) {
    result[q.key] = q.floored;
  }
  return result;
}

function matchesRule(item, rule) {
  if (!rule || rule.enabled === false) return false;
  const m = rule.match || {};
  if (m.provider && String(item.provider).toLowerCase() !== String(m.provider).toLowerCase()) return false;
  if (m.serviceName && String(item.serviceName).toLowerCase() !== String(m.serviceName).toLowerCase()) return false;
  if (m.serviceCategory && String(item.serviceCategory).toLowerCase() !== String(m.serviceCategory).toLowerCase()) return false;
  if (m.workloadKind && String(item.workloadKind).toLowerCase() !== String(m.workloadKind).toLowerCase()) return false;
  if (m.region && String(item.region).toLowerCase() !== String(m.region).toLowerCase()) return false;
  if (m.resourcePrefix && !String(item.resourceId || '').toLowerCase().startsWith(String(m.resourcePrefix).toLowerCase())) return false;
  if (m.aiModel && String(item.aiModel || '').toLowerCase() !== String(m.aiModel).toLowerCase()) return false;
  if (m.tagKey) {
    const actual = item.tags && item.tags[m.tagKey];
    if (actual === undefined || actual === null) return false;
    if (m.tagValue !== undefined && m.tagValue !== null && String(actual).toLowerCase() !== String(m.tagValue).toLowerCase()) {
      return false;
    }
  }
  return true;
}

/**
 * Evaluates effective costCenter and tenantId for every cost item using
 * explicit tags + priority-ordered zero-eval allocation rules.
 */
function resolveItemAllocations(state, items = null) {
  const sourceItems = items || state.costItems || [];
  const rules = [...(state.allocationRules || [])]
    .filter((r) => r.enabled !== false)
    .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));

  return sourceItems.map((item) => {
    let costCenter = item.costCenter || (item.tags && item.tags.cost_center) || null;
    let tenantId = item.tenantId || (item.tags && item.tags.tenant) || null;
    let matchedRuleId = null;

    for (const rule of rules) {
      if (matchesRule(item, rule)) {
        if (rule.assignCostCenter && (!costCenter || rule.overrideExisting)) {
          costCenter = rule.assignCostCenter;
        }
        if (rule.assignTenantId && (!tenantId || rule.overrideExisting)) {
          tenantId = rule.assignTenantId;
        }
        matchedRuleId = rule.id;
        if (costCenter && tenantId) break;
      }
    }

    return {
      ...item,
      effectiveCostCenter: costCenter || 'unallocated',
      effectiveTenantId: tenantId || null,
      matchedRuleId
    };
  });
}

function computeAllocationReport(state, { startDate = null, endDate = null } = {}) {
  const filtered = (state.costItems || []).filter((item) => {
    if (startDate && item.chargeDate < startDate) return false;
    if (endDate && item.chargeDate > endDate) return false;
    return true;
  });

  const resolved = resolveItemAllocations(state, filtered);
  const sharedCenter = state.workspace.sharedCostCenter || 'shared-platform';
  const requiredTags = state.workspace.requiredTags || ['env', 'owner', 'cost_center'];

  let totalMicros = 0;
  let cloudMicros = 0;
  let aiMicros = 0;
  let allocatedMicros = 0;
  let unallocatedMicros = 0;
  let compliantTaggedMicros = 0;

  const byCostCenterDirect = {};
  const byProvider = {};
  const byService = {};
  const missingTagCounts = {};
  const untaggedOffenders = [];

  for (const tag of requiredTags) missingTagCounts[tag] = 0;

  for (const item of resolved) {
    const cost = item.effectiveCostMicros;
    totalMicros += cost;
    if (item.workloadKind === 'ai') aiMicros += cost;
    else cloudMicros += cost;

    const cc = item.effectiveCostCenter;
    byCostCenterDirect[cc] = (byCostCenterDirect[cc] || 0) + cost;
    byProvider[item.provider] = (byProvider[item.provider] || 0) + cost;
    const svcKey = `${item.provider}:${item.serviceName}`;
    byService[svcKey] = (byService[svcKey] || 0) + cost;

    if (cc !== 'unallocated') allocatedMicros += cost;
    else unallocatedMicros += cost;

    const missing = requiredTags.filter((t) => {
      if (t === 'cost_center' && cc !== 'unallocated') return false;
      return !(item.tags && item.tags[t]);
    });
    if (missing.length === 0) {
      compliantTaggedMicros += cost;
    } else {
      for (const t of missing) missingTagCounts[t] = (missingTagCounts[t] || 0) + 1;
      untaggedOffenders.push({
        id: item.id,
        chargeDate: item.chargeDate,
        provider: item.provider,
        serviceName: item.serviceName,
        resourceId: item.resourceId,
        effectiveCostMicros: cost,
        missingTags: missing
      });
    }
  }

  // Exact proportional shared-cost reallocation (Hamilton Largest Remainder)
  const sharedPoolMicros = byCostCenterDirect[sharedCenter] || 0;
  const activePolicy = (state.sharedCostPolicies || []).find((p) => p.enabled !== false) || {
    id: 'default_proportional',
    name: 'Proportional Direct Spend Split',
    sourceCostCenter: sharedCenter,
    strategy: 'proportional_direct_spend',
    fixedWeights: {}
  };

  const targetWeights = {};
  if (activePolicy.strategy === 'fixed_weights' && activePolicy.fixedWeights && Object.keys(activePolicy.fixedWeights).length > 0) {
    for (const [k, w] of Object.entries(activePolicy.fixedWeights)) {
      if (k !== sharedCenter && Number(w) > 0) targetWeights[k] = Number(w);
    }
  } else if (activePolicy.strategy === 'even_split') {
    const targets = Object.keys(byCostCenterDirect).filter((cc) => cc !== sharedCenter && cc !== 'unallocated');
    for (const cc of targets) targetWeights[cc] = 1;
  } else {
    for (const [cc, val] of Object.entries(byCostCenterDirect)) {
      if (cc !== sharedCenter && cc !== 'unallocated' && val > 0) {
        targetWeights[cc] = val;
      }
    }
  }

  const sharedReallocated = apportionMicrosExact(sharedPoolMicros, targetWeights);
  const reallocatedSum = Object.values(sharedReallocated).reduce((a, b) => a + b, 0);

  const costCenterSummary = [];
  const allCenters = new Set([...Object.keys(byCostCenterDirect), ...Object.keys(sharedReallocated)]);
  for (const cc of Array.from(allCenters).sort()) {
    const direct = byCostCenterDirect[cc] || 0;
    const allocatedShared = cc === sharedCenter ? -reallocatedSum : (sharedReallocated[cc] || 0);
    const fullyLoaded = direct + allocatedShared;
    costCenterSummary.push({
      costCenter: cc,
      directMicros: direct,
      sharedAllocatedMicros: allocatedShared,
      fullyLoadedMicros: fullyLoaded,
      shareOfTotalPct: totalMicros > 0 ? Number(((fullyLoaded / totalMicros) * 100).toFixed(2)) : 0
    });
  }

  const sumFullyLoaded = costCenterSummary.reduce((acc, c) => acc + c.fullyLoadedMicros, 0);
  const reconciliationDriftMicros = totalMicros - sumFullyLoaded;

  untaggedOffenders.sort((a, b) => b.effectiveCostMicros - a.effectiveCostMicros);

  return {
    period: { startDate, endDate },
    itemCount: resolved.length,
    totalMicros,
    cloudMicros,
    aiMicros,
    aiSharePct: totalMicros > 0 ? Number(((aiMicros / totalMicros) * 100).toFixed(2)) : 0,
    allocatedMicros,
    unallocatedMicros,
    allocationCoveragePct: totalMicros > 0 ? Number(((allocatedMicros / totalMicros) * 100).toFixed(2)) : 100,
    tagCompliancePct: totalMicros > 0 ? Number(((compliantTaggedMicros / totalMicros) * 100).toFixed(2)) : 100,
    requiredTags,
    missingTagCounts,
    sharedCostPolicy: activePolicy,
    sharedPoolMicros,
    sharedReallocatedMicros: sharedReallocated,
    reconciliationDriftMicros,
    costCenters: costCenterSummary,
    byProvider,
    byService,
    untaggedOffenders: untaggedOffenders.slice(0, 25)
  };
}

/**
 * Per-tenant COGS, shared infrastructure allocation, gross margin %, and unit economics.
 */
function computeTenantUnitEconomics(state, { startDate = null, endDate = null } = {}) {
  const filtered = (state.costItems || []).filter((item) => {
    if (startDate && item.chargeDate < startDate) return false;
    if (endDate && item.chargeDate > endDate) return false;
    return true;
  });
  const resolved = resolveItemAllocations(state, filtered);
  const sharedCenter = state.workspace.sharedCostCenter || 'shared-platform';
  const healthyPct = state.workspace.marginHealthyPct ?? 70;
  const watchPct = state.workspace.marginWatchPct ?? 50;

  const tenantDirect = {};
  const tenantCloud = {};
  const tenantAi = {};
  let sharedInfraMicros = 0;

  for (const item of resolved) {
    if (item.effectiveTenantId) {
      const tid = item.effectiveTenantId;
      tenantDirect[tid] = (tenantDirect[tid] || 0) + item.effectiveCostMicros;
      if (item.workloadKind === 'ai') {
        tenantAi[tid] = (tenantAi[tid] || 0) + item.effectiveCostMicros;
      } else {
        tenantCloud[tid] = (tenantCloud[tid] || 0) + item.effectiveCostMicros;
      }
    } else if (item.effectiveCostCenter === sharedCenter) {
      sharedInfraMicros += item.effectiveCostMicros;
    }
  }

  const tenantMap = new Map();
  for (const t of state.tenants || []) {
    tenantMap.set(t.id, t);
  }
  for (const tid of Object.keys(tenantDirect)) {
    if (!tenantMap.has(tid)) {
      tenantMap.set(tid, {
        id: tid,
        name: tid,
        planTier: 'Unmapped',
        mrrMicros: 0,
        activeUsers: 1,
        apiCalls: 0,
        aiRequests: 0
      });
    }
  }

  // Apportion shared platform pool proportionally across tenants by direct COGS (or MRR fallback)
  const weights = {};
  for (const t of tenantMap.values()) {
    weights[t.id] = tenantDirect[t.id] > 0 ? tenantDirect[t.id] : (t.mrrMicros > 0 ? t.mrrMicros : 1);
  }
  const sharedPerTenant = apportionMicrosExact(sharedInfraMicros, weights);

  const rows = [];
  let portfolioMrrMicros = 0;
  let portfolioCogsMicros = 0;
  let underwaterCount = 0;

  for (const t of tenantMap.values()) {
    const directCogsMicros = tenantDirect[t.id] || 0;
    const cloudCogsMicros = tenantCloud[t.id] || 0;
    const aiCogsMicros = tenantAi[t.id] || 0;
    const sharedCogsMicros = sharedPerTenant[t.id] || 0;
    const totalCogsMicros = directCogsMicros + sharedCogsMicros;
    const mrrMicros = Math.trunc(Number(t.mrrMicros) || 0);
    const grossMarginMicros = mrrMicros - totalCogsMicros;
    const grossMarginPct = mrrMicros > 0
      ? Number(((grossMarginMicros / mrrMicros) * 100).toFixed(2))
      : (totalCogsMicros > 0 ? -100 : 0);

    let marginStatus = 'HEALTHY';
    if (grossMarginPct < watchPct) {
      marginStatus = 'UNDERWATER';
      underwaterCount += 1;
    } else if (grossMarginPct < healthyPct) {
      marginStatus = 'WATCH';
    }

    const activeUsers = Math.max(1, Math.trunc(Number(t.activeUsers) || 1));
    const apiCalls = Math.max(0, Math.trunc(Number(t.apiCalls) || 0));
    const aiRequests = Math.max(0, Math.trunc(Number(t.aiRequests) || 0));

    portfolioMrrMicros += mrrMicros;
    portfolioCogsMicros += totalCogsMicros;

    rows.push({
      tenantId: t.id,
      tenantName: t.name,
      planTier: t.planTier || 'Standard',
      mrrMicros,
      arrMicros: mrrMicros * 12,
      directCogsMicros,
      cloudCogsMicros,
      aiCogsMicros,
      sharedCogsMicros,
      totalCogsMicros,
      grossMarginMicros,
      grossMarginPct,
      marginStatus,
      activeUsers,
      apiCalls,
      aiRequests,
      costPerUserMicros: Math.round(totalCogsMicros / activeUsers),
      costPer1kCallsMicros: apiCalls > 0 ? Math.round((totalCogsMicros * 1000) / apiCalls) : 0,
      aiCostPerRequestMicros: aiRequests > 0 ? Math.round(aiCogsMicros / aiRequests) : 0
    });
  }

  rows.sort((a, b) => a.grossMarginPct - b.grossMarginPct);
  const portfolioGrossMarginMicros = portfolioMrrMicros - portfolioCogsMicros;
  const portfolioGrossMarginPct = portfolioMrrMicros > 0
    ? Number(((portfolioGrossMarginMicros / portfolioMrrMicros) * 100).toFixed(2))
    : 0;

  return {
    period: { startDate, endDate },
    tenantCount: rows.length,
    underwaterCount,
    sharedInfraPoolMicros: sharedInfraMicros,
    portfolioMrrMicros,
    portfolioArrMicros: portfolioMrrMicros * 12,
    portfolioCogsMicros,
    portfolioGrossMarginMicros,
    portfolioGrossMarginPct,
    tenants: rows
  };
}

function upsertAllocationRule(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  if (!clean.name) throw new Error('Allocation rule requires a name');
  if (!clean.assignCostCenter && !clean.assignTenantId) {
    throw new Error('Allocation rule must specify assignCostCenter or assignTenantId');
  }
  const existing = clean.id ? store.state.allocationRules.find((r) => r.id === clean.id) : null;
  if (existing) {
    Object.assign(existing, {
      name: clean.name,
      priority: Number(clean.priority ?? existing.priority ?? 100),
      enabled: clean.enabled !== false,
      overrideExisting: Boolean(clean.overrideExisting),
      match: clean.match || existing.match || {},
      assignCostCenter: clean.assignCostCenter || null,
      assignTenantId: clean.assignTenantId || null,
      updatedAt: new Date().toISOString()
    });
    store.appendAudit({
      action: 'allocation_rule.updated',
      actor: actorEmail,
      resourceType: 'allocation_rule',
      resourceId: existing.id,
      details: { name: existing.name }
    });
    store.save();
    return existing;
  }

  const rule = {
    id: randomId('rule'),
    name: String(clean.name),
    priority: Number(clean.priority ?? 100),
    enabled: clean.enabled !== false,
    overrideExisting: Boolean(clean.overrideExisting),
    match: clean.match || {},
    assignCostCenter: clean.assignCostCenter || null,
    assignTenantId: clean.assignTenantId || null,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };
  store.state.allocationRules.push(rule);
  store.appendAudit({
    action: 'allocation_rule.created',
    actor: actorEmail,
    resourceType: 'allocation_rule',
    resourceId: rule.id,
    details: { name: rule.name, assignCostCenter: rule.assignCostCenter, assignTenantId: rule.assignTenantId }
  });
  store.save();
  return rule;
}

module.exports = {
  apportionMicrosExact,
  matchesRule,
  resolveItemAllocations,
  computeAllocationReport,
  computeTenantUnitEconomics,
  upsertAllocationRule
};
