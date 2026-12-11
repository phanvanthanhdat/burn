'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  isValidKey,
  parseIsoTimestampMs,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');
const { resolvePlanEffectiveEntitlements } = require('./catalog-engine');

function createError(message, statusCode = 400, code = 'BAD_REQUEST', details = null) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  if (details) err.details = details;
  return err;
}

function createCustomer(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const tenantId = String(clean.tenantId || '').trim().toLowerCase();
  if (!isValidKey(tenantId)) {
    throw createError('tenantId must be lowercase alphanumeric/underscore/hyphen (1-64 chars)', 400, 'INVALID_TENANT_ID');
  }
  if (store.state.customers.some((c) => c.tenantId === tenantId)) {
    throw createError(`Customer tenant "${tenantId}" already exists`, 409, 'DUPLICATE_TENANT_ID');
  }
  const planKey = String(clean.planKey || '').trim().toLowerCase();
  const plan = store.state.plans.find((p) => p.key === planKey);
  if (!plan) {
    throw createError(`Plan "${planKey}" not found`, 404, 'PLAN_NOT_FOUND');
  }

  const addons = [];
  if (Array.isArray(clean.addons)) {
    for (const item of clean.addons) {
      const aKey = typeof item === 'string' ? item : item?.key;
      const qty = typeof item === 'object' && Number.isInteger(Number(item?.quantity)) ? Math.max(1, Number(item.quantity)) : 1;
      const addonDef = store.state.addons.find((a) => a.key === aKey);
      if (!addonDef) {
        throw createError(`Add-on "${aKey}" not found`, 404, 'ADDON_NOT_FOUND');
      }
      addons.push({ key: addonDef.key, quantity: addonDef.stackable ? qty : 1 });
    }
  }

  const now = new Date().toISOString();
  const billingCycle = clean.billingCycle === 'annual' ? 'annual' : 'monthly';
  const mrrCents = clean.mrrCents !== undefined && Number.isInteger(Number(clean.mrrCents))
    ? Number(clean.mrrCents)
    : (billingCycle === 'annual' ? Math.round(plan.annualPriceCents / 12) : plan.monthlyPriceCents) +
      addons.reduce((sum, a) => {
        const def = store.state.addons.find((x) => x.key === a.key);
        return sum + (def ? def.monthlyPriceCents * a.quantity : 0);
      }, 0);

  const customer = {
    id: randomId('cust_', 8),
    tenantId,
    companyName: String(clean.companyName || tenantId).trim(),
    contactEmail: String(clean.contactEmail || '').trim(),
    planKey: plan.key,
    planVersion: plan.version,
    billingCycle,
    mrrCents,
    status: ['active', 'trialing', 'past_due', 'suspended'].includes(clean.status) ? clean.status : 'active',
    trialEndsAt: clean.trialEndsAt || null,
    addons,
    internalNotes: String(clean.internalNotes || '').trim(),
    internalDealCostCents: Number.isInteger(Number(clean.internalDealCostCents)) ? Number(clean.internalDealCostCents) : 0,
    crmAccountId: String(clean.crmAccountId || '').trim(),
    createdBy: normalizeActor(actor),
    createdAt: now,
    updatedAt: now,
  };

  store.state.customers.push(customer);
  store.appendAudit('customer.created', actor, {
    tenantId: customer.tenantId,
    planKey: customer.planKey,
    addons: customer.addons,
  });
  store.save();
  return customer;
}

function updateCustomer(store, tenantId, patch, actor = 'system') {
  const customer = store.state.customers.find((c) => c.tenantId === tenantId);
  if (!customer) throw createError(`Customer "${tenantId}" not found`, 404, 'CUSTOMER_NOT_FOUND');
  const clean = sanitizeObject(patch || {});

  if (clean.planKey !== undefined) {
    const nextPlan = store.state.plans.find((p) => p.key === String(clean.planKey).trim().toLowerCase());
    if (!nextPlan) throw createError(`Plan "${clean.planKey}" not found`, 404, 'PLAN_NOT_FOUND');
    customer.planKey = nextPlan.key;
    customer.planVersion = nextPlan.version;
  }
  if (clean.companyName !== undefined) customer.companyName = String(clean.companyName).trim();
  if (clean.contactEmail !== undefined) customer.contactEmail = String(clean.contactEmail).trim();
  if (clean.status !== undefined && ['active', 'trialing', 'past_due', 'suspended'].includes(clean.status)) {
    customer.status = clean.status;
  }
  if (clean.billingCycle !== undefined && ['monthly', 'annual'].includes(clean.billingCycle)) {
    customer.billingCycle = clean.billingCycle;
  }
  if (clean.mrrCents !== undefined && Number.isInteger(Number(clean.mrrCents)) && Number(clean.mrrCents) >= 0) {
    customer.mrrCents = Number(clean.mrrCents);
  }
  if (clean.trialEndsAt !== undefined) customer.trialEndsAt = clean.trialEndsAt || null;
  if (clean.internalNotes !== undefined) customer.internalNotes = String(clean.internalNotes).trim();
  if (clean.addons !== undefined && Array.isArray(clean.addons)) {
    const nextAddons = [];
    for (const item of clean.addons) {
      const aKey = typeof item === 'string' ? item : item?.key;
      const qty = typeof item === 'object' && Number.isInteger(Number(item?.quantity)) ? Math.max(1, Number(item.quantity)) : 1;
      const def = store.state.addons.find((a) => a.key === aKey);
      if (!def) throw createError(`Add-on "${aKey}" not found`, 404, 'ADDON_NOT_FOUND');
      nextAddons.push({ key: def.key, quantity: def.stackable ? qty : 1 });
    }
    customer.addons = nextAddons;
  }

  customer.updatedAt = new Date().toISOString();
  store.appendAudit('customer.updated', actor, {
    tenantId: customer.tenantId,
    planKey: customer.planKey,
    status: customer.status,
  });
  store.save();
  return customer;
}

function getActiveOverridesForTenant(store, tenantId, nowMs = Date.now()) {
  return store.state.overrides.filter((ov) => {
    if (ov.tenantId !== tenantId) return false;
    if (ov.status !== 'approved') return false;
    const startsMs = parseIsoTimestampMs(ov.startsAt);
    const expiresMs = parseIsoTimestampMs(ov.expiresAt);
    if (startsMs && nowMs < startsMs) return false;
    if (expiresMs && nowMs >= expiresMs) return false;
    return true;
  });
}

function getCurrentUsage(store, tenantId, feature) {
  if (feature.type === 'seat') {
    return store.state.seatAssignments.filter(
      (s) => s.tenantId === tenantId && s.featureKey === feature.key && s.active
    ).length;
  }
  if (feature.type === 'metered') {
    const meterKey = `${tenantId}::${feature.key}`;
    return Number(store.state.usageMeters[meterKey]?.used || 0);
  }
  return 0;
}

function findUpgradeSuggestion(store, currentPlanKey, featureKey, neededTotal = 1) {
  const currentPlan = store.state.plans.find((p) => p.key === currentPlanKey);
  const currentRank = currentPlan ? currentPlan.tierRank : 0;
  const feature = store.state.features.find((f) => f.key === featureKey);
  if (!feature) return null;

  const candidates = store.state.plans
    .filter((p) => p.publicVisible && p.tierRank > currentRank)
    .sort((a, b) => a.tierRank - b.tierRank);

  for (const plan of candidates) {
    const resolved = resolvePlanEffectiveEntitlements(store, plan.key).entitlements[featureKey];
    if (!resolved || !resolved.enabled) continue;
    if (feature.type === 'boolean') {
      return {
        planKey: plan.key,
        planName: plan.name,
        monthlyPriceCents: plan.monthlyPriceCents,
        reason: `Unlocks ${feature.name}`,
      };
    }
    if (resolved.unlimited || Number(resolved.limit || 0) >= neededTotal) {
      return {
        planKey: plan.key,
        planName: plan.name,
        monthlyPriceCents: plan.monthlyPriceCents,
        newLimit: resolved.unlimited ? 'unlimited' : resolved.limit,
        reason: `Increases ${feature.name} to ${resolved.unlimited ? 'unlimited' : resolved.limit} ${feature.unit}`,
      };
    }
  }
  return null;
}

function resolveTenantEntitlements(store, tenantId, nowMs = Date.now()) {
  const customer = store.state.customers.find((c) => c.tenantId === tenantId);
  if (!customer) throw createError(`Customer "${tenantId}" not found`, 404, 'CUSTOMER_NOT_FOUND');

  const plan = store.state.plans.find((p) => p.key === customer.planKey);
  if (!plan) throw createError(`Assigned plan "${customer.planKey}" not found`, 404, 'PLAN_NOT_FOUND');

  const planResolved = resolvePlanEffectiveEntitlements(store, plan.key);
  const activeOverrides = getActiveOverridesForTenant(store, tenantId, nowMs);
  const addonByKey = new Map(store.state.addons.map((a) => [a.key, a]));
  const globalFreeze = Boolean(store.state.workspace.globalEntitlementFreeze);

  const entitlements = {};
  for (const feat of store.state.features) {
    const fKey = feat.key;
    const baseCfg = planResolved.entitlements[fKey];
    const trace = [];

    let enabled = Boolean(baseCfg?.enabled);
    let unlimited = Boolean(baseCfg?.unlimited);
    let limit = feat.type === 'boolean' ? null : (unlimited ? null : Number(baseCfg?.limit ?? 0));
    let overageMode = baseCfg?.overageMode || feat.defaultOverageMode;
    let graceBufferPct = baseCfg?.graceBufferPct !== undefined ? Number(baseCfg.graceBufferPct) : feat.defaultGraceBufferPct;
    let overageUnitCents = baseCfg?.overageUnitCents !== undefined ? Number(baseCfg.overageUnitCents) : feat.defaultOverageUnitCents;

    trace.push({
      layer: 'base_plan',
      source: baseCfg?.sourcePlan || plan.key,
      enabled,
      limit: unlimited ? 'unlimited' : limit,
    });

    // Layer 2: Stackable Add-Ons
    for (const custAddon of customer.addons || []) {
      const addonDef = addonByKey.get(custAddon.key);
      if (!addonDef || !addonDef.grants?.[fKey]) continue;
      const grant = addonDef.grants[fKey];
      const qty = Math.max(1, Number(custAddon.quantity || 1));

      if (grant.enabled) enabled = true;
      if (feat.type !== 'boolean') {
        if (grant.unlimited) {
          unlimited = true;
          limit = null;
        } else if (!unlimited && Number(grant.addLimit || 0) > 0) {
          limit = Number(limit || 0) + Number(grant.addLimit) * qty;
        }
        if (grant.overageMode) {
          overageMode = grant.overageMode;
        }
      }
      trace.push({
        layer: 'addon',
        source: `${addonDef.key} x${qty}`,
        enabled,
        limit: unlimited ? 'unlimited' : limit,
      });
    }

    // Layer 3: Approved Time-Boxed Custom-Contract Overrides
    const appliedOverrides = [];
    for (const ov of activeOverrides) {
      const ovGrant = ov.featureOverrides?.[fKey];
      if (!ovGrant) continue;
      if (typeof ovGrant.enabled === 'boolean') enabled = ovGrant.enabled;
      if (feat.type !== 'boolean') {
        if (ovGrant.unlimited === true) {
          unlimited = true;
          limit = null;
        } else if (ovGrant.unlimited === false) {
          unlimited = false;
        }
        if (!unlimited && ovGrant.limit !== undefined && ovGrant.limit !== null) {
          limit = Number(ovGrant.limit);
        }
        if (ovGrant.overageMode) overageMode = ovGrant.overageMode;
        if (ovGrant.graceBufferPct !== undefined) graceBufferPct = Number(ovGrant.graceBufferPct);
        if (ovGrant.overageUnitCents !== undefined) overageUnitCents = Number(ovGrant.overageUnitCents);
      }
      appliedOverrides.push({
        overrideId: ov.id,
        contractRef: ov.contractRef,
        expiresAt: ov.expiresAt,
      });
      trace.push({
        layer: 'custom_override',
        source: `${ov.id} (${ov.contractRef})`,
        enabled,
        limit: unlimited ? 'unlimited' : limit,
        expiresAt: ov.expiresAt,
      });
    }

    // Layer 4: Suspension / Emergency Freeze
    let blockedReason = null;
    if (customer.status === 'suspended') {
      enabled = false;
      blockedReason = 'CUSTOMER_SUSPENDED';
      trace.push({ layer: 'status_guard', source: 'customer.suspended', enabled: false });
    } else if (globalFreeze) {
      blockedReason = 'GLOBAL_ENTITLEMENT_FREEZE';
      trace.push({ layer: 'freeze_guard', source: 'workspace.globalEntitlementFreeze', reason: store.state.workspace.globalEntitlementFreezeReason });
    } else if (feat.frozen) {
      enabled = false;
      blockedReason = 'FEATURE_FROZEN';
      trace.push({ layer: 'freeze_guard', source: `feature.${fKey}.frozen`, reason: feat.frozenReason });
    }

    const used = getCurrentUsage(store, tenantId, feat);
    const graceCap = feat.type === 'boolean' || unlimited || limit === null
      ? null
      : Math.floor(limit + Math.ceil((limit * graceBufferPct) / 100));
    const remaining = feat.type === 'boolean' || unlimited || limit === null
      ? null
      : Math.max(0, limit - used);
    const utilizationPct = feat.type === 'boolean' || unlimited || !limit
      ? 0
      : Math.round((used / limit) * 10000) / 100;
    const overageUnits = feat.type === 'boolean' || unlimited || limit === null
      ? 0
      : Math.max(0, used - limit);

    entitlements[fKey] = {
      featureKey: fKey,
      featureName: feat.name,
      type: feat.type,
      unit: feat.unit,
      resetPeriod: feat.resetPeriod,
      enabled,
      unlimited: feat.type === 'boolean' ? false : unlimited,
      limit,
      used,
      remaining,
      utilizationPct,
      overageMode: feat.type === 'boolean' ? null : overageMode,
      graceBufferPct: feat.type === 'boolean' ? null : graceBufferPct,
      graceCap,
      overageUnits,
      overageUnitCents: feat.type === 'boolean' ? 0 : overageUnitCents,
      estimatedOverageCents: overageUnits * overageUnitCents,
      softWarnThresholds: feat.softWarnThresholds,
      blockedReason,
      appliedOverrides,
      resolutionTrace: trace,
    };
  }

  const entitlementHash = sha256Hex(canonicalJson({
    tenantId: customer.tenantId,
    planKey: plan.key,
    planVersion: plan.version,
    status: customer.status,
    entitlements: Object.fromEntries(
      Object.entries(entitlements).map(([k, v]) => [
        k,
        { enabled: v.enabled, unlimited: v.unlimited, limit: v.limit, overageMode: v.overageMode, graceCap: v.graceCap, blockedReason: v.blockedReason },
      ])
    ),
  }));

  return {
    tenantId: customer.tenantId,
    companyName: customer.companyName,
    status: customer.status,
    planKey: plan.key,
    planName: plan.name,
    planVersion: plan.version,
    inheritanceChain: planResolved.inheritanceChain,
    addons: customer.addons,
    activeOverrideCount: activeOverrides.length,
    entitlementHash,
    resolvedAt: new Date(nowMs).toISOString(),
    entitlements,
  };
}

function evaluateFeatureAccess(store, tenantId, featureKey, amount = 1, nowMs = Date.now()) {
  const reqAmount = Number(amount);
  if (!Number.isFinite(reqAmount) || reqAmount < 0) {
    throw createError('Requested amount must be a non-negative number', 400, 'INVALID_AMOUNT');
  }
  const resolved = resolveTenantEntitlements(store, tenantId, nowMs);
  const ent = resolved.entitlements[featureKey];
  if (!ent) {
    throw createError(`Feature "${featureKey}" not found`, 404, 'FEATURE_NOT_FOUND');
  }

  store.state.metricsCounters.checksTotal += 1;

  if (ent.blockedReason === 'GLOBAL_ENTITLEMENT_FREEZE') {
    store.state.metricsCounters.hardBlocksTotal += 1;
    return {
      allowed: false,
      decision: 'BLOCK',
      httpStatus: 423,
      code: 'GLOBAL_ENTITLEMENT_FREEZE',
      reason: store.state.workspace.globalEntitlementFreezeReason || 'Workspace entitlement freeze is active',
      tenantId,
      featureKey,
      entitlement: ent,
      upgradeSuggestion: null,
    };
  }

  if (ent.blockedReason === 'CUSTOMER_SUSPENDED') {
    store.state.metricsCounters.hardBlocksTotal += 1;
    return {
      allowed: false,
      decision: 'BLOCK',
      httpStatus: 403,
      code: 'CUSTOMER_SUSPENDED',
      reason: 'Customer account is suspended',
      tenantId,
      featureKey,
      entitlement: ent,
      upgradeSuggestion: null,
    };
  }

  if (ent.blockedReason === 'FEATURE_FROZEN') {
    store.state.metricsCounters.hardBlocksTotal += 1;
    return {
      allowed: false,
      decision: 'BLOCK',
      httpStatus: 423,
      code: 'FEATURE_FROZEN',
      reason: `Feature "${featureKey}" is temporarily frozen`,
      tenantId,
      featureKey,
      entitlement: ent,
      upgradeSuggestion: null,
    };
  }

  if (!ent.enabled) {
    store.state.metricsCounters.hardBlocksTotal += 1;
    return {
      allowed: false,
      decision: 'BLOCK',
      httpStatus: 403,
      code: 'FEATURE_NOT_ENTITLED',
      reason: `Plan "${resolved.planKey}" does not include feature "${featureKey}"`,
      tenantId,
      featureKey,
      entitlement: ent,
      upgradeSuggestion: findUpgradeSuggestion(store, resolved.planKey, featureKey, Math.max(1, reqAmount)),
    };
  }

  if (ent.type === 'boolean' || ent.unlimited) {
    return {
      allowed: true,
      decision: 'ALLOW',
      httpStatus: 200,
      code: 'ENTITLED',
      reason: ent.unlimited ? 'Unlimited quota granted' : 'Boolean feature enabled',
      tenantId,
      featureKey,
      requestedAmount: reqAmount,
      projectedUsed: ent.used + reqAmount,
      remainingAfter: null,
      warningThresholdCrossed: null,
      inGraceBuffer: false,
      overageChargeCents: 0,
      entitlement: ent,
      upgradeSuggestion: null,
    };
  }

  const projected = ent.used + reqAmount;
  const limit = Number(ent.limit || 0);
  const projectedPct = limit > 0 ? Math.round((projected / limit) * 10000) / 100 : (projected > 0 ? 100 : 0);

  let warningThresholdCrossed = null;
  for (const threshold of ent.softWarnThresholds || [80, 95]) {
    if (projectedPct >= threshold) {
      warningThresholdCrossed = threshold;
    }
  }

  if (projected <= limit) {
    if (warningThresholdCrossed !== null) {
      store.state.metricsCounters.softWarnsTotal += 1;
    }
    return {
      allowed: true,
      decision: warningThresholdCrossed !== null ? 'ALLOW_WITH_WARNING' : 'ALLOW',
      httpStatus: 200,
      code: warningThresholdCrossed !== null ? 'QUOTA_SOFT_WARNING' : 'ENTITLED',
      reason: warningThresholdCrossed !== null
        ? `Within quota (${projected}/${limit}) — crossed ${warningThresholdCrossed}% warning threshold`
        : `Within quota (${projected}/${limit})`,
      tenantId,
      featureKey,
      requestedAmount: reqAmount,
      projectedUsed: projected,
      remainingAfter: Math.max(0, limit - projected),
      projectedUtilizationPct: projectedPct,
      warningThresholdCrossed,
      inGraceBuffer: false,
      overageChargeCents: 0,
      entitlement: ent,
      upgradeSuggestion: warningThresholdCrossed !== null ? findUpgradeSuggestion(store, resolved.planKey, featureKey, projected + 1) : null,
    };
  }

  // Projected exceeds base limit: check overageMode
  const overageUnits = projected - limit;
  const upgradeSuggestion = findUpgradeSuggestion(store, resolved.planKey, featureKey, projected);

  if (ent.overageMode === 'hard_block') {
    store.state.metricsCounters.hardBlocksTotal += 1;
    return {
      allowed: false,
      decision: 'BLOCK',
      httpStatus: 402,
      code: ent.type === 'seat' ? 'SEAT_LIMIT_EXCEEDED' : 'QUOTA_EXCEEDED',
      reason: `Hard quota limit exceeded (${projected} > ${limit} ${ent.unit})`,
      tenantId,
      featureKey,
      requestedAmount: reqAmount,
      projectedUsed: projected,
      remainingAfter: 0,
      projectedUtilizationPct: projectedPct,
      overageUnits,
      entitlement: ent,
      upgradeSuggestion,
    };
  }

  if (ent.overageMode === 'grace_buffer') {
    const graceCap = Number(ent.graceCap ?? limit);
    if (projected <= graceCap) {
      store.state.metricsCounters.graceAllowsTotal += 1;
      return {
        allowed: true,
        decision: 'ALLOW_IN_GRACE',
        httpStatus: 200,
        code: 'QUOTA_GRACE_BUFFER',
        reason: `Allowed inside ${ent.graceBufferPct}% grace buffer (${projected}/${graceCap}, base ${limit})`,
        tenantId,
        featureKey,
        requestedAmount: reqAmount,
        projectedUsed: projected,
        remainingAfter: 0,
        graceRemainingAfter: graceCap - projected,
        projectedUtilizationPct: projectedPct,
        warningThresholdCrossed: 100,
        inGraceBuffer: true,
        overageUnits,
        overageChargeCents: overageUnits * ent.overageUnitCents,
        entitlement: ent,
        upgradeSuggestion,
      };
    }
    store.state.metricsCounters.hardBlocksTotal += 1;
    return {
      allowed: false,
      decision: 'BLOCK',
      httpStatus: 402,
      code: ent.type === 'seat' ? 'SEAT_GRACE_EXCEEDED' : 'QUOTA_GRACE_EXCEEDED',
      reason: `Exceeded both base limit (${limit}) and ${ent.graceBufferPct}% grace cap (${graceCap})`,
      tenantId,
      featureKey,
      requestedAmount: reqAmount,
      projectedUsed: projected,
      remainingAfter: 0,
      projectedUtilizationPct: projectedPct,
      overageUnits,
      entitlement: ent,
      upgradeSuggestion,
    };
  }

  // soft_warn or payg_overage: allow and record overage
  store.state.metricsCounters.softWarnsTotal += 1;
  return {
    allowed: true,
    decision: ent.overageMode === 'payg_overage' ? 'ALLOW_PAYG_OVERAGE' : 'ALLOW_SOFT_OVERAGE',
    httpStatus: 200,
    code: ent.overageMode === 'payg_overage' ? 'QUOTA_PAYG_OVERAGE' : 'QUOTA_SOFT_OVERAGE',
    reason: ent.overageMode === 'payg_overage'
      ? `Allowed with PAYG overage (${overageUnits} extra ${ent.unit} @ ${ent.overageUnitCents}c/unit)`
      : `Allowed under soft-warn policy (${projected}/${limit} ${ent.unit})`,
    tenantId,
    featureKey,
    requestedAmount: reqAmount,
    projectedUsed: projected,
    remainingAfter: 0,
    projectedUtilizationPct: projectedPct,
    warningThresholdCrossed: 100,
    inGraceBuffer: false,
    overageUnits,
    overageChargeCents: overageUnits * ent.overageUnitCents,
    entitlement: ent,
    upgradeSuggestion,
  };
}

function consumeUsage(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const tenantId = String(clean.tenantId || '').trim().toLowerCase();
  const featureKey = String(clean.featureKey || '').trim().toLowerCase();
  const amount = clean.amount !== undefined ? Number(clean.amount) : 1;
  const idempotencyKey = clean.idempotencyKey ? String(clean.idempotencyKey).trim() : null;

  if (!Number.isInteger(amount) || amount <= 0) {
    throw createError('Consumption amount must be a positive integer', 400, 'INVALID_AMOUNT');
  }
  const feature = store.state.features.find((f) => f.key === featureKey);
  if (!feature) throw createError(`Feature "${featureKey}" not found`, 404, 'FEATURE_NOT_FOUND');
  if (feature.type !== 'metered') {
    throw createError(`Feature "${featureKey}" is type "${feature.type}"; consume only applies to metered features`, 400, 'NOT_A_METERED_FEATURE');
  }

  // Idempotency deduplication
  if (idempotencyKey) {
    const idemSlot = `${tenantId}::${featureKey}::${idempotencyKey}`;
    const existing = store.state.usageIdempotency[idemSlot];
    if (existing) {
      return { ...existing, idempotentReplay: true };
    }
  }

  const check = evaluateFeatureAccess(store, tenantId, featureKey, amount);
  if (!check.allowed) {
    store.save();
    return { ...check, consumed: false, idempotentReplay: false };
  }

  const meterKey = `${tenantId}::${featureKey}`;
  const now = new Date().toISOString();
  if (!store.state.usageMeters[meterKey]) {
    store.state.usageMeters[meterKey] = {
      tenantId,
      featureKey,
      used: 0,
      periodStartedAt: now,
      updatedAt: now,
    };
  }
  store.state.usageMeters[meterKey].used += amount;
  store.state.usageMeters[meterKey].updatedAt = now;
  store.state.metricsCounters.consumesTotal += 1;

  const eventRec = {
    id: randomId('usg_', 8),
    tenantId,
    featureKey,
    amount,
    newTotal: store.state.usageMeters[meterKey].used,
    decision: check.decision,
    idempotencyKey,
    actor: normalizeActor(actor),
    recordedAt: now,
  };
  store.state.usageEvents.push(eventRec);
  if (store.state.usageEvents.length > 1000) {
    store.state.usageEvents = store.state.usageEvents.slice(-1000);
  }

  const result = {
    ...check,
    consumed: true,
    idempotentReplay: false,
    usageEventId: eventRec.id,
    used: store.state.usageMeters[meterKey].used,
  };

  if (idempotencyKey) {
    const idemSlot = `${tenantId}::${featureKey}::${idempotencyKey}`;
    store.state.usageIdempotency[idemSlot] = result;
  }

  store.save();
  return result;
}

function resetCustomerUsage(store, tenantId, featureKey = null, actor = 'system') {
  const customer = store.state.customers.find((c) => c.tenantId === tenantId);
  if (!customer) throw createError(`Customer "${tenantId}" not found`, 404, 'CUSTOMER_NOT_FOUND');

  const now = new Date().toISOString();
  const resetKeys = [];
  for (const [meterKey, meter] of Object.entries(store.state.usageMeters)) {
    if (meter.tenantId !== tenantId) continue;
    if (featureKey && meter.featureKey !== featureKey) continue;
    meter.used = 0;
    meter.periodStartedAt = now;
    meter.updatedAt = now;
    resetKeys.push(meter.featureKey);
  }
  // Clear idempotency keys for reset meters
  for (const idemKey of Object.keys(store.state.usageIdempotency)) {
    if (idemKey.startsWith(`${tenantId}::`)) {
      if (!featureKey || idemKey.startsWith(`${tenantId}::${featureKey}::`)) {
        delete store.state.usageIdempotency[idemKey];
      }
    }
  }
  store.appendAudit('usage.reset', actor, { tenantId, resetFeatures: resetKeys });
  store.save();
  return { tenantId, resetFeatures: resetKeys, resetAt: now };
}

function allocateSeat(store, tenantId, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const featureKey = String(clean.featureKey || '').trim().toLowerCase();
  const userId = String(clean.userId || '').trim();
  const userEmail = String(clean.userEmail || '').trim().toLowerCase();

  if (!userId) throw createError('userId is required to allocate a seat', 400, 'MISSING_USER_ID');
  const feature = store.state.features.find((f) => f.key === featureKey);
  if (!feature) throw createError(`Feature "${featureKey}" not found`, 404, 'FEATURE_NOT_FOUND');
  if (feature.type !== 'seat') {
    throw createError(`Feature "${featureKey}" is type "${feature.type}", not a seat pool`, 400, 'NOT_A_SEAT_FEATURE');
  }

  // Idempotent: if already assigned, return existing seat
  const existing = store.state.seatAssignments.find(
    (s) => s.tenantId === tenantId && s.featureKey === featureKey && s.userId === userId && s.active
  );
  if (existing) {
    return { allocated: true, alreadyAssigned: true, seat: existing };
  }

  const check = evaluateFeatureAccess(store, tenantId, featureKey, 1);
  if (!check.allowed) {
    store.save();
    throw createError(check.reason, check.httpStatus, check.code, {
      entitlement: check.entitlement,
      upgradeSuggestion: check.upgradeSuggestion,
    });
  }

  const now = new Date().toISOString();
  const seat = {
    id: randomId('seat_', 8),
    tenantId,
    featureKey,
    userId,
    userEmail: userEmail || `${userId}@${tenantId}.example`,
    roleLabel: String(clean.roleLabel || 'member').trim(),
    active: true,
    assignedBy: normalizeActor(actor),
    assignedAt: now,
    releasedAt: null,
  };
  store.state.seatAssignments.push(seat);
  store.appendAudit('seat.allocated', actor, {
    tenantId,
    featureKey,
    userId,
    decision: check.decision,
  });
  store.save();
  return {
    allocated: true,
    alreadyAssigned: false,
    decision: check.decision,
    seat,
  };
}

function releaseSeat(store, tenantId, featureKey, userId, actor = 'system') {
  const seat = store.state.seatAssignments.find(
    (s) => s.tenantId === tenantId && s.featureKey === featureKey && s.userId === userId && s.active
  );
  if (!seat) {
    throw createError(`Active seat for user "${userId}" on "${featureKey}" not found`, 404, 'SEAT_NOT_FOUND');
  }
  seat.active = false;
  seat.releasedAt = new Date().toISOString();
  seat.releasedBy = normalizeActor(actor);
  store.appendAudit('seat.released', actor, { tenantId, featureKey, userId });
  store.save();
  return seat;
}

function issueEntitlementSnapshot(store, tenantId, ttlSeconds = 3600, actor = 'system') {
  const resolved = resolveTenantEntitlements(store, tenantId);
  const ttl = Math.max(60, Math.min(86400 * 30, Number(ttlSeconds) || 3600));
  const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();

  const compactEntitlements = {};
  for (const [fKey, ent] of Object.entries(resolved.entitlements)) {
    compactEntitlements[fKey] = {
      type: ent.type,
      enabled: ent.enabled,
      unlimited: ent.unlimited,
      limit: ent.limit,
      used: ent.used,
      remaining: ent.remaining,
      overageMode: ent.overageMode,
      graceCap: ent.graceCap,
    };
  }

  const cert = signCertificate(
    'QFEN1',
    {
      workspaceId: store.state.workspace.id,
      tenantId: resolved.tenantId,
      companyName: resolved.companyName,
      planKey: resolved.planKey,
      planVersion: resolved.planVersion,
      status: resolved.status,
      entitlementHash: resolved.entitlementHash,
      expiresAt,
      entitlements: compactEntitlements,
    },
    store.getActiveSigningKey()
  );

  store.storeCertificate(cert);
  store.appendAudit('entitlement.snapshot_sealed', actor, {
    tenantId,
    certId: cert.certId,
    entitlementHash: resolved.entitlementHash,
    expiresAt,
  });
  store.save();
  return cert;
}

module.exports = {
  createCustomer,
  updateCustomer,
  getActiveOverridesForTenant,
  resolveTenantEntitlements,
  evaluateFeatureAccess,
  consumeUsage,
  resetCustomerUsage,
  allocateSeat,
  releaseSeat,
  issueEntitlementSnapshot,
};
