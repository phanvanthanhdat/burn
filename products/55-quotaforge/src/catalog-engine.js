'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  isValidKey,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');

const FEATURE_TYPES = Object.freeze(['boolean', 'metered', 'seat']);
const RESET_PERIODS = Object.freeze(['monthly', 'daily', 'annual', 'lifetime', 'none']);
const OVERAGE_MODES = Object.freeze(['hard_block', 'soft_warn', 'grace_buffer', 'payg_overage']);

const UNSAFE_EXPR_PATTERN = /\b(?:eval|Function|require|process|globalThis|child_process)\b|__proto__|constructor\s*\./i;

function createError(message, statusCode = 400, code = 'BAD_REQUEST', details = null) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  if (details) err.details = details;
  return err;
}

function createFeature(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const key = String(clean.key || '').trim().toLowerCase();
  if (!isValidKey(key)) {
    throw createError('Feature key must be lowercase alphanumeric/underscore/hyphen (1-64 chars)', 400, 'INVALID_FEATURE_KEY');
  }
  if (store.state.features.some((f) => f.key === key)) {
    throw createError(`Feature "${key}" already exists`, 409, 'DUPLICATE_FEATURE_KEY');
  }
  const type = String(clean.type || 'boolean').trim().toLowerCase();
  if (!FEATURE_TYPES.includes(type)) {
    throw createError(`Invalid feature type "${type}". Must be one of: ${FEATURE_TYPES.join(', ')}`, 400, 'INVALID_FEATURE_TYPE');
  }
  const resetPeriod = type === 'metered'
    ? (RESET_PERIODS.includes(clean.resetPeriod) ? clean.resetPeriod : 'monthly')
    : 'none';
  const defaultOverageMode = OVERAGE_MODES.includes(clean.defaultOverageMode)
    ? clean.defaultOverageMode
    : 'hard_block';
  const softWarnThresholds = Array.isArray(clean.softWarnThresholds)
    ? clean.softWarnThresholds.map((n) => Number(n)).filter((n) => Number.isFinite(n) && n > 0 && n <= 100).sort((a, b) => a - b)
    : [80, 95];

  const now = new Date().toISOString();
  const feature = {
    id: randomId('feat_', 8),
    key,
    name: String(clean.name || key).trim(),
    description: String(clean.description || '').trim(),
    type,
    unit: String(clean.unit || (type === 'seat' ? 'seats' : type === 'metered' ? 'units' : 'flag')).trim(),
    resetPeriod,
    defaultOverageMode,
    defaultGraceBufferPct: Number.isFinite(Number(clean.defaultGraceBufferPct)) ? Math.max(0, Math.min(100, Number(clean.defaultGraceBufferPct))) : 10,
    defaultOverageUnitCents: Number.isInteger(Number(clean.defaultOverageUnitCents)) && Number(clean.defaultOverageUnitCents) >= 0 ? Number(clean.defaultOverageUnitCents) : 0,
    softWarnThresholds: softWarnThresholds.length > 0 ? softWarnThresholds : [80, 95],
    category: String(clean.category || 'core').trim(),
    frozen: false,
    frozenReason: null,
    createdBy: normalizeActor(actor),
    createdAt: now,
    updatedAt: now,
  };

  store.state.features.push(feature);
  store.appendAudit('feature.created', actor, { key: feature.key, type: feature.type });
  store.save();
  return feature;
}

function updateFeature(store, key, patch, actor = 'system') {
  const feature = store.state.features.find((f) => f.key === key);
  if (!feature) throw createError(`Feature "${key}" not found`, 404, 'FEATURE_NOT_FOUND');
  const clean = sanitizeObject(patch || {});
  if (clean.name !== undefined) feature.name = String(clean.name).trim();
  if (clean.description !== undefined) feature.description = String(clean.description).trim();
  if (clean.unit !== undefined) feature.unit = String(clean.unit).trim();
  if (clean.category !== undefined) feature.category = String(clean.category).trim();
  if (clean.defaultOverageMode !== undefined) {
    if (!OVERAGE_MODES.includes(clean.defaultOverageMode)) {
      throw createError('Invalid overage mode', 400, 'INVALID_OVERAGE_MODE');
    }
    feature.defaultOverageMode = clean.defaultOverageMode;
  }
  if (clean.defaultGraceBufferPct !== undefined) {
    const pct = Number(clean.defaultGraceBufferPct);
    if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
      throw createError('Grace buffer pct must be 0..100', 400, 'INVALID_GRACE_PCT');
    }
    feature.defaultGraceBufferPct = pct;
  }
  if (clean.defaultOverageUnitCents !== undefined) {
    const cents = Number(clean.defaultOverageUnitCents);
    if (!Number.isInteger(cents) || cents < 0) {
      throw createError('Overage unit cents must be a non-negative integer', 400, 'INVALID_CENTS');
    }
    feature.defaultOverageUnitCents = cents;
  }
  if (clean.frozen !== undefined) {
    feature.frozen = Boolean(clean.frozen);
    feature.frozenReason = feature.frozen ? String(clean.frozenReason || 'Emergency maintenance freeze').trim() : null;
  }
  feature.updatedAt = new Date().toISOString();
  store.appendAudit('feature.updated', actor, { key: feature.key, frozen: feature.frozen });
  store.save();
  return feature;
}

function lintPlanSpec(store, planInput) {
  const clean = sanitizeObject(planInput || {});
  const errors = [];
  const warnings = [];
  const rawJson = JSON.stringify(clean);

  if (UNSAFE_EXPR_PATTERN.test(rawJson)) {
    errors.push({
      code: 'UNSAFE_EVAL_EXPRESSION',
      message: 'Plan definition contains forbidden code-execution or prototype-traversal keywords',
    });
  }

  const key = String(clean.key || '').trim().toLowerCase();
  if (!isValidKey(key)) {
    errors.push({
      code: 'INVALID_PLAN_KEY',
      message: 'Plan key must be lowercase alphanumeric/underscore/hyphen (1-64 chars)',
    });
  }

  const monthlyPriceCents = clean.monthlyPriceCents !== undefined ? Number(clean.monthlyPriceCents) : 0;
  if (!Number.isInteger(monthlyPriceCents) || monthlyPriceCents < 0) {
    errors.push({
      code: 'INVALID_MONTHLY_PRICE_CENTS',
      message: 'monthlyPriceCents must be a non-negative integer',
    });
  }

  const annualPriceCents = clean.annualPriceCents !== undefined ? Number(clean.annualPriceCents) : monthlyPriceCents * 10;
  if (!Number.isInteger(annualPriceCents) || annualPriceCents < 0) {
    errors.push({
      code: 'INVALID_ANNUAL_PRICE_CENTS',
      message: 'annualPriceCents must be a non-negative integer',
    });
  }

  // Check inheritance cycle if extendsPlanKey is specified
  if (clean.extendsPlanKey) {
    const parentKey = String(clean.extendsPlanKey).trim().toLowerCase();
    if (parentKey === key) {
      errors.push({
        code: 'CYCLIC_PLAN_INHERITANCE',
        message: `Plan "${key}" cannot extend itself`,
      });
    } else {
      const visited = new Set([key]);
      let cursor = parentKey;
      while (cursor) {
        if (visited.has(cursor)) {
          errors.push({
            code: 'CYCLIC_PLAN_INHERITANCE',
            message: `Circular plan inheritance detected involving "${cursor}"`,
          });
          break;
        }
        visited.add(cursor);
        const existingParent = store.state.plans.find((p) => p.key === cursor);
        if (!existingParent) {
          errors.push({
            code: 'UNKNOWN_PARENT_PLAN',
            message: `Parent plan "${cursor}" does not exist`,
          });
          break;
        }
        cursor = existingParent.extendsPlanKey || null;
      }
    }
  }

  const entitlements = clean.entitlements && typeof clean.entitlements === 'object' ? clean.entitlements : {};
  const featureByKey = new Map(store.state.features.map((f) => [f.key, f]));

  for (const [fKey, cfg] of Object.entries(entitlements)) {
    const feat = featureByKey.get(fKey);
    if (!feat) {
      errors.push({
        code: 'UNKNOWN_FEATURE_KEY',
        featureKey: fKey,
        message: `Entitlement references unknown feature "${fKey}"`,
      });
      continue;
    }
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
      errors.push({
        code: 'INVALID_ENTITLEMENT_CONFIG',
        featureKey: fKey,
        message: `Entitlement config for "${fKey}" must be an object`,
      });
      continue;
    }
    if (typeof cfg.enabled !== 'boolean') {
      errors.push({
        code: 'MISSING_ENABLED_BOOLEAN',
        featureKey: fKey,
        message: `Entitlement "${fKey}" must specify boolean "enabled"`,
      });
    }
    if (feat.type === 'metered' || feat.type === 'seat') {
      const unlimited = Boolean(cfg.unlimited);
      if (!unlimited && cfg.enabled) {
        const limit = Number(cfg.limit);
        if (!Number.isFinite(limit) || limit < 0 || !Number.isInteger(limit)) {
          errors.push({
            code: 'INVALID_NUMERIC_LIMIT',
            featureKey: fKey,
            message: `Entitlement "${fKey}" (${feat.type}) requires a non-negative integer "limit" or "unlimited: true"`,
          });
        }
      }
      if (cfg.overageMode !== undefined && !OVERAGE_MODES.includes(cfg.overageMode)) {
        errors.push({
          code: 'INVALID_OVERAGE_MODE',
          featureKey: fKey,
          message: `Invalid overageMode "${cfg.overageMode}" for "${fKey}"`,
        });
      }
      if (cfg.graceBufferPct !== undefined) {
        const pct = Number(cfg.graceBufferPct);
        if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
          errors.push({
            code: 'INVALID_GRACE_BUFFER_PCT',
            featureKey: fKey,
            message: `graceBufferPct for "${fKey}" must be between 0 and 100`,
          });
        }
      }
      if (cfg.overageUnitCents !== undefined) {
        const c = Number(cfg.overageUnitCents);
        if (!Number.isInteger(c) || c < 0) {
          errors.push({
            code: 'INVALID_OVERAGE_CENTS',
            featureKey: fKey,
            message: `overageUnitCents for "${fKey}" must be a non-negative integer`,
          });
        }
      }
    } else if (feat.type === 'boolean' && cfg.limit !== undefined && cfg.limit !== null) {
      warnings.push({
        code: 'REDUNDANT_LIMIT_ON_BOOLEAN',
        featureKey: fKey,
        message: `Boolean feature "${fKey}" ignores numeric limit`,
      });
    }
  }

  return {
    valid: errors.length === 0,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors,
    warnings,
  };
}

function normalizePlanEntitlements(store, entitlementsInput = {}) {
  const out = {};
  const featureByKey = new Map(store.state.features.map((f) => [f.key, f]));
  for (const [fKey, cfg] of Object.entries(entitlementsInput || {})) {
    const feat = featureByKey.get(fKey);
    if (!feat) continue;
    if (feat.type === 'boolean') {
      out[fKey] = {
        enabled: Boolean(cfg.enabled),
      };
    } else {
      const unlimited = Boolean(cfg.unlimited);
      out[fKey] = {
        enabled: Boolean(cfg.enabled),
        unlimited,
        limit: unlimited ? null : Number(cfg.limit ?? 0),
        overageMode: OVERAGE_MODES.includes(cfg.overageMode) ? cfg.overageMode : feat.defaultOverageMode,
        graceBufferPct: cfg.graceBufferPct !== undefined ? Number(cfg.graceBufferPct) : feat.defaultGraceBufferPct,
        overageUnitCents: cfg.overageUnitCents !== undefined ? Number(cfg.overageUnitCents) : feat.defaultOverageUnitCents,
      };
    }
  }
  return out;
}

function computeMatrixVersionSha256(plan) {
  return sha256Hex(canonicalJson({
    key: plan.key,
    version: plan.version,
    tierRank: plan.tierRank,
    extendsPlanKey: plan.extendsPlanKey || null,
    monthlyPriceCents: plan.monthlyPriceCents,
    annualPriceCents: plan.annualPriceCents,
    entitlements: plan.entitlements,
  }));
}

function createPlan(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const lint = lintPlanSpec(store, clean);
  if (!lint.valid) {
    throw createError(
      `Plan lint failed with ${lint.errorCount} error(s): ${lint.errors[0].message}`,
      409,
      'PLAN_LINT_BLOCKED',
      lint
    );
  }
  const key = String(clean.key).trim().toLowerCase();
  if (store.state.plans.some((p) => p.key === key)) {
    throw createError(`Plan "${key}" already exists`, 409, 'DUPLICATE_PLAN_KEY');
  }
  const now = new Date().toISOString();
  const monthlyPriceCents = Number(clean.monthlyPriceCents ?? 0);
  const annualPriceCents = clean.annualPriceCents !== undefined ? Number(clean.annualPriceCents) : monthlyPriceCents * 10;

  const plan = {
    id: randomId('plan_', 8),
    key,
    name: String(clean.name || key).trim(),
    description: String(clean.description || '').trim(),
    tierRank: Number.isInteger(Number(clean.tierRank)) ? Number(clean.tierRank) : store.state.plans.length + 1,
    extendsPlanKey: clean.extendsPlanKey ? String(clean.extendsPlanKey).trim().toLowerCase() : null,
    monthlyPriceCents,
    annualPriceCents,
    trialDays: Number.isInteger(Number(clean.trialDays)) ? Math.max(0, Number(clean.trialDays)) : 0,
    publicVisible: clean.publicVisible !== false,
    version: 1,
    entitlements: normalizePlanEntitlements(store, clean.entitlements),
    matrixVersionSha256: null,
    history: [],
    createdBy: normalizeActor(actor),
    createdAt: now,
    updatedAt: now,
  };
  plan.matrixVersionSha256 = computeMatrixVersionSha256(plan);

  store.state.plans.push(plan);
  store.appendAudit('plan.created', actor, {
    key: plan.key,
    version: plan.version,
    matrixVersionSha256: plan.matrixVersionSha256,
  });
  store.save();
  return plan;
}

function updatePlan(store, key, patch, actor = 'system') {
  const plan = store.state.plans.find((p) => p.key === key);
  if (!plan) throw createError(`Plan "${key}" not found`, 404, 'PLAN_NOT_FOUND');
  const clean = sanitizeObject(patch || {});

  const candidate = {
    key: plan.key,
    extendsPlanKey: clean.extendsPlanKey !== undefined ? clean.extendsPlanKey : plan.extendsPlanKey,
    monthlyPriceCents: clean.monthlyPriceCents !== undefined ? clean.monthlyPriceCents : plan.monthlyPriceCents,
    annualPriceCents: clean.annualPriceCents !== undefined ? clean.annualPriceCents : plan.annualPriceCents,
    entitlements: clean.entitlements !== undefined ? clean.entitlements : plan.entitlements,
  };
  const lint = lintPlanSpec(store, candidate);
  if (!lint.valid) {
    throw createError(
      `Plan update lint failed: ${lint.errors[0].message}`,
      409,
      'PLAN_LINT_BLOCKED',
      lint
    );
  }

  plan.history.push({
    version: plan.version,
    matrixVersionSha256: plan.matrixVersionSha256,
    monthlyPriceCents: plan.monthlyPriceCents,
    annualPriceCents: plan.annualPriceCents,
    entitlements: sanitizeObject(plan.entitlements),
    archivedAt: new Date().toISOString(),
  });
  if (plan.history.length > 20) plan.history = plan.history.slice(-20);

  if (clean.name !== undefined) plan.name = String(clean.name).trim();
  if (clean.description !== undefined) plan.description = String(clean.description).trim();
  if (clean.tierRank !== undefined && Number.isInteger(Number(clean.tierRank))) plan.tierRank = Number(clean.tierRank);
  if (clean.extendsPlanKey !== undefined) {
    plan.extendsPlanKey = clean.extendsPlanKey ? String(clean.extendsPlanKey).trim().toLowerCase() : null;
  }
  if (clean.monthlyPriceCents !== undefined) plan.monthlyPriceCents = Number(clean.monthlyPriceCents);
  if (clean.annualPriceCents !== undefined) plan.annualPriceCents = Number(clean.annualPriceCents);
  if (clean.trialDays !== undefined) plan.trialDays = Math.max(0, Number(clean.trialDays));
  if (clean.publicVisible !== undefined) plan.publicVisible = Boolean(clean.publicVisible);
  if (clean.entitlements !== undefined) {
    plan.entitlements = normalizePlanEntitlements(store, clean.entitlements);
  }

  plan.version += 1;
  plan.updatedAt = new Date().toISOString();
  plan.matrixVersionSha256 = computeMatrixVersionSha256(plan);

  store.appendAudit('plan.updated', actor, {
    key: plan.key,
    version: plan.version,
    matrixVersionSha256: plan.matrixVersionSha256,
  });
  store.save();
  return plan;
}

function resolvePlanEffectiveEntitlements(store, planKey) {
  const planMap = new Map(store.state.plans.map((p) => [p.key, p]));
  const chain = [];
  const visited = new Set();
  let cursor = planKey;
  while (cursor) {
    if (visited.has(cursor)) break;
    visited.add(cursor);
    const p = planMap.get(cursor);
    if (!p) break;
    chain.unshift(p);
    cursor = p.extendsPlanKey || null;
  }
  const merged = {};
  for (const p of chain) {
    for (const [fKey, cfg] of Object.entries(p.entitlements || {})) {
      merged[fKey] = {
        ...cfg,
        sourcePlan: p.key,
      };
    }
  }
  return {
    inheritanceChain: chain.map((p) => p.key),
    entitlements: merged,
  };
}

function createAddon(store, input, actor = 'system') {
  const clean = sanitizeObject(input || {});
  const key = String(clean.key || '').trim().toLowerCase();
  if (!isValidKey(key)) {
    throw createError('Add-on key must be lowercase alphanumeric/underscore/hyphen', 400, 'INVALID_ADDON_KEY');
  }
  if (store.state.addons.some((a) => a.key === key)) {
    throw createError(`Add-on "${key}" already exists`, 409, 'DUPLICATE_ADDON_KEY');
  }
  const monthlyPriceCents = Number(clean.monthlyPriceCents ?? 0);
  if (!Number.isInteger(monthlyPriceCents) || monthlyPriceCents < 0) {
    throw createError('monthlyPriceCents must be a non-negative integer', 400, 'INVALID_CENTS');
  }
  const grants = clean.grants && typeof clean.grants === 'object' ? clean.grants : {};
  const featureByKey = new Map(store.state.features.map((f) => [f.key, f]));
  const normalizedGrants = {};

  for (const [fKey, cfg] of Object.entries(grants)) {
    const feat = featureByKey.get(fKey);
    if (!feat) {
      throw createError(`Add-on grant references unknown feature "${fKey}"`, 400, 'UNKNOWN_FEATURE_KEY');
    }
    if (feat.type === 'boolean') {
      normalizedGrants[fKey] = { enabled: Boolean(cfg.enabled) };
    } else {
      normalizedGrants[fKey] = {
        enabled: cfg.enabled !== false,
        addLimit: Number.isInteger(Number(cfg.addLimit)) ? Math.max(0, Number(cfg.addLimit)) : 0,
        unlimited: Boolean(cfg.unlimited),
        overageMode: OVERAGE_MODES.includes(cfg.overageMode) ? cfg.overageMode : null,
      };
    }
  }

  const now = new Date().toISOString();
  const addon = {
    id: randomId('addon_', 8),
    key,
    name: String(clean.name || key).trim(),
    description: String(clean.description || '').trim(),
    monthlyPriceCents,
    stackable: clean.stackable !== false,
    grants: normalizedGrants,
    createdBy: normalizeActor(actor),
    createdAt: now,
    updatedAt: now,
  };
  store.state.addons.push(addon);
  store.appendAudit('addon.created', actor, { key: addon.key, monthlyPriceCents: addon.monthlyPriceCents });
  store.save();
  return addon;
}

function previewPlanMigration(store, fromPlanKey, toPlanKey) {
  const fromPlan = store.state.plans.find((p) => p.key === fromPlanKey);
  const toPlan = store.state.plans.find((p) => p.key === toPlanKey);
  if (!fromPlan) throw createError(`Source plan "${fromPlanKey}" not found`, 404, 'PLAN_NOT_FOUND');
  if (!toPlan) throw createError(`Target plan "${toPlanKey}" not found`, 404, 'PLAN_NOT_FOUND');

  const fromEff = resolvePlanEffectiveEntitlements(store, fromPlanKey).entitlements;
  const toEff = resolvePlanEffectiveEntitlements(store, toPlanKey).entitlements;
  const impactedCustomers = store.state.customers.filter((c) => c.planKey === fromPlanKey && c.status === 'active');

  const details = impactedCustomers.map((cust) => {
    const gains = [];
    const regressions = [];
    const overNewLimit = [];

    for (const feat of store.state.features) {
      const fKey = feat.key;
      const before = fromEff[fKey] || { enabled: false, limit: 0, unlimited: false };
      const after = toEff[fKey] || { enabled: false, limit: 0, unlimited: false };

      if (!before.enabled && after.enabled) {
        gains.push({ featureKey: fKey, change: 'unlocked' });
      } else if (before.enabled && !after.enabled) {
        regressions.push({ featureKey: fKey, change: 'revoked' });
      } else if (feat.type !== 'boolean') {
        const beforeLim = before.unlimited ? Infinity : Number(before.limit || 0);
        const afterLim = after.unlimited ? Infinity : Number(after.limit || 0);
        if (afterLim > beforeLim) {
          gains.push({ featureKey: fKey, change: 'limit_increased', from: before.unlimited ? 'unlimited' : beforeLim, to: after.unlimited ? 'unlimited' : afterLim });
        } else if (afterLim < beforeLim) {
          regressions.push({ featureKey: fKey, change: 'limit_decreased', from: before.unlimited ? 'unlimited' : beforeLim, to: afterLim });
        }
        // Check current usage or seats vs new limit
        const meterKey = `${cust.tenantId}::${fKey}`;
        const currentUsed = feat.type === 'seat'
          ? store.state.seatAssignments.filter((s) => s.tenantId === cust.tenantId && s.featureKey === fKey && s.active).length
          : Number(store.state.usageMeters[meterKey]?.used || 0);
        if (afterLim !== Infinity && currentUsed > afterLim) {
          overNewLimit.push({ featureKey: fKey, currentUsed, newLimit: afterLim });
        }
      }
    }

    return {
      tenantId: cust.tenantId,
      companyName: cust.companyName,
      gains,
      regressions,
      overNewLimit,
      riskLevel: overNewLimit.length > 0 ? 'HIGH' : regressions.length > 0 ? 'MEDIUM' : 'LOW',
    };
  });

  return {
    fromPlanKey,
    toPlanKey,
    toPlanVersion: toPlan.version,
    impactedCustomerCount: details.length,
    highRiskCustomers: details.filter((d) => d.riskLevel === 'HIGH').length,
    customers: details,
  };
}

function executePlanMigration(store, fromPlanKey, toPlanKey, opts = {}, actor = 'system') {
  const preview = previewPlanMigration(store, fromPlanKey, toPlanKey);
  const grandfatherOverLimit = opts.grandfatherOverLimit !== false;
  const toPlan = store.state.plans.find((p) => p.key === toPlanKey);
  const migratedTenants = [];
  const skippedGrandfathered = [];

  for (const item of preview.customers) {
    if (grandfatherOverLimit && item.overNewLimit.length > 0) {
      skippedGrandfathered.push(item.tenantId);
      continue;
    }
    const cust = store.state.customers.find((c) => c.tenantId === item.tenantId);
    if (cust) {
      cust.planKey = toPlanKey;
      cust.planVersion = toPlan.version;
      cust.updatedAt = new Date().toISOString();
      migratedTenants.push(cust.tenantId);
    }
  }

  const migration = {
    id: randomId('mig_', 8),
    fromPlanKey,
    toPlanKey,
    toPlanVersion: toPlan.version,
    grandfatherOverLimit,
    migratedTenants,
    skippedGrandfathered,
    executedBy: normalizeActor(actor),
    executedAt: new Date().toISOString(),
  };

  const cert = signCertificate(
    'QFMG1',
    {
      workspaceId: store.state.workspace.id,
      migrationId: migration.id,
      fromPlanKey,
      toPlanKey,
      toPlanVersion: toPlan.version,
      matrixVersionSha256: toPlan.matrixVersionSha256,
      migratedCount: migratedTenants.length,
      grandfatheredCount: skippedGrandfathered.length,
      executedBy: migration.executedBy,
    },
    store.getActiveSigningKey()
  );
  migration.certificateId = cert.certId;
  store.storeCertificate(cert);
  store.state.migrations.push(migration);
  store.appendAudit('plan.migration_executed', actor, {
    migrationId: migration.id,
    fromPlanKey,
    toPlanKey,
    migratedCount: migratedTenants.length,
    grandfatheredCount: skippedGrandfathered.length,
  });
  store.save();

  return { migration, certificate: cert };
}

module.exports = {
  FEATURE_TYPES,
  RESET_PERIODS,
  OVERAGE_MODES,
  createFeature,
  updateFeature,
  lintPlanSpec,
  createPlan,
  updatePlan,
  resolvePlanEffectiveEntitlements,
  createAddon,
  previewPlanMigration,
  executePlanMigration,
};
