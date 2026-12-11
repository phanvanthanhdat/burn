'use strict';

const {
  randomId,
  parseIsoTimestampMs,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');
const { resolveTenantEntitlements, evaluateFeatureAccess } = require('./entitlement-engine');

function computeQuotaRadar(store, nowMs = Date.now()) {
  const warnDays = store.state.workspace.defaultOverrideWarningDays || 14;
  const warnCutoffMs = nowMs + warnDays * 86400 * 1000;

  const expansionSignals = [];
  const graceOrOverLimit = [];
  let totalMrrCents = 0;
  let totalEstimatedOverageCents = 0;
  let totalActiveSeats = 0;

  for (const cust of store.state.customers) {
    if (cust.status === 'active' || cust.status === 'trialing') {
      totalMrrCents += Number(cust.mrrCents || 0);
    }
    const resolved = resolveTenantEntitlements(store, cust.tenantId, nowMs);
    for (const ent of Object.values(resolved.entitlements)) {
      if (ent.type === 'seat') {
        totalActiveSeats += ent.used;
      }
      totalEstimatedOverageCents += Number(ent.estimatedOverageCents || 0);
      if (ent.type !== 'boolean' && ent.enabled && !ent.unlimited && Number(ent.limit || 0) > 0) {
        if (ent.utilizationPct >= 80) {
          expansionSignals.push({
            tenantId: cust.tenantId,
            companyName: cust.companyName,
            planKey: cust.planKey,
            mrrCents: cust.mrrCents,
            featureKey: ent.featureKey,
            featureName: ent.featureName,
            used: ent.used,
            limit: ent.limit,
            utilizationPct: ent.utilizationPct,
            overageMode: ent.overageMode,
            severity: ent.utilizationPct >= 100 ? 'HOT_OVER_LIMIT' : ent.utilizationPct >= 90 ? 'HOT_EXPANSION' : 'WARM_EXPANSION',
          });
        }
        if (ent.used > ent.limit) {
          graceOrOverLimit.push({
            tenantId: cust.tenantId,
            companyName: cust.companyName,
            featureKey: ent.featureKey,
            used: ent.used,
            limit: ent.limit,
            overageUnits: ent.overageUnits,
            estimatedOverageCents: ent.estimatedOverageCents,
            overageMode: ent.overageMode,
          });
        }
      }
    }
  }

  const expiringOverrides = [];
  const expiredOverrides = [];
  const activeOverrides = [];
  const pendingOverrides = [];

  for (const ov of store.state.overrides) {
    if (ov.status === 'requested') {
      pendingOverrides.push(ov);
    } else if (ov.status === 'approved') {
      const expMs = parseIsoTimestampMs(ov.expiresAt);
      if (expMs && expMs <= nowMs) {
        expiredOverrides.push(ov);
      } else {
        activeOverrides.push(ov);
        if (expMs && expMs <= warnCutoffMs) {
          expiringOverrides.push({
            overrideId: ov.id,
            tenantId: ov.tenantId,
            contractRef: ov.contractRef,
            expiresAt: ov.expiresAt,
            daysRemaining: Math.max(0, Math.ceil((expMs - nowMs) / (86400 * 1000))),
          });
        }
      }
    }
  }

  // Deterministic governance health score (0-100)
  let postureScore = 100;
  postureScore -= expiredOverrides.length * 10;
  postureScore -= pendingOverrides.length * 3;
  postureScore -= Math.min(20, graceOrOverLimit.length * 4);
  if (store.state.workspace.globalEntitlementFreeze) postureScore -= 25;
  postureScore = Math.max(0, Math.min(100, postureScore));

  return {
    evaluatedAt: new Date(nowMs).toISOString(),
    workspaceName: store.state.workspace.name,
    globalEntitlementFreeze: Boolean(store.state.workspace.globalEntitlementFreeze),
    postureScore,
    summary: {
      totalFeatures: store.state.features.length,
      totalPlans: store.state.plans.length,
      totalAddons: store.state.addons.length,
      totalCustomers: store.state.customers.length,
      totalActiveSeats,
      totalMrrCents,
      totalEstimatedOverageCents,
      activeOverrides: activeOverrides.length,
      pendingOverrides: pendingOverrides.length,
      expiringOverrides: expiringOverrides.length,
      expiredOverrides: expiredOverrides.length,
      expansionSignalsCount: expansionSignals.length,
      graceOrOverLimitCount: graceOrOverLimit.length,
    },
    expansionSignals: expansionSignals.sort((a, b) => b.utilizationPct - a.utilizationPct),
    graceOrOverLimit,
    expiringOverrides,
    expiredOverrides: expiredOverrides.map((o) => ({
      overrideId: o.id,
      tenantId: o.tenantId,
      contractRef: o.contractRef,
      expiresAt: o.expiresAt,
    })),
    pendingOverrides: pendingOverrides.map((o) => ({
      overrideId: o.id,
      tenantId: o.tenantId,
      contractRef: o.contractRef,
      requestedBy: o.requestedBy,
      requestedAt: o.requestedAt,
    })),
  };
}

function issuePostureCertificate(store, actor = 'system') {
  const radar = computeQuotaRadar(store);
  const cert = signCertificate(
    'QFPS1',
    {
      workspaceId: store.state.workspace.id,
      workspaceName: store.state.workspace.name,
      postureScore: radar.postureScore,
      summary: radar.summary,
      evaluatedAt: radar.evaluatedAt,
    },
    store.getActiveSigningKey()
  );
  store.storeCertificate(cert);
  store.appendAudit('posture.certificate_issued', actor, {
    certId: cert.certId,
    postureScore: radar.postureScore,
  });
  store.save();
  return cert;
}

async function runRadarSweep(store, dispatchFn, opts = {}, actor = 'system') {
  const nowMs = opts.nowMs || Date.now();
  const cooldownMs = (opts.cooldownHours ?? 24) * 3600 * 1000;
  const cooldowns = store.state.sweepState.cooldowns || {};
  const alertsFired = [];
  const revertedOverrides = [];

  // 1. Auto-revert any approved overrides whose expiresAt <= nowMs
  for (const ov of store.state.overrides) {
    if (ov.status === 'approved') {
      const expMs = parseIsoTimestampMs(ov.expiresAt);
      if (expMs && expMs <= nowMs) {
        ov.status = 'expired';
        ov.expiredAt = new Date(nowMs).toISOString();
        revertedOverrides.push({
          overrideId: ov.id,
          tenantId: ov.tenantId,
          contractRef: ov.contractRef,
        });
        store.appendAudit('override.expired', actor, {
          overrideId: ov.id,
          tenantId: ov.tenantId,
          contractRef: ov.contractRef,
        });
        if (dispatchFn) {
          await dispatchFn('override.expired', {
            overrideId: ov.id,
            tenantId: ov.tenantId,
            contractRef: ov.contractRef,
            expiredAt: ov.expiredAt,
          });
        }
        alertsFired.push({ type: 'override.expired', key: `ov_exp:${ov.id}` });
      }
    }
  }

  const radar = computeQuotaRadar(store, nowMs);

  // 2. Cooldown-deduplicated expiring override alerts
  for (const item of radar.expiringOverrides) {
    const cdKey = `ov_warn:${item.overrideId}`;
    const lastFired = Number(cooldowns[cdKey] || 0);
    if (nowMs - lastFired >= cooldownMs) {
      cooldowns[cdKey] = nowMs;
      alertsFired.push({ type: 'override.expiring_soon', key: cdKey, data: item });
      if (dispatchFn) {
        await dispatchFn('override.expiring_soon', item);
      }
    }
  }

  // 3. Cooldown-deduplicated hot expansion signals (>= 85%)
  for (const sig of radar.expansionSignals) {
    if (sig.utilizationPct < 85) continue;
    const cdKey = `expand:${sig.tenantId}:${sig.featureKey}:${sig.severity}`;
    const lastFired = Number(cooldowns[cdKey] || 0);
    if (nowMs - lastFired >= cooldownMs) {
      cooldowns[cdKey] = nowMs;
      alertsFired.push({ type: 'expansion.signal_detected', key: cdKey, data: sig });
      if (dispatchFn) {
        await dispatchFn('expansion.signal_detected', sig);
      }
    }
  }

  store.state.sweepState.cooldowns = cooldowns;
  store.state.sweepState.lastSweepAt = new Date(nowMs).toISOString();
  store.appendAudit('radar.sweep_completed', actor, {
    revertedOverrides: revertedOverrides.length,
    alertsFired: alertsFired.length,
    postureScore: radar.postureScore,
  });
  store.save();

  return {
    sweptAt: store.state.sweepState.lastSweepAt,
    revertedOverrides,
    alertsFired,
    radar,
  };
}

function evaluateEntitlementGate(store, input, actor = 'system') {
  const tenantId = String(input?.tenantId || '').trim().toLowerCase();
  const featureKey = String(input?.featureKey || '').trim().toLowerCase();
  const amount = input?.amount !== undefined ? Number(input.amount) : 1;
  const strictNoOverage = Boolean(input?.strictNoOverage);

  const evalRes = evaluateFeatureAccess(store, tenantId, featureKey, amount);
  let allowed = evalRes.allowed;
  let decision = evalRes.decision;
  let code = evalRes.code;
  let reason = evalRes.reason;

  if (allowed && strictNoOverage && (evalRes.inGraceBuffer || evalRes.overageUnits > 0)) {
    allowed = false;
    decision = 'BLOCK';
    code = 'STRICT_OVERAGE_BLOCKED';
    reason = `Strict gate blocked overage/grace usage (${evalRes.projectedUsed}/${evalRes.entitlement.limit})`;
  }

  const record = {
    id: randomId('gate_', 8),
    tenantId,
    featureKey,
    amount,
    strictNoOverage,
    allowed,
    decision,
    code,
    reason,
    evaluatedBy: normalizeActor(actor),
    evaluatedAt: new Date().toISOString(),
  };

  store.state.gateEvaluations.push(record);
  if (store.state.gateEvaluations.length > 300) {
    store.state.gateEvaluations = store.state.gateEvaluations.slice(-300);
  }
  store.save();

  return {
    ...record,
    httpStatus: allowed ? 200 : (evalRes.httpStatus === 200 ? 409 : evalRes.httpStatus),
    remainingAfter: evalRes.remainingAfter ?? null,
    upgradeSuggestion: evalRes.upgradeSuggestion || null,
    entitlement: evalRes.entitlement,
  };
}

module.exports = {
  computeQuotaRadar,
  issuePostureCertificate,
  runRadarSweep,
  evaluateEntitlementGate,
};
