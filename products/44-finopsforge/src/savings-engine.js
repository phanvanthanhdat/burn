'use strict';

const {
  randomId,
  sanitizeObject,
  signEd25519Certificate
} = require('./security');
const { computeAllocationReport, computeTenantUnitEconomics } = require('./allocation-engine');
const { detectCostAnomalies, evaluateAllBudgets } = require('./anomaly-engine');

function createSavingsRecommendation(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  if (!clean.title) throw new Error('Savings recommendation requires a title');
  const estMonthly = Math.max(0, Math.trunc(Number(clean.estimatedMonthlySavingsMicros) || 0));

  const rec = {
    id: randomId('sav'),
    title: String(clean.title),
    category: clean.category || 'rightsizing', // rightsizing | ai_model_routing | prompt_caching | commitment_sp | idle_cleanup
    provider: clean.provider || 'AWS',
    resourceId: clean.resourceId || null,
    costCenter: clean.costCenter || 'engineering',
    estimatedMonthlySavingsMicros: estMonthly,
    estimatedAnnualSavingsMicros: estMonthly * 12,
    realizedMonthlySavingsMicros: 0,
    realizedAnnualSavingsMicros: 0,
    effort: clean.effort || 'LOW', // LOW | MEDIUM | HIGH
    status: 'PROPOSED', // PROPOSED -> IMPLEMENTED -> VERIFIED | DISMISSED
    proposedBy: actorEmail,
    implementerEmail: null,
    implementedAt: null,
    implementationNotes: null,
    verifierEmail: null,
    verifiedAt: null,
    savingsCertificate: null,
    createdAt: new Date().toISOString()
  };

  store.state.savings.push(rec);
  store.appendAudit({
    action: 'savings.proposed',
    actor: actorEmail,
    resourceType: 'savings',
    resourceId: rec.id,
    details: { title: rec.title, category: rec.category, estimatedMonthlySavingsMicros: estMonthly }
  });
  store.save();
  return rec;
}

/**
 * Automatically scans ingested Cloud + AI telemetry for concrete optimization opportunities:
 * 1. Uncached high-input LLM calls -> Prompt Caching savings (~50% input reduction)
 * 2. Frontier model calls (gpt-4o / claude-3-7-sonnet) -> Tiered Flash/Mini routing (~35% reduction)
 * 3. High untagged / unallocated spend -> Tag hygiene & idle orphan cleanup (~20% recovery)
 */
function discoverSavingsOpportunities(store, actorEmail = 'system') {
  const discovered = [];
  const items = store.state.costItems || [];

  // 1. Uncached LLM prompt opportunity
  let uncachedInputMicros = 0;
  let frontierModelMicros = 0;
  for (const item of items) {
    if (item.workloadKind === 'ai' && item.aiMetrics) {
      const inMicros = item.aiMetrics.breakdownMicros?.inputMicros || 0;
      const cachedTokens = item.aiMetrics.cachedInputTokens || 0;
      if (inMicros > 0 && cachedTokens === 0) {
        uncachedInputMicros += inMicros;
      }
      if (item.aiModel === 'gpt-4o' || item.aiModel === 'claude-3-7-sonnet') {
        frontierModelMicros += item.effectiveCostMicros;
      }
    }
  }

  const hasExisting = (cat) => store.state.savings.some((s) => s.category === cat && s.status !== 'DISMISSED');

  if (uncachedInputMicros >= 50_000_000 && !hasExisting('prompt_caching')) {
    const estMonthly = Math.round(uncachedInputMicros * 0.45);
    discovered.push(createSavingsRecommendation(store, {
      title: 'Enable System-Prompt Caching on High-Volume LLM Workflows',
      category: 'prompt_caching',
      provider: 'OpenAI/Anthropic',
      costCenter: 'ai-platform',
      estimatedMonthlySavingsMicros: estMonthly,
      effort: 'LOW'
    }, actorEmail));
  }

  if (frontierModelMicros >= 100_000_000 && !hasExisting('ai_model_routing')) {
    const estMonthly = Math.round(frontierModelMicros * 0.35);
    discovered.push(createSavingsRecommendation(store, {
      title: 'Route Classification & Summarization Traffic from Frontier to Flash/Mini Models',
      category: 'ai_model_routing',
      provider: 'Multi-LLM',
      costCenter: 'ai-platform',
      estimatedMonthlySavingsMicros: estMonthly,
      effort: 'MEDIUM'
    }, actorEmail));
  }

  const alloc = computeAllocationReport(store.state);
  if (alloc.unallocatedMicros >= 50_000_000 && !hasExisting('idle_cleanup')) {
    const estMonthly = Math.round(alloc.unallocatedMicros * 0.25);
    discovered.push(createSavingsRecommendation(store, {
      title: 'Reclaim Orphaned & Untagged Cloud Resources',
      category: 'idle_cleanup',
      provider: 'AWS',
      costCenter: 'unallocated',
      estimatedMonthlySavingsMicros: estMonthly,
      effort: 'LOW'
    }, actorEmail));
  }

  return {
    discoveredCount: discovered.length,
    discovered
  };
}

function markSavingsImplemented(store, savingsId, { implementerEmail, notes = '' }) {
  const rec = store.state.savings.find((s) => s.id === savingsId);
  if (!rec) {
    const err = new Error('Savings recommendation not found');
    err.status = 404;
    err.code = 'SAVINGS_NOT_FOUND';
    throw err;
  }
  const email = String(implementerEmail || '').trim().toLowerCase();
  if (!email) {
    const err = new Error('implementerEmail is required');
    err.status = 400;
    err.code = 'IMPLEMENTER_REQUIRED';
    throw err;
  }
  rec.status = 'IMPLEMENTED';
  rec.implementerEmail = email;
  rec.implementedAt = new Date().toISOString();
  rec.implementationNotes = String(notes || 'Implemented in production');

  store.appendAudit({
    action: 'savings.implemented',
    actor: email,
    resourceType: 'savings',
    resourceId: rec.id,
    details: { title: rec.title, notes: rec.implementationNotes }
  });
  store.save();
  return rec;
}

/**
 * Dual-Control Savings Verification.
 * Enforces Segregation of Duties: verifierEmail !== implementerEmail (409 SELF_APPROVAL_FORBIDDEN).
 * Mints cryptographically signed Ed25519 FFSV1 Verified Savings Certificate.
 */
function verifySavingsRealized(store, savingsId, { verifierEmail, realizedMonthlySavingsMicros = null, verificationNotes = '' }) {
  const rec = store.state.savings.find((s) => s.id === savingsId);
  if (!rec) {
    const err = new Error('Savings recommendation not found');
    err.status = 404;
    err.code = 'SAVINGS_NOT_FOUND';
    throw err;
  }
  if (rec.status !== 'IMPLEMENTED') {
    const err = new Error('Savings recommendation must be marked IMPLEMENTED before dual-control verification');
    err.status = 409;
    err.code = 'SAVINGS_NOT_IMPLEMENTED';
    throw err;
  }
  const vEmail = String(verifierEmail || '').trim().toLowerCase();
  if (!vEmail) {
    const err = new Error('verifierEmail is required');
    err.status = 400;
    err.code = 'VERIFIER_REQUIRED';
    throw err;
  }
  if (rec.implementerEmail && vEmail === rec.implementerEmail.toLowerCase()) {
    const err = new Error('Segregation of Duties violation: implementer cannot self-verify realized FinOps savings');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const realizedMonthly = realizedMonthlySavingsMicros !== null && realizedMonthlySavingsMicros !== undefined
    ? Math.max(0, Math.trunc(Number(realizedMonthlySavingsMicros)))
    : rec.estimatedMonthlySavingsMicros;

  rec.realizedMonthlySavingsMicros = realizedMonthly;
  rec.realizedAnnualSavingsMicros = realizedMonthly * 12;
  rec.verifierEmail = vEmail;
  rec.verifiedAt = new Date().toISOString();
  rec.verificationNotes = String(verificationNotes || 'Verified against post-change billing baseline');
  rec.status = 'VERIFIED';

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('FFSV1', {
    workspaceId: store.state.workspace.id,
    workspaceName: store.state.workspace.name,
    savingsId: rec.id,
    title: rec.title,
    category: rec.category,
    costCenter: rec.costCenter,
    implementerEmail: rec.implementerEmail,
    verifierEmail: vEmail,
    realizedMonthlySavingsMicros: rec.realizedMonthlySavingsMicros,
    realizedAnnualSavingsMicros: rec.realizedAnnualSavingsMicros
  }, signingKey);

  rec.savingsCertificate = cert;
  store.state.certificates.push(cert);

  store.appendAudit({
    action: 'savings.verified',
    actor: vEmail,
    resourceType: 'savings',
    resourceId: rec.id,
    details: {
      implementerEmail: rec.implementerEmail,
      verifierEmail: vEmail,
      realizedAnnualSavingsMicros: rec.realizedAnnualSavingsMicros,
      certId: cert.certId
    }
  });
  store.save();

  return { savings: rec, certificate: cert };
}

/**
 * Idempotent 24-hour cooldown FinOps Governance Sweep.
 * Evaluates anomalies, budget kill-switches, underwater tenant margins, and tag coverage.
 */
async function runGovernanceSweep(store, { emitEvent = null, actorEmail = 'system', force = false } = {}) {
  const nowMs = Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  const cooldowns = store.state.sweepState.cooldowns || {};
  const alertsEmitted = [];

  const shouldAlert = (key) => {
    if (force) return true;
    const last = cooldowns[key] ? Date.parse(cooldowns[key]) : 0;
    return !last || (nowMs - last) >= cooldownMs;
  };
  const markAlerted = (key) => {
    cooldowns[key] = new Date(nowMs).toISOString();
  };

  const anomalyScan = detectCostAnomalies(store, { actorEmail });
  const budgets = evaluateAllBudgets(store.state);
  const margins = computeTenantUnitEconomics(store.state);
  const allocation = computeAllocationReport(store.state);

  for (const anom of anomalyScan.newlyDetected) {
    const key = `anomaly:${anom.fingerprint}`;
    if (shouldAlert(key)) {
      markAlerted(key);
      alertsEmitted.push({ eventType: 'anomaly.detected', key, payload: anom });
      if (emitEvent) await emitEvent('anomaly.detected', anom);
    }
  }

  for (const b of budgets) {
    if (b.killSwitchState === 'TRIGGERED_HARD_STOP') {
      const key = `budget_kill:${b.budgetId}`;
      if (shouldAlert(key)) {
        markAlerted(key);
        alertsEmitted.push({ eventType: 'budget.killswitch.triggered', key, payload: b });
        if (emitEvent) await emitEvent('budget.killswitch.triggered', b);
      }
    } else if (b.status === 'WARNING') {
      const key = `budget_warn:${b.budgetId}`;
      if (shouldAlert(key)) {
        markAlerted(key);
        alertsEmitted.push({ eventType: 'budget.threshold.warning', key, payload: b });
        if (emitEvent) await emitEvent('budget.threshold.warning', b);
      }
    }
  }

  for (const t of margins.tenants) {
    if (t.marginStatus === 'UNDERWATER') {
      const key = `margin_underwater:${t.tenantId}`;
      if (shouldAlert(key)) {
        markAlerted(key);
        alertsEmitted.push({ eventType: 'tenant.margin.underwater', key, payload: t });
        if (emitEvent) await emitEvent('tenant.margin.underwater', t);
      }
    }
  }

  if (allocation.allocationCoveragePct < 90) {
    const key = 'allocation_coverage_low';
    if (shouldAlert(key)) {
      markAlerted(key);
      const payload = {
        allocationCoveragePct: allocation.allocationCoveragePct,
        unallocatedMicros: allocation.unallocatedMicros
      };
      alertsEmitted.push({ eventType: 'allocation.coverage.low', key, payload });
      if (emitEvent) await emitEvent('allocation.coverage.low', payload);
    }
  }

  store.state.sweepState = {
    lastSweepAt: new Date(nowMs).toISOString(),
    cooldowns
  };
  store.appendAudit({
    action: 'governance.sweep.completed',
    actor: actorEmail,
    resourceType: 'workspace',
    resourceId: store.state.workspace.id,
    details: {
      alertsEmittedCount: alertsEmitted.length,
      newAnomalies: anomalyScan.newlyDetectedCount,
      breachedBudgets: budgets.filter((b) => b.status === 'BREACHED').length,
      underwaterTenants: margins.underwaterCount
    }
  });
  store.save();

  return {
    sweptAt: store.state.sweepState.lastSweepAt,
    newAnomalies: anomalyScan.newlyDetectedCount,
    breachedBudgets: budgets.filter((b) => b.status === 'BREACHED').length,
    underwaterTenants: margins.underwaterCount,
    allocationCoveragePct: allocation.allocationCoveragePct,
    alertsEmittedCount: alertsEmitted.length,
    alertsEmitted
  };
}

module.exports = {
  createSavingsRecommendation,
  discoverSavingsOpportunities,
  markSavingsImplemented,
  verifySavingsRealized,
  runGovernanceSweep
};
