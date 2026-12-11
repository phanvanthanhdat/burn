'use strict';

const {
  randomId,
  signEd25519Certificate,
  actorLabel,
} = require('./security');
const { computeBudgetSummary } = require('./budget-engine');

function computeWorkspacePosture(store) {
  const budgetSummaries = (store.state.budgets || []).map((b) => computeBudgetSummary(store, b));
  const totalAllocatedCents = budgetSummaries.reduce((acc, b) => acc + b.allocatedCents, 0);
  const totalEncumberedCents = budgetSummaries.reduce((acc, b) => acc + b.encumberedCents, 0);
  const totalSpentCents = budgetSummaries.reduce((acc, b) => acc + b.spentCents, 0);
  const totalAvailableCents = totalAllocatedCents - totalEncumberedCents - totalSpentCents;

  const overBudgetCount = budgetSummaries.filter((b) => b.availableCents < 0).length;
  const warningBudgetCount = budgetSummaries.filter((b) => b.health === 'warning').length;
  const openVarianceHolds = (store.state.matches || []).filter((m) => m.status === 'variance_hold').length;
  const clearedMatches = (store.state.matches || []).filter((m) => m.status === 'matched_cleared').length;
  const totalMatches = (store.state.matches || []).length;
  const cleanMatchRatePct = totalMatches > 0 ? Math.round((clearedMatches / totalMatches) * 10000) / 100 : 100;

  const pendingRequisitions = (store.state.requisitions || []).filter((r) => r.status === 'pending_approval').length;
  const budgetHoldRequisitions = (store.state.requisitions || []).filter((r) => r.status === 'budget_hold').length;
  const issuedPos = (store.state.purchaseOrders || []).filter((p) => p.status !== 'voided').length;
  const activeWaivers = (store.state.waivers || []).filter((w) => w.status === 'approved').length;

  let score = 100;
  score -= overBudgetCount * 15;
  score -= warningBudgetCount * 5;
  score -= openVarianceHolds * 10;
  score -= budgetHoldRequisitions * 5;
  if (store.state.workspaceFreeze?.frozen) score -= 10;
  score = Math.max(0, Math.min(100, score));

  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : 'D';

  return {
    postureScore: score,
    grade,
    workspaceFrozen: Boolean(store.state.workspaceFreeze?.frozen),
    totalAllocatedCents,
    totalEncumberedCents,
    totalSpentCents,
    totalAvailableCents,
    utilizationPct: totalAllocatedCents > 0
      ? Math.round(((totalEncumberedCents + totalSpentCents) / totalAllocatedCents) * 10000) / 100
      : 0,
    budgetCount: budgetSummaries.length,
    overBudgetCount,
    warningBudgetCount,
    policyCount: (store.state.doaPolicies || []).length,
    pendingRequisitions,
    budgetHoldRequisitions,
    issuedPos,
    totalMatches,
    clearedMatches,
    openVarianceHolds,
    cleanMatchRatePct,
    activeWaivers,
    computedAt: new Date().toISOString(),
  };
}

function issuePostureCertificate(store, actor = 'system') {
  const posture = computeWorkspacePosture(store);
  const cert = signEd25519Certificate('AFPS1', {
    workspaceName: store.state.workspaceName,
    ...posture,
    issuedBy: actorLabel(actor),
  }, store.state.signingKeys.active);
  store.state.postureCerts.push(cert);
  if (store.state.postureCerts.length > 50) {
    store.state.postureCerts.shift();
  }
  return cert;
}

function runRadarSweep(store, actor = 'system', { cooldownMs = 24 * 3600 * 1000 } = {}) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  let expiredWaivers = 0;

  for (const w of store.state.waivers || []) {
    if (w.status === 'approved' && new Date(w.expiresAt).getTime() <= nowMs) {
      w.status = 'expired';
      w.updatedAt = nowIso;
      expiredWaivers += 1;
      if (w.requisitionId) {
        const req = store.state.requisitions.find((r) => r.id === w.requisitionId && r.status === 'pending_approval');
        if (req) {
          req.status = 'budget_hold';
          req.updatedAt = nowIso;
        }
      }
    }
  }

  const candidateAlerts = [];
  for (const b of store.state.budgets || []) {
    const summary = computeBudgetSummary(store, b);
    if (summary.availableCents < 0) {
      candidateAlerts.push({
        fingerprint: `budget_over:${b.costCenter}:${b.fiscalPeriod}`,
        severity: 'critical',
        category: 'budget_overrun',
        resourceId: b.costCenter,
        message: `Cost center ${b.costCenter} (${b.department}) exceeded budget by ${Math.abs(summary.availableCents)} cents`,
      });
    } else if (summary.utilizationPct >= b.warningThresholdPct) {
      candidateAlerts.push({
        fingerprint: `budget_warn:${b.costCenter}:${b.fiscalPeriod}`,
        severity: 'warning',
        category: 'budget_threshold',
        resourceId: b.costCenter,
        message: `Cost center ${b.costCenter} utilization at ${summary.utilizationPct}% (threshold ${b.warningThresholdPct}%)`,
      });
    }
  }

  for (const m of store.state.matches || []) {
    if (m.status === 'variance_hold') {
      candidateAlerts.push({
        fingerprint: `variance_hold:${m.id}`,
        severity: 'high',
        category: 'three_way_variance',
        resourceId: m.poNumber,
        message: `3-way match ${m.id} on ${m.poNumber} is on variance_hold (delta ${m.totalVarianceCents} cents)`,
      });
    }
  }

  const emittedAlerts = [];
  let suppressedByCooldown = 0;

  for (const cand of candidateAlerts) {
    const recent = store.state.alerts.find(
      (a) => a.fingerprint === cand.fingerprint && (nowMs - new Date(a.createdAt).getTime()) < cooldownMs,
    );
    if (recent) {
      suppressedByCooldown += 1;
      continue;
    }
    const alert = {
      id: randomId('alr', 6),
      ...cand,
      createdAt: nowIso,
    };
    store.state.alerts.push(alert);
    emittedAlerts.push(alert);
  }

  const posture = computeWorkspacePosture(store);
  const postureCertificate = issuePostureCertificate(store, actor);

  store.appendAudit({
    action: 'radar.swept',
    actor,
    resourceType: 'radar',
    resourceId: postureCertificate.payloadSha256.slice(0, 16),
    details: {
      expiredWaivers,
      emittedAlerts: emittedAlerts.length,
      suppressedByCooldown,
      postureScore: posture.postureScore,
    },
  });

  return {
    ok: true,
    expiredWaivers,
    emittedAlerts,
    suppressedByCooldown,
    posture,
    postureCertificate,
  };
}

module.exports = {
  computeWorkspacePosture,
  issuePostureCertificate,
  runRadarSweep,
};
