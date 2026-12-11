'use strict';

const { genId, nowIso, signCertificate, appendAudit } = require('./security');
const { getTrialBalance } = require('./accounting-engine');
const { evaluatePayrollGate } = require('./governance-engine');

const COOLDOWN_MS = 24 * 3600 * 1000;

function addDedupAlert(state, { fingerprint, severity, category, message, resourceId }) {
  const now = Date.now();
  const recent = state.radarAlerts.find(
    (a) => a.fingerprint === fingerprint && now - Date.parse(a.detectedAt) < COOLDOWN_MS
  );
  if (recent) return { alert: recent, deduplicated: true };

  const alert = {
    id: genId('rad'),
    fingerprint,
    severity,
    category,
    message,
    resourceId: resourceId || null,
    detectedAt: nowIso()
  };
  state.radarAlerts.push(alert);
  return { alert, deduplicated: false };
}

function runComplianceRadarSweep(state, { period } = {}, actor) {
  const targetPeriod = period || nowIso().slice(0, 7);
  const newAlerts = [];
  const findings = [];

  // 1. Unacknowledged Comp Plans
  for (const rep of state.reps) {
    if (rep.status !== 'active') continue;
    const plan = state.plans.find((p) => p.id === rep.planId);
    if (!plan) continue;
    const acked = state.planAcknowledgments.some(
      (a) => a.repId === rep.id && a.planId === plan.id && a.planVersionSha256 === plan.planVersionSha256
    );
    if (!acked) {
      const f = {
        fingerprint: `unacked:${rep.id}:${plan.planVersionSha256}`,
        severity: 'high',
        category: 'plan_acknowledgment',
        message: `Rep ${rep.fullName} (${rep.email}) has not acknowledged active comp plan ${plan.code}`,
        resourceId: rep.id
      };
      findings.push(f);
      const res = addDedupAlert(state, f);
      if (!res.deduplicated) newAlerts.push(res.alert);
    }
    if (rep.recoverableDrawBalanceCents >= 500000) {
      const f = {
        fingerprint: `high_draw:${rep.id}:${targetPeriod}`,
        severity: 'medium',
        category: 'draw_exposure',
        message: `Rep ${rep.fullName} carries high recoverable draw balance ($${(rep.recoverableDrawBalanceCents / 100).toFixed(2)})`,
        resourceId: rep.id
      };
      findings.push(f);
      const res = addDedupAlert(state, f);
      if (!res.deduplicated) newAlerts.push(res.alert);
    }
  }

  // 2. Open Commission Disputes
  for (const disp of state.disputes) {
    if (disp.status === 'open' || disp.status === 'under_review') {
      const f = {
        fingerprint: `dispute:${disp.id}`,
        severity: disp.severity,
        category: 'commission_dispute',
        message: `Open ${disp.severity} commission dispute ${disp.id} for ${disp.repName} (${disp.period})`,
        resourceId: disp.id
      };
      findings.push(f);
      const res = addDedupAlert(state, f);
      if (!res.deduplicated) newAlerts.push(res.alert);
    }
  }

  // 3. Pending Payroll Approvals
  for (const run of state.payrollRuns) {
    if (run.status === 'pending_approval') {
      const f = {
        fingerprint: `payroll_pending:${run.id}`,
        severity: 'medium',
        category: 'payroll_approval',
        message: `Payroll run ${run.id} (${run.period}) awaiting CFO dual-control lock`,
        resourceId: run.id
      };
      findings.push(f);
      const res = addDedupAlert(state, f);
      if (!res.deduplicated) newAlerts.push(res.alert);
    }
  }

  // 4. ASC 606 Trial Balance Health
  const tb = getTrialBalance(state);
  if (!tb.balanced) {
    const f = {
      fingerprint: `asc606_drift:${targetPeriod}`,
      severity: 'critical',
      category: 'asc606_ledger',
      message: `ASC 606 Trial Balance drift detected (${tb.driftCents} cents)`,
      resourceId: 'trial_balance'
    };
    findings.push(f);
    const res = addDedupAlert(state, f);
    if (!res.deduplicated) newAlerts.push(res.alert);
  }

  const gate = evaluatePayrollGate(state, { period: targetPeriod });
  const score = Math.max(0, 100 - findings.reduce((acc, f) => {
    if (f.severity === 'critical') return acc + 30;
    if (f.severity === 'high') return acc + 18;
    if (f.severity === 'medium') return acc + 8;
    return acc + 3;
  }, 0));

  const postureCert = signCertificate(state, 'CMPS1', {
    companyName: state.workspace.companyName,
    period: targetPeriod,
    postureScore: score,
    gateDecision: gate.decision,
    activeReps: state.reps.filter((r) => r.status === 'active').length,
    totalDeals: state.deals.length,
    asc606Balanced: tb.balanced,
    openFindingsCount: findings.length,
    sweptAt: nowIso()
  });

  state.certificates.push({
    certId: postureCert.certId,
    prefix: 'CMPS1',
    resourceId: `sweep_${targetPeriod}`,
    kid: postureCert.kid,
    issuedAt: postureCert.issuedAt,
    token: postureCert.token
  });

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    resourceType: 'radar',
    resourceId: postureCert.certId,
    details: { period: targetPeriod, postureScore: score, findingsCount: findings.length, newAlertsCount: newAlerts.length }
  });

  return {
    period: targetPeriod,
    postureScore: score,
    gateDecision: gate.decision,
    findingsCount: findings.length,
    newAlertsCount: newAlerts.length,
    findings,
    postureCert
  };
}

module.exports = { runComplianceRadarSweep };
