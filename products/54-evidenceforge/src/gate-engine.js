'use strict';

const { randomId } = require('./security');
const { FRAMEWORK_CATALOG } = require('./framework-engine');
const { computeFrameworkScorecard, analyzeAuditWindowCoverage } = require('./radar-engine');
const { normalizeActor } = require('./store');

function evaluateComplianceGate(store, input = {}, actor = 'system') {
  const framework = String(input.framework || 'SOC2').trim().toUpperCase();
  if (!FRAMEWORK_CATALOG[framework]) {
    const err = new Error(`Unsupported framework '${framework}'`);
    err.statusCode = 400;
    err.code = 'UNSUPPORTED_FRAMEWORK';
    throw err;
  }

  const minScore = Number.isFinite(Number(input.minScore))
    ? Math.max(0, Math.min(100, Number(input.minScore)))
    : store.state.workspace.defaultMinReadinessScore || 85;
  const maxStaleControls = Number.isFinite(Number(input.maxStaleControls))
    ? Math.max(0, Number(input.maxStaleControls))
    : 0;
  const strictPbc = input.strictPbc === true;
  const auditWindowId = input.auditWindowId || null;

  const scorecard = computeFrameworkScorecard(store, framework);
  const windowAnalysis = auditWindowId ? analyzeAuditWindowCoverage(store, auditWindowId) : null;
  const blockers = [];

  if (store.state.workspace.globalAuditFreeze) {
    blockers.push({
      code: 'GLOBAL_AUDIT_FREEZE_ACTIVE',
      severity: 'critical',
      message: `Global Audit Freeze is active: ${store.state.workspace.globalAuditFreezeReason || 'Frozen by compliance admin'}`,
    });
  }

  if (scorecard.counts.criticalFailing > 0) {
    const failingCrits = scorecard.controls
      .filter((c) => c.severity === 'critical' && (c.effectiveStatus === 'failing' || c.effectiveStatus === 'untested'))
      .map((c) => c.controlCode);
    blockers.push({
      code: 'CRITICAL_CONTROL_FAILING',
      severity: 'critical',
      message: `${scorecard.counts.criticalFailing} critical control(s) failing or untested without waiver: ${failingCrits.join(', ')}`,
      controls: failingCrits,
    });
  }

  if (scorecard.counts.stale > maxStaleControls) {
    const staleCodes = scorecard.controls.filter((c) => c.effectiveStatus === 'stale').map((c) => c.controlCode);
    blockers.push({
      code: 'STALE_EVIDENCE_LIMIT_EXCEEDED',
      severity: 'high',
      message: `${scorecard.counts.stale} stale control(s) exceed allowed limit (${maxStaleControls}): ${staleCodes.join(', ')}`,
      controls: staleCodes,
    });
  }

  if (scorecard.readinessScore < minScore) {
    blockers.push({
      code: 'READINESS_SCORE_BELOW_THRESHOLD',
      severity: 'high',
      message: `${framework} readiness score (${scorecard.readinessScore}%) is below required threshold (${minScore}%)`,
    });
  }

  if (strictPbc && scorecard.pbcSummary.overdue > 0) {
    blockers.push({
      code: 'OVERDUE_AUDITOR_PBC_OPEN',
      severity: 'high',
      message: `${scorecard.pbcSummary.overdue} overdue auditor PBC request(s) remain open for ${framework}`,
    });
  }

  const decision = blockers.length === 0 ? 'ALLOW' : 'BLOCK';
  const nowIso = new Date().toISOString();
  const evaluation = {
    id: randomId('gate_', 8),
    framework,
    auditWindowId,
    minScore,
    maxStaleControls,
    strictPbc,
    decision,
    readinessScore: scorecard.readinessScore,
    counts: scorecard.counts,
    pbcSummary: scorecard.pbcSummary,
    avgSamplingCoveragePct: windowAnalysis ? windowAnalysis.avgSamplingCoveragePct : null,
    blockers,
    evaluatedBy: normalizeActor(actor),
    evaluatedAt: nowIso,
  };

  store.state.gateEvaluations.unshift(evaluation);
  if (store.state.gateEvaluations.length > 200) {
    store.state.gateEvaluations = store.state.gateEvaluations.slice(0, 200);
  }
  store.appendAudit('compliance_gate.evaluated', actor, {
    gateId: evaluation.id,
    framework,
    decision,
    readinessScore: evaluation.readinessScore,
    blockerCount: blockers.length,
  });
  store.save();

  return evaluation;
}

module.exports = {
  evaluateComplianceGate,
};
