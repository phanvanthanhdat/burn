'use strict';

const {
  randomId,
  signEd25519Certificate,
  appendAudit,
  verifyAuditChain
} = require('./security');
const { enrichIncident } = require('./breach-engine');

function getActiveSigningKey(state) {
  const keys = (state.keys && state.keys.signingKeys) || [];
  return keys.find((k) => k.active) || keys[0];
}

function computeWorkspacePosture(state, nowMs = Date.now()) {
  const enriched = (state.incidents || []).map((inc) => enrichIncident(state, inc, nowMs));
  const activeIncidents = enriched.filter((i) => !['CLOSED_REPORTED', 'CLOSED_NON_REPORTABLE'].includes(i.status));
  const closedReported = enriched.filter((i) => i.status === 'CLOSED_REPORTED');
  const closedNonReportable = enriched.filter((i) => i.status === 'CLOSED_NON_REPORTABLE');

  const allClocks = enriched.flatMap((i) =>
    i.liveClocks.map((c) => ({
      incidentId: i.id,
      referenceCode: i.referenceCode,
      incidentTitle: i.title,
      ...c
    }))
  );

  const overdueClocks = allClocks.filter((c) => c.overdue && c.status === 'OVERDUE');
  const urgentClocks = allClocks.filter((c) => c.status === 'URGENT');
  const warningClocks = allClocks.filter((c) => c.status === 'WARNING');
  const filedOnTime = allClocks.filter((c) => c.status === 'FILED_ON_TIME');
  const filedLate = allClocks.filter((c) => c.status === 'FILED_LATE');

  const uncontainedActive = activeIncidents.filter((i) => !i.riskProfile.contained);
  const unsealedNonReportable = closedNonReportable.filter((i) => !i.nonReportableCertificate);
  const auditCheck = verifyAuditChain(state.auditLog || []);
  const evidenceItems = state.evidence || [];
  const legalHoldCount = evidenceItems.filter((e) => e.legalHold).length;

  // Deterministic Readiness Score (0-100)
  let score = 100;
  score -= overdueClocks.length * 25;
  score -= urgentClocks.length * 10;
  score -= uncontainedActive.length * 8;
  score -= filedLate.length * 6;
  score -= unsealedNonReportable.length * 15;
  if (!auditCheck.valid) score -= 40;
  score = Math.max(0, Math.min(100, score));

  const grade =
    score >= 90 ? 'A' :
    score >= 80 ? 'B' :
    score >= 65 ? 'C' :
    score >= 50 ? 'D' : 'F';

  const status =
    overdueClocks.length > 0 || !auditCheck.valid ? 'BREACH_SLA_AT_RISK' :
    urgentClocks.length > 0 || uncontainedActive.length > 0 ? 'ELEVATED_RESPONSE' :
    'COMPLIANT';

  return {
    workspace: state.workspace.name,
    evaluatedAt: new Date(nowMs).toISOString(),
    readinessScore: score,
    grade,
    status,
    counts: {
      totalIncidents: enriched.length,
      activeIncidents: activeIncidents.length,
      closedReported: closedReported.length,
      closedNonReportable: closedNonReportable.length,
      totalClocks: allClocks.length,
      overdueClocks: overdueClocks.length,
      urgentClocks: urgentClocks.length,
      warningClocks: warningClocks.length,
      filedOnTime: filedOnTime.length,
      filedLate: filedLate.length,
      uncontainedActive: uncontainedActive.length,
      totalFilings: (state.filings || []).length,
      totalSubjectNotices: (state.subjectNotices || []).length,
      totalEvidence: evidenceItems.length,
      evidenceOnLegalHold: legalHoldCount
    },
    auditChainValid: auditCheck.valid,
    auditEntries: auditCheck.checked,
    nextDeadlines: allClocks
      .filter((c) => ['OVERDUE', 'URGENT', 'WARNING', 'ON_TRACK'].includes(c.status))
      .sort((a, b) => Date.parse(a.primaryDueAt) - Date.parse(b.primaryDueAt))
      .slice(0, 10)
  };
}

/**
 * Evaluates Incident or Workspace Compliance Readiness Gate (for CI/CD & Express Middleware 451 blocking).
 */
function evaluateReadinessGate(state, incidentId = null, nowMs = Date.now()) {
  const blockers = [];
  const auditCheck = verifyAuditChain(state.auditLog || []);
  if (!auditCheck.valid) {
    blockers.push({
      code: 'AUDIT_CHAIN_TAMPERED',
      severity: 'CRITICAL',
      message: `Audit hash chain failed integrity check at seq ${auditCheck.brokenAtSeq}`
    });
  }

  const targets = incidentId
    ? (state.incidents || []).filter((i) => i.id === incidentId)
    : (state.incidents || []);

  if (incidentId && targets.length === 0) {
    const err = new Error(`Incident not found: ${incidentId}`);
    err.statusCode = 404;
    err.code = 'NOT_FOUND';
    throw err;
  }

  for (const rawInc of targets) {
    const inc = enrichIncident(state, rawInc, nowMs);
    for (const clk of inc.liveClocks) {
      if (clk.status === 'OVERDUE') {
        blockers.push({
          code: 'STATUTORY_CLOCK_OVERDUE',
          severity: 'CRITICAL',
          incidentId: inc.id,
          referenceCode: inc.referenceCode,
          jurisdiction: clk.jurisdiction,
          dueAt: clk.primaryDueAt,
          message: `${inc.referenceCode} missed ${clk.jurisdiction} statutory filing deadline (${clk.primaryDueAt})`
        });
      }
    }
    if (inc.status === 'CLOSED_NON_REPORTABLE' && !inc.nonReportableCertificate) {
      blockers.push({
        code: 'MISSING_ART33_5_CERTIFICATE',
        severity: 'HIGH',
        incidentId: inc.id,
        referenceCode: inc.referenceCode,
        message: `${inc.referenceCode} marked non-reportable without sealed BFAC1 certificate`
      });
    }
  }

  const posture = computeWorkspacePosture(state, nowMs);
  return {
    allowed: blockers.length === 0,
    scope: incidentId || 'WORKSPACE',
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    blockersCount: blockers.length,
    blockers,
    evaluatedAt: new Date(nowMs).toISOString()
  };
}

function certifyWorkspacePosture(state, actor = 'dpo') {
  const posture = computeWorkspacePosture(state);
  const signingKey = getActiveSigningKey(state);
  const certPayload = {
    certType: 'BFPR1',
    workspace: state.workspace.name,
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    status: posture.status,
    counts: posture.counts,
    auditChainValid: posture.auditChainValid,
    certifiedBy: actor,
    certifiedAt: new Date().toISOString()
  };
  const signed = signEd25519Certificate(certPayload, signingKey, 'BFPR1');
  state.lastPostureCertificate = {
    certificate: signed.certificate,
    fingerprint: signed.fingerprint,
    kid: signed.kid,
    certifiedAt: certPayload.certifiedAt,
    readinessScore: posture.readinessScore
  };
  appendAudit(state, 'POSTURE_CERTIFIED', actor, 'workspace', state.workspace.name, {
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    fingerprint: signed.fingerprint
  });
  return {
    posture,
    certificate: signed.certificate,
    fingerprint: signed.fingerprint,
    kid: signed.kid,
    typ: 'BFPR1'
  };
}

/**
 * Idempotent 24-hour Cooldown Statutory SLA Sweep Engine.
 */
function runGovernanceSweep(state, options = {}) {
  const force = Boolean(options.force);
  const nowMs = options.nowMs || Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  if (!state.sweepLedger) state.sweepLedger = {};

  const enriched = (state.incidents || []).map((inc) => enrichIncident(state, inc, nowMs));
  const findings = [];
  const emittedAlerts = [];

  for (const inc of enriched) {
    for (const clk of inc.liveClocks) {
      if (clk.status === 'OVERDUE' || clk.status === 'URGENT' || clk.status === 'WARNING') {
        const key = `clock:${inc.id}:${clk.jurisdiction}:${clk.status}`;
        findings.push({
          key,
          type: `STATUTORY_CLOCK_${clk.status}`,
          incidentId: inc.id,
          referenceCode: inc.referenceCode,
          jurisdiction: clk.jurisdiction,
          dueAt: clk.primaryDueAt,
          remainingHours: clk.remainingHours
        });
      }
    }
    if (!['CLOSED_REPORTED', 'CLOSED_NON_REPORTABLE'].includes(inc.status) && !inc.riskProfile.contained) {
      const key = `uncontained:${inc.id}`;
      findings.push({
        key,
        type: 'UNCONTAINED_ACTIVE_BREACH',
        incidentId: inc.id,
        referenceCode: inc.referenceCode,
        riskTier: inc.assessment.riskTier
      });
    }
  }

  for (const finding of findings) {
    const lastSent = state.sweepLedger[finding.key];
    if (!force && lastSent && (nowMs - lastSent) < cooldownMs) {
      continue;
    }
    state.sweepLedger[finding.key] = nowMs;
    const alert = {
      id: randomId('alr'),
      ...finding,
      emittedAt: new Date(nowMs).toISOString()
    };
    emittedAlerts.push(alert);
  }

  state.lastSweepAt = new Date(nowMs).toISOString();
  appendAudit(state, 'GOVERNANCE_SLA_SWEEP', options.actor || 'system', 'workspace', state.workspace.name, {
    force,
    findingsCount: findings.length,
    emittedAlertsCount: emittedAlerts.length
  });

  return {
    sweptAt: state.lastSweepAt,
    force,
    findingsCount: findings.length,
    emittedAlertsCount: emittedAlerts.length,
    suppressedByCooldown: findings.length - emittedAlerts.length,
    emittedAlerts
  };
}

module.exports = {
  computeWorkspacePosture,
  evaluateReadinessGate,
  certifyWorkspacePosture,
  runGovernanceSweep
};
