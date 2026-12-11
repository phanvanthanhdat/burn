'use strict';

const { randomId, signCertificate } = require('./security');
const { normalizeActor } = require('./store');
const { enrichIdentity } = require('./nhi-engine');

function computeWorkspacePosture(store, nowMs = Date.now()) {
  const enriched = store.state.identities.map((i) => enrichIdentity(store, i, { nowMs }));
  const activeList = enriched.filter((i) => i.status !== 'revoked');
  const revokedCount = enriched.length - activeList.length;

  const orphanedCount = activeList.filter((i) => i.isOrphaned).length;
  const overdueUnwaivedCount = activeList.filter((i) => i.isOverdue && !i.hasActiveWaiver).length;
  const overdueWaivedCount = activeList.filter((i) => i.isOverdue && i.hasActiveWaiver).length;
  const dormantCount = activeList.filter((i) => i.isDormant).length;
  const reusedCount = activeList.filter((i) => i.isReused).length;
  const weakEntropyCount = activeList.filter(
    (i) => typeof i.entropyBits === 'number' && i.entropyBits < Number(store.state.workspace.minEntropyBits || 80)
  ).length;
  const rotatingCount = activeList.filter((i) => i.status === 'rotating').length;
  const openCriticalFindings = store.state.findings.filter(
    (f) => f.status === 'open' && f.severity === 'critical'
  ).length;

  let score = 100;
  score -= orphanedCount * 14;
  score -= overdueUnwaivedCount * 10;
  score -= overdueWaivedCount * 2;
  score -= reusedCount * 12;
  score -= weakEntropyCount * 10;
  score -= dormantCount * 4;
  score -= openCriticalFindings * 8;
  if (store.state.workspace.globalKillSwitchActive) score -= 10;
  score = Math.max(0, Math.min(100, Math.round(score)));

  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  const frameworks = [
    {
      code: 'SOC2_CC6_1',
      name: 'SOC 2 CC6.1 — Logical Access & Credential Governance',
      status: orphanedCount === 0 && overdueUnwaivedCount === 0 ? 'compliant' : 'attention_required',
      detail: `${orphanedCount} orphaned, ${overdueUnwaivedCount} unwaived overdue NHIs`,
    },
    {
      code: 'PCI_DSS_4_0',
      name: 'PCI-DSS 4.0 Req 3.6 & 8.3 — Key Rotation & Strength',
      status: weakEntropyCount === 0 && reusedCount === 0 && overdueUnwaivedCount === 0 ? 'compliant' : 'attention_required',
      detail: `${weakEntropyCount} weak entropy, ${reusedCount} reused secrets`,
    },
    {
      code: 'ISO27001_A8_5',
      name: 'ISO 27001 A.8.5 — Secure Authentication & Non-Human Accounts',
      status: orphanedCount === 0 && openCriticalFindings === 0 ? 'compliant' : 'attention_required',
      detail: `${openCriticalFindings} open critical leak/hygiene findings`,
    },
    {
      code: 'NIST_800_57',
      name: 'NIST SP 800-57 — Cryptographic Key Lifecycle & Grace Cutover',
      status: overdueUnwaivedCount === 0 ? 'compliant' : 'attention_required',
      detail: `${rotatingCount} dual-stage rotations active`,
    },
  ];

  return {
    evaluatedAt: new Date(nowMs).toISOString(),
    postureScore: score,
    grade,
    globalKillSwitchActive: Boolean(store.state.workspace.globalKillSwitchActive),
    totals: {
      totalIdentities: enriched.length,
      activeIdentities: activeList.length,
      revokedIdentities: revokedCount,
      rotatingIdentities: rotatingCount,
      orphanedCount,
      overdueUnwaivedCount,
      overdueWaivedCount,
      dormantCount,
      reusedCount,
      weakEntropyCount,
      openFindings: store.state.findings.filter((f) => f.status === 'open').length,
      openCriticalFindings,
      activeWaivers: store.state.waivers.filter((w) => w.status === 'approved').length,
      totalCertificates: store.state.certificates.length,
    },
    riskDistribution: {
      critical: activeList.filter((i) => i.riskTier === 'critical').length,
      high: activeList.filter((i) => i.riskTier === 'high').length,
      medium: activeList.filter((i) => i.riskTier === 'medium').length,
      low: activeList.filter((i) => i.riskTier === 'low').length,
    },
    frameworks,
  };
}

function evaluateNhiGate(store, input = {}, actor = 'system') {
  const nowMs = Date.now();
  const service = input.service ? String(input.service).trim() : null;
  const environment = input.environment ? String(input.environment).trim().toLowerCase() : null;
  const team = input.team ? String(input.team).trim().toLowerCase() : null;
  const enforce = Boolean(input.enforce);

  const candidates = store.state.identities
    .filter((nhi) => {
      if (environment && nhi.environment !== environment) return false;
      if (team && nhi.team !== team) return false;
      if (service && !(nhi.dependentServices || []).includes(service)) return false;
      return true;
    })
    .map((nhi) => enrichIdentity(store, nhi, { nowMs }));

  const blockers = [];
  const warnings = [];

  if (store.state.workspace.globalKillSwitchActive) {
    blockers.push({
      code: 'GLOBAL_KILL_SWITCH_ACTIVE',
      severity: 'critical',
      message: `Workspace global kill-switch is engaged: ${store.state.workspace.globalKillSwitchReason || 'emergency lockdown'}`,
    });
  }

  for (const nhi of candidates) {
    if (nhi.status === 'revoked') {
      continue;
    }
    if (nhi.isOrphaned && !nhi.hasActiveWaiver) {
      blockers.push({
        code: 'ORPHANED_OWNER',
        identityId: nhi.id,
        identityName: nhi.name,
        severity: 'critical',
        message: `NHI "${nhi.name}" (${nhi.environment}) is owned by offboarded/missing owner (${nhi.ownerName})`,
      });
    }
    if (nhi.isOverdue && !nhi.hasActiveWaiver) {
      blockers.push({
        code: 'ROTATION_SLA_OVERDUE',
        identityId: nhi.id,
        identityName: nhi.name,
        severity: nhi.environment === 'production' ? 'critical' : 'high',
        message: `NHI "${nhi.name}" rotation SLA overdue by ${Math.abs(nhi.daysUntilRotationDue)}d without active KFEX1 waiver`,
      });
    }
    if (nhi.isReused) {
      blockers.push({
        code: 'SECRET_REUSED_ACROSS_NHIS',
        identityId: nhi.id,
        identityName: nhi.name,
        severity: 'critical',
        message: `NHI "${nhi.name}" shares identical secret fingerprint with another active NHI`,
      });
    }
    if (typeof nhi.entropyBits === 'number' && nhi.entropyBits < Number(store.state.workspace.minEntropyBits || 80)) {
      blockers.push({
        code: 'WEAK_SECRET_ENTROPY',
        identityId: nhi.id,
        identityName: nhi.name,
        severity: 'high',
        message: `NHI "${nhi.name}" entropy (${nhi.entropyBits} bits) is below policy floor`,
      });
    }
    if (nhi.openCriticalFindings > 0) {
      blockers.push({
        code: 'OPEN_CRITICAL_FINDING',
        identityId: nhi.id,
        identityName: nhi.name,
        severity: 'critical',
        message: `NHI "${nhi.name}" has ${nhi.openCriticalFindings} open critical/high security finding(s)`,
      });
    }
    if (nhi.isDormant) {
      warnings.push({
        code: 'DORMANT_CREDENTIAL',
        identityId: nhi.id,
        identityName: nhi.name,
        message: `NHI "${nhi.name}" has been unused for ${nhi.dormantDays} days`,
      });
    }
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCK';
  const evaluation = {
    id: randomId('gate_', 8),
    evaluatedAt: new Date(nowMs).toISOString(),
    evaluatedBy: normalizeActor(actor),
    scope: { service, environment, team },
    checkedIdentities: candidates.length,
    decision,
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
  };

  store.state.gateEvaluations.unshift(evaluation);
  if (store.state.gateEvaluations.length > 100) {
    store.state.gateEvaluations = store.state.gateEvaluations.slice(0, 100);
  }
  store.appendAudit(decision === 'PASS' ? 'gate.passed' : 'gate.blocked', actor, {
    evaluationId: evaluation.id,
    scope: evaluation.scope,
    blockerCount: evaluation.blockerCount,
    checkedIdentities: evaluation.checkedIdentities,
  });
  store.save();

  if (enforce && decision === 'BLOCK') {
    const err = new Error(`NHI Hygiene Gate BLOCKED (${blockers.length} violation(s))`);
    err.statusCode = 409;
    err.code = 'NHI_GATE_BLOCKED';
    err.evaluation = evaluation;
    throw err;
  }

  return evaluation;
}

function issuePostureCertificate(store, actor = 'system') {
  const posture = computeWorkspacePosture(store);
  const signingKey = store.getActiveSigningKey();
  const certificate = signCertificate(
    'KFPS1',
    {
      workspaceId: store.state.workspace.id,
      organizationName: store.state.workspace.organizationName,
      postureScore: posture.postureScore,
      grade: posture.grade,
      totals: posture.totals,
      frameworks: posture.frameworks,
      attestedBy: normalizeActor(actor),
      evaluatedAt: posture.evaluatedAt,
    },
    signingKey
  );
  store.state.certificates.unshift(certificate);
  store.appendAudit('certificate.posture_issued', actor, {
    certId: certificate.certId,
    postureScore: posture.postureScore,
    grade: posture.grade,
  });
  store.save();
  return { certificate, posture };
}

module.exports = {
  computeWorkspacePosture,
  evaluateNhiGate,
  issuePostureCertificate,
};
