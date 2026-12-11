'use strict';

const { signCertificate } = require('./security');

function classifyRunbookFreshness(rb, nowMs = Date.now(), warningDays = 14) {
  if (rb.status === 'deprecated') {
    return { status: 'deprecated', daysUntilDue: null, overdueDays: 0 };
  }
  if (!rb.lastVerifiedAt || !rb.nextReviewDueAt) {
    return { status: 'critically_stale', daysUntilDue: -999, overdueDays: 999 };
  }
  const dueMs = Date.parse(rb.nextReviewDueAt);
  const diffDays = Math.ceil((dueMs - nowMs) / (86400 * 1000));
  if (diffDays > warningDays) {
    return { status: 'fresh', daysUntilDue: diffDays, overdueDays: 0 };
  }
  if (diffDays >= 0) {
    return { status: 'expiring_soon', daysUntilDue: diffDays, overdueDays: 0 };
  }
  const overdueDays = Math.abs(diffDays);
  if (overdueDays > 30) {
    return { status: 'critically_stale', daysUntilDue: diffDays, overdueDays };
  }
  return { status: 'stale', daysUntilDue: diffDays, overdueDays };
}

function computeFreshnessRadar(store, nowMs = Date.now()) {
  const warningDays = store.state.workspace.expiringWarningDays || 14;
  const runbooks = store.state.runbooks || [];
  const published = runbooks.filter((r) => r.status === 'published');

  const items = published.map((rb) => {
    const f = classifyRunbookFreshness(rb, nowMs, warningDays);
    return {
      runbookId: rb.id,
      slug: rb.slug,
      title: rb.title,
      serviceId: rb.serviceId,
      serviceSlug: rb.serviceSlug,
      serviceName: rb.serviceName,
      category: rb.category,
      severityLevels: rb.severityLevels,
      environments: rb.environments,
      currentVersion: rb.currentVersion,
      currentVersionSha256: rb.currentVersionSha256,
      ownerEmail: rb.ownerEmail,
      lastVerifiedAt: rb.lastVerifiedAt,
      nextReviewDueAt: rb.nextReviewDueAt,
      safetyScore: rb.lint ? rb.lint.safetyScore : 100,
      freshnessStatus: f.status,
      daysUntilDue: f.daysUntilDue,
      overdueDays: f.overdueDays,
    };
  });

  const counts = {
    fresh: items.filter((i) => i.freshnessStatus === 'fresh').length,
    expiring_soon: items.filter((i) => i.freshnessStatus === 'expiring_soon').length,
    stale: items.filter((i) => i.freshnessStatus === 'stale').length,
    critically_stale: items.filter((i) => i.freshnessStatus === 'critically_stale').length,
    drafts: runbooks.filter((r) => r.status === 'draft').length,
  };

  // Service Tier-0 / Tier-1 Coverage Matrix
  const coverageMatrix = (store.state.services || []).map((svc) => {
    const svcRunbooks = items.filter((i) => i.serviceId === svc.id);
    const sev1Runbooks = svcRunbooks.filter((i) => i.severityLevels.includes('sev1'));
    const freshSev1 = sev1Runbooks.filter((i) =>
      ['fresh', 'expiring_soon'].includes(i.freshnessStatus)
    );
    const freshTotal = svcRunbooks.filter((i) =>
      ['fresh', 'expiring_soon'].includes(i.freshnessStatus)
    ).length;

    let coverageStatus = 'covered';
    if (svcRunbooks.length === 0) {
      coverageStatus = 'uncovered_gap';
    } else if ((svc.tier === 'tier0' || svc.tier === 'tier1') && freshSev1.length === 0) {
      coverageStatus = sev1Runbooks.length > 0 ? 'stale_coverage' : 'missing_sev1_runbook';
    } else if (freshTotal < svcRunbooks.length) {
      coverageStatus = 'partial_stale';
    }

    return {
      serviceId: svc.id,
      slug: svc.slug,
      name: svc.name,
      tier: svc.tier,
      team: svc.team,
      rtoMinutes: svc.rtoMinutes,
      totalRunbooks: svcRunbooks.length,
      freshRunbooks: freshTotal,
      sev1Covered: freshSev1.length > 0,
      coverageStatus,
    };
  });

  // Execution & MTTR Telemetry
  const executions = store.state.executions || [];
  const finalized = executions.filter((e) => e.status !== 'in_progress');
  const activeExecutions = executions.filter((e) => e.status === 'in_progress');
  const avgDurationSec = finalized.length > 0
    ? Math.round(finalized.reduce((acc, e) => acc + (Number(e.totalDurationSec) || 0), 0) / finalized.length)
    : 0;
  const rollbackCount = finalized.filter((e) => e.rollbackTriggered).length;
  const pendingApprovals = (store.state.approvals || []).filter(
    (a) => a.status === 'pending' && Date.parse(a.expiresAt) > nowMs
  );

  // Step failure hotspots
  const failureMap = new Map();
  for (const exec of executions) {
    for (const s of exec.steps || []) {
      if (s.status === 'failed') {
        const key = `${exec.runbookSlug}::${s.stepId}`;
        failureMap.set(key, (failureMap.get(key) || 0) + 1);
      }
    }
  }
  const failureHotspots = Array.from(failureMap.entries())
    .map(([key, failures]) => {
      const [runbookSlug, stepId] = key.split('::');
      return { runbookSlug, stepId, failures };
    })
    .sort((a, b) => b.failures - a.failures)
    .slice(0, 10);

  // Compute Operational Readiness Score (0–100)
  let score = 100;
  score -= counts.stale * 8;
  score -= counts.critically_stale * 16;
  score -= counts.expiring_soon * 3;
  const uncoveredCritical = coverageMatrix.filter(
    (c) => (c.tier === 'tier0' || c.tier === 'tier1') && c.coverageStatus !== 'covered'
  ).length;
  score -= uncoveredCritical * 12;
  const lintErrors = published.reduce((acc, r) => acc + (r.lint ? r.lint.errorCount : 0), 0);
  score -= lintErrors * 15;
  score = Math.max(0, Math.min(100, Math.round(score)));

  const grade =
    score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';

  const freshPct = published.length > 0
    ? Math.round(((counts.fresh + counts.expiring_soon) / published.length) * 100)
    : 100;

  return {
    evaluatedAt: new Date(nowMs).toISOString(),
    readinessScore: score,
    grade,
    totalServices: (store.state.services || []).length,
    totalRunbooks: runbooks.length,
    publishedRunbooks: published.length,
    freshPct,
    counts,
    activeExecutionsCount: activeExecutions.length,
    pendingApprovalsCount: pendingApprovals.length,
    completedExecutionsCount: finalized.length,
    avgExecutionDurationSec: avgDurationSec,
    rollbackRatePct: finalized.length > 0 ? Math.round((rollbackCount / finalized.length) * 100) : 0,
    uncoveredCriticalServices: uncoveredCritical,
    items,
    coverageMatrix,
    failureHotspots,
  };
}

function runFreshnessSweep(store, { nowMs = Date.now(), cooldownMinutes = 60, actor = 'system' } = {}) {
  const radar = computeFreshnessRadar(store, nowMs);
  const alerts = [];
  const cooldownMs = Math.max(1, Number(cooldownMinutes) || 60) * 60 * 1000;
  const cooldowns = store.state.sweepState.cooldowns || {};

  // 1. Expire stale pending approvals
  let expiredApprovals = 0;
  for (const apr of store.state.approvals || []) {
    if (apr.status === 'pending' && Date.parse(apr.expiresAt) <= nowMs) {
      apr.status = 'expired';
      apr.decidedAt = new Date(nowMs).toISOString();
      expiredApprovals += 1;
      const exec = store.state.executions.find((e) => e.id === apr.executionId);
      const step = exec ? exec.steps.find((s) => s.stepId === apr.stepId) : null;
      if (step && step.status === 'awaiting_approval') {
        step.status = 'pending';
      }
      alerts.push({
        type: 'approval.expired',
        severity: 'medium',
        approvalId: apr.id,
        executionId: apr.executionId,
        stepId: apr.stepId,
      });
    }
  }

  // 2. Stale / critically stale runbook alerts with cooldown dedup
  for (const item of radar.items) {
    if (item.freshnessStatus === 'stale' || item.freshnessStatus === 'critically_stale') {
      const key = `stale:${item.runbookId}:${item.freshnessStatus}`;
      const lastFired = cooldowns[key] || 0;
      if (nowMs - lastFired >= cooldownMs) {
        cooldowns[key] = nowMs;
        alerts.push({
          type: 'runbook.stale_detected',
          severity: item.freshnessStatus === 'critically_stale' ? 'critical' : 'high',
          runbookId: item.runbookId,
          slug: item.slug,
          serviceSlug: item.serviceSlug,
          overdueDays: item.overdueDays,
          ownerEmail: item.ownerEmail,
        });
      }
    }
  }

  store.state.sweepState.lastSweepAt = new Date(nowMs).toISOString();
  store.state.sweepState.cooldowns = cooldowns;
  store.appendAudit('radar.sweep_completed', actor, {
    readinessScore: radar.readinessScore,
    grade: radar.grade,
    expiredApprovals,
    alertsTriggered: alerts.length,
  });
  store.save();

  return {
    sweptAt: store.state.sweepState.lastSweepAt,
    readinessScore: radar.readinessScore,
    grade: radar.grade,
    expiredApprovals,
    alertsTriggered: alerts.length,
    alerts,
    counts: radar.counts,
  };
}

function issuePostureCertificate(store, actor = 'system') {
  const radar = computeFreshnessRadar(store);
  const auditCheck = store.verifyAuditChain();
  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'RFPS1',
    {
      workspaceId: store.state.workspace.id,
      organizationName: store.state.workspace.organizationName,
      complianceFrameworks: store.state.workspace.complianceFrameworks,
      readinessScore: radar.readinessScore,
      grade: radar.grade,
      totalServices: radar.totalServices,
      publishedRunbooks: radar.publishedRunbooks,
      freshPct: radar.freshPct,
      staleCount: radar.counts.stale + radar.counts.critically_stale,
      uncoveredCriticalServices: radar.uncoveredCriticalServices,
      completedExecutionsCount: radar.completedExecutionsCount,
      avgExecutionDurationSec: radar.avgExecutionDurationSec,
      auditChainValid: auditCheck.valid,
      auditChainHeadHash: auditCheck.headHash,
      evaluatedAt: radar.evaluatedAt,
    },
    signingKey
  );
  store.state.certificates.unshift(cert);
  store.appendAudit('posture.certificate_issued', actor, {
    certificateId: cert.certId,
    readinessScore: radar.readinessScore,
    grade: radar.grade,
  });
  store.save();
  return { certificate: cert, radar };
}

module.exports = {
  classifyRunbookFreshness,
  computeFreshnessRadar,
  runFreshnessSweep,
  issuePostureCertificate,
};
