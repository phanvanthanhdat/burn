'use strict';

const {
  signCertificate,
  parseIsoTimestampMs,
} = require('./security');
const { FRAMEWORK_CATALOG, getControlsForFramework } = require('./framework-engine');
const { getActiveExceptionForControl } = require('./test-engine');
const { normalizeActor } = require('./store');

function evaluateControlFreshness(store, control, nowMs = Date.now()) {
  const warnDays = store.state.workspace.defaultEvidenceWarningDays || 14;
  const activeEx = getActiveExceptionForControl(store, control.id, nowMs);
  const dueMs = parseIsoTimestampMs(control.nextDueAt);
  const lastEvidenceMs = parseIsoTimestampMs(control.lastEvidenceAt || control.lastTestedAt);

  let effectiveStatus = control.status;
  let freshness = 'fresh';
  let daysUntilDue = dueMs ? Math.round(((dueMs - nowMs) / 86400000) * 10) / 10 : null;

  if (activeEx && effectiveStatus !== 'passing') {
    effectiveStatus = 'waived';
    freshness = 'waived';
  } else if (!lastEvidenceMs) {
    effectiveStatus = 'untested';
    freshness = 'missing';
  } else if (dueMs && nowMs > dueMs) {
    freshness = 'stale';
    if (effectiveStatus === 'passing') {
      effectiveStatus = 'stale';
    }
  } else if (dueMs && dueMs - nowMs <= warnDays * 86400 * 1000) {
    freshness = 'expiring_soon';
  }

  if (effectiveStatus === 'waived' && !activeEx) {
    effectiveStatus = 'failing';
    freshness = 'waiver_expired';
  }

  return {
    controlId: control.id,
    controlCode: control.controlCode,
    title: control.title,
    domain: control.domain,
    severity: control.severity,
    evidenceType: control.evidenceType,
    ownerEmail: control.ownerEmail,
    frequencyDays: control.frequencyDays,
    rawStatus: control.status,
    effectiveStatus,
    freshness,
    daysUntilDue,
    lastTestedAt: control.lastTestedAt,
    lastPassedAt: control.lastPassedAt,
    nextDueAt: control.nextDueAt,
    activeExceptionId: activeEx ? activeEx.id : null,
    frameworks: [...new Set((control.frameworkMappings || []).map((m) => m.framework))],
  };
}

function computeFrameworkScorecard(store, frameworkCode, nowMs = Date.now()) {
  const fw = FRAMEWORK_CATALOG[frameworkCode];
  const controls = getControlsForFramework(store, frameworkCode);
  const evaluated = controls.map((c) => evaluateControlFreshness(store, c, nowMs));

  const counts = {
    total: evaluated.length,
    passing: 0,
    waived: 0,
    failing: 0,
    stale: 0,
    untested: 0,
    expiringSoon: 0,
    criticalFailing: 0,
  };

  for (const e of evaluated) {
    if (e.effectiveStatus === 'passing') counts.passing += 1;
    else if (e.effectiveStatus === 'waived') counts.waived += 1;
    else if (e.effectiveStatus === 'failing') counts.failing += 1;
    else if (e.effectiveStatus === 'stale') counts.stale += 1;
    else counts.untested += 1;

    if (e.freshness === 'expiring_soon') counts.expiringSoon += 1;
    if (e.severity === 'critical' && (e.effectiveStatus === 'failing' || e.effectiveStatus === 'untested')) {
      counts.criticalFailing += 1;
    }
  }

  const compliantCount = counts.passing + counts.waived;
  const readinessScore = counts.total > 0 ? Math.round((compliantCount / counts.total) * 1000) / 10 : 100;

  const pbcs = (store.state.pbcRequests || []).filter((p) => p.framework === frameworkCode);
  const openPbcs = pbcs.filter((p) => !['accepted', 'rejected'].includes(p.status));
  const overduePbcs = openPbcs.filter((p) => parseIsoTimestampMs(p.dueAt) < nowMs);
  const acceptedPbcs = pbcs.filter((p) => p.status === 'accepted');

  return {
    framework: frameworkCode,
    name: fw ? fw.name : frameworkCode,
    readinessScore,
    counts,
    pbcSummary: {
      total: pbcs.length,
      accepted: acceptedPbcs.length,
      open: openPbcs.length,
      overdue: overduePbcs.length,
    },
    controls: evaluated,
  };
}

function analyzeAuditWindowCoverage(store, windowId, nowMs = Date.now()) {
  const win = store.state.auditWindows.find((w) => w.id === windowId);
  if (!win) {
    const err = new Error('Audit window not found');
    err.statusCode = 404;
    err.code = 'AUDIT_WINDOW_NOT_FOUND';
    throw err;
  }
  const startMs = parseIsoTimestampMs(win.periodStart);
  const endMs = parseIsoTimestampMs(win.periodEnd);
  const effectiveEndMs = Math.min(endMs, nowMs);
  const elapsedDays = Math.max(1, Math.ceil((effectiveEndMs - startMs) / 86400000));
  const controls = getControlsForFramework(store, win.framework);

  const controlCoverage = controls.map((c) => {
    const requiredSamples =
      win.windowType === 'type1_point_in_time'
        ? 1
        : Math.max(1, Math.ceil(elapsedDays / Math.max(1, c.frequencyDays)));

    const runsInWindow = (store.state.testRuns || []).filter((r) => {
      const ts = parseIsoTimestampMs(r.evaluatedAt);
      return r.controlId === c.id && ts >= startMs && ts <= endMs;
    });
    const manualInWindow = (store.state.evidenceItems || []).filter((ev) => {
      const ts = parseIsoTimestampMs(ev.collectedAt);
      return ev.controlId === c.id && ts >= startMs && ts <= endMs;
    });
    const passingRuns = runsInWindow.filter((r) => r.status === 'pass').length;
    const totalEvidenceSamples = passingRuns + manualInWindow.length;
    const sampleCoveragePct = Math.min(100, Math.round((totalEvidenceSamples / requiredSamples) * 1000) / 10);

    return {
      controlId: c.id,
      controlCode: c.controlCode,
      title: c.title,
      severity: c.severity,
      frequencyDays: c.frequencyDays,
      requiredSamples,
      passingRuns,
      manualEvidenceCount: manualInWindow.length,
      totalEvidenceSamples,
      sampleCoveragePct,
      hasGap: totalEvidenceSamples < requiredSamples,
    };
  });

  const avgCoveragePct =
    controlCoverage.length > 0
      ? Math.round((controlCoverage.reduce((acc, item) => acc + item.sampleCoveragePct, 0) / controlCoverage.length) * 10) / 10
      : 100;
  const gappedControls = controlCoverage.filter((c) => c.hasGap);
  const scorecard = computeFrameworkScorecard(store, win.framework, nowMs);

  return {
    window: win,
    elapsedDays,
    readinessScore: scorecard.readinessScore,
    avgSamplingCoveragePct: avgCoveragePct,
    gappedControlCount: gappedControls.length,
    pbcSummary: scorecard.pbcSummary,
    controls: controlCoverage,
  };
}

function buildComplianceRadar(store, nowMs = Date.now()) {
  const frameworks = (store.state.workspace.enabledFrameworks || Object.keys(FRAMEWORK_CATALOG)).map((fw) =>
    computeFrameworkScorecard(store, fw, nowMs)
  );
  const allControls = (store.state.controls || [])
    .filter((c) => c.active !== false)
    .map((c) => evaluateControlFreshness(store, c, nowMs));

  const expiringControls = allControls.filter((c) => c.freshness === 'expiring_soon');
  const staleControls = allControls.filter((c) => c.effectiveStatus === 'stale');
  const failingControls = allControls.filter((c) => c.effectiveStatus === 'failing');
  const untestedControls = allControls.filter((c) => c.effectiveStatus === 'untested');

  const overduePbcs = (store.state.pbcRequests || []).filter(
    (p) => !['accepted', 'rejected'].includes(p.status) && parseIsoTimestampMs(p.dueAt) < nowMs
  );
  const expiringExceptions = (store.state.exceptions || []).filter((ex) => {
    if (ex.status !== 'approved') return false;
    const exp = parseIsoTimestampMs(ex.expiresAt);
    return exp > nowMs && exp - nowMs <= 14 * 86400 * 1000;
  });

  const overallPassing = allControls.filter((c) => c.effectiveStatus === 'passing' || c.effectiveStatus === 'waived').length;
  const overallReadinessScore =
    allControls.length > 0 ? Math.round((overallPassing / allControls.length) * 1000) / 10 : 100;

  return {
    generatedAt: new Date(nowMs).toISOString(),
    overallReadinessScore,
    totalControls: allControls.length,
    passingControls: allControls.filter((c) => c.effectiveStatus === 'passing').length,
    waivedControls: allControls.filter((c) => c.effectiveStatus === 'waived').length,
    failingControlsCount: failingControls.length,
    staleControlsCount: staleControls.length,
    untestedControlsCount: untestedControls.length,
    expiringControlsCount: expiringControls.length,
    overduePbcCount: overduePbcs.length,
    expiringExceptionsCount: expiringExceptions.length,
    frameworks,
    alerts: {
      failingControls,
      staleControls,
      expiringControls,
      untestedControls,
      overduePbcs: overduePbcs.map((p) => ({
        id: p.id,
        pbcCode: p.pbcCode,
        title: p.title,
        framework: p.framework,
        dueAt: p.dueAt,
        assigneeEmail: p.assigneeEmail,
      })),
      expiringExceptions: expiringExceptions.map((e) => ({
        id: e.id,
        controlCode: e.controlCode,
        expiresAt: e.expiresAt,
      })),
    },
  };
}

function runComplianceSweep(store, actor = 'system', nowMs = Date.now()) {
  const nowIso = new Date(nowMs).toISOString();
  const expiredExceptions = [];
  for (const ex of store.state.exceptions || []) {
    if (ex.status === 'approved' && parseIsoTimestampMs(ex.expiresAt) <= nowMs) {
      ex.status = 'expired';
      ex.updatedAt = nowIso;
      expiredExceptions.push(ex.id);
      const ctrl = store.state.controls.find((c) => c.id === ex.controlId);
      if (ctrl && ctrl.status === 'waived') {
        ctrl.status = 'failing';
        ctrl.activeExceptionId = null;
        ctrl.updatedAt = nowIso;
      }
    }
  }

  const radar = buildComplianceRadar(store, nowMs);
  const eventsToEmit = [];
  const cooldownMs = 6 * 3600 * 1000;
  const cooldowns = store.state.sweepState.cooldowns || {};

  for (const c of radar.alerts.failingControls) {
    const key = `fail:${c.controlId}`;
    if (!cooldowns[key] || nowMs - cooldowns[key] > cooldownMs) {
      cooldowns[key] = nowMs;
      eventsToEmit.push({
        event: 'control.failing',
        payload: { controlId: c.controlId, controlCode: c.controlCode, severity: c.severity, ownerEmail: c.ownerEmail },
      });
    }
  }
  for (const c of radar.alerts.staleControls) {
    const key = `stale:${c.controlId}`;
    if (!cooldowns[key] || nowMs - cooldowns[key] > cooldownMs) {
      cooldowns[key] = nowMs;
      eventsToEmit.push({
        event: 'evidence.stale',
        payload: { controlId: c.controlId, controlCode: c.controlCode, nextDueAt: c.nextDueAt, ownerEmail: c.ownerEmail },
      });
    }
  }
  for (const p of radar.alerts.overduePbcs) {
    const key = `pbc:${p.id}`;
    if (!cooldowns[key] || nowMs - cooldowns[key] > cooldownMs) {
      cooldowns[key] = nowMs;
      eventsToEmit.push({
        event: 'pbc.overdue',
        payload: p,
      });
    }
  }

  store.state.sweepState.lastSweepAt = nowIso;
  store.state.sweepState.cooldowns = cooldowns;
  store.appendAudit('radar.sweep_completed', actor, {
    overallReadinessScore: radar.overallReadinessScore,
    expiredExceptions: expiredExceptions.length,
    eventsQueued: eventsToEmit.length,
  });
  store.save();

  return {
    sweptAt: nowIso,
    expiredExceptions,
    eventsToEmit,
    radar,
  };
}

function issueAuditWindowReadinessCertificate(store, windowId, actor = 'system') {
  const analysis = analyzeAuditWindowCoverage(store, windowId);
  const cert = signCertificate(
    'EFAR1',
    {
      workspaceId: store.state.workspace.id,
      organizationName: store.state.workspace.organizationName,
      windowId: analysis.window.id,
      windowName: analysis.window.name,
      framework: analysis.window.framework,
      windowType: analysis.window.windowType,
      periodStart: analysis.window.periodStart,
      periodEnd: analysis.window.periodEnd,
      readinessScore: analysis.readinessScore,
      avgSamplingCoveragePct: analysis.avgSamplingCoveragePct,
      gappedControlCount: analysis.gappedControlCount,
      pbcSummary: analysis.pbcSummary,
      issuedBy: normalizeActor(actor),
    },
    store.getActiveSigningKey()
  );
  store.state.certificates.unshift(cert);
  store.appendAudit('certificate.audit_readiness_issued', actor, {
    certId: cert.certId,
    windowId: analysis.window.id,
    framework: analysis.window.framework,
    readinessScore: analysis.readinessScore,
  });
  store.save();
  return { certificate: cert, analysis };
}

function issueWorkspacePostureCertificate(store, actor = 'system') {
  const radar = buildComplianceRadar(store);
  const cert = signCertificate(
    'EFPS1',
    {
      workspaceId: store.state.workspace.id,
      organizationName: store.state.workspace.organizationName,
      overallReadinessScore: radar.overallReadinessScore,
      totalControls: radar.totalControls,
      passingControls: radar.passingControls,
      waivedControls: radar.waivedControls,
      failingControlsCount: radar.failingControlsCount,
      staleControlsCount: radar.staleControlsCount,
      overduePbcCount: radar.overduePbcCount,
      frameworks: radar.frameworks.map((f) => ({
        framework: f.framework,
        readinessScore: f.readinessScore,
        passing: f.counts.passing,
        total: f.counts.total,
      })),
      issuedBy: normalizeActor(actor),
    },
    store.getActiveSigningKey()
  );
  store.state.certificates.unshift(cert);
  store.appendAudit('certificate.posture_issued', actor, {
    certId: cert.certId,
    overallReadinessScore: radar.overallReadinessScore,
  });
  store.save();
  return { certificate: cert, radar };
}

module.exports = {
  evaluateControlFreshness,
  computeFrameworkScorecard,
  analyzeAuditWindowCoverage,
  buildComplianceRadar,
  runComplianceSweep,
  issueAuditWindowReadinessCertificate,
  issueWorkspacePostureCertificate,
};
