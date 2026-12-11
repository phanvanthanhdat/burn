'use strict';

const { randomId, signEd25519Certificate } = require('./security');
const { TIER_DEFAULTS, evaluateServiceDependencies } = require('./service-engine');

function daysBetween(olderIso, nowMs) {
  if (!olderIso) return Infinity;
  const ts = Date.parse(olderIso);
  if (!Number.isFinite(ts)) return Infinity;
  return Math.max(0, Math.floor((nowMs - ts) / 86400000));
}

function getActiveWaiver(state, serviceId, controlType, nowMs) {
  return (state.waivers || []).find((w) => {
    if (w.status !== 'ACTIVE') return false;
    if (w.serviceId !== serviceId) return false;
    if (controlType && w.controlType !== controlType && w.controlType !== 'ALL') return false;
    return Date.parse(w.expiresAt) > nowMs;
  }) || null;
}

function evaluateServiceReadiness(state, service, nowMs = Date.now()) {
  const runbooks = (state.runbooks || []).filter((r) => r.serviceId === service.id);
  const certifiedDrills = (state.drills || [])
    .filter((d) => d.serviceId === service.id && (d.status === 'COMPLETED_PASS' || d.status === 'COMPLETED_BREACH'))
    .sort((a, b) => Date.parse(b.completedAt || 0) - Date.parse(a.completedAt || 0));
  const latestDrill = certifiedDrills[0] || null;

  const verifiedRestores = (state.restores || [])
    .filter((r) => r.serviceId === service.id && (r.status === 'VERIFIED_PASS' || r.status === 'VERIFIED_SLA_BREACH'))
    .sort((a, b) => Date.parse(b.verifiedAt || 0) - Date.parse(a.verifiedAt || 0));
  const latestRestore = verifiedRestores[0] || null;

  const openActions = (state.actionItems || []).filter(
    (a) => a.serviceId === service.id && a.status !== 'VERIFIED'
  );
  const overdueActions = openActions.filter((a) => Date.parse(a.dueAt) < nowMs);
  const depCheck = evaluateServiceDependencies(service, state.services || []);

  const drillAgeDays = latestDrill ? daysBetween(latestDrill.completedAt, nowMs) : null;
  const restoreAgeDays = latestRestore ? daysBetween(latestRestore.verifiedAt, nowMs) : null;

  const drillWaiver = getActiveWaiver(state, service.id, 'DRILL_CADENCE', nowMs);
  const restoreWaiver = getActiveWaiver(state, service.id, 'RESTORE_CADENCE', nowMs);

  const drillFresh = (drillAgeDays !== null && drillAgeDays <= service.drillCadenceDays) || Boolean(drillWaiver);
  const drillPassed = latestDrill ? latestDrill.status === 'COMPLETED_PASS' : false;
  const restoreFresh = (restoreAgeDays !== null && restoreAgeDays <= service.restoreCadenceDays) || Boolean(restoreWaiver);
  const restorePassed = latestRestore ? latestRestore.status === 'VERIFIED_PASS' : false;

  // Weighted 100-point readiness score:
  // 15 pts: Runbook coverage
  // 30 pts: Drill currency (20) + latest drill SLA pass (10)
  // 30 pts: Restore currency (20) + latest restore integrity & SLA pass (10)
  // 10 pts: Dependency RTO/RPO alignment
  // 15 pts: Action item remediation hygiene (no overdue findings)
  let score = 0;
  if (runbooks.length > 0) score += 15;
  if (drillFresh) score += 20;
  if (drillPassed || drillWaiver) score += 10;
  if (restoreFresh) score += 20;
  if (restorePassed || restoreWaiver) score += 10;
  if (!depCheck.hasMismatch) score += 10;
  if (overdueActions.length === 0) {
    score += 15;
  } else {
    score += Math.max(0, 15 - overdueActions.length * 7);
  }

  const blockers = [];
  if (runbooks.length === 0) blockers.push('MISSING_RECOVERY_RUNBOOK');
  if (!drillFresh) blockers.push('DRILL_CADENCE_OVERDUE');
  if (latestDrill && !drillPassed && !drillWaiver) blockers.push('LATEST_DRILL_SLA_BREACHED');
  if (!restoreFresh) blockers.push('RESTORE_CADENCE_OVERDUE');
  if (latestRestore && !restorePassed && !restoreWaiver) blockers.push('LATEST_RESTORE_SLA_BREACHED');
  if (depCheck.hasMismatch) blockers.push('DEPENDENCY_RTO_RPO_MISMATCH');
  if (overdueActions.length > 0) blockers.push('OVERDUE_REMEDIATION_ACTIONS');

  const status = score >= 85 && blockers.length === 0
    ? 'AUDIT_READY'
    : score >= 60
      ? 'ATTENTION_NEEDED'
      : 'NON_COMPLIANT';

  return {
    serviceId: service.id,
    serviceName: service.name,
    code: service.code,
    tier: service.tier,
    targetRtoMinutes: service.targetRtoMinutes,
    targetRpoMinutes: service.targetRpoMinutes,
    drillCadenceDays: service.drillCadenceDays,
    restoreCadenceDays: service.restoreCadenceDays,
    runbookCount: runbooks.length,
    latestDrillId: latestDrill ? latestDrill.id : null,
    latestDrillStatus: latestDrill ? latestDrill.status : 'NONE',
    latestDrillAt: latestDrill ? latestDrill.completedAt : null,
    drillAgeDays,
    drillFresh,
    latestRestoreId: latestRestore ? latestRestore.id : null,
    latestRestoreStatus: latestRestore ? latestRestore.status : 'NONE',
    latestRestoreAt: latestRestore ? latestRestore.verifiedAt : null,
    restoreAgeDays,
    restoreFresh,
    openActionCount: openActions.length,
    overdueActionCount: overdueActions.length,
    dependencyCheck: depCheck,
    activeWaivers: [drillWaiver, restoreWaiver].filter(Boolean).map((w) => w.id),
    score,
    status,
    blockers
  };
}

function evaluateOrganizationReadiness(state, nowMs = Date.now()) {
  const activeServices = (state.services || []).filter((s) => s.active !== false);
  const serviceEvaluations = activeServices.map((s) => evaluateServiceReadiness(state, s, nowMs));

  let weightedSum = 0;
  let totalWeight = 0;
  for (const ev of serviceEvaluations) {
    const w = (TIER_DEFAULTS[ev.tier] && TIER_DEFAULTS[ev.tier].weight) || 1;
    weightedSum += ev.score * w;
    totalWeight += w;
  }
  const readinessScore = totalWeight > 0 ? Math.round(weightedSum / totalWeight) : 100;

  const allDrills = state.drills || [];
  const certifiedDrills = allDrills.filter((d) => d.status === 'COMPLETED_PASS' || d.status === 'COMPLETED_BREACH');
  const passingDrills = certifiedDrills.filter((d) => d.status === 'COMPLETED_PASS');
  const drillPassRate = certifiedDrills.length > 0
    ? Math.round((passingDrills.length / certifiedDrills.length) * 100)
    : 100;

  const allRestores = state.restores || [];
  const verifiedRestores = allRestores.filter((r) => r.status === 'VERIFIED_PASS' || r.status === 'VERIFIED_SLA_BREACH');
  const passingRestores = verifiedRestores.filter((r) => r.status === 'VERIFIED_PASS');
  const restorePassRate = verifiedRestores.length > 0
    ? Math.round((passingRestores.length / verifiedRestores.length) * 100)
    : 100;

  const openActions = (state.actionItems || []).filter((a) => a.status !== 'VERIFIED');
  const overdueActions = openActions.filter((a) => Date.parse(a.dueAt) < nowMs);
  const auditReadyCount = serviceEvaluations.filter((e) => e.status === 'AUDIT_READY').length;

  const frameworks = [
    {
      code: 'SOC2_A1.3',
      name: 'SOC 2 Trust Services Criteria A1.3 (Recovery Plan Testing)',
      passing: serviceEvaluations.every((e) => e.drillFresh) && overdueActions.length === 0,
      coveragePct: serviceEvaluations.length > 0
        ? Math.round((serviceEvaluations.filter((e) => e.drillFresh).length / serviceEvaluations.length) * 100)
        : 100
    },
    {
      code: 'ISO27001_A5.30',
      name: 'ISO/IEC 27001:2022 A.5.30 (ICT Readiness for Business Continuity)',
      passing: serviceEvaluations.every((e) => e.runbookCount > 0 && !e.dependencyCheck.hasMismatch),
      coveragePct: serviceEvaluations.length > 0
        ? Math.round((serviceEvaluations.filter((e) => e.runbookCount > 0 && !e.dependencyCheck.hasMismatch).length / serviceEvaluations.length) * 100)
        : 100
    },
    {
      code: 'EU_DORA_ART11_24',
      name: 'EU DORA Art. 11 & 24 (Digital Operational Resilience Testing)',
      passing: serviceEvaluations.every((e) => e.drillFresh && e.restoreFresh),
      coveragePct: serviceEvaluations.length > 0
        ? Math.round((serviceEvaluations.filter((e) => e.drillFresh && e.restoreFresh).length / serviceEvaluations.length) * 100)
        : 100
    },
    {
      code: 'HIPAA_164_308_A7',
      name: 'HIPAA §164.308(a)(7) (Contingency Plan & Data Backup Restore)',
      passing: serviceEvaluations.every((e) => e.restoreFresh && e.latestRestoreStatus === 'VERIFIED_PASS'),
      coveragePct: serviceEvaluations.length > 0
        ? Math.round((serviceEvaluations.filter((e) => e.restoreFresh).length / serviceEvaluations.length) * 100)
        : 100
    }
  ];

  return {
    evaluatedAt: new Date(nowMs).toISOString(),
    readinessScore,
    grade: readinessScore >= 90 ? 'A' : readinessScore >= 80 ? 'B' : readinessScore >= 65 ? 'C' : 'D',
    totalServices: activeServices.length,
    auditReadyServices: auditReadyCount,
    totalRunbooks: (state.runbooks || []).length,
    totalDrills: allDrills.length,
    certifiedDrills: certifiedDrills.length,
    drillPassRate,
    totalRestores: allRestores.length,
    verifiedRestores: verifiedRestores.length,
    restorePassRate,
    openActions: openActions.length,
    overdueActions: overdueActions.length,
    activeWaivers: (state.waivers || []).filter((w) => w.status === 'ACTIVE' && Date.parse(w.expiresAt) > nowMs).length,
    frameworks,
    services: serviceEvaluations
  };
}

function createWaiver(state, input) {
  const service = (state.services || []).find((s) => s.id === input.serviceId);
  if (!service) {
    const err = new Error(`Service not found: ${input.serviceId}`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }
  const controlType = ['DRILL_CADENCE', 'RESTORE_CADENCE', 'ALL'].includes(input.controlType)
    ? input.controlType
    : 'DRILL_CADENCE';
  const reason = String(input.reason || '').trim();
  const compensatingControl = String(input.compensatingControl || '').trim();
  if (!reason || !compensatingControl) {
    const err = new Error('Both reason and compensatingControl are required for a BCDR waiver');
    err.statusCode = 400;
    err.code = 'WAIVER_JUSTIFICATION_REQUIRED';
    throw err;
  }
  const now = new Date();
  const expiresAt = input.expiresAt
    ? new Date(input.expiresAt).toISOString()
    : new Date(now.getTime() + 30 * 86400000).toISOString();

  const waiver = {
    id: randomId('wvr'),
    serviceId: service.id,
    serviceName: service.name,
    controlType,
    reason,
    compensatingControl,
    approvedBy: String(input.approvedBy || 'compliance@company.io').trim().toLowerCase(),
    status: 'ACTIVE',
    expiresAt,
    createdAt: now.toISOString()
  };

  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.unshift(waiver);
  return waiver;
}

function runGovernanceSweep(state, options = {}) {
  const nowMs = options.nowMs || Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const cooldownMs = 24 * 60 * 60 * 1000;
  if (!state.sweepCooldowns || typeof state.sweepCooldowns !== 'object') {
    state.sweepCooldowns = {};
  }

  const alerts = [];
  const suppressed = [];
  const expiredWaivers = [];

  // 1. Auto-expire elapsed compliance waivers
  for (const w of (state.waivers || [])) {
    if (w.status === 'ACTIVE' && Date.parse(w.expiresAt) <= nowMs) {
      w.status = 'EXPIRED';
      w.expiredAt = nowIso;
      expiredWaivers.push(w.id);
      alerts.push({
        event: 'waiver.expired',
        key: `waiver_expired:${w.id}`,
        severity: 'MEDIUM',
        targetId: w.id,
        serviceId: w.serviceId,
        message: `BCDR waiver ${w.id} for ${w.serviceName} (${w.controlType}) expired`
      });
    }
  }

  const readiness = evaluateOrganizationReadiness(state, nowMs);

  // 2. Service cadence & dependency checks
  for (const ev of readiness.services) {
    if (!ev.drillFresh) {
      alerts.push({
        event: 'drill.cadence_overdue',
        key: `drill_overdue:${ev.serviceId}`,
        severity: ev.tier === 'TIER_0_MISSION_CRITICAL' ? 'CRITICAL' : 'HIGH',
        targetId: ev.serviceId,
        serviceId: ev.serviceId,
        message: `${ev.serviceName} (${ev.tier}) exceeds ${ev.drillCadenceDays}d DR drill cadence (last drill: ${ev.drillAgeDays === null ? 'NEVER' : `${ev.drillAgeDays}d ago`})`
      });
    }
    if (!ev.restoreFresh) {
      alerts.push({
        event: 'restore.cadence_overdue',
        key: `restore_overdue:${ev.serviceId}`,
        severity: ev.tier === 'TIER_0_MISSION_CRITICAL' ? 'CRITICAL' : 'HIGH',
        targetId: ev.serviceId,
        serviceId: ev.serviceId,
        message: `${ev.serviceName} (${ev.tier}) exceeds ${ev.restoreCadenceDays}d backup restore test cadence (last restore: ${ev.restoreAgeDays === null ? 'NEVER' : `${ev.restoreAgeDays}d ago`})`
      });
    }
    if (ev.dependencyCheck && ev.dependencyCheck.hasMismatch) {
      alerts.push({
        event: 'dependency.rto_mismatch',
        key: `dep_mismatch:${ev.serviceId}`,
        severity: 'HIGH',
        targetId: ev.serviceId,
        serviceId: ev.serviceId,
        message: ev.dependencyCheck.warnings[0].message
      });
    }
  }

  // 3. Overdue remediation action items
  for (const act of (state.actionItems || [])) {
    if (act.status !== 'VERIFIED' && Date.parse(act.dueAt) < nowMs) {
      alerts.push({
        event: 'action_item.overdue',
        key: `action_overdue:${act.id}`,
        severity: act.severity === 'P0_CRITICAL' ? 'CRITICAL' : 'HIGH',
        targetId: act.id,
        serviceId: act.serviceId,
        message: `Remediation action "${act.title}" (${act.severity}) owned by ${act.ownerEmail} is overdue (due ${act.dueAt})`
      });
    }
  }

  const emitted = [];
  for (const alert of alerts) {
    const lastSentMs = Number(state.sweepCooldowns[alert.key] || 0);
    if (!options.force && lastSentMs > 0 && (nowMs - lastSentMs) < cooldownMs) {
      suppressed.push(alert.key);
      continue;
    }
    state.sweepCooldowns[alert.key] = nowMs;
    emitted.push(alert);
  }

  state.lastSweepAt = nowIso;
  return {
    sweptAt: nowIso,
    readinessScore: readiness.readinessScore,
    expiredWaivers,
    emittedCount: emitted.length,
    suppressedCount: suppressed.length,
    emitted,
    suppressed
  };
}

function issuePostureCertificate(state, issuerEmail) {
  const readiness = evaluateOrganizationReadiness(state);
  const activeKey = (state.signingKeys || []).find((k) => k.kid === state.activeSigningKid) || (state.signingKeys || [])[0];
  const now = new Date().toISOString();
  const certId = randomId('bcfs');

  const payload = {
    certId,
    type: 'BCDR_READINESS_POSTURE_SNAPSHOT',
    frameworks: ['SOC2_A1.3', 'ISO27001_A5.30', 'EU_DORA_ART11_24', 'HIPAA_164_308_A7'],
    workspace: state.workspace.name,
    readinessScore: readiness.readinessScore,
    grade: readiness.grade,
    totalServices: readiness.totalServices,
    auditReadyServices: readiness.auditReadyServices,
    certifiedDrills: readiness.certifiedDrills,
    drillPassRate: readiness.drillPassRate,
    verifiedRestores: readiness.verifiedRestores,
    restorePassRate: readiness.restorePassRate,
    overdueActions: readiness.overdueActions,
    issuerEmail: String(issuerEmail || 'compliance@company.io').trim().toLowerCase(),
    issuedAt: now
  };

  const signed = signEd25519Certificate(payload, activeKey, 'BCFS1');
  if (!Array.isArray(state.certificates)) state.certificates = [];
  const certRecord = {
    id: certId,
    typ: 'BCFS1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    targetType: 'organization',
    targetId: state.workspace.name,
    serviceId: null,
    issuedAt: now,
    payload,
    certificate: signed.certificate
  };
  state.certificates.unshift(certRecord);
  return certRecord;
}

module.exports = {
  evaluateServiceReadiness,
  evaluateOrganizationReadiness,
  createWaiver,
  runGovernanceSweep,
  issuePostureCertificate
};
