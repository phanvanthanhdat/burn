'use strict';

const {
  randomId,
  signEd25519Certificate,
  parseIsoTimestampMs,
} = require('./security');
const { expireElapsedWaivers } = require('./waiver-engine');

const COOLDOWN_MS = 24 * 60 * 60 * 1000;

function computeWorkspacePosture(store) {
  const blueprints = store.state.blueprints || [];
  const sessions = store.state.sessions || [];
  const commits = store.state.commits || [];
  const rollbacks = store.state.rollbacks || [];
  const activeCommits = commits.filter((c) => c.status === 'committed');
  const totalCommittedRows = activeCommits.reduce((acc, c) => acc + (c.committedRowCount || 0), 0);
  const totalQuarantinedRows = sessions.reduce((acc, s) => acc + (s.quarantineCount || 0), 0);
  const openQuarantineSessions = sessions.filter((s) => s.status === 'validated' && s.quarantineCount > 0).length;
  const secretLeakSessions = sessions.filter((s) => s.secretDetections > 0).length;

  let score = 100;
  score -= Math.min(25, openQuarantineSessions * 4);
  score -= Math.min(30, secretLeakSessions * 15);
  if (rollbacks.length > activeCommits.length && commits.length > 0) score -= 10;
  if (store.state.workspace.frozen) score -= 5;
  score = Math.max(0, Math.min(100, Math.round(score)));

  let grade = 'A';
  if (score < 60) grade = 'D';
  else if (score < 75) grade = 'C';
  else if (score < 90) grade = 'B';

  return {
    postureScore: score,
    grade,
    blueprintCount: blueprints.length,
    sessionCount: sessions.length,
    activeCommitCount: activeCommits.length,
    rollbackCount: rollbacks.length,
    totalCommittedRows,
    totalQuarantinedRows,
    openQuarantineSessions,
    secretLeakSessions,
    workspaceFrozen: Boolean(store.state.workspace.frozen),
  };
}

function issuePostureCertificate(store, actor = 'system') {
  const posture = computeWorkspacePosture(store);
  const keyRecord = store.getActiveSigningKey();
  const cert = signEd25519Certificate('IFPS1', {
    workspaceSlug: store.state.workspace.slug,
    ...posture,
    attestedBy: typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system'),
  }, keyRecord);
  store.state.certificates.push(cert);
  store.appendAudit({
    action: 'posture.certified',
    actor,
    resourceType: 'certificate',
    resourceId: cert.id,
    details: { postureScore: posture.postureScore, grade: posture.grade },
  });
  return { posture, certificate: cert };
}

function runRadarSweep(store, options = {}, actor = 'radar_sweep') {
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const expiredWaivers = expireElapsedWaivers(store, nowMs);
  const retentionMs = (store.state.workspace.stagingRetentionHours || 72) * 3600 * 1000;
  const newAlerts = [];

  function pushAlertIfNotCooledDown(dedupKey, severity, title, details) {
    const existing = (store.state.radarAlerts || []).find((a) => {
      if (a.dedupKey !== dedupKey) return false;
      const createdMs = parseIsoTimestampMs(a.createdAt);
      return createdMs !== null && (nowMs - createdMs) < COOLDOWN_MS;
    });
    if (existing) return null;
    const alert = {
      id: randomId('rad', 8),
      dedupKey,
      severity,
      title,
      details,
      createdAt: new Date(nowMs).toISOString(),
    };
    store.state.radarAlerts.push(alert);
    newAlerts.push(alert);
    return alert;
  }

  for (const s of store.state.sessions || []) {
    if (s.status === 'validated' || s.status === 'mapped_incomplete') {
      const createdMs = parseIsoTimestampMs(s.createdAt);
      if (createdMs !== null && (nowMs - createdMs) > retentionMs) {
        pushAlertIfNotCooledDown(
          `stale_staging:${s.id}`,
          'MEDIUM',
          `Stale uncommitted staging session ${s.id} exceeded ${store.state.workspace.stagingRetentionHours}h retention`,
          { sessionId: s.id, blueprintKey: s.blueprintKey, customerId: s.customerId }
        );
      }
      if (s.secretDetections > 0) {
        pushAlertIfNotCooledDown(
          `secret_in_staging:${s.id}`,
          'CRITICAL',
          `Raw credentials detected in staging session ${s.id}`,
          { sessionId: s.id, blueprintKey: s.blueprintKey, secretDetections: s.secretDetections }
        );
      }
      if (s.quarantineCount > 0 && s.errorRatePct > 20) {
        pushAlertIfNotCooledDown(
          `high_error_rate:${s.id}`,
          'HIGH',
          `High quarantine rate (${s.errorRatePct}%) on session ${s.id}`,
          { sessionId: s.id, blueprintKey: s.blueprintKey, quarantineCount: s.quarantineCount }
        );
      }
    }
  }

  const { posture, certificate: postureCertificate } = issuePostureCertificate(store, actor);
  store.appendAudit({
    action: 'radar.sweep_completed',
    actor,
    resourceType: 'workspace',
    resourceId: store.state.workspace.slug,
    details: {
      expiredWaivers: expiredWaivers.length,
      newAlerts: newAlerts.length,
      postureScore: posture.postureScore,
    },
  });

  return {
    expiredWaivers,
    newAlerts,
    totalAlerts: store.state.radarAlerts.length,
    posture,
    postureCertificate,
  };
}

module.exports = {
  computeWorkspacePosture,
  issuePostureCertificate,
  runRadarSweep,
};
