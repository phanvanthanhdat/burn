'use strict';

const { randomId, signCertificate, actorLabel } = require('./security');

const COOLDOWN_MS = 24 * 3600 * 1000;

function emitDedupAlert(store, { dedupKey, severity, title, details, nowMs }) {
  const existing = store.state.alerts.find(
    (a) => a.dedupKey === dedupKey && nowMs - new Date(a.createdAt).getTime() < COOLDOWN_MS
  );
  if (existing) {
    return null;
  }
  const alert = {
    id: randomId('alrt', 6),
    dedupKey,
    severity,
    title,
    details,
    acknowledged: false,
    createdAt: new Date(nowMs).toISOString(),
  };
  store.state.alerts.push(alert);
  return alert;
}

function runRadarSweep(store, { nowIso = null, actor = 'system' } = {}) {
  const now = nowIso ? new Date(nowIso) : new Date();
  const nowMs = now.getTime();
  const newAlerts = [];
  let expiredWaiversCount = 0;
  let expiredLinksCount = 0;

  // 1. Auto-expire overdue waivers
  for (const w of store.state.waivers) {
    if (w.status === 'approved' && new Date(w.expiresAt).getTime() <= nowMs) {
      w.status = 'expired';
      expiredWaiversCount += 1;
      const a = emitDedupAlert(store, {
        dedupKey: `waiver_expired:${w.id}`,
        severity: 'medium',
        title: `PII Waiver ${w.id} expired for tenant ${w.tenantId}`,
        details: { waiverId: w.id, blueprintId: w.blueprintId, tenantId: w.tenantId },
        nowMs,
      });
      if (a) newAlerts.push(a);
    } else if (w.status === 'approved' && new Date(w.expiresAt).getTime() - nowMs < 48 * 3600 * 1000) {
      const a = emitDedupAlert(store, {
        dedupKey: `waiver_expiring_soon:${w.id}`,
        severity: 'low',
        title: `PII Waiver ${w.id} expiring within 48h`,
        details: { waiverId: w.id, expiresAt: w.expiresAt },
        nowMs,
      });
      if (a) newAlerts.push(a);
    }
  }

  // 2. Auto-expire download links
  for (const l of store.state.downloadLinks) {
    if (l.status === 'active' && new Date(l.expiresAt).getTime() <= nowMs) {
      l.status = 'expired';
      expiredLinksCount += 1;
    }
  }

  // 3. Detect failed schedules
  const failedSchedules = store.state.schedules.filter((s) => s.lastStatus === 'failed');
  for (const s of failedSchedules) {
    const a = emitDedupAlert(store, {
      dedupKey: `schedule_failed:${s.id}`,
      severity: 'high',
      title: `Scheduled export "${s.name}" failed`,
      details: { scheduleId: s.id, tenantId: s.tenantId, error: s.lastError },
      nowMs,
    });
    if (a) newAlerts.push(a);
  }

  // 4. Flag unmasked PII runs for steward visibility
  const unmaskedRuns = store.state.exportRuns.filter((r) => r.unmaskedPii);
  for (const r of unmaskedRuns) {
    const a = emitDedupAlert(store, {
      dedupKey: `unmasked_pii_run:${r.id}`,
      severity: 'medium',
      title: `Unmasked PII export ${r.exportNumber} executed under waiver ${r.waiverId || 'none'}`,
      details: { runId: r.id, tenantId: r.tenantId, waiverId: r.waiverId },
      nowMs,
    });
    if (a) newAlerts.push(a);
  }

  // 5. Compute Governance Posture Score (0-100)
  const totalBlueprints = store.state.blueprints.length;
  const activeSchedules = store.state.schedules.filter((s) => !s.paused).length;
  const activeLinks = store.state.downloadLinks.filter((l) => l.status === 'active').length;
  const activeWaivers = store.state.waivers.filter((w) => w.status === 'approved').length;
  const auditCheck = store.verifyAuditChain();

  let score = 100;
  if (!auditCheck.valid) score -= 40;
  score -= Math.min(25, failedSchedules.length * 10);
  score -= Math.min(15, activeWaivers * 3);
  if (store.state.workspaceFreeze.frozen) score -= 5;
  score = Math.max(0, Math.min(100, score));

  const postureCert = signCertificate(
    'EXPS1',
    {
      workspaceName: store.state.workspaceName,
      postureScore: score,
      totalBlueprints,
      totalRuns: store.state.exportRuns.length,
      activeSchedules,
      failedSchedules: failedSchedules.length,
      activeDownloadLinks: activeLinks,
      activePiiWaivers: activeWaivers,
      auditChainValid: auditCheck.valid,
      sweptAt: now.toISOString(),
    },
    store.state.signingKeys.active
  );

  store.state.postureCerts.push(postureCert);
  if (store.state.postureCerts.length > 50) {
    store.state.postureCerts = store.state.postureCerts.slice(-50);
  }

  store.appendAudit({
    action: 'radar.swept',
    actor,
    resourceType: 'radar',
    resourceId: postureCert.certId,
    details: {
      postureScore: score,
      newAlertsCount: newAlerts.length,
      expiredWaiversCount,
      expiredLinksCount,
    },
  });
  store.save();

  return {
    sweptAt: now.toISOString(),
    postureScore: score,
    newAlertsCount: newAlerts.length,
    newAlerts,
    expiredWaiversCount,
    expiredLinksCount,
    postureCert,
  };
}

module.exports = { runRadarSweep };
