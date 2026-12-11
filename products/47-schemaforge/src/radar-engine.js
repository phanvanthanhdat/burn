'use strict';

const { formatUtcDate, diffDaysUtc, signEd25519Certificate } = require('./security');
const { dispatchWebhookEvent } = require('./webhook-engine');

function computeWorkspacePosture(store) {
  const today = formatUtcDate(Date.now());
  const apis = store.state.apis;
  const activeDeprecations = store.state.deprecations.filter((d) => d.status === 'ACTIVE');
  const pendingWaivers = store.state.waivers.filter((w) => w.status === 'PENDING');

  let imminentSunsets = 0;
  let overdueSunsets = 0;
  let unmigratedConsumerCount = 0;
  let totalArrAtRiskUsd = 0;
  const seenArrConsumers = new Set();

  for (const dep of activeDeprecations) {
    const daysLeft = diffDaysUtc(today, dep.sunsetDate);
    const unmigrated = dep.consumerMigrations.filter(
      (m) => m.status !== 'VERIFIED_MIGRATED' && m.status !== 'WAIVED'
    );
    unmigratedConsumerCount += unmigrated.length;
    for (const m of unmigrated) {
      if (!seenArrConsumers.has(m.consumerId)) {
        seenArrConsumers.add(m.consumerId);
        totalArrAtRiskUsd += Number(m.arrUsd || 0);
      }
    }
    if (daysLeft !== null && daysLeft < 0 && unmigrated.length > 0) {
      overdueSunsets += 1;
    } else if (daysLeft !== null && daysLeft <= 30 && unmigrated.length > 0) {
      imminentSunsets += 1;
    }
  }

  const lintScores = apis.map((a) => a.latestLintScore).filter((s) => typeof s === 'number');
  const avgLintScore = lintScores.length
    ? Math.round(lintScores.reduce((acc, s) => acc + s, 0) / lintScores.length)
    : 100;

  let postureScore = 100;
  postureScore -= overdueSunsets * 18;
  postureScore -= imminentSunsets * 8;
  postureScore -= pendingWaivers.length * 4;
  if (avgLintScore < 85) {
    postureScore -= Math.round((85 - avgLintScore) * 0.6);
  }
  postureScore = Math.max(0, Math.min(100, postureScore));

  const postureGrade =
    postureScore >= 90 ? 'A' : postureScore >= 80 ? 'B' : postureScore >= 70 ? 'C' : postureScore >= 55 ? 'D' : 'F';

  const breakingDiffsCount = store.state.diffs.filter((d) => d.breakingCount > 0).length;

  return {
    workspaceName: store.state.workspace.name,
    postureScore,
    postureGrade,
    totalApis: apis.length,
    totalVersions: store.state.versions.length,
    totalConsumers: store.state.consumers.length,
    activeDeprecations: activeDeprecations.length,
    imminentSunsets,
    overdueSunsets,
    unmigratedConsumerCount,
    totalArrAtRiskUsd,
    pendingWaivers: pendingWaivers.length,
    breakingDiffsCount,
    avgLintScore,
    vaultDocumentCount: store.state.vaultDocuments.length,
    certificateCount: store.state.certificates.length,
    activePortalCount: store.state.portals.filter((p) => !p.revoked).length,
    evaluatedAt: new Date().toISOString()
  };
}

function issuePostureCertificate(store, actorEmail = 'system') {
  const posture = computeWorkspacePosture(store);
  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('SFPS1', {
    workspaceId: store.state.workspace.id,
    workspaceName: posture.workspaceName,
    postureScore: posture.postureScore,
    postureGrade: posture.postureGrade,
    totalApis: posture.totalApis,
    totalVersions: posture.totalVersions,
    activeDeprecations: posture.activeDeprecations,
    overdueSunsets: posture.overdueSunsets,
    avgLintScore: posture.avgLintScore,
    issuedBy: actorEmail
  }, signingKey);

  store.state.certificates.push({
    certId: cert.certId,
    certType: 'SFPS1',
    apiSlug: 'workspace',
    resourceId: store.state.workspace.id,
    kid: cert.kid,
    issuedAt: cert.issuedAt,
    payloadSha256: cert.payloadSha256,
    token: cert.token,
    payload: cert.payload
  });

  store.appendAudit({
    action: 'certificate.posture.issued',
    actor: actorEmail,
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { postureScore: posture.postureScore, postureGrade: posture.postureGrade }
  });
  store.save();

  return { posture, certificate: cert };
}

/**
 * Idempotent 24h-cooldown Governance Radar Sweep.
 * Detects imminent/overdue RFC 8594 sunsets, unmigrated enterprise partners, and pending breaking waivers.
 */
async function runGovernanceSweep(store, { force = false, actorEmail = 'system', allowLocalTestWebhooks = false } = {}) {
  const nowMs = Date.now();
  const cooldownMs = 24 * 60 * 60 * 1000;
  const today = formatUtcDate(nowMs);
  const alerts = [];
  let suppressedByCooldown = 0;

  function canEmit(key) {
    if (force) return true;
    const lastTs = store.state.sweepState.cooldowns[key];
    if (lastTs && nowMs - lastTs < cooldownMs) {
      suppressedByCooldown += 1;
      return false;
    }
    return true;
  }

  for (const dep of store.state.deprecations) {
    if (dep.status !== 'ACTIVE') continue;
    const daysLeft = diffDaysUtc(today, dep.sunsetDate);
    const unmigrated = dep.consumerMigrations.filter(
      (m) => m.status !== 'VERIFIED_MIGRATED' && m.status !== 'WAIVED'
    );
    if (unmigrated.length === 0) continue;

    if (daysLeft !== null && daysLeft < 0) {
      const key = `sunset_overdue:${dep.id}`;
      if (canEmit(key)) {
        store.state.sweepState.cooldowns[key] = nowMs;
        const alert = {
          eventType: 'deprecation.sunset_overdue',
          severity: 'CRITICAL',
          apiSlug: dep.apiSlug,
          deprecationId: dep.id,
          endpoint: dep.endpoint,
          sunsetDate: dep.sunsetDate,
          daysUntilSunset: daysLeft,
          unmigratedCount: unmigrated.length,
          arrAtRiskUsd: unmigrated.reduce((acc, m) => acc + Number(m.arrUsd || 0), 0)
        };
        alerts.push(alert);
        await dispatchWebhookEvent(store, alert.eventType, alert, { allowLocalTestWebhooks });
      }
    } else if (daysLeft !== null && daysLeft <= 30) {
      const key = `sunset_imminent:${dep.id}`;
      if (canEmit(key)) {
        store.state.sweepState.cooldowns[key] = nowMs;
        const alert = {
          eventType: 'deprecation.sunset_imminent',
          severity: daysLeft <= 7 ? 'CRITICAL' : 'HIGH',
          apiSlug: dep.apiSlug,
          deprecationId: dep.id,
          endpoint: dep.endpoint,
          sunsetDate: dep.sunsetDate,
          daysUntilSunset: daysLeft,
          unmigratedCount: unmigrated.length,
          arrAtRiskUsd: unmigrated.reduce((acc, m) => acc + Number(m.arrUsd || 0), 0)
        };
        alerts.push(alert);
        await dispatchWebhookEvent(store, alert.eventType, alert, { allowLocalTestWebhooks });
      }
    }
  }

  for (const w of store.state.waivers) {
    if (w.status !== 'PENDING') continue;
    const key = `waiver_pending:${w.id}`;
    if (canEmit(key)) {
      store.state.sweepState.cooldowns[key] = nowMs;
      const alert = {
        eventType: 'waiver.pending_approval',
        severity: w.arrAtRiskUsd >= 50_000 ? 'HIGH' : 'MEDIUM',
        apiSlug: w.apiSlug,
        waiverId: w.id,
        targetVersion: w.targetVersion,
        breakingCount: w.breakingCount,
        arrAtRiskUsd: w.arrAtRiskUsd
      };
      alerts.push(alert);
      await dispatchWebhookEvent(store, alert.eventType, alert, { allowLocalTestWebhooks });
    }
  }

  store.state.sweepState.lastSweepAt = new Date(nowMs).toISOString();
  store.appendAudit({
    action: 'radar.sweep.executed',
    actor: actorEmail,
    resourceType: 'radar',
    resourceId: store.state.workspace.id,
    details: { alertsEmitted: alerts.length, suppressedByCooldown, force: Boolean(force) }
  });
  store.save();

  return {
    sweptAt: store.state.sweepState.lastSweepAt,
    alertsEmitted: alerts.length,
    suppressedByCooldown,
    alerts
  };
}

module.exports = {
  computeWorkspacePosture,
  issuePostureCertificate,
  runGovernanceSweep
};
