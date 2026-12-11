'use strict';

const { parseIsoTimestampMs, signEd25519Certificate } = require('./security');

function actorEmail(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.email || actor.name || actor.id || 'system');
}

function getCadenceDays(service, workspace) {
  if (service.tier === 'tier-0') return workspace.defaultTier0CadenceDays;
  if (service.tier === 'tier-1') return workspace.defaultTier1CadenceDays;
  return workspace.defaultTier2CadenceDays;
}

function computeWorkspaceReadiness(store, nowMs = Date.now()) {
  const workspace = store.state.workspace;
  const services = store.state.services;
  const gameDays = store.state.gameDays;
  const actionItems = store.state.actionItems;
  const waivers = store.state.waivers;

  const alerts = [];
  const serviceSummaries = [];
  let compliantServicesCount = 0;
  let tier0Total = 0;
  let tier0Compliant = 0;

  for (const svc of services) {
    if (svc.tier === 'tier-0') {
      tier0Total += 1;
    }

    const cadenceDays = getCadenceDays(svc, workspace);
    const verifiedGds = gameDays
      .filter(
        (gd) =>
          gd.serviceSlug === svc.slug &&
          gd.status === 'completed' &&
          gd.steadyStateRecovered === true &&
          gd.rollbackVerified === true &&
          Boolean(gd.completionCertId)
      )
      .sort(
        (a, b) =>
          (parseIsoTimestampMs(b.completedAt) || 0) - (parseIsoTimestampMs(a.completedAt) || 0)
      );

    const latestGd = verifiedGds[0] || null;
    const latestMs = latestGd ? parseIsoTimestampMs(latestGd.completedAt) : null;
    const daysSinceLastGameDay =
      latestMs !== null
        ? Math.max(0, Math.round(((nowMs - latestMs) / 86400000) * 100) / 100)
        : null;

    const cadenceCompliant = Boolean(
      latestGd && daysSinceLastGameDay !== null && daysSinceLastGameDay <= cadenceDays
    );

    const openCriticalHigh = actionItems.filter(
      (a) =>
        a.serviceSlug === svc.slug &&
        a.status === 'open' &&
        (a.severity === 'critical' || a.severity === 'high')
    );

    const serviceCompliant = cadenceCompliant && openCriticalHigh.length === 0;
    if (serviceCompliant) {
      compliantServicesCount += 1;
      if (svc.tier === 'tier-0') {
        tier0Compliant += 1;
      }
    }

    if (!cadenceCompliant) {
      alerts.push({
        alertKey: `cadence:${svc.slug}`,
        severity: svc.tier === 'tier-0' ? 'critical' : 'high',
        code: latestGd ? 'CADENCE_OVERDUE' : 'NEVER_TESTED',
        serviceSlug: svc.slug,
        message: latestGd
          ? `Service "${svc.slug}" (${svc.tier}) is overdue for resilience testing (${daysSinceLastGameDay}d > ${cadenceDays}d cadence)`
          : `Service "${svc.slug}" (${svc.tier}) has no verified resilience GameDay on record`,
      });
    }

    if (openCriticalHigh.length > 0) {
      const hasCritical = openCriticalHigh.some((a) => a.severity === 'critical');
      alerts.push({
        alertKey: `findings:${svc.slug}`,
        severity: hasCritical ? 'critical' : 'high',
        code: 'OPEN_CRITICAL_FINDINGS',
        serviceSlug: svc.slug,
        message: `Service "${svc.slug}" has ${openCriticalHigh.length} open critical/high resilience finding(s)`,
      });
    }

    serviceSummaries.push({
      serviceSlug: svc.slug,
      name: svc.name,
      tier: svc.tier,
      environment: svc.environment,
      cadenceDays,
      daysSinceLastGameDay,
      cadenceCompliant,
      openCriticalFindingsCount: openCriticalHigh.length,
      compliant: serviceCompliant,
      latestGameDayId: latestGd ? latestGd.id : null,
      latestGameDayCertId: latestGd ? latestGd.completionCertId : null,
    });
  }

  const pendingWaivers = waivers.filter((w) => w.status === 'pending');
  for (const waiver of pendingWaivers) {
    alerts.push({
      alertKey: `waiver:${waiver.id}`,
      severity: 'medium',
      code: 'PENDING_WAIVER_APPROVAL',
      serviceSlug: waiver.serviceSlug,
      message: `Dual-Control waiver ${waiver.id} for "${waiver.serviceSlug}" is awaiting independent approval`,
    });
  }

  const completedGameDays = gameDays.filter((g) => g.status === 'completed');
  const abortedGameDays = gameDays.filter((g) => g.status === 'aborted');
  const runningGameDays = gameDays.filter((g) => g.status === 'running');
  const finishedCount = completedGameDays.length + abortedGameDays.length;
  const abortRatePct =
    finishedCount > 0 ? Math.round((abortedGameDays.length / finishedCount) * 100) : 0;

  if (finishedCount >= 2 && abortRatePct >= 40) {
    alerts.push({
      alertKey: 'workspace:high_abort_rate',
      severity: 'high',
      code: 'HIGH_GAMEDAY_ABORT_RATE',
      serviceSlug: null,
      message: `Recent GameDay abort rate is elevated (${abortRatePct}% across ${finishedCount} finished runs)`,
    });
  }

  if (workspace.globalKillSwitchActive) {
    alerts.push({
      alertKey: 'workspace:global_kill_switch',
      severity: 'critical',
      code: 'GLOBAL_KILL_SWITCH_ACTIVE',
      serviceSlug: null,
      message: `Global chaos kill-switch is active: ${workspace.globalKillSwitchReason || 'emergency halt'}`,
    });
  }

  const openActionItems = actionItems.filter((a) => a.status === 'open');
  const openCriticalCount = openActionItems.filter((a) => a.severity === 'critical').length;
  const openHighCount = openActionItems.filter((a) => a.severity === 'high').length;

  let readinessScore;
  if (services.length === 0) {
    readinessScore = workspace.globalKillSwitchActive ? 25 : 50;
  } else {
    const cadenceCompliantCount = serviceSummaries.filter((s) => s.cadenceCompliant).length;
    const coverageScore = Math.round((cadenceCompliantCount / services.length) * 70);
    let governanceScore = 30;
    governanceScore -= Math.min(20, openCriticalCount * 10 + openHighCount * 5);
    governanceScore -= Math.min(10, pendingWaivers.length * 2);
    if (finishedCount >= 2 && abortRatePct >= 40) {
      governanceScore -= 10;
    }
    if (workspace.globalKillSwitchActive) {
      governanceScore -= 25;
    }
    readinessScore = Math.max(0, Math.min(100, coverageScore + governanceScore));
  }

  const verifiedCompleted = completedGameDays.filter(
    (g) => g.steadyStateRecovered === true && g.rollbackVerified === true && Boolean(g.completionCertId)
  );
  const prodVerified = verifiedCompleted.filter((g) => g.environment === 'production');
  const tier0Verified = verifiedCompleted.filter((g) => g.tier === 'tier-0');

  const doraControlsStatus = [
    {
      controlId: 'DORA-ART24',
      framework: 'EU DORA',
      title: 'Digital Operational Resilience Testing Programme',
      status:
        services.length > 0 && compliantServicesCount === services.length
          ? 'compliant'
          : verifiedCompleted.length > 0
            ? 'partial'
            : 'non_compliant',
      evidenceCount: verifiedCompleted.length,
      summary: `${compliantServicesCount}/${services.length} services compliant with cadence and finding gates.`,
    },
    {
      controlId: 'DORA-ART25',
      framework: 'EU DORA',
      title: 'Testing of ICT Tools and Systems',
      status:
        prodVerified.length > 0 && openCriticalCount === 0
          ? 'compliant'
          : prodVerified.length > 0
            ? 'partial'
            : 'non_compliant',
      evidenceCount: prodVerified.length,
      summary: `${prodVerified.length} verified production fault-injection GameDay certificate(s) recorded.`,
    },
    {
      controlId: 'DORA-ART26-TLPT',
      framework: 'EU DORA',
      title: 'Advanced Tier-0 Threat-Led & Resilience Testing',
      status:
        tier0Total === 0 || (tier0Compliant === tier0Total && tier0Verified.length > 0)
          ? tier0Total === 0
            ? 'partial'
            : 'compliant'
          : tier0Verified.length > 0
            ? 'partial'
            : 'non_compliant',
      evidenceCount: tier0Verified.length,
      summary: `${tier0Compliant}/${tier0Total} Tier-0 services fully verified under DORA cadence.`,
    },
    {
      controlId: 'SOC2-A1.2',
      framework: 'SOC 2 Type II',
      title: 'Environmental Protections, Guardrails & Kill-Switch Controls',
      status:
        !workspace.globalKillSwitchActive &&
        (store.state.waivers.some((w) => w.status === 'approved') ||
          verifiedCompleted.length > 0 ||
          abortedGameDays.length > 0)
          ? 'compliant'
          : 'partial',
      evidenceCount:
        abortedGameDays.length + store.state.waivers.filter((w) => w.status === 'approved').length,
      summary: workspace.globalKillSwitchActive
        ? 'Global panic kill-switch currently active; resilience operations halted.'
        : 'Automated guardrail abort, freeze windows, and Dual-Control waiver enforcement active.',
    },
    {
      controlId: 'SOC2-A1.3',
      framework: 'SOC 2 Type II',
      title: 'Recovery Plan Testing & Rollback Verification',
      status:
        verifiedCompleted.length > 0 && openCriticalCount + openHighCount === 0
          ? 'compliant'
          : verifiedCompleted.length > 0
            ? 'partial'
            : 'non_compliant',
      evidenceCount: verifiedCompleted.length,
      summary: `${verifiedCompleted.length} rollback-verified recovery test(s); ${openCriticalCount + openHighCount} open critical/high finding(s).`,
    },
    {
      controlId: 'ISO22301-8.5',
      framework: 'ISO 22301',
      title: 'Business Continuity Exercising and Testing Programme',
      status:
        services.length > 0 && compliantServicesCount === services.length
          ? 'compliant'
          : gameDays.length > 0
            ? 'partial'
            : 'non_compliant',
      evidenceCount: store.state.certificates.length,
      summary: `${gameDays.length} total GameDays scheduled/executed; ${store.state.certificates.length} Ed25519 evidence certificate(s) issued.`,
    },
  ];

  const grade =
    readinessScore >= 90
      ? 'A'
      : readinessScore >= 75
        ? 'B'
        : readinessScore >= 60
          ? 'C'
          : readinessScore >= 40
            ? 'D'
            : 'F';

  return {
    workspaceId: workspace.id,
    workspaceName: workspace.name,
    organizationName: workspace.organizationName,
    doraTier: workspace.doraTier,
    evaluatedAt: new Date(nowMs).toISOString(),
    readinessScore,
    grade,
    globalKillSwitchActive: Boolean(workspace.globalKillSwitchActive),
    metrics: {
      totalServices: services.length,
      compliantServicesCount,
      nonCompliantServicesCount: services.length - compliantServicesCount,
      totalGameDays: gameDays.length,
      completedGameDaysCount: completedGameDays.length,
      abortedGameDaysCount: abortedGameDays.length,
      runningGameDaysCount: runningGameDays.length,
      abortRatePct,
      openActionItemsCount: openActionItems.length,
      openCriticalHighFindingsCount: openCriticalCount + openHighCount,
      pendingWaiversCount: pendingWaivers.length,
      certificatesIssuedCount: store.state.certificates.length,
    },
    services: serviceSummaries,
    alerts,
    doraControlsStatus,
  };
}

function runResilienceSweep(store, opts = {}, actor = 'system') {
  const nowMs = Number(opts.nowMs) || Date.now();
  const cooldownMs = Number(opts.cooldownMs ?? 86400000);
  const readiness = computeWorkspaceReadiness(store, nowMs);

  if (!store.state.sweepState) {
    store.state.sweepState = { lastSweepAt: null, cooldowns: {} };
  }
  if (!store.state.sweepState.cooldowns) {
    store.state.sweepState.cooldowns = {};
  }

  const cooldowns = store.state.sweepState.cooldowns;
  const newAlerts = [];
  let suppressedCount = 0;

  for (const alert of readiness.alerts) {
    const lastTs = cooldowns[alert.alertKey] ? parseIsoTimestampMs(cooldowns[alert.alertKey]) : null;
    if (lastTs !== null && nowMs - lastTs < cooldownMs) {
      suppressedCount += 1;
    } else {
      newAlerts.push(alert);
      cooldowns[alert.alertKey] = new Date(nowMs).toISOString();
    }
  }

  const sweptAt = new Date(nowMs).toISOString();
  store.state.sweepState.lastSweepAt = sweptAt;

  const operator = actorEmail(actor);
  store.appendAudit('RESILIENCE_SWEEP_EXECUTED', operator, {
    sweptAt,
    readinessScore: readiness.readinessScore,
    totalAlerts: readiness.alerts.length,
    newAlertsCount: newAlerts.length,
    suppressedCount,
  });
  store.save();

  return {
    sweptAt,
    readiness,
    newAlerts,
    suppressedCount,
  };
}

function issueWorkspacePostureCertificate(store, actor = 'system') {
  const readiness = computeWorkspaceReadiness(store);
  const operator = actorEmail(actor);
  const signingKey = store.getActiveSigningKey();

  const certificate = signEd25519Certificate(
    'CFPS1',
    {
      workspaceId: readiness.workspaceId,
      workspaceName: readiness.workspaceName,
      organizationName: readiness.organizationName,
      doraTier: readiness.doraTier,
      readinessScore: readiness.readinessScore,
      grade: readiness.grade,
      globalKillSwitchActive: readiness.globalKillSwitchActive,
      metrics: readiness.metrics,
      doraControlsStatus: readiness.doraControlsStatus,
      issuedBy: operator,
    },
    signingKey
  );

  store.recordCertificate(certificate);
  store.appendAudit('POSTURE_CERTIFICATE_ISSUED', operator, {
    certId: certificate.certId,
    readinessScore: readiness.readinessScore,
    grade: readiness.grade,
  });
  store.save();

  return { readiness, certificate };
}

module.exports = {
  computeWorkspaceReadiness,
  runResilienceSweep,
  issueWorkspacePostureCertificate,
};
