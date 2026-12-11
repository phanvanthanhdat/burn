'use strict';

const { appendAudit } = require('./security');

function scanPeriodicRadar(state) {
  const nowMs = Date.now();
  const soonWindowMs = 30 * 86400 * 1000;
  const staleDocMs = 365 * 86400 * 1000;

  const overdueReviews = [];
  const dueSoonReviews = [];
  const staleDocuments = [];
  const openPkycAlerts = [];

  for (const app of state.applications) {
    if (app.status === 'APPROVED' && app.periodicReviewDueAt) {
      const dueMs = Date.parse(app.periodicReviewDueAt);
      const diffDays = Math.round((dueMs - nowMs) / 86400000);
      const riskTier = app.lastAssessment ? app.lastAssessment.risk.riskTier : 'MEDIUM';
      if (dueMs < nowMs) {
        overdueReviews.push({
          applicationId: app.id,
          legalName: app.legalName,
          riskTier,
          periodicReviewDueAt: app.periodicReviewDueAt,
          daysOverdue: Math.abs(diffDays),
          severity: riskTier === 'HIGH' ? 'CRITICAL' : 'HIGH',
        });
      } else if (dueMs - nowMs <= soonWindowMs) {
        dueSoonReviews.push({
          applicationId: app.id,
          legalName: app.legalName,
          riskTier,
          periodicReviewDueAt: app.periodicReviewDueAt,
          daysRemaining: diffDays,
        });
      }
    }

    for (const doc of app.documents || []) {
      const upMs = Date.parse(doc.uploadedAt);
      if (Number.isFinite(upMs) && nowMs - upMs > staleDocMs) {
        staleDocuments.push({
          applicationId: app.id,
          legalName: app.legalName,
          docId: doc.id,
          docType: doc.docType,
          uploadedAt: doc.uploadedAt,
        });
      }
    }

    for (const trig of app.pkycTriggers || []) {
      if (!trig.resolved) {
        openPkycAlerts.push({
          applicationId: app.id,
          legalName: app.legalName,
          triggerId: trig.id,
          triggerType: trig.triggerType,
          summary: trig.summary,
          triggeredAt: trig.triggeredAt,
        });
      }
    }
  }

  const expiredWaivers = [];
  for (const w of state.waivers || []) {
    if (w.status === 'APPROVED' && Date.parse(w.expiresAt) <= nowMs) {
      expiredWaivers.push({
        waiverId: w.id,
        applicationId: w.applicationId,
        legalName: w.legalName,
        expiresAt: w.expiresAt,
      });
    }
  }

  return {
    scannedAt: new Date().toISOString(),
    summary: {
      overdueCount: overdueReviews.length,
      dueSoonCount: dueSoonReviews.length,
      expiredWaiversCount: expiredWaivers.length,
      staleDocumentsCount: staleDocuments.length,
      openPkycAlertsCount: openPkycAlerts.length,
      requiresImmediateAction: overdueReviews.length > 0 || expiredWaivers.length > 0 || openPkycAlerts.length > 0,
    },
    overdueReviews,
    dueSoonReviews,
    expiredWaivers,
    staleDocuments,
    openPkycAlerts,
  };
}

function runRadarSweep(state, actor) {
  const report = scanPeriodicRadar(state);
  appendAudit(state, {
    actor,
    action: 'PERIODIC_RADAR_SWEPT',
    resourceType: 'radar',
    resourceId: 'global',
    details: report.summary,
  });
  return report;
}

module.exports = {
  scanPeriodicRadar,
  runRadarSweep,
};
