'use strict';

const { signCertificate, appendAudit } = require('./security');
const { listAllVampMetrics } = require('./vamp-engine');
const { computeDisputeAnalytics } = require('./dispute-engine');

const COOLDOWN_MS = 24 * 3600000;

function runRadarSweep(state, actor, options = {}) {
  const nowMs = Date.now();
  const force = Boolean(options.force);
  const vampList = listAllVampMetrics(state);
  const analytics = computeDisputeAnalytics(state);
  const alerts = [];
  const suppressedByCooldown = [];

  if (!state.radarCooldowns) state.radarCooldowns = {};

  function recordAlert(key, severity, category, merchantId, message) {
    const lastSent = state.radarCooldowns[key] || 0;
    if (!force && nowMs - lastSent < COOLDOWN_MS) {
      suppressedByCooldown.push({ key, severity, merchantId, message });
      return;
    }
    state.radarCooldowns[key] = nowMs;
    alerts.push({ key, severity, category, merchantId, message, detectedAt: new Date(nowMs).toISOString() });
  }

  for (const m of vampList) {
    if (m.visa.zone === 'EXCESSIVE_VAMP') {
      recordAlert(
        `vamp:excessive:${m.merchantId}`,
        'CRITICAL',
        'VAMP_EXCESSIVE',
        m.merchantId,
        `MID ${m.merchantId} net Visa VAMP ratio ${m.visa.netVampRatioBps} bps exceeds ${m.visa.excessiveThresholdBps} bps.`
      );
    } else if (m.visa.zone === 'EARLY_WARNING') {
      recordAlert(
        `vamp:warning:${m.merchantId}`,
        'HIGH',
        'VAMP_EARLY_WARNING',
        m.merchantId,
        `MID ${m.merchantId} net Visa VAMP ratio ${m.visa.netVampRatioBps} bps entered Early Warning zone.`
      );
    }
    if (m.mastercard.zone === 'ECM_EXCESSIVE' || m.mastercard.zone === 'HECM_HIGH_EXCESSIVE') {
      recordAlert(
        `mc:ecm:${m.merchantId}`,
        'CRITICAL',
        'MASTERCARD_ECM',
        m.merchantId,
        `MID ${m.merchantId} Mastercard chargeback ratio ${m.mastercard.netEcmRatioBps} bps breached ${m.mastercard.zone}.`
      );
    }
  }

  for (const d of state.disputes) {
    if (!['NEEDS_RESPONSE', 'EVIDENCE_DRAFTING', 'PENDING_APPROVAL'].includes(d.status)) continue;
    const msLeft = Date.parse(d.respondByAt) - nowMs;
    if (msLeft < 0) {
      recordAlert(
        `sla:overdue:${d.id}`,
        'CRITICAL',
        'DISPUTE_OVERDUE',
        d.merchantId,
        `Dispute ${d.externalDisputeId} (${d.network} ${d.reasonCode}) missed response deadline ${d.respondByAt}.`
      );
    } else if (msLeft <= 48 * 3600000) {
      recordAlert(
        `sla:urgent48h:${d.id}`,
        'HIGH',
        'DISPUTE_DUE_48H',
        d.merchantId,
        `Dispute ${d.externalDisputeId} due within 48h (${d.respondByAt}).`
      );
    }
  }

  const cert = signCertificate(state, 'CBPS1', {
    sweepAt: new Date(nowMs).toISOString(),
    midsScanned: vampList.length,
    criticalMidCount: vampList.filter((m) => m.overallStatus === 'CRITICAL_BREACH').length,
    warningMidCount: vampList.filter((m) => m.overallStatus === 'WARNING').length,
    openDisputes: analytics.openCount,
    overdueDisputes: analytics.overdueCount,
    winRateBps: analytics.winRateBps,
    totalRecoveredCents: analytics.totalRecoveredCents,
    newAlertCount: alerts.length,
    suppressedCount: suppressedByCooldown.length,
  });

  const sweepResult = {
    sweepAt: new Date(nowMs).toISOString(),
    midsScanned: vampList.length,
    alerts,
    suppressedByCooldown,
    postureCertificate: cert,
  };

  state.lastRadarSweep = sweepResult;
  appendAudit(state, {
    actor,
    action: 'RADAR_SWEEP_EXECUTED',
    resourceType: 'radar',
    resourceId: cert.certId,
    details: {
      midsScanned: vampList.length,
      newAlertCount: alerts.length,
      suppressedCount: suppressedByCooldown.length,
    },
  });

  return sweepResult;
}

module.exports = { runRadarSweep };
