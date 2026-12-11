'use strict';

const { randomId, actorLabel, appendAudit } = require('./security');
const { normalizeNetwork } = require('./network-engine');

function ensureMid(state, merchantId) {
  const mid = state.mids.find((m) => m.merchantId === String(merchantId));
  if (!mid) {
    const err = new Error(`Merchant MID not found: ${merchantId}`);
    err.status = 404;
    err.code = 'MID_NOT_FOUND';
    throw err;
  }
  return mid;
}

function registerMid(state, input, actor) {
  const {
    merchantId,
    dbaName,
    acquirerName = 'Stripe / Adyen Acquiring',
    mcc = '5734',
    currency = 'USD',
    vampWarningBps = 90,
    vampExcessiveBps = 150,
    vampMinEvents = 10,
    mcEcmBps = 150,
    mcHecmBps = 300,
    mcMinEvents = 10,
    rdrAutoRefundMaxCents = 5000,
    rdrProtectVampZone = true,
    highValueApprovalCents = 100000,
    monthlyStats = {},
  } = input || {};

  if (!merchantId || !dbaName) {
    const err = new Error('MID registration requires merchantId and dbaName.');
    err.status = 400;
    err.code = 'INVALID_MID_INPUT';
    throw err;
  }

  const existing = state.mids.find((m) => m.merchantId === String(merchantId));
  if (existing) {
    const err = new Error(`MID already registered: ${merchantId}`);
    err.status = 409;
    err.code = 'MID_ALREADY_EXISTS';
    throw err;
  }

  const mid = {
    merchantId: String(merchantId),
    dbaName: String(dbaName),
    acquirerName: String(acquirerName),
    mcc: String(mcc),
    currency: String(currency).toUpperCase(),
    thresholds: {
      vampWarningBps: Number(vampWarningBps) || 90,
      vampExcessiveBps: Number(vampExcessiveBps) || 150,
      vampMinEvents: Number(vampMinEvents) || 10,
      mcEcmBps: Number(mcEcmBps) || 150,
      mcHecmBps: Number(mcHecmBps) || 300,
      mcMinEvents: Number(mcMinEvents) || 10,
      enumerationExcessiveBps: 2000,
    },
    rdrPolicy: {
      enabled: true,
      autoRefundMaxCents: Math.max(0, Math.round(Number(rdrAutoRefundMaxCents) || 5000)),
      protectVampZone: Boolean(rdrProtectVampZone),
      elevatedZoneMaxCents: 15000,
    },
    highValueApprovalCents: Math.max(10000, Math.round(Number(highValueApprovalCents) || 100000)),
    monthlyStats: {
      period: monthlyStats.period || new Date().toISOString().slice(0, 7),
      visaSettledCount: Math.max(0, Math.round(Number(monthlyStats.visaSettledCount) || 0)),
      visaTc40FraudCount: Math.max(0, Math.round(Number(monthlyStats.visaTc40FraudCount) || 0)),
      visaTc15DisputeCount: Math.max(0, Math.round(Number(monthlyStats.visaTc15DisputeCount) || 0)),
      visaCe3DeflectedCount: Math.max(0, Math.round(Number(monthlyStats.visaCe3DeflectedCount) || 0)),
      visaRdrDeflectedCount: Math.max(0, Math.round(Number(monthlyStats.visaRdrDeflectedCount) || 0)),
      visaEnumeratedAuthCount: Math.max(0, Math.round(Number(monthlyStats.visaEnumeratedAuthCount) || 0)),
      visaTotalAuthCount: Math.max(0, Math.round(Number(monthlyStats.visaTotalAuthCount) || 0)),
      mcSettledCount: Math.max(0, Math.round(Number(monthlyStats.mcSettledCount) || 0)),
      mcChargebackCount: Math.max(0, Math.round(Number(monthlyStats.mcChargebackCount) || 0)),
      mcEthocaDeflectedCount: Math.max(0, Math.round(Number(monthlyStats.mcEthocaDeflectedCount) || 0)),
    },
    frozen: false,
    frozenReason: null,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  state.mids.push(mid);
  appendAudit(state, {
    actor,
    action: 'MID_REGISTERED',
    resourceType: 'mid',
    resourceId: mid.merchantId,
    details: { dbaName: mid.dbaName, mcc: mid.mcc, acquirerName: mid.acquirerName },
  });
  return mid;
}

function updateMidMonthlyStats(state, merchantId, patch, actor) {
  const mid = ensureMid(state, merchantId);
  const numericFields = [
    'visaSettledCount',
    'visaTc40FraudCount',
    'visaTc15DisputeCount',
    'visaCe3DeflectedCount',
    'visaRdrDeflectedCount',
    'visaEnumeratedAuthCount',
    'visaTotalAuthCount',
    'mcSettledCount',
    'mcChargebackCount',
    'mcEthocaDeflectedCount',
  ];
  if (patch.period) mid.monthlyStats.period = String(patch.period);
  for (const f of numericFields) {
    if (patch[f] !== undefined) {
      mid.monthlyStats[f] = Math.max(0, Math.round(Number(patch[f]) || 0));
    }
  }
  const metrics = computeMidVampMetrics(mid);
  appendAudit(state, {
    actor,
    action: 'MID_VAMP_STATS_UPDATED',
    resourceType: 'mid',
    resourceId: mid.merchantId,
    details: {
      period: mid.monthlyStats.period,
      netVampRatioBps: metrics.visa.netVampRatioBps,
      vampZone: metrics.visa.zone,
      mcEcmRatioBps: metrics.mastercard.netEcmRatioBps,
      mcZone: metrics.mastercard.zone,
    },
  });
  return { mid, metrics };
}

/**
 * Exact integer basis-point calculation (100 bps = 1.00%) for Visa VAMP & Mastercard ECM.
 */
function computeMidVampMetrics(mid) {
  const s = mid.monthlyStats;
  const t = mid.thresholds;

  const grossVisaEvents = s.visaTc40FraudCount + s.visaTc15DisputeCount;
  const deflectedVisaEvents = s.visaCe3DeflectedCount + s.visaRdrDeflectedCount;
  const netVisaEvents = Math.max(0, grossVisaEvents - deflectedVisaEvents);

  const grossVampRatioBps =
    s.visaSettledCount > 0 ? Math.round((grossVisaEvents * 10000) / s.visaSettledCount) : 0;
  const netVampRatioBps =
    s.visaSettledCount > 0 ? Math.round((netVisaEvents * 10000) / s.visaSettledCount) : 0;
  const savedVampBps = Math.max(0, grossVampRatioBps - netVampRatioBps);

  const enumerationRatioBps =
    s.visaTotalAuthCount > 0 ? Math.round((s.visaEnumeratedAuthCount * 10000) / s.visaTotalAuthCount) : 0;

  let visaZone = 'HEALTHY';
  if (netVisaEvents >= t.vampMinEvents && netVampRatioBps >= t.vampExcessiveBps) {
    visaZone = 'EXCESSIVE_VAMP';
  } else if (netVisaEvents >= Math.max(3, Math.floor(t.vampMinEvents / 2)) && netVampRatioBps >= t.vampWarningBps) {
    visaZone = 'EARLY_WARNING';
  }

  const enumerationAlert =
    s.visaEnumeratedAuthCount >= 50 && enumerationRatioBps >= t.enumerationExcessiveBps;

  // Estimated Visa VAMP excessive enforcement fee ($8 per net event when excessive)
  const estimatedVampFineCents = visaZone === 'EXCESSIVE_VAMP' ? netVisaEvents * 800 : 0;
  const avoidedVampFineCents = deflectedVisaEvents * 800;

  // Mastercard ECP / ECM / HECM
  const netMcChargebacks = Math.max(0, s.mcChargebackCount - s.mcEthocaDeflectedCount);
  const grossMcRatioBps =
    s.mcSettledCount > 0 ? Math.round((s.mcChargebackCount * 10000) / s.mcSettledCount) : 0;
  const netMcRatioBps =
    s.mcSettledCount > 0 ? Math.round((netMcChargebacks * 10000) / s.mcSettledCount) : 0;

  let mcZone = 'HEALTHY';
  if (netMcChargebacks >= t.mcMinEvents && netMcRatioBps >= t.mcHecmBps) {
    mcZone = 'HECM_HIGH_EXCESSIVE';
  } else if (netMcChargebacks >= t.mcMinEvents && netMcRatioBps >= t.mcEcmBps) {
    mcZone = 'ECM_EXCESSIVE';
  } else if (netMcChargebacks >= Math.max(3, Math.floor(t.mcMinEvents / 2)) && netMcRatioBps >= 100) {
    mcZone = 'EARLY_WARNING';
  }

  const headroomEventsToExcessive =
    s.visaSettledCount > 0
      ? Math.max(0, Math.floor((t.vampExcessiveBps * s.visaSettledCount) / 10000) - netVisaEvents)
      : 0;

  return {
    merchantId: mid.merchantId,
    dbaName: mid.dbaName,
    period: s.period,
    frozen: mid.frozen,
    visa: {
      settledCount: s.visaSettledCount,
      tc40FraudCount: s.visaTc40FraudCount,
      tc15DisputeCount: s.visaTc15DisputeCount,
      grossEvents: grossVisaEvents,
      ce3DeflectedCount: s.visaCe3DeflectedCount,
      rdrDeflectedCount: s.visaRdrDeflectedCount,
      netEvents: netVisaEvents,
      grossVampRatioBps,
      netVampRatioBps,
      savedVampBps,
      warningThresholdBps: t.vampWarningBps,
      excessiveThresholdBps: t.vampExcessiveBps,
      statutoryVisaEventThreshold: 1500,
      headroomEventsToExcessive,
      enumerationRatioBps,
      enumerationAlert,
      zone: visaZone,
      estimatedVampFineCents,
      avoidedVampFineCents,
    },
    mastercard: {
      settledCount: s.mcSettledCount,
      grossChargebacks: s.mcChargebackCount,
      ethocaDeflectedCount: s.mcEthocaDeflectedCount,
      netChargebacks: netMcChargebacks,
      grossEcmRatioBps: grossMcRatioBps,
      netEcmRatioBps: netMcRatioBps,
      ecmThresholdBps: t.mcEcmBps,
      hecmThresholdBps: t.mcHecmBps,
      zone: mcZone,
    },
    overallStatus:
      visaZone === 'EXCESSIVE_VAMP' || mcZone === 'ECM_EXCESSIVE' || mcZone === 'HECM_HIGH_EXCESSIVE' || enumerationAlert
        ? 'CRITICAL_BREACH'
        : visaZone === 'EARLY_WARNING' || mcZone === 'EARLY_WARNING'
          ? 'WARNING'
          : 'HEALTHY',
  };
}

/**
 * Evaluates an incoming Verifi RDR or Mastercard Ethoca pre-dispute alert
 * and automatically deflects (refunds) or escalates to representment.
 */
function processPreDisputeAlert(state, input, actor) {
  const {
    externalAlertId,
    merchantId,
    provider = 'VERIFI_RDR',
    network = 'VISA',
    reasonCode = '10.4',
    amountCents,
    currency = 'USD',
    cardLast4 = '4242',
  } = input || {};

  if (!externalAlertId || !merchantId) {
    const err = new Error('Pre-dispute alert requires externalAlertId and merchantId.');
    err.status = 400;
    err.code = 'INVALID_ALERT_INPUT';
    throw err;
  }

  const existing = state.preDisputeAlerts.find((a) => a.externalAlertId === String(externalAlertId));
  if (existing) {
    return { alert: existing, idempotentReplay: true };
  }

  const mid = ensureMid(state, merchantId);
  const normNet = normalizeNetwork(network);
  const amt = Math.max(0, Math.round(Number(amountCents) || 0));
  const metricsBefore = computeMidVampMetrics(mid);

  const inElevatedVamp =
    metricsBefore.visa.zone === 'EARLY_WARNING' ||
    metricsBefore.visa.zone === 'EXCESSIVE_VAMP' ||
    metricsBefore.mastercard.zone !== 'HEALTHY';

  let action = 'ESCALATE_TO_REPRESENTMENT';
  let decisionReason = 'Amount exceeds auto-refund threshold while MID VAMP ratio is healthy.';

  if (mid.rdrPolicy.enabled) {
    if (amt <= mid.rdrPolicy.autoRefundMaxCents) {
      action = 'AUTO_REFUND_DEFLECTED';
      decisionReason = `Auto-refunded (${amt} cents <= ${mid.rdrPolicy.autoRefundMaxCents} cent RDR threshold) to prevent formal chargeback & VAMP hit.`;
    } else if (mid.rdrPolicy.protectVampZone && inElevatedVamp && amt <= mid.rdrPolicy.elevatedZoneMaxCents) {
      action = 'AUTO_REFUND_VAMP_SHIELD';
      decisionReason = `MID in ${metricsBefore.overallStatus} zone; VAMP Shield auto-refunded (${amt} cents <= ${mid.rdrPolicy.elevatedZoneMaxCents} cents) to protect acquiring MID.`;
    }
  }

  if (action.startsWith('AUTO_REFUND')) {
    if (normNet === 'VISA') {
      mid.monthlyStats.visaRdrDeflectedCount += 1;
    } else if (normNet === 'MASTERCARD') {
      mid.monthlyStats.mcEthocaDeflectedCount += 1;
    }
  }

  const metricsAfter = computeMidVampMetrics(mid);
  const alert = {
    id: randomId('rdr', 6),
    externalAlertId: String(externalAlertId),
    merchantId: mid.merchantId,
    provider: String(provider).toUpperCase(),
    network: normNet,
    reasonCode: String(reasonCode).toUpperCase(),
    amountCents: amt,
    currency: String(currency).toUpperCase(),
    cardLast4: String(cardLast4).slice(-4),
    action,
    decisionReason,
    vampRatioBeforeBps: metricsBefore.visa.netVampRatioBps,
    vampRatioAfterBps: metricsAfter.visa.netVampRatioBps,
    processedAt: new Date().toISOString(),
    processedBy: actorLabel(actor),
  };

  state.preDisputeAlerts.push(alert);
  appendAudit(state, {
    actor,
    action: 'PRE_DISPUTE_ALERT_PROCESSED',
    resourceType: 'pre_dispute_alert',
    resourceId: alert.id,
    details: {
      merchantId: mid.merchantId,
      provider: alert.provider,
      amountCents: amt,
      decision: action,
    },
  });

  return { alert, metricsAfter, idempotentReplay: false };
}

function listAllVampMetrics(state) {
  return state.mids.map((m) => computeMidVampMetrics(m));
}

module.exports = {
  ensureMid,
  registerMid,
  updateMidMonthlyStats,
  computeMidVampMetrics,
  processPreDisputeAlert,
  listAllVampMetrics,
};
