'use strict';

const { appendAudit } = require('./security');
const { listAllNexusStatuses } = require('./nexus-engine');
const { listReturns } = require('./filing-engine');
const { listExemptions } = require('./exemption-engine');
const { evaluateComplianceGate } = require('./governance-engine');

function runRadarSweep(state, actor) {
  const nowIso = new Date().toISOString();
  const nexusList = listAllNexusStatuses(state);
  const returns = listReturns(state);
  const exemptions = listExemptions(state);
  const gate = evaluateComplianceGate(state);

  const unregisteredExceeded = nexusList.filter((n) => n.status === 'THRESHOLD_EXCEEDED_UNREGISTERED');
  const approaching80 = nexusList.filter((n) => n.status === 'APPROACHING_80');
  const overdueReturns = returns.filter((r) => r.effectiveStatus === 'OVERDUE');
  const pendingApprovalReturns = returns.filter((r) => r.effectiveStatus === 'PENDING_APPROVAL');
  const expiringOrExpiredExemptions = exemptions.filter(
    (e) => e.effectiveStatus === 'EXPIRED' || e.effectiveStatus === 'EXPIRING_30D'
  );

  const totalExposureCents = nexusList.reduce((sum, n) => sum + n.totalExposureCents, 0);

  const report = {
    sweptAt: nowIso,
    gateDecision: gate.decision,
    summary: {
      requiresImmediateAction: gate.decision === 'BLOCK' || approaching80.length > 0 || expiringOrExpiredExemptions.length > 0,
      unregisteredExceededCount: unregisteredExceeded.length,
      approaching80Count: approaching80.length,
      overdueReturnsCount: overdueReturns.length,
      pendingApprovalReturnsCount: pendingApprovalReturns.length,
      expiringExemptionsCount: expiringOrExpiredExemptions.length,
      totalExposureCents,
    },
    alerts: {
      unregisteredExceeded: unregisteredExceeded.map((n) => ({
        code: n.code,
        name: n.name,
        saasTaxable: n.saasTaxable,
        grossSalesCents: n.grossSalesCents,
        thresholdCents: n.thresholdCents,
        txCount: n.nexusRelevantTxCount,
        totalExposureCents: n.totalExposureCents,
      })),
      approaching80: approaching80.map((n) => ({
        code: n.code,
        name: n.name,
        effectivePctBps: n.effectivePctBps,
        grossSalesCents: n.grossSalesCents,
        thresholdCents: n.thresholdCents,
      })),
      overdueReturns: overdueReturns.map((r) => ({
        id: r.id,
        jurisdictionCode: r.jurisdictionCode,
        periodKey: r.periodKey,
        dueDate: r.dueDate,
        taxCollectedCents: r.taxCollectedCents,
      })),
      expiringExemptions: expiringOrExpiredExemptions.map((e) => ({
        id: e.id,
        customerName: e.customerName,
        jurisdictionCode: e.jurisdictionCode,
        effectiveStatus: e.effectiveStatus,
        expiresAt: e.expiresAt,
      })),
    },
  };

  state.lastRadarSweepAt = nowIso;
  appendAudit(state, {
    actor,
    action: 'TAX_RADAR_SWEEP_EXECUTED',
    resourceType: 'radar',
    resourceId: 'global',
    details: report.summary,
  });

  return report;
}

module.exports = { runRadarSweep };
