'use strict';

const { compileFootnoteDisclosures } = require('./ledger-engine');
const { signCertificate, appendAudit, actorLabel } = require('./security');

function daysBetweenIso(fromDateStr, toDateStr) {
  const a = Date.parse(fromDateStr);
  const b = Date.parse(toDateStr);
  if (Number.isNaN(a) || Number.isNaN(b)) return null;
  return Math.round((b - a) / 86400000);
}

function runRadarSweep(state, options = {}, actor = 'system') {
  const asOfPeriodYm = String(options.asOfPeriodYm || '2026-12');
  const referenceDateIso = String(options.referenceDate || `${asOfPeriodYm}-15`);
  const forceCertificate = Boolean(options.forceCertificate);
  const filterEntityId = options.entityId || null;

  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];

  const entities = (state.entities || []).filter((e) => !filterEntityId || e.id === filterEntityId);
  const alerts = [];
  const entitySummaries = [];

  for (const entity of entities) {
    const disclosures = compileFootnoteDisclosures(state, entity.id, asOfPeriodYm);
    const entityLeases = (state.leases || []).filter((l) => l.entityId === entity.id);
    const totalLiab = disclosures.balanceSheetSummary.totalLeaseLiabilityCents;
    const cap = Number(entity.leaseLiabilityCovenantCapCents || 0);
    const covenantUtilizationBps = cap > 0 ? Math.round((totalLiab / cap) * 10000) : 0;

    let entityAlertCount = 0;

    // 1. Debt / Lease Liability Covenant Radar
    if (cap > 0 && totalLiab > cap) {
      entityAlertCount++;
      alerts.push({
        severity: 'CRITICAL',
        code: 'COVENANT_CAP_BREACHED',
        entityId: entity.id,
        entityName: entity.name,
        message: `Total Lease Liability ($${(totalLiab / 100).toFixed(2)}) exceeds covenant cap ($${(cap / 100).toFixed(2)})`,
        totalLeaseLiabilityCents: totalLiab,
        covenantCapCents: cap,
        utilizationBps: covenantUtilizationBps,
      });
    } else if (cap > 0 && covenantUtilizationBps >= 8500) {
      entityAlertCount++;
      alerts.push({
        severity: 'WARNING',
        code: 'COVENANT_CAP_APPROACHING',
        entityId: entity.id,
        entityName: entity.name,
        message: `Lease liability covenant utilization at ${(covenantUtilizationBps / 100).toFixed(2)}%`,
        utilizationBps: covenantUtilizationBps,
      });
    }

    // 2. Renewal option notice deadline radar (90 / 60 / 30 days)
    for (const lease of entityLeases) {
      if (lease.status !== 'ACTIVE') continue;
      if (lease.renewalNoticeDate) {
        const days = daysBetweenIso(referenceDateIso, lease.renewalNoticeDate);
        if (days !== null && days >= 0 && days <= 90) {
          entityAlertCount++;
          alerts.push({
            severity: days <= 30 ? 'CRITICAL' : 'WARNING',
            code: 'RENEWAL_NOTICE_DEADLINE',
            entityId: entity.id,
            leaseId: lease.id,
            contractCode: lease.contractCode,
            daysRemaining: days,
            renewalNoticeDate: lease.renewalNoticeDate,
            message: `${lease.contractCode} renewal notice deadline in ${days} day(s) (${lease.renewalNoticeDate})`,
          });
        }
      }

      // 3. Pending material modifications awaiting dual-control approval
      for (const mod of lease.modifications || []) {
        if (mod.status === 'PENDING_APPROVAL') {
          entityAlertCount++;
          alerts.push({
            severity: 'HIGH',
            code: 'PENDING_MODIFICATION_APPROVAL',
            entityId: entity.id,
            leaseId: lease.id,
            modificationId: mod.id,
            effectivePeriodYm: mod.effectivePeriodYm,
            message: `Material ${mod.modificationType} on ${lease.contractCode} (${mod.effectivePeriodYm}) awaits Dual-Control CFO approval`,
          });
        }
      }
    }

    // 4. Period close status check for asOfPeriodYm
    const closeRec = (state.periodCloses || []).find(
      (c) => c.entityId === entity.id && c.periodYm === asOfPeriodYm
    );
    const periodLocked = Boolean(closeRec && closeRec.status === 'LOCKED');
    if (!periodLocked) {
      entityAlertCount++;
      alerts.push({
        severity: 'WARNING',
        code: 'PERIOD_CLOSE_UNLOCKED',
        entityId: entity.id,
        periodYm: asOfPeriodYm,
        message: `Reporting period ${asOfPeriodYm} is not locked (${closeRec ? closeRec.status : 'NOT_SUBMITTED'})`,
      });
    }

    entitySummaries.push({
      entityId: entity.id,
      entityName: entity.name,
      leaseCount: entityLeases.length,
      totalRouAssetCents: disclosures.balanceSheetSummary.totalRouAssetCents,
      totalLeaseLiabilityCents: totalLiab,
      covenantCapCents: cap,
      covenantUtilizationBps,
      periodLocked,
      alertCount: entityAlertCount,
    });
  }

  // 24-hour cooldown for LFPS1 Posture Snapshot Certificate (unless forceCertificate=true)
  const lastWithCert = [...state.radarHistory].reverse().find((r) => r.certificate);
  const nowMs = Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  const withinCooldown = lastWithCert && nowMs - Date.parse(lastWithCert.ts) < cooldownMs && !forceCertificate;

  let certificate = null;
  if (!withinCooldown) {
    certificate = signCertificate(state, 'LFPS1', {
      asOfPeriodYm,
      referenceDate: referenceDateIso,
      entityCount: entitySummaries.length,
      alertCount: alerts.length,
      criticalCount: alerts.filter((a) => a.severity === 'CRITICAL').length,
      entitySummaries,
    });
  }

  const sweep = {
    id: `rad_${Date.now().toString(36)}_${state.radarHistory.length + 1}`,
    ts: new Date().toISOString(),
    asOfPeriodYm,
    referenceDate: referenceDateIso,
    runBy: actorLabel(actor),
    entitySummaries,
    alerts,
    certificateCooldownActive: Boolean(withinCooldown),
    certificate,
  };

  state.radarHistory.push(sweep);
  if (state.radarHistory.length > 50) {
    state.radarHistory = state.radarHistory.slice(-50);
  }

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    entityId: filterEntityId,
    targetId: sweep.id,
    details: {
      asOfPeriodYm,
      alertCount: alerts.length,
      certificateIssued: Boolean(certificate),
    },
  });

  return sweep;
}

module.exports = { runRadarSweep };
