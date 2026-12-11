'use strict';

const { signEd25519Certificate, appendAudit, verifyAuditChain } = require('./security');
const { evaluateDpiaTriggers, evaluateTransferRisk, evaluateRetentionStatus, daysBetweenUtc } = require('./privacy-engine');
const { evaluateActivityLaunchGate, getActiveEd25519Key } = require('./ropa-engine');

function scoreToGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 88) return 'A';
  if (score >= 80) return 'B+';
  if (score >= 70) return 'B';
  if (score >= 60) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

function evaluateOrgPrivacyPosture(state) {
  const nowIso = new Date().toISOString();
  const activities = (state.ropaActivities || []).filter((a) => a.status !== 'ARCHIVED');
  const dpias = state.dpias || [];
  const transfers = (state.transfers || []).filter((t) => t.status !== 'RETIRED');
  const schedules = state.retentionSchedules || [];
  const holds = state.legalHolds || [];
  const activeHolds = holds.filter((h) => h.status === 'ACTIVE');

  let gatePassedCount = 0;
  let mandatoryDpiaCount = 0;
  let approvedMandatoryDpiaCount = 0;
  let ropaOverdueReviewCount = 0;

  const activitySummaries = activities.map((act) => {
    const gate = evaluateActivityLaunchGate(state, act.id);
    if (gate.allowed) gatePassedCount += 1;
    const dpiaEval = evaluateDpiaTriggers(act);
    if (dpiaEval.dpiaMandatory) {
      mandatoryDpiaCount += 1;
      if (gate.approvedDpiaId) approvedMandatoryDpiaCount += 1;
    }
    if (act.reviewDueAt && daysBetweenUtc(nowIso, act.reviewDueAt) < 0) {
      ropaOverdueReviewCount += 1;
    }
    return gate;
  });

  let transferCompliantCount = 0;
  let transferExpiringSoonCount = 0;
  let vnPdpdTracked = 0;
  let vnPdpdCompliant = 0;

  for (const tr of transfers) {
    const act = activities.find((a) => a.id === tr.activityId);
    const evalTr = evaluateTransferRisk(tr, act);
    if ((evalTr.isAdequate || tr.status === 'APPROVED') && evalTr.compliant) {
      transferCompliantCount += 1;
    }
    if (evalTr.expiringSoon) transferExpiringSoonCount += 1;
    if (evalTr.vnPdpdStatus !== 'NOT_APPLICABLE') {
      vnPdpdTracked += 1;
      if (evalTr.vnPdpdStatus === 'FILED_MPS' || evalTr.vnPdpdStatus === 'PENDING_60D_DOSSIER') {
        vnPdpdCompliant += 1;
      }
    }
  }

  let retentionCompliantCount = 0;
  let retentionOverdueCount = 0;
  let retentionDueSoonCount = 0;
  let retentionLegalHoldCount = 0;
  for (const sch of schedules) {
    const evalRet = evaluateRetentionStatus(sch, holds, nowIso);
    if (evalRet.status === 'COMPLIANT') retentionCompliantCount += 1;
    else if (evalRet.status === 'OVERDUE') retentionOverdueCount += 1;
    else if (evalRet.status === 'DUE_SOON') retentionDueSoonCount += 1;
    else if (evalRet.status === 'LEGAL_HOLD_PAUSED') retentionLegalHoldCount += 1;
  }

  const ropaCompletenessPct = activities.length > 0 ? Math.round((gatePassedCount / activities.length) * 100) : 100;
  const dpiaCoveragePct = mandatoryDpiaCount > 0 ? Math.round((approvedMandatoryDpiaCount / mandatoryDpiaCount) * 100) : 100;
  const transferCompliancePct = transfers.length > 0 ? Math.round((transferCompliantCount / transfers.length) * 100) : 100;
  const retentionSlaPct = schedules.length > 0
    ? Math.round(((schedules.length - retentionOverdueCount) / schedules.length) * 100)
    : 100;
  const vnPdpdReadinessPct = vnPdpdTracked > 0 ? Math.round((vnPdpdCompliant / vnPdpdTracked) * 100) : 100;

  const privacyScore = Math.round(
    ropaCompletenessPct * 0.30
    + dpiaCoveragePct * 0.25
    + transferCompliancePct * 0.25
    + retentionSlaPct * 0.20
  );

  const auditCheck = verifyAuditChain(state.auditLog || []);
  const certifiedPurgeCount = (state.purgeLogs || []).filter((p) => p.status === 'CERTIFIED').length;
  const approvedDpiaCount = dpias.filter((d) => d.status === 'APPROVED').length;

  const controls = {
    GDPR_ART30_ROPA: ropaCompletenessPct >= 90 && ropaOverdueReviewCount === 0 ? 'PASS' : 'ATTENTION',
    GDPR_ART35_DPIA: dpiaCoveragePct === 100 ? 'PASS' : 'FAIL',
    GDPR_CH5_TRANSFERS: transferCompliancePct === 100 ? 'PASS' : 'FAIL',
    GDPR_ART5_RETENTION: retentionOverdueCount === 0 ? 'PASS' : 'FAIL',
    CCPA_CPRA_INVENTORY: activities.length > 0 && retentionOverdueCount === 0 ? 'PASS' : 'ATTENTION',
    VN_PDPD_DECREE13: vnPdpdReadinessPct === 100 ? 'PASS' : 'FAIL'
  };

  return {
    orgName: state.org.name,
    orgSlug: state.org.slug,
    dpoName: state.org.dpoName,
    dpoEmail: state.org.dpoEmail,
    privacyScore,
    grade: scoreToGrade(privacyScore),
    metrics: {
      totalRopaActivities: activities.length,
      launchGatePassed: gatePassedCount,
      launchGateBlocked: activities.length - gatePassedCount,
      ropaCompletenessPct,
      ropaOverdueReviewCount,
      totalDpias: dpias.length,
      mandatoryDpiaCount,
      approvedDpiaCount,
      dpiaCoveragePct,
      totalTransfers: transfers.length,
      transferCompliantCount,
      transferExpiringSoonCount,
      transferCompliancePct,
      totalRetentionSchedules: schedules.length,
      retentionCompliantCount,
      retentionDueSoonCount,
      retentionOverdueCount,
      retentionLegalHoldCount,
      retentionSlaPct,
      activeLegalHolds: activeHolds.length,
      certifiedPurgeCount,
      evidenceVaultCount: (state.evidenceVault || []).length,
      vnPdpdReadinessPct
    },
    controls,
    auditChainValid: auditCheck.valid,
    auditEntries: auditCheck.checked,
    activityGates: activitySummaries,
    evaluatedAt: nowIso
  };
}

async function runGovernanceSweep(state, webhookEngine, sseHub, actor = 'system', force = false) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const cooldownMs = 24 * 3600 * 1000;
  if (!state.sweepCooldowns || typeof state.sweepCooldowns !== 'object') {
    state.sweepCooldowns = {};
  }

  const alerts = [];
  const tryEmit = async (dedupKey, eventType, payload) => {
    const lastMs = Number(state.sweepCooldowns[dedupKey] || 0);
    if (!force && lastMs > 0 && (nowMs - lastMs) < cooldownMs) {
      return false;
    }
    state.sweepCooldowns[dedupKey] = nowMs;
    alerts.push({ dedupKey, eventType, payload });
    if (webhookEngine) {
      await webhookEngine.dispatch(state, eventType, payload);
    }
    if (sseHub) {
      sseHub.broadcast(eventType, payload);
    }
    return true;
  };

  const activities = (state.ropaActivities || []).filter((a) => a.status !== 'ARCHIVED');
  for (const act of activities) {
    if (act.reviewDueAt && daysBetweenUtc(nowIso, act.reviewDueAt) < 0) {
      await tryEmit(`ropa_review:${act.id}`, 'privacy.ropa_review_due', {
        activityId: act.id,
        code: act.code,
        name: act.name,
        reviewDueAt: act.reviewDueAt
      });
    }
    const gate = evaluateActivityLaunchGate(state, act.id);
    if (gate.dpiaMandatory && !gate.approvedDpiaId) {
      await tryEmit(`dpia_missing:${act.id}`, 'privacy.dpia_missing', {
        activityId: act.id,
        code: act.code,
        name: act.name
      });
    }
  }

  for (const tr of (state.transfers || []).filter((t) => t.status !== 'RETIRED')) {
    const act = activities.find((a) => a.id === tr.activityId);
    const evalTr = evaluateTransferRisk(tr, act);
    if (evalTr.expired || evalTr.expiringSoon) {
      await tryEmit(`tia_expiry:${tr.id}`, 'privacy.tia_expiring', {
        transferId: tr.id,
        importerName: tr.importerName,
        destinationCountry: tr.destinationCountry,
        expiresAt: tr.expiresAt,
        expired: evalTr.expired
      });
    }
  }

  for (const sch of (state.retentionSchedules || [])) {
    const evalRet = evaluateRetentionStatus(sch, state.legalHolds || [], nowIso);
    if (evalRet.status === 'OVERDUE') {
      await tryEmit(`purge_overdue:${sch.id}`, 'privacy.purge_overdue', {
        scheduleId: sch.id,
        name: sch.name,
        activityCode: sch.activityCode,
        overdueDays: evalRet.overdueDays,
        nextPurgeDueAt: evalRet.nextPurgeDueAt
      });
    }
  }

  state.lastSweepAt = nowIso;
  appendAudit(state, 'governance.sweep_executed', actor, 'system', state.org.slug, {
    emittedCount: alerts.length,
    force: Boolean(force)
  });

  return {
    sweptAt: nowIso,
    emittedCount: alerts.length,
    alerts
  };
}

function issueRopaReadinessCertificate(state, actor) {
  const posture = evaluateOrgPrivacyPosture(state);
  const keypair = getActiveEd25519Key(state);
  const nowIso = new Date().toISOString();
  const payload = {
    org: state.org.name,
    orgSlug: state.org.slug,
    dpoName: state.org.dpoName,
    dpoEmail: state.org.dpoEmail,
    privacyScore: posture.privacyScore,
    grade: posture.grade,
    totalRopaActivities: posture.metrics.totalRopaActivities,
    ropaCompletenessPct: posture.metrics.ropaCompletenessPct,
    dpiaCoveragePct: posture.metrics.dpiaCoveragePct,
    transferCompliancePct: posture.metrics.transferCompliancePct,
    retentionSlaPct: posture.metrics.retentionSlaPct,
    certifiedPurgeCount: posture.metrics.certifiedPurgeCount,
    controls: posture.controls,
    auditChainValid: posture.auditChainValid,
    issuedBy: actor,
    issuedAt: nowIso
  };
  const signed = signEd25519Certificate(payload, keypair, 'PFRO1');
  state.lastReadinessCertificate = {
    ...signed,
    issuedAt: nowIso,
    issuedBy: actor,
    privacyScore: posture.privacyScore,
    grade: posture.grade
  };
  appendAudit(state, 'compliance.readiness_certified', actor, 'org', state.org.slug, {
    privacyScore: posture.privacyScore,
    grade: posture.grade,
    fingerprint: signed.fingerprint
  });
  return {
    ...signed,
    payload
  };
}

module.exports = {
  evaluateOrgPrivacyPosture,
  runGovernanceSweep,
  issueRopaReadinessCertificate
};
