'use strict';

const { signEd25519Certificate, sha256Hex, canonicalJson } = require('./security');
const { evaluateSubprocessorActivationReadiness } = require('./subprocessor-engine');
const { hasActiveWaiverForAgreement } = require('./dpa-engine');

function computeWorkspaceReadiness(store, nowMs = Date.now()) {
  const agreements = store.state.agreements || [];
  const subprocessors = store.state.subprocessors || [];
  const notices = store.state.subprocessorNotices || [];
  const objections = store.state.objections || [];
  const waivers = store.state.waivers || [];
  const vaultDocs = store.state.vaultDocuments || [];

  const executedDpas = agreements.filter((a) => a.status === 'executed');
  const pendingCounterSign = agreements.filter((a) => a.status === 'customer_signed');
  const sentAwaitingCustomer = agreements.filter((a) => a.status === 'sent_to_customer');
  const expiringDpas = executedDpas.filter((a) => {
    const expMs = Date.parse(a.expiresAt || '');
    return !Number.isNaN(expMs) && expMs - nowMs <= 30 * 86400 * 1000;
  });
  const unwaivedHighRedlines = agreements.filter(
    (a) =>
      a.status !== 'terminated' &&
      a.status !== 'superseded' &&
      a.redlineEvaluation &&
      a.redlineEvaluation.requiresSoDWaiver &&
      !hasActiveWaiverForAgreement(store, a)
  );

  const openObjections = objections.filter((o) => o.status === 'open');
  const activeSubprocessors = subprocessors.filter((s) => s.status === 'active');
  const noticePeriodSubprocessors = subprocessors.filter((s) => s.status === 'notice_period');
  const pendingWaivers = waivers.filter((w) => w.status === 'pending_approval');
  const expiringWaivers = waivers.filter((w) => {
    if (w.status !== 'approved' || !w.expiresAt) return false;
    const expMs = Date.parse(w.expiresAt);
    return !Number.isNaN(expMs) && expMs > nowMs && expMs - nowMs <= 7 * 86400 * 1000;
  });

  const subprocessorsMissingTia = activeSubprocessors.filter(
    (s) => s.adequacyStatus !== 'ADEQUATE_EU_EEA' && !s.tiaCompleted
  );

  let score = 100;
  score -= Math.min(25, openObjections.length * 8);
  score -= Math.min(25, unwaivedHighRedlines.length * 10);
  score -= Math.min(15, pendingCounterSign.length * 5);
  score -= Math.min(15, expiringDpas.length * 5);
  score -= Math.min(20, subprocessorsMissingTia.length * 10);
  if ((store.state.tomsCatalog || []).length === 0) score -= 15;
  if (!vaultDocs.some((d) => d.docType === 'tia_dossier')) score -= 5;
  score = Math.max(0, Math.min(100, Math.round(score)));

  let grade = 'A+';
  if (score < 60) grade = 'F';
  else if (score < 70) grade = 'D';
  else if (score < 80) grade = 'C';
  else if (score < 88) grade = 'B';
  else if (score < 95) grade = 'A';

  const totalExecutedArrCents = executedDpas.reduce((sum, a) => sum + (Number(a.annualArrCents) || 0), 0);
  const pipelineArrCents = agreements
    .filter((a) => a.status === 'draft' || a.status === 'sent_to_customer' || a.status === 'customer_signed')
    .reduce((sum, a) => sum + (Number(a.annualArrCents) || 0), 0);

  return {
    score,
    grade,
    evaluatedAt: new Date(nowMs).toISOString(),
    metrics: {
      totalAgreements: agreements.length,
      executedAgreements: executedDpas.length,
      pendingCounterSignCount: pendingCounterSign.length,
      sentAwaitingCustomerCount: sentAwaitingCustomer.length,
      expiringDpaCount: expiringDpas.length,
      unwaivedHighRedlineCount: unwaivedHighRedlines.length,
      activeSubprocessorCount: activeSubprocessors.length,
      noticePeriodSubprocessorCount: noticePeriodSubprocessors.length,
      totalSubprocessorNotices: notices.length,
      subscriberCount: (store.state.subprocessorSubscribers || []).filter((s) => s.active).length,
      openObjectionCount: openObjections.length,
      pendingWaiverCount: pendingWaivers.length,
      expiringWaiverCount: expiringWaivers.length,
      tomsControlCount: (store.state.tomsCatalog || []).length,
      vaultDocumentCount: vaultDocs.length,
      totalExecutedArrCents,
      pipelineArrCents
    },
    alerts: {
      pendingCounterSignIds: pendingCounterSign.map((a) => a.id),
      unwaivedHighRedlineIds: unwaivedHighRedlines.map((a) => a.id),
      openObjectionIds: openObjections.map((o) => o.id),
      expiringDpaIds: expiringDpas.map((a) => a.id),
      expiringWaiverIds: expiringWaivers.map((w) => w.id),
      subprocessorsReadyToActivate: noticePeriodSubprocessors
        .filter((s) => evaluateSubprocessorActivationReadiness(store, s.id, nowMs).ready)
        .map((s) => s.id)
    }
  };
}

function runComplianceSweep(store, { nowMs = Date.now(), cooldownMs = 60000 } = {}, actor = 'radar-sweep') {
  const readiness = computeWorkspaceReadiness(store, nowMs);
  const events = [];
  const cooldowns = store.state.sweepState.cooldowns || {};

  function emitIfNotCooled(key, eventType, payload) {
    const lastMs = Number(cooldowns[key] || 0);
    if (nowMs - lastMs >= cooldownMs) {
      cooldowns[key] = nowMs;
      events.push({ eventType, payload });
    }
  }

  for (const objId of readiness.alerts.openObjectionIds) {
    emitIfNotCooled(`obj:${objId}`, 'subprocessor.objection_pending', { objectionId: objId });
  }
  for (const dpaId of readiness.alerts.pendingCounterSignIds) {
    emitIfNotCooled(`csign:${dpaId}`, 'dpa.countersign_pending', { agreementId: dpaId });
  }
  for (const subId of readiness.alerts.subprocessorsReadyToActivate) {
    emitIfNotCooled(`subready:${subId}`, 'subprocessor.notice_elapsed_ready', { subprocessorId: subId });
  }
  for (const dpaId of readiness.alerts.expiringDpaIds) {
    emitIfNotCooled(`expdpa:${dpaId}`, 'dpa.expiring_soon', { agreementId: dpaId });
  }

  store.state.sweepState = {
    lastSweepAt: new Date(nowMs).toISOString(),
    cooldowns
  };
  store.appendAudit({
    action: 'radar.sweep_completed',
    actor,
    resourceType: 'workspace',
    resourceId: store.state.workspace.id,
    details: {
      score: readiness.score,
      grade: readiness.grade,
      triggeredEvents: events.length
    }
  });
  store.save();
  return { readiness, events };
}

function issueWorkspacePostureCertificate(store, actor = 'system') {
  const readiness = computeWorkspaceReadiness(store);
  const auditCheck = store.verifyAuditChain();
  const signingKey = store.getActiveSigningKey();
  const activeSubprocessors = store.state.subprocessors.filter((s) => s.status === 'active');

  const cert = signEd25519Certificate(
    'DPPS1',
    {
      workspaceId: store.state.workspace.id,
      workspaceName: store.state.workspace.name,
      processorLegalName: store.state.workspace.processorLegalName,
      dpoEmail: store.state.workspace.dpoEmail,
      readinessScore: readiness.score,
      readinessGrade: readiness.grade,
      executedAgreements: readiness.metrics.executedAgreements,
      activeSubprocessors: activeSubprocessors.length,
      subprocessorRegistryHash: sha256Hex(canonicalJson(activeSubprocessors.map((s) => ({ id: s.id, name: s.name, country: s.country })))),
      tomsHash: sha256Hex(canonicalJson(store.state.tomsCatalog || [])),
      openObjections: readiness.metrics.openObjectionCount,
      auditChainValid: auditCheck.valid,
      auditHeadHash: auditCheck.headHash,
      certifiedBy: actor
    },
    signingKey
  );

  store.recordCertificate(cert, { workspaceId: store.state.workspace.id, score: readiness.score });
  store.appendAudit({
    action: 'posture_certificate.issued',
    actor,
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { score: readiness.score, grade: readiness.grade }
  });
  store.save();
  return { certificate: cert, readiness };
}

module.exports = {
  computeWorkspaceReadiness,
  runComplianceSweep,
  issueWorkspacePostureCertificate
};
