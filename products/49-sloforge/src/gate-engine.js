'use strict';

const { randomId, signEd25519Certificate, parseIsoTimestampMs } = require('./security');
const { evaluateSloFull } = require('./slo-engine');

const APPROVER_ROLES = new Set(['admin', 'sre_lead', 'vp_engineering']);

function requestFreezeWaiver(
  store,
  { serviceSlug, deploySha, reason, postmortemRef = '', ttlHours = 24, requestedBy = 'system' }
) {
  const svc = store.state.services.find((s) => s.slug === serviceSlug);
  if (!svc) {
    const err = new Error(`Service "${serviceSlug}" not found`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }
  const sha = String(deploySha || '').trim();
  if (!sha || sha.length < 7 || sha.length > 64) {
    const err = new Error('deploySha (7-64 chars git commit SHA or release digest) is required to bind the waiver');
    err.statusCode = 400;
    err.code = 'INVALID_DEPLOY_SHA';
    throw err;
  }
  const cleanReason = String(reason || '').trim();
  if (cleanReason.length < 8) {
    const err = new Error('Business/SRE justification reason (min 8 characters) is required');
    err.statusCode = 400;
    err.code = 'WAIVER_REASON_REQUIRED';
    throw err;
  }

  const hours = Math.max(1, Math.min(168, Number(ttlHours) || 24));
  const waiver = {
    id: randomId('wvr'),
    serviceSlug: svc.slug,
    deploySha: sha,
    reason: cleanReason.slice(0, 320),
    postmortemRef: String(postmortemRef || '').trim().slice(0, 120),
    status: 'PENDING',
    ttlHours: hours,
    requestedBy: String(requestedBy || 'system').trim(),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approverRole: null,
    approvedAt: null,
    expiresAt: null,
    rejectedBy: null,
    rejectedAt: null,
    rejectionReason: null,
    certificateId: null,
    certificateToken: null
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor: waiver.requestedBy,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { serviceSlug: waiver.serviceSlug, deploySha: waiver.deploySha, ttlHours: hours }
  });
  store.save();
  return waiver;
}

function approveFreezeWaiver(store, waiverId, { approvedBy, approverRole = 'sre_lead', comment = '' }) {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver "${waiverId}" not found`);
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING') {
    const err = new Error(`Waiver is already in "${waiver.status}" state`);
    err.statusCode = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  if (!APPROVER_ROLES.has(approverRole)) {
    const err = new Error('Only admin, sre_lead, or vp_engineering may approve freeze override waivers');
    err.statusCode = 403;
    err.code = 'WAIVER_APPROVER_ROLE_FORBIDDEN';
    throw err;
  }
  const cleanApprover = String(approvedBy || '').trim();
  if (!cleanApprover) {
    const err = new Error('Approver identity (X-Actor-Email or approvedBy) is required');
    err.statusCode = 400;
    err.code = 'APPROVER_IDENTITY_REQUIRED';
    throw err;
  }
  // Strict Dual-Control Segregation of Duties
  if (cleanApprover.toLowerCase() === String(waiver.requestedBy).toLowerCase()) {
    const err = new Error(
      `Segregation of Duties violation: requester "${waiver.requestedBy}" cannot self-approve their own release freeze waiver`
    );
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowMs = Date.now();
  const expiresIso = new Date(nowMs + waiver.ttlHours * 3_600_000).toISOString();

  const cert = signEd25519Certificate(
    'SLOF1',
    {
      workspaceId: store.state.workspace.id,
      waiverId: waiver.id,
      serviceSlug: waiver.serviceSlug,
      deploySha: waiver.deploySha,
      reason: waiver.reason,
      postmortemRef: waiver.postmortemRef || null,
      requestedBy: waiver.requestedBy,
      approvedBy: cleanApprover,
      approverRole,
      comment: String(comment || '').slice(0, 240),
      expiresAt: expiresIso
    },
    store.getActiveSigningKey()
  );

  waiver.status = 'APPROVED';
  waiver.approvedBy = cleanApprover;
  waiver.approverRole = approverRole;
  waiver.approvedAt = new Date(nowMs).toISOString();
  waiver.approvalComment = String(comment || '').slice(0, 240);
  waiver.expiresAt = expiresIso;
  waiver.certificateId = cert.certId;
  waiver.certificateToken = cert.token;

  store.recordCertificate(cert, { waiverId: waiver.id, serviceSlug: waiver.serviceSlug, deploySha: waiver.deploySha });
  store.appendAudit({
    action: 'waiver.approved',
    actor: cleanApprover,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: {
      serviceSlug: waiver.serviceSlug,
      deploySha: waiver.deploySha,
      requestedBy: waiver.requestedBy,
      approvedBy: cleanApprover,
      expiresAt: expiresIso,
      certId: cert.certId
    }
  });
  store.save();

  return { waiver, certificate: cert };
}

function rejectFreezeWaiver(store, waiverId, { rejectedBy, reason = 'Rejected by SRE Lead' }) {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver "${waiverId}" not found`);
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING') {
    const err = new Error(`Waiver is already "${waiver.status}"`);
    err.statusCode = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  waiver.status = 'REJECTED';
  waiver.rejectedBy = rejectedBy;
  waiver.rejectedAt = new Date().toISOString();
  waiver.rejectionReason = String(reason || '').slice(0, 240);

  store.appendAudit({
    action: 'waiver.rejected',
    actor: rejectedBy,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { serviceSlug: waiver.serviceSlug, deploySha: waiver.deploySha, reason: waiver.rejectionReason }
  });
  store.save();
  return waiver;
}

function evaluateReleaseGate(
  store,
  { serviceSlug, deploySha = '', environment = 'production', changeType = 'feature', actor = 'ci-bot', nowMs = Date.now() }
) {
  const svc = store.state.services.find((s) => s.slug === serviceSlug);
  if (!svc) {
    const err = new Error(`Service "${serviceSlug}" not found`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }

  const ws = store.state.workspace;
  const serviceSlos = store.state.slos.filter((s) => s.serviceSlug === svc.slug);
  const evaluations = serviceSlos.map((s) => evaluateSloFull(store, s, nowMs));
  const blockingReasons = [];
  const warnings = [];

  if (svc.manualFreeze) {
    blockingReasons.push({
      code: 'MANUAL_SERVICE_FREEZE',
      severity: 'CRITICAL',
      message: svc.manualFreezeReason || `Service "${svc.slug}" is under manual SRE freeze`
    });
  }

  for (const ev of evaluations) {
    if (!ev.blocking) continue;
    if (ev.budget.exhausted) {
      blockingReasons.push({
        code: 'ERROR_BUDGET_EXHAUSTED',
        severity: 'CRITICAL',
        sloId: ev.sloId,
        sloName: ev.name,
        budgetRemainingPercent: ev.budget.budgetRemainingPercent,
        message: `SLO "${ev.name}" error budget exhausted (${ev.budget.budgetRemainingPercent}% remaining, SLI ${ev.budget.currentSliPercent}% vs ${ev.targetPercent}% target)`
      });
    } else if (ev.budget.status === 'WARNING') {
      warnings.push({
        code: 'ERROR_BUDGET_LOW',
        sloId: ev.sloId,
        sloName: ev.name,
        budgetRemainingPercent: ev.budget.budgetRemainingPercent,
        message: `SLO "${ev.name}" error budget low (${ev.budget.budgetRemainingPercent}% remaining)`
      });
    }

    for (const ft of ev.mwmbr.firingTiers) {
      if (ft.severity === 'CRITICAL' && ws.blockReleaseOnCriticalBurn) {
        blockingReasons.push({
          code: 'CRITICAL_MWMBR_BURN_FIRING',
          severity: 'CRITICAL',
          sloId: ev.sloId,
          sloName: ev.name,
          tierId: ft.id,
          longBurnRate: ft.longBurnRate,
          shortBurnRate: ft.shortBurnRate,
          message: `SLO "${ev.name}" firing CRITICAL ${ft.name} (${ft.longBurnRate}x long / ${ft.shortBurnRate}x short)`
        });
      } else if (ft.severity === 'HIGH' && ws.blockReleaseOnHighBurn) {
        blockingReasons.push({
          code: 'HIGH_MWMBR_BURN_FIRING',
          severity: 'HIGH',
          sloId: ev.sloId,
          sloName: ev.name,
          tierId: ft.id,
          longBurnRate: ft.longBurnRate,
          shortBurnRate: ft.shortBurnRate,
          message: `SLO "${ev.name}" firing HIGH ${ft.name} (${ft.longBurnRate}x long / ${ft.shortBurnRate}x short)`
        });
      }
    }
  }

  const cleanChangeType = ['feature', 'hotfix', 'reliability_fix', 'rollback'].includes(changeType)
    ? changeType
    : 'feature';
  const cleanSha = String(deploySha || '').trim();

  let verdict = 'ALLOW';
  let blocked = false;
  let matchedWaiver = null;

  if (blockingReasons.length > 0) {
    // Check reliability_fix / rollback carve-out (not allowed if manualFreeze hard lock is on)
    if (
      (cleanChangeType === 'reliability_fix' || cleanChangeType === 'rollback') &&
      ws.allowReliabilityFixDuringFreeze &&
      !svc.manualFreeze
    ) {
      verdict = 'ALLOW_RELIABILITY_FIX';
      blocked = false;
    } else {
      // Check cryptographically SHA-bound active approved waiver
      const activeServiceWaivers = store.state.waivers.filter(
        (w) =>
          w.serviceSlug === svc.slug &&
          w.status === 'APPROVED' &&
          w.expiresAt &&
          parseIsoTimestampMs(w.expiresAt) > nowMs
      );
      const exactMatch = cleanSha ? activeServiceWaivers.find((w) => w.deploySha === cleanSha) : null;
      if (exactMatch) {
        verdict = 'ALLOW_WITH_WAIVER';
        blocked = false;
        matchedWaiver = {
          id: exactMatch.id,
          deploySha: exactMatch.deploySha,
          approvedBy: exactMatch.approvedBy,
          expiresAt: exactMatch.expiresAt,
          certificateId: exactMatch.certificateId
        };
      } else {
        verdict = 'BLOCK';
        blocked = true;
        if (activeServiceWaivers.length > 0 && cleanSha) {
          warnings.push({
            code: 'WAIVER_SHA_MISMATCH',
            message: `Active waiver(s) exist for "${svc.slug}", but none match deploySha "${cleanSha}"`
          });
        }
      }
    }
  }

  const gateRecord = {
    id: randomId('gate'),
    serviceSlug: svc.slug,
    deploySha: cleanSha || null,
    environment: String(environment || 'production').slice(0, 48),
    changeType: cleanChangeType,
    verdict,
    blocked,
    blockingReasons,
    warnings,
    matchedWaiver,
    sloSnapshots: evaluations.map((e) => ({
      sloId: e.sloId,
      name: e.name,
      status: e.budget.status,
      currentSliPercent: e.budget.currentSliPercent,
      targetPercent: e.targetPercent,
      budgetRemainingPercent: e.budget.budgetRemainingPercent,
      firingTiers: e.mwmbr.firingTiers.length
    })),
    evaluatedBy: actor,
    evaluatedAt: new Date(nowMs).toISOString()
  };

  store.state.gateEvaluations.push(gateRecord);
  if (store.state.gateEvaluations.length > 300) {
    store.state.gateEvaluations = store.state.gateEvaluations.slice(-300);
  }
  store.appendAudit({
    action: blocked ? 'release_gate.blocked' : 'release_gate.allowed',
    actor,
    resourceType: 'service',
    resourceId: svc.slug,
    details: {
      gateId: gateRecord.id,
      verdict,
      deploySha: gateRecord.deploySha,
      changeType: cleanChangeType,
      reasonCodes: blockingReasons.map((r) => r.code)
    }
  });
  store.save();

  return gateRecord;
}

module.exports = {
  APPROVER_ROLES,
  requestFreezeWaiver,
  approveFreezeWaiver,
  rejectFreezeWaiver,
  evaluateReleaseGate
};
