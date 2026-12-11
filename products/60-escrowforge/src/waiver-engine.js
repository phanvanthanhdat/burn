'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
} = require('./security');
const { VERIFICATION_RANK } = require('./agreement-engine');

const WAIVER_TYPES = Object.freeze([
  'cadence_extension',
  'verification_tier_deferral',
  'artifact_completeness_deferral',
]);

function requestWaiver(store, payload, actor = 'system') {
  const agr = store.state.agreements.find((a) => a.id === payload.agreementId);
  if (!agr) {
    const err = new Error('Escrow agreement not found');
    err.statusCode = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  const waiverType = String(payload.waiverType || '').trim();
  if (!WAIVER_TYPES.includes(waiverType)) {
    const err = new Error(`waiverType must be one of: ${WAIVER_TYPES.join(', ')}`);
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  const durationDays = Number(payload.durationDays ?? 14);
  if (!Number.isInteger(durationDays) || durationDays < 1 || durationDays > 60) {
    const err = new Error('Waiver durationDays must be an integer between 1 and 60');
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_DURATION';
    throw err;
  }
  const justification = String(payload.justification || '').trim();
  if (justification.length < 10) {
    const err = new Error('Waiver justification (>= 10 chars) is required');
    err.statusCode = 400;
    err.code = 'WAIVER_JUSTIFICATION_REQUIRED';
    throw err;
  }

  const now = new Date();
  const waiver = {
    id: randomId('wav', 6),
    agreementId: agr.id,
    waiverType,
    durationDays,
    justification,
    policySha256: agr.policySha256,
    status: 'PENDING',
    requestedAt: now.toISOString(),
    requestedBy: actorLabel(actor),
    decidedAt: null,
    decidedBy: null,
    decisionNotes: '',
    expiresAt: null,
    certificate: null,
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { agreementId: agr.id, waiverType, durationDays },
  });
  store.save();
  return waiver;
}

function decideWaiver(store, waiverId, { decision, notes = '' }, actor = 'system') {
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.statusCode = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING') {
    const err = new Error(`Waiver already decided (${waiver.status})`);
    err.statusCode = 409;
    err.code = 'WAIVER_ALREADY_DECIDED';
    throw err;
  }

  const deciderLabel = actorLabel(actor);
  if (deciderLabel === waiver.requestedBy) {
    const err = new Error('Segregation of Duties violation: waiver requester cannot approve their own waiver');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const normalizedDecision = String(decision || '').trim().toLowerCase();
  if (!['approve', 'reject'].includes(normalizedDecision)) {
    const err = new Error("Waiver decision must be 'approve' or 'reject'");
    err.statusCode = 400;
    err.code = 'INVALID_WAIVER_DECISION';
    throw err;
  }

  const decidedAt = new Date();
  waiver.decidedAt = decidedAt.toISOString();
  waiver.decidedBy = deciderLabel;
  waiver.decisionNotes = String(notes || '').trim();

  if (normalizedDecision === 'approve') {
    waiver.status = 'APPROVED';
    waiver.expiresAt = new Date(decidedAt.getTime() + waiver.durationDays * 86400000).toISOString();
    waiver.certificate = signCertificate(
      'ESWA1',
      {
        waiverId: waiver.id,
        agreementId: waiver.agreementId,
        waiverType: waiver.waiverType,
        policySha256: waiver.policySha256,
        durationDays: waiver.durationDays,
        expiresAt: waiver.expiresAt,
        requestedBy: waiver.requestedBy,
        approvedBy: deciderLabel,
      },
      store.state.signingKeys.active
    );
  } else {
    waiver.status = 'REJECTED';
  }

  store.appendAudit({
    action: normalizedDecision === 'approve' ? 'waiver.approved' : 'waiver.rejected',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { agreementId: waiver.agreementId, waiverType: waiver.waiverType, status: waiver.status },
  });
  store.save();
  return waiver;
}

function getActiveWaiver(store, agreementId, waiverType, nowMs = Date.now()) {
  return store.state.waivers.find(
    (w) =>
      w.agreementId === agreementId &&
      w.waiverType === waiverType &&
      w.status === 'APPROVED' &&
      w.expiresAt &&
      new Date(w.expiresAt).getTime() > nowMs
  ) || null;
}

function evaluateContinuityGate(store, { agreementId = null, strictWarn = false, nowIso = null } = {}) {
  const nowMs = nowIso ? new Date(nowIso).getTime() : Date.now();
  const reasons = [];
  const warnings = [];

  if (store.state.workspaceFreeze && store.state.workspaceFreeze.frozen) {
    reasons.push({ code: 'WORKSPACE_FROZEN', message: store.state.workspaceFreeze.reason || 'Workspace freeze is active' });
  }

  const agreements = agreementId
    ? store.state.agreements.filter((a) => a.id === agreementId)
    : store.state.agreements.filter((a) => a.status === 'active');

  if (agreementId && agreements.length === 0) {
    return {
      allowed: false,
      verdict: 'BLOCK',
      agreementId,
      score: 0,
      reasons: [{ code: 'AGREEMENT_NOT_FOUND', message: `Escrow agreement '${agreementId}' not found` }],
      warnings: [],
    };
  }

  let totalScore = 0;
  let latestDepositId = null;

  for (const agr of agreements) {
    let agrScore = 100;
    const freeze = store.state.agreementFreezes && store.state.agreementFreezes[agr.id];
    if (freeze && freeze.frozen) {
      reasons.push({ code: 'AGREEMENT_FROZEN', agreementId: agr.id, message: `Agreement '${agr.id}' is frozen` });
      agrScore -= 50;
    }

    const deposits = store.state.deposits
      .filter((d) => d.agreementId === agr.id)
      .sort((a, b) => new Date(b.depositedAt).getTime() - new Date(a.depositedAt).getTime());

    const latest = deposits[0] || null;
    if (!latest) {
      reasons.push({ code: 'NO_DEPOSIT_RECORDED', agreementId: agr.id, message: `Agreement '${agr.id}' has no escrow deposit on file` });
      agrScore -= 60;
    } else {
      latestDepositId = latest.id;
      const ageDays = Math.floor((nowMs - new Date(latest.depositedAt).getTime()) / 86400000);
      if (ageDays > agr.depositCadenceDays) {
        const cadenceWaiver = getActiveWaiver(store, agr.id, 'cadence_extension', nowMs);
        if (cadenceWaiver) {
          warnings.push({ code: 'CADENCE_WAIVED', agreementId: agr.id, message: `Deposit is ${ageDays}d old (covered by waiver ${cadenceWaiver.id})` });
          agrScore -= 10;
        } else {
          reasons.push({
            code: 'DEPOSIT_CADENCE_OVERDUE',
            agreementId: agr.id,
            message: `Latest deposit ${latest.depositNumber} is ${ageDays}d old (SLA: ${agr.depositCadenceDays}d)`,
          });
          agrScore -= 35;
        }
      } else if (ageDays >= Math.max(1, agr.depositCadenceDays - 7)) {
        warnings.push({
          code: 'DEPOSIT_CADENCE_APPROACHING',
          agreementId: agr.id,
          message: `Latest deposit ${latest.depositNumber} is ${ageDays}d/${agr.depositCadenceDays}d old`,
        });
        agrScore -= 5;
      }

      const requiredRank = VERIFICATION_RANK[agr.requiredVerificationLevel] || 1;
      const actualRank = latest.verifiedLevel ? (VERIFICATION_RANK[latest.verifiedLevel] || 0) : 0;
      if (latest.verificationStatus !== 'VERIFIED' || actualRank < requiredRank) {
        const verWaiver = getActiveWaiver(store, agr.id, 'verification_tier_deferral', nowMs);
        if (verWaiver) {
          warnings.push({
            code: 'VERIFICATION_WAIVED',
            agreementId: agr.id,
            message: `Required ${agr.requiredVerificationLevel} deferred under waiver ${verWaiver.id}`,
          });
          agrScore -= 10;
        } else {
          reasons.push({
            code: 'UNVERIFIED_DEPOSIT',
            agreementId: agr.id,
            message: `Deposit ${latest.depositNumber} is ${latest.verificationStatus} (${latest.verifiedLevel || 'none'} < required ${agr.requiredVerificationLevel})`,
          });
          agrScore -= 35;
        }
      }

      if ((latest.missingArtifactKinds || []).length > 0) {
        const artWaiver = getActiveWaiver(store, agr.id, 'artifact_completeness_deferral', nowMs);
        if (!artWaiver) {
          reasons.push({
            code: 'MISSING_REQUIRED_ARTIFACTS',
            agreementId: agr.id,
            message: `Deposit ${latest.depositNumber} missing required artifacts: ${latest.missingArtifactKinds.join(', ')}`,
          });
          agrScore -= 20;
        }
      }
    }

    const activeDispute = store.state.releaseRequests.find(
      (r) => r.agreementId === agr.id && r.status === 'DISPUTED'
    );
    if (activeDispute) {
      warnings.push({
        code: 'ACTIVE_RELEASE_DISPUTE',
        agreementId: agr.id,
        message: `Release request ${activeDispute.releaseNumber} is under active dispute arbitration`,
      });
      agrScore -= 15;
    }

    totalScore += Math.max(0, agrScore);
  }

  const score = agreements.length > 0 ? Math.round(totalScore / agreements.length) : 100;
  let verdict = 'ALLOW';
  if (reasons.length > 0) {
    verdict = 'BLOCK';
  } else if (warnings.length > 0) {
    verdict = strictWarn ? 'BLOCK' : 'WARN';
  }

  return {
    allowed: verdict !== 'BLOCK',
    verdict,
    agreementId: agreementId || 'workspace',
    evaluatedAgreements: agreements.length,
    latestDepositId,
    score,
    reasons,
    warnings,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

module.exports = {
  WAIVER_TYPES,
  requestWaiver,
  decideWaiver,
  getActiveWaiver,
  evaluateContinuityGate,
};
