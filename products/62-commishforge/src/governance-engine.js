'use strict';

const { genId, nowIso, signCertificate, appendAudit } = require('./security');
const { getTrialBalance } = require('./accounting-engine');

function fileDispute(state, input, actor) {
  const rep = state.reps.find((r) => r.id === input.repId);
  if (!rep) throw Object.assign(new Error('Rep not found'), { statusCode: 404, code: 'REP_NOT_FOUND' });
  const period = String(input.period || '').trim();
  if (!/^\d{4}-\d{2}$/.test(period)) {
    throw Object.assign(new Error('period must be YYYY-MM'), { statusCode: 400, code: 'INVALID_PERIOD' });
  }
  const severity = ['low', 'medium', 'high'].includes(input.severity) ? input.severity : 'medium';
  const expectedDeltaCents = Number.isInteger(Number(input.expectedDeltaCents)) ? Number(input.expectedDeltaCents) : 0;
  const dispute = {
    id: genId('disp'),
    repId: rep.id,
    repName: rep.fullName,
    dealId: input.dealId || null,
    period,
    severity,
    expectedDeltaCents,
    reason: String(input.reason || 'Commission calculation inquiry').slice(0, 400),
    status: 'open',
    adjustmentCents: 0,
    resolutionNote: null,
    filedBy: actor && actor.email ? actor.email : rep.email,
    resolvedBy: null,
    createdAt: nowIso(),
    resolvedAt: null
  };
  state.disputes.push(dispute);
  appendAudit(state, {
    action: 'dispute.filed',
    actor,
    resourceType: 'dispute',
    resourceId: dispute.id,
    details: { repId: rep.id, period, severity, expectedDeltaCents }
  });
  return dispute;
}

function resolveDispute(state, disputeId, input, actor) {
  const dispute = state.disputes.find((d) => d.id === disputeId);
  if (!dispute) throw Object.assign(new Error('Dispute not found'), { statusCode: 404, code: 'DISPUTE_NOT_FOUND' });
  if (dispute.status !== 'open' && dispute.status !== 'under_review') {
    throw Object.assign(new Error(`Dispute is already ${dispute.status}`), { statusCode: 409, code: 'DISPUTE_CLOSED' });
  }
  const resolverEmail = actor && actor.email ? actor.email.toLowerCase() : 'system';
  if (resolverEmail === String(dispute.filedBy || '').toLowerCase()) {
    throw Object.assign(new Error('Strict SoD: dispute filer cannot resolve their own dispute'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }
  const decision = input.decision === 'reject' ? 'rejected' : 'resolved_adjusted';
  const adjustmentCents = decision === 'resolved_adjusted'
    ? (Number.isInteger(Number(input.adjustmentCents)) ? Number(input.adjustmentCents) : dispute.expectedDeltaCents)
    : 0;
  dispute.status = decision;
  dispute.adjustmentCents = adjustmentCents;
  dispute.resolutionNote = String(input.resolutionNote || 'Reviewed and finalized').slice(0, 400);
  dispute.resolvedBy = resolverEmail;
  dispute.resolvedAt = nowIso();
  appendAudit(state, {
    action: 'dispute.resolved',
    actor,
    resourceType: 'dispute',
    resourceId: dispute.id,
    details: { status: decision, adjustmentCents }
  });
  return dispute;
}

function approveAndLockPayrollRun(state, runId, actor) {
  const run = state.payrollRuns.find((r) => r.id === runId);
  if (!run) throw Object.assign(new Error('Payroll run not found'), { statusCode: 404, code: 'PAYROLL_RUN_NOT_FOUND' });
  if (run.status === 'locked') {
    throw Object.assign(new Error('Payroll run is already locked'), { statusCode: 409, code: 'PAYROLL_ALREADY_LOCKED' });
  }
  const approverEmail = actor && actor.email ? actor.email.toLowerCase() : 'system';
  if (approverEmail === String(run.preparedBy || '').toLowerCase()) {
    throw Object.assign(new Error('Strict SoD: payroll preparer cannot self-approve and lock payroll run'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }
  const openHighDisputes = state.disputes.filter(
    (d) => d.period === run.period && d.severity === 'high' && (d.status === 'open' || d.status === 'under_review')
  );
  if (openHighDisputes.length > 0) {
    throw Object.assign(
      new Error(`Cannot lock payroll run with ${openHighDisputes.length} open high-severity dispute(s)`),
      { statusCode: 409, code: 'OPEN_HIGH_DISPUTES_BLOCK' }
    );
  }

  const cert = signCertificate(state, 'CMPL1', {
    payrollRunId: run.id,
    period: run.period,
    repCount: run.repCount,
    totalGrossCommissionCents: run.totalGrossCommissionCents,
    totalClawbacksCents: run.totalClawbacksCents,
    totalNetPayoutCents: run.totalNetPayoutCents,
    preparedBy: run.preparedBy,
    approvedBy: approverEmail,
    lockedAt: nowIso()
  });

  run.status = 'locked';
  run.approvedBy = approverEmail;
  run.approvedAt = cert.issuedAt;
  run.certId = cert.certId;
  run.certificateToken = cert.token;

  state.certificates.push({
    certId: cert.certId,
    prefix: 'CMPL1',
    resourceId: run.id,
    kid: cert.kid,
    issuedAt: cert.issuedAt,
    token: cert.token
  });

  appendAudit(state, {
    action: 'payroll.run_locked',
    actor,
    resourceType: 'payroll_run',
    resourceId: run.id,
    details: { period: run.period, totalNetPayoutCents: run.totalNetPayoutCents, certId: cert.certId }
  });
  return run;
}

function requestWaiver(state, input, actor) {
  const waiver = {
    id: genId('waiv'),
    category: String(input.category || 'clawback_waiver'),
    targetId: String(input.targetId || ''),
    period: String(input.period || nowIso().slice(0, 7)),
    amountCents: Number.isInteger(Number(input.amountCents)) ? Number(input.amountCents) : 0,
    justification: String(input.justification || 'CFO approved exception').slice(0, 400),
    status: 'pending',
    requestedBy: actor && actor.email ? actor.email.toLowerCase() : 'system',
    approvedBy: null,
    certId: null,
    certificateToken: null,
    createdAt: nowIso(),
    decidedAt: null
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { category: waiver.category, targetId: waiver.targetId, amountCents: waiver.amountCents }
  });
  return waiver;
}

function decideWaiver(state, waiverId, decision, actor) {
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) throw Object.assign(new Error('Waiver not found'), { statusCode: 404, code: 'WAIVER_NOT_FOUND' });
  if (waiver.status !== 'pending') {
    throw Object.assign(new Error(`Waiver already ${waiver.status}`), { statusCode: 409, code: 'WAIVER_ALREADY_DECIDED' });
  }
  const deciderEmail = actor && actor.email ? actor.email.toLowerCase() : 'system';
  if (deciderEmail === waiver.requestedBy) {
    throw Object.assign(new Error('Strict SoD: waiver requester cannot self-approve'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }
  waiver.status = decision === 'reject' ? 'rejected' : 'approved';
  waiver.approvedBy = deciderEmail;
  waiver.decidedAt = nowIso();

  if (waiver.status === 'approved') {
    if (waiver.category === 'clawback_waiver' && waiver.targetId) {
      const clw = state.clawbacks.find((c) => c.id === waiver.targetId);
      if (clw) clw.waived = true;
    }
    const cert = signCertificate(state, 'CMWA1', {
      waiverId: waiver.id,
      category: waiver.category,
      targetId: waiver.targetId,
      period: waiver.period,
      amountCents: waiver.amountCents,
      requestedBy: waiver.requestedBy,
      approvedBy: waiver.approvedBy,
      approvedAt: waiver.decidedAt
    });
    waiver.certId = cert.certId;
    waiver.certificateToken = cert.token;
    state.certificates.push({
      certId: cert.certId,
      prefix: 'CMWA1',
      resourceId: waiver.id,
      kid: cert.kid,
      issuedAt: cert.issuedAt,
      token: cert.token
    });
  }

  appendAudit(state, {
    action: `waiver.${waiver.status}`,
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { certId: waiver.certId }
  });
  return waiver;
}

function setFreeze(state, { scope = 'global', period = null, frozen = true, reason = 'Payroll freeze' }, actor) {
  if (scope === 'global') {
    state.workspace.globalFreeze = Boolean(frozen);
    state.workspace.globalFreezeReason = frozen ? String(reason).slice(0, 200) : null;
  } else if (scope === 'period' && period) {
    if (frozen) {
      state.workspace.frozenPeriods[period] = { reason: String(reason).slice(0, 200), frozenAt: nowIso() };
    } else {
      delete state.workspace.frozenPeriods[period];
    }
  } else {
    throw Object.assign(new Error('Invalid freeze scope or missing period'), { statusCode: 400, code: 'INVALID_FREEZE' });
  }
  appendAudit(state, {
    action: frozen ? 'governance.freeze_enabled' : 'governance.freeze_released',
    actor,
    resourceType: 'freeze',
    resourceId: scope === 'global' ? 'global' : period,
    details: { scope, period, frozen, reason }
  });
  return {
    globalFreeze: state.workspace.globalFreeze,
    globalFreezeReason: state.workspace.globalFreezeReason,
    frozenPeriods: state.workspace.frozenPeriods
  };
}

function evaluatePayrollGate(state, { period, requireLockedRun = false } = {}) {
  const blockers = [];
  const warnings = [];
  const targetPeriod = period || nowIso().slice(0, 7);

  if (state.workspace.globalFreeze) {
    blockers.push({ code: 'WORKSPACE_FROZEN', message: `Global payroll freeze active: ${state.workspace.globalFreezeReason}` });
  }
  if (state.workspace.frozenPeriods && state.workspace.frozenPeriods[targetPeriod]) {
    blockers.push({ code: 'PERIOD_FROZEN', message: `Period ${targetPeriod} is frozen` });
  }

  const openHighDisputes = state.disputes.filter(
    (d) => d.period === targetPeriod && d.severity === 'high' && (d.status === 'open' || d.status === 'under_review')
  );
  if (openHighDisputes.length > 0) {
    blockers.push({
      code: 'OPEN_HIGH_DISPUTES',
      message: `${openHighDisputes.length} open high-severity commission dispute(s) in ${targetPeriod}`
    });
  }

  const openNonHighDisputes = state.disputes.filter(
    (d) => d.period === targetPeriod && d.severity !== 'high' && (d.status === 'open' || d.status === 'under_review')
  );
  if (openNonHighDisputes.length > 0) {
    warnings.push({
      code: 'OPEN_DISPUTES',
      message: `${openNonHighDisputes.length} open low/medium commission dispute(s) in ${targetPeriod}`
    });
  }

  // Plan acknowledgment check for active reps
  const unackedReps = [];
  for (const rep of state.reps) {
    if (rep.status !== 'active') continue;
    const plan = state.plans.find((p) => p.id === rep.planId);
    if (!plan) continue;
    const acked = state.planAcknowledgments.some(
      (a) => a.repId === rep.id && a.planId === plan.id && a.planVersionSha256 === plan.planVersionSha256
    );
    if (!acked) unackedReps.push(rep.email);
  }
  if (unackedReps.length > 0) {
    blockers.push({
      code: 'UNACKNOWLEDGED_COMP_PLANS',
      message: `${unackedReps.length} active rep(s) have not acknowledged current comp plan: ${unackedReps.join(', ')}`
    });
  }

  const tb = getTrialBalance(state);
  if (!tb.balanced) {
    blockers.push({
      code: 'ASC606_TRIAL_BALANCE_DRIFT',
      message: `ASC 606 ledger out of balance by ${tb.driftCents} cents`
    });
  }

  if (requireLockedRun) {
    const locked = state.payrollRuns.find((r) => r.period === targetPeriod && r.status === 'locked');
    if (!locked) {
      blockers.push({
        code: 'PAYROLL_NOT_LOCKED',
        message: `Payroll run for ${targetPeriod} has not been dual-control approved and locked`
      });
    }
  }

  const decision = blockers.length > 0 ? 'BLOCK' : (warnings.length > 0 ? 'WARN' : 'PASS');
  return {
    period: targetPeriod,
    decision,
    passed: decision !== 'BLOCK',
    blockers,
    warnings,
    evaluatedAt: nowIso()
  };
}

module.exports = {
  fileDispute,
  resolveDispute,
  approveAndLockPayrollRun,
  requestWaiver,
  decideWaiver,
  setFreeze,
  evaluatePayrollGate
};
