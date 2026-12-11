'use strict';

const {
  randomId,
  sha256Hex,
  validateSafeParamValue,
  interpolateCommandTemplate,
  scrubSecretsFromText,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');

const APPROVER_ROLES = new Set(['admin', 'incident_commander', 'sre_lead']);

function startExecution(store, input, actor = 'system', actorRole = 'operator') {
  if (store.state.workspace.globalExecutionFreeze) {
    const canOverride = Boolean(input.emergencyOverride) && actorRole === 'admin';
    if (!canOverride) {
      const err = new Error(
        `Global runbook execution freeze is active: ${store.state.workspace.globalExecutionFreezeReason || 'Change freeze'}`
      );
      err.statusCode = 423;
      err.code = 'GLOBAL_EXECUTION_FROZEN';
      throw err;
    }
  }

  const rb = store.state.runbooks.find((r) => r.id === input.runbookId || r.slug === input.runbookId);
  if (!rb) {
    const err = new Error('Runbook not found');
    err.statusCode = 404;
    err.code = 'RUNBOOK_NOT_FOUND';
    throw err;
  }
  if (rb.status !== 'published') {
    const err = new Error(`Runbook '${rb.slug}' is '${rb.status}' and must be published before execution`);
    err.statusCode = 409;
    err.code = 'RUNBOOK_NOT_PUBLISHED';
    throw err;
  }

  const environment = String(input.environment || rb.environments[0] || 'prod').toLowerCase();
  if (!rb.environments.includes(environment)) {
    const err = new Error(`Runbook '${rb.slug}' is not authorized for environment '${environment}'`);
    err.statusCode = 409;
    err.code = 'ENVIRONMENT_NOT_AUTHORIZED';
    throw err;
  }

  const severity = ['sev1', 'sev2', 'sev3', 'sev4'].includes(String(input.severity || '').toLowerCase())
    ? String(input.severity).toLowerCase()
    : rb.severityLevels[0] || 'sev2';

  const rawParams = input.parameters && typeof input.parameters === 'object' ? input.parameters : {};
  const validatedParams = {};
  for (const spec of rb.parameters || []) {
    const candidate = rawParams[spec.name] !== undefined ? rawParams[spec.name] : spec.defaultValue;
    const check = validateSafeParamValue(spec.name, candidate, spec);
    if (!check.ok) {
      const err = new Error(check.reason);
      err.statusCode = 400;
      err.code = check.code;
      throw err;
    }
    validatedParams[spec.name] = check.value;
  }

  // Also check any ad-hoc extra parameter values for shell injection
  for (const [k, v] of Object.entries(rawParams)) {
    if (Object.prototype.hasOwnProperty.call(validatedParams, k)) continue;
    const check = validateSafeParamValue(k, v, { type: 'string', required: false });
    if (!check.ok) {
      const err = new Error(check.reason);
      err.statusCode = 400;
      err.code = check.code;
      throw err;
    }
    validatedParams[k] = check.value;
  }

  const nowIso = new Date().toISOString();
  const executionId = randomId('exec_', 8);
  const incidentId = String(input.incidentId || `INC-${Math.floor(1000 + Math.random() * 9000)}`).trim();

  const stepSnapshots = rb.steps.map((step) => {
    const renderedCommand = interpolateCommandTemplate(step.commandTemplate, validatedParams);
    const enforceDual =
      Boolean(step.requiresDualControl) ||
      (environment === 'prod' && (step.blastRadius === 'critical' || step.kind === 'break_glass_mutation'));
    return {
      stepId: step.id,
      order: step.order,
      title: step.title,
      kind: step.kind,
      blastRadius: step.blastRadius,
      requiresDualControl: enforceDual,
      rollbackStepId: step.rollbackStepId || null,
      expectedOutput: step.expectedOutput || '',
      checklistItems: [...(step.checklistItems || [])],
      renderedCommand,
      renderedCommandSha256: sha256Hex(renderedCommand),
      status: 'pending',
      approvalId: null,
      approvalCertId: null,
      executedBy: null,
      executedAt: null,
      durationSec: 0,
      outputSummary: null,
      outputSha256: null,
      redactedSecretsCount: 0,
      checklistVerified: false,
      notes: null,
    };
  });

  const execution = {
    id: executionId,
    incidentId,
    incidentTitle: String(input.incidentTitle || `${rb.title} (${incidentId})`).trim(),
    runbookId: rb.id,
    runbookSlug: rb.slug,
    runbookTitle: rb.title,
    runbookVersion: rb.currentVersion,
    runbookVersionSha256: rb.currentVersionSha256,
    serviceId: rb.serviceId,
    serviceSlug: rb.serviceSlug,
    serviceName: rb.serviceName,
    environment,
    severity,
    mode: ['live_incident', 'gameday_drill', 'maintenance'].includes(input.mode) ? input.mode : 'live_incident',
    parameters: validatedParams,
    status: 'in_progress',
    rollbackRecommended: false,
    rollbackTriggered: false,
    startedBy: normalizeActor(actor),
    startedAt: nowIso,
    completedBy: null,
    completedAt: null,
    totalDurationSec: 0,
    outcomeSummary: null,
    certificateId: null,
    steps: stepSnapshots,
    timeline: [
      {
        timestamp: nowIso,
        event: 'execution.started',
        actor: normalizeActor(actor),
        detail: `Locked to ${rb.slug} v${rb.currentVersion} (${rb.currentVersionSha256.slice(0, 12)}) in ${environment}`,
      },
    ],
  };

  store.state.executions.unshift(execution);
  store.appendAudit('execution.started', actor, {
    executionId: execution.id,
    incidentId: execution.incidentId,
    runbookId: rb.id,
    runbookVersion: rb.currentVersion,
    runbookVersionSha256: rb.currentVersionSha256,
    environment,
    severity,
  });
  store.save();
  return execution;
}

function requestStepApproval(store, executionId, stepId, input = {}, actor = 'system') {
  const exec = store.state.executions.find((e) => e.id === executionId);
  if (!exec) {
    const err = new Error('Execution not found');
    err.statusCode = 404;
    err.code = 'EXECUTION_NOT_FOUND';
    throw err;
  }
  if (exec.status !== 'in_progress') {
    const err = new Error(`Execution '${exec.id}' is not in progress (status: ${exec.status})`);
    err.statusCode = 409;
    err.code = 'EXECUTION_NOT_ACTIVE';
    throw err;
  }
  const step = exec.steps.find((s) => s.stepId === stepId);
  if (!step) {
    const err = new Error(`Step '${stepId}' not found in execution`);
    err.statusCode = 404;
    err.code = 'STEP_NOT_FOUND';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 8) {
    const err = new Error('Break-glass approval request requires a clear justification (min 8 chars)');
    err.statusCode = 400;
    err.code = 'JUSTIFICATION_REQUIRED';
    throw err;
  }

  const ttlMinutes = Math.max(
    1,
    Math.min(240, Number(input.ttlMinutes) || store.state.workspace.defaultApprovalTtlMinutes || 30)
  );
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlMinutes * 60 * 1000).toISOString();
  const requester = normalizeActor(actor);

  const approval = {
    id: randomId('apr_', 8),
    executionId: exec.id,
    incidentId: exec.incidentId,
    runbookId: exec.runbookId,
    runbookVersion: exec.runbookVersion,
    runbookVersionSha256: exec.runbookVersionSha256,
    serviceId: exec.serviceId,
    environment: exec.environment,
    stepId: step.stepId,
    stepTitle: step.title,
    blastRadius: step.blastRadius,
    renderedCommand: step.renderedCommand,
    renderedCommandSha256: step.renderedCommandSha256,
    requester,
    justification,
    status: 'pending',
    approver: null,
    decisionNotes: null,
    certificateId: null,
    createdAt: nowIso,
    decidedAt: null,
    expiresAt,
  };

  step.status = 'awaiting_approval';
  step.approvalId = approval.id;
  exec.timeline.push({
    timestamp: nowIso,
    event: 'approval.requested',
    actor: requester,
    detail: `Break-glass dual-control requested for step '${step.stepId}' (${step.blastRadius}) — expires ${expiresAt}`,
  });

  store.state.approvals.unshift(approval);
  store.appendAudit('approval.requested', actor, {
    approvalId: approval.id,
    executionId: exec.id,
    stepId: step.stepId,
    blastRadius: step.blastRadius,
    expiresAt,
  });
  store.save();
  return approval;
}

function decideStepApproval(store, approvalId, decision, input = {}, actor = 'system', actorRole = 'sre_lead') {
  if (!APPROVER_ROLES.has(actorRole)) {
    const err = new Error(`Role '${actorRole}' is not authorized to decide break-glass approvals`);
    err.statusCode = 403;
    err.code = 'APPROVER_ROLE_REQUIRED';
    throw err;
  }

  const approval = store.state.approvals.find((a) => a.id === approvalId);
  if (!approval) {
    const err = new Error('Approval request not found');
    err.statusCode = 404;
    err.code = 'APPROVAL_NOT_FOUND';
    throw err;
  }
  if (approval.status !== 'pending') {
    const err = new Error(`Approval request is already '${approval.status}'`);
    err.statusCode = 409;
    err.code = 'APPROVAL_ALREADY_DECIDED';
    throw err;
  }

  const nowMs = Date.now();
  if (Date.parse(approval.expiresAt) <= nowMs) {
    approval.status = 'expired';
    store.save();
    const err = new Error('Approval request has expired and must be re-requested');
    err.statusCode = 410;
    err.code = 'APPROVAL_EXPIRED';
    throw err;
  }

  const approver = normalizeActor(actor);
  // Strict Separation of Duties (SoD): requester can NEVER approve their own break-glass step
  if (approver.toLowerCase() === String(approval.requester || '').toLowerCase()) {
    const err = new Error('Separation of Duties violation: requester cannot self-approve their own break-glass step');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const normalizedDecision = String(decision || '').toLowerCase();
  if (!['approve', 'reject'].includes(normalizedDecision)) {
    const err = new Error("Decision must be 'approve' or 'reject'");
    err.statusCode = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }

  const nowIso = new Date(nowMs).toISOString();
  const exec = store.state.executions.find((e) => e.id === approval.executionId);
  const step = exec ? exec.steps.find((s) => s.stepId === approval.stepId) : null;

  approval.approver = approver;
  approval.decidedAt = nowIso;
  approval.decisionNotes = String(input.notes || '').trim();

  let cert = null;
  if (normalizedDecision === 'approve') {
    approval.status = 'approved';
    const signingKey = store.getActiveSigningKey();
    cert = signCertificate(
      'RFAP1',
      {
        workspaceId: store.state.workspace.id,
        approvalId: approval.id,
        executionId: approval.executionId,
        incidentId: approval.incidentId,
        runbookId: approval.runbookId,
        runbookVersion: approval.runbookVersion,
        runbookVersionSha256: approval.runbookVersionSha256,
        serviceId: approval.serviceId,
        environment: approval.environment,
        stepId: approval.stepId,
        blastRadius: approval.blastRadius,
        renderedCommandSha256: approval.renderedCommandSha256,
        requester: approval.requester,
        approver,
        approverRole: actorRole,
        justification: approval.justification,
        decisionNotes: approval.decisionNotes,
        approvedAt: nowIso,
        expiresAt: approval.expiresAt,
      },
      signingKey
    );
    approval.certificateId = cert.certId;
    store.state.certificates.unshift(cert);
    if (step) {
      step.status = 'approved_ready';
      step.approvalCertId = cert.certId;
    }
    if (exec) {
      exec.timeline.push({
        timestamp: nowIso,
        event: 'approval.approved',
        actor: approver,
        detail: `Dual-control approved for '${approval.stepId}' (cert: ${cert.certId})`,
      });
    }
  } else {
    approval.status = 'rejected';
    if (step) {
      step.status = 'approval_rejected';
    }
    if (exec) {
      exec.timeline.push({
        timestamp: nowIso,
        event: 'approval.rejected',
        actor: approver,
        detail: `Dual-control rejected for '${approval.stepId}': ${approval.decisionNotes || 'No reason given'}`,
      });
    }
  }

  store.appendAudit(`approval.${approval.status}`, actor, {
    approvalId: approval.id,
    executionId: approval.executionId,
    stepId: approval.stepId,
    requester: approval.requester,
    approver,
    certificateId: cert ? cert.certId : null,
  });
  store.save();

  return {
    approval,
    certificate: cert,
  };
}

function executeStep(store, executionId, stepId, input = {}, actor = 'system') {
  const exec = store.state.executions.find((e) => e.id === executionId);
  if (!exec) {
    const err = new Error('Execution not found');
    err.statusCode = 404;
    err.code = 'EXECUTION_NOT_FOUND';
    throw err;
  }
  if (exec.status !== 'in_progress') {
    const err = new Error(`Execution '${exec.id}' is not active (status: ${exec.status})`);
    err.statusCode = 409;
    err.code = 'EXECUTION_NOT_ACTIVE';
    throw err;
  }
  const stepIdx = exec.steps.findIndex((s) => s.stepId === stepId);
  if (stepIdx === -1) {
    const err = new Error(`Step '${stepId}' not found in execution`);
    err.statusCode = 404;
    err.code = 'STEP_NOT_FOUND';
    throw err;
  }
  const step = exec.steps[stepIdx];

  // Enforce sequential ordering for non-rollback steps
  if (step.kind !== 'rollback') {
    for (let i = 0; i < stepIdx; i += 1) {
      const prev = exec.steps[i];
      if (prev.kind === 'rollback') continue;
      if (!['completed', 'skipped'].includes(prev.status)) {
        const err = new Error(`Previous step '${prev.stepId}' must be completed or skipped before running '${step.stepId}'`);
        err.statusCode = 409;
        err.code = 'STEP_ORDER_VIOLATION';
        throw err;
      }
    }
  }

  const outcome = ['completed', 'failed', 'skipped', 'rolled_back'].includes(input.status)
    ? input.status
    : 'completed';

  // Enforce Break-Glass Dual-Control Approval Gate before execution (unless skipping)
  if (step.requiresDualControl && outcome !== 'skipped') {
    const validApproval = store.state.approvals.find(
      (a) =>
        a.executionId === exec.id &&
        a.stepId === step.stepId &&
        a.status === 'approved' &&
        a.runbookVersionSha256 === exec.runbookVersionSha256 &&
        a.renderedCommandSha256 === step.renderedCommandSha256 &&
        Date.parse(a.expiresAt) > Date.now()
    );
    if (!validApproval) {
      const err = new Error(
        `Step '${step.stepId}' requires an active, unexpired Break-Glass Dual-Control approval (RFAP1) before execution`
      );
      err.statusCode = 409;
      err.code = 'DUAL_CONTROL_APPROVAL_REQUIRED';
      throw err;
    }
    step.approvalId = validApproval.id;
    step.approvalCertId = validApproval.certificateId;
  }

  const rawOutput = String(input.outputSummary || '').trim();
  const scrubbed = scrubSecretsFromText(rawOutput);
  const durationSec = Math.max(0, Math.round(Number(input.durationSec) || 12));
  const nowIso = new Date().toISOString();
  const operator = normalizeActor(actor);

  step.status = outcome;
  step.executedBy = operator;
  step.executedAt = nowIso;
  step.durationSec = durationSec;
  step.outputSummary = scrubbed.text || (outcome === 'skipped' ? 'Step explicitly skipped' : 'Executed successfully');
  step.outputSha256 = sha256Hex(step.outputSummary);
  step.redactedSecretsCount = scrubbed.redactedCount;
  step.checklistVerified = input.checklistVerified !== false;
  step.notes = input.notes ? scrubSecretsFromText(String(input.notes)).text : null;

  if (outcome === 'failed' && step.rollbackStepId) {
    exec.rollbackRecommended = true;
  }
  if (step.kind === 'rollback' && outcome === 'completed') {
    exec.rollbackTriggered = true;
  }

  exec.totalDurationSec = exec.steps.reduce((acc, s) => acc + (Number(s.durationSec) || 0), 0);
  exec.timeline.push({
    timestamp: nowIso,
    event: `step.${outcome}`,
    actor: operator,
    detail: `Step '${step.stepId}' (${step.title}) -> ${outcome} in ${durationSec}s${
      scrubbed.redactedCount > 0 ? ` [${scrubbed.redactedCount} secret(s) scrubbed]` : ''
    }`,
  });

  store.appendAudit('execution.step_recorded', actor, {
    executionId: exec.id,
    stepId: step.stepId,
    outcome,
    durationSec,
    dualControlCertId: step.approvalCertId,
    redactedSecretsCount: scrubbed.redactedCount,
  });
  store.save();
  return { execution: exec, step };
}

function completeExecution(store, executionId, input = {}, actor = 'system') {
  const exec = store.state.executions.find((e) => e.id === executionId);
  if (!exec) {
    const err = new Error('Execution not found');
    err.statusCode = 404;
    err.code = 'EXECUTION_NOT_FOUND';
    throw err;
  }
  if (exec.status !== 'in_progress') {
    const err = new Error(`Execution '${exec.id}' is already finalized (${exec.status})`);
    err.statusCode = 409;
    err.code = 'EXECUTION_ALREADY_FINALIZED';
    throw err;
  }

  const nowIso = new Date().toISOString();
  const completedSteps = exec.steps.filter((s) => s.status === 'completed').length;
  const failedSteps = exec.steps.filter((s) => s.status === 'failed').length;
  const dualControlSteps = exec.steps.filter((s) => s.requiresDualControl && s.approvalCertId).length;
  const requestedOutcome = ['succeeded', 'succeeded_with_rollback', 'failed'].includes(input.outcome)
    ? input.outcome
    : exec.rollbackTriggered
      ? 'succeeded_with_rollback'
      : failedSteps > 0
        ? 'failed'
        : 'succeeded';

  exec.status = requestedOutcome;
  exec.completedBy = normalizeActor(actor);
  exec.completedAt = nowIso;
  exec.totalDurationSec =
    exec.steps.reduce((acc, s) => acc + (Number(s.durationSec) || 0), 0) ||
    Math.max(1, Math.round((Date.parse(nowIso) - Date.parse(exec.startedAt)) / 1000));
  exec.outcomeSummary = scrubSecretsFromText(
    String(input.outcomeSummary || `Execution finalized with status ${requestedOutcome}`).trim()
  ).text;

  exec.timeline.push({
    timestamp: nowIso,
    event: 'execution.completed',
    actor: exec.completedBy,
    detail: `Finalized (${requestedOutcome}), ${completedSteps}/${exec.steps.length} steps completed, ${dualControlSteps} dual-control gates passed`,
  });

  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'RFEX1',
    {
      workspaceId: store.state.workspace.id,
      executionId: exec.id,
      incidentId: exec.incidentId,
      runbookId: exec.runbookId,
      runbookSlug: exec.runbookSlug,
      runbookVersion: exec.runbookVersion,
      runbookVersionSha256: exec.runbookVersionSha256,
      serviceId: exec.serviceId,
      environment: exec.environment,
      severity: exec.severity,
      mode: exec.mode,
      outcome: exec.status,
      rollbackTriggered: exec.rollbackTriggered,
      stepsTotal: exec.steps.length,
      stepsCompleted: completedSteps,
      stepsFailed: failedSteps,
      dualControlApprovalsCount: dualControlSteps,
      approvalCertIds: exec.steps.map((s) => s.approvalCertId).filter(Boolean),
      totalDurationSec: exec.totalDurationSec,
      startedBy: exec.startedBy,
      startedAt: exec.startedAt,
      completedBy: exec.completedBy,
      completedAt: exec.completedAt,
      stepDigestSha256: sha256Hex(
        JSON.stringify(
          exec.steps.map((s) => ({
            stepId: s.stepId,
            status: s.status,
            outputSha256: s.outputSha256,
            approvalCertId: s.approvalCertId,
          }))
        )
      ),
    },
    signingKey
  );

  exec.certificateId = cert.certId;
  store.state.certificates.unshift(cert);
  store.appendAudit('execution.completed', actor, {
    executionId: exec.id,
    incidentId: exec.incidentId,
    outcome: exec.status,
    totalDurationSec: exec.totalDurationSec,
    certificateId: cert.certId,
  });
  store.save();

  return { execution: exec, certificate: cert };
}

function abortExecution(store, executionId, input = {}, actor = 'system') {
  const exec = store.state.executions.find((e) => e.id === executionId);
  if (!exec) {
    const err = new Error('Execution not found');
    err.statusCode = 404;
    err.code = 'EXECUTION_NOT_FOUND';
    throw err;
  }
  if (exec.status !== 'in_progress') {
    const err = new Error(`Execution '${exec.id}' is not active`);
    err.statusCode = 409;
    err.code = 'EXECUTION_NOT_ACTIVE';
    throw err;
  }
  const reason = String(input.reason || '').trim();
  if (!reason) {
    const err = new Error('Abort reason is required');
    err.statusCode = 400;
    err.code = 'ABORT_REASON_REQUIRED';
    throw err;
  }
  const nowIso = new Date().toISOString();
  exec.status = 'aborted';
  exec.completedBy = normalizeActor(actor);
  exec.completedAt = nowIso;
  exec.outcomeSummary = `ABORTED: ${reason}`;
  exec.timeline.push({
    timestamp: nowIso,
    event: 'execution.aborted',
    actor: exec.completedBy,
    detail: `Emergency abort triggered: ${reason}`,
  });

  // Cancel any pending approvals for this execution
  for (const apr of store.state.approvals) {
    if (apr.executionId === exec.id && apr.status === 'pending') {
      apr.status = 'cancelled';
      apr.decidedAt = nowIso;
    }
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'RFEX1',
    {
      workspaceId: store.state.workspace.id,
      executionId: exec.id,
      incidentId: exec.incidentId,
      runbookId: exec.runbookId,
      runbookSlug: exec.runbookSlug,
      runbookVersion: exec.runbookVersion,
      runbookVersionSha256: exec.runbookVersionSha256,
      serviceId: exec.serviceId,
      environment: exec.environment,
      severity: exec.severity,
      outcome: 'aborted',
      abortReason: reason,
      completedBy: exec.completedBy,
      completedAt: nowIso,
    },
    signingKey
  );
  exec.certificateId = cert.certId;
  store.state.certificates.unshift(cert);
  store.appendAudit('execution.aborted', actor, {
    executionId: exec.id,
    reason,
    certificateId: cert.certId,
  });
  store.save();
  return { execution: exec, certificate: cert };
}

module.exports = {
  startExecution,
  requestStepApproval,
  decideStepApproval,
  executeStep,
  completeExecution,
  abortExecution,
};
