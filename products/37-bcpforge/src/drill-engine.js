'use strict';

const { randomId, signEd25519Certificate } = require('./security');
const { VALID_SCENARIOS, computeDowntimeImpactCents } = require('./service-engine');

const VALID_DRILL_MODES = new Set([
  'TABLETOP_WALKTHROUGH',
  'SIMULATED_FAILOVER',
  'LIVE_REGION_FAILOVER',
  'CHAOS_GAME_DAY'
]);

const VALID_STEP_STATUSES = new Set(['PENDING', 'IN_PROGRESS', 'COMPLETED', 'FAILED', 'SKIPPED']);
const VALID_ACTION_SEVERITIES = new Set(['P0_CRITICAL', 'P1_HIGH', 'P2_MEDIUM', 'P3_LOW']);
const VALID_ACTION_STATUSES = new Set(['OPEN', 'IN_PROGRESS', 'RESOLVED', 'VERIFIED']);

function evaluateDrillSla(service, measuredRtoSeconds, measuredRpoSeconds) {
  const rtoSec = Math.max(0, Math.round(Number(measuredRtoSeconds) || 0));
  const rpoSec = Math.max(0, Math.round(Number(measuredRpoSeconds) || 0));
  const targetRtoSec = Math.max(0, Number(service.targetRtoMinutes || 0) * 60);
  const targetRpoSec = Math.max(0, Number(service.targetRpoMinutes || 0) * 60);

  const rtoBreached = rtoSec > targetRtoSec;
  const rpoBreached = rpoSec > targetRpoSec;
  const actualRtoMinutes = Math.round((rtoSec / 60) * 100) / 100;
  const actualRpoMinutes = Math.round((rpoSec / 60) * 100) / 100;
  const rtoDeltaMinutes = Math.round(((rtoSec - targetRtoSec) / 60) * 100) / 100;
  const rpoDeltaMinutes = Math.round(((rpoSec - targetRpoSec) / 60) * 100) / 100;

  const projectedDowntimeLossCents = computeDowntimeImpactCents(service.downtimeCostPerHourCents, rtoSec);
  const slaBreachExcessLossCents = rtoBreached
    ? computeDowntimeImpactCents(service.downtimeCostPerHourCents, rtoSec - targetRtoSec)
    : 0;

  return {
    measuredRtoSeconds: rtoSec,
    measuredRpoSeconds: rpoSec,
    actualRtoMinutes,
    actualRpoMinutes,
    targetRtoMinutes: service.targetRtoMinutes,
    targetRpoMinutes: service.targetRpoMinutes,
    rtoDeltaMinutes,
    rpoDeltaMinutes,
    rtoBreached,
    rpoBreached,
    slaPassed: !rtoBreached && !rpoBreached,
    projectedDowntimeLossCents,
    slaBreachExcessLossCents
  };
}

function createDrill(state, input) {
  const service = (state.services || []).find((s) => s.id === input.serviceId);
  if (!service) {
    const err = new Error(`Service not found: ${input.serviceId}`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }

  let runbook = null;
  if (input.runbookId) {
    runbook = (state.runbooks || []).find((r) => r.id === input.runbookId && r.serviceId === service.id);
    if (!runbook) {
      const err = new Error(`Runbook not found for service: ${input.runbookId}`);
      err.statusCode = 404;
      err.code = 'RUNBOOK_NOT_FOUND';
      throw err;
    }
  } else {
    const candidates = (state.runbooks || [])
      .filter((r) => r.serviceId === service.id)
      .sort((a, b) => (b.version || 0) - (a.version || 0));
    runbook = candidates[0] || null;
  }

  const title = String(input.title || `${service.name} BCDR Drill`).trim();
  const scenario = VALID_SCENARIOS.has(input.scenario)
    ? input.scenario
    : (runbook ? runbook.scenario : 'SCENARIO_REGION_OUTAGE');
  const mode = VALID_DRILL_MODES.has(input.mode) ? input.mode : 'TABLETOP_WALKTHROUGH';
  const facilitatorEmail = String(input.facilitatorEmail || service.ownerEmail).trim().toLowerCase();
  const now = new Date().toISOString();

  const sourceSteps = Array.isArray(input.steps) && input.steps.length > 0
    ? input.steps
    : (runbook ? runbook.steps : [
        { title: 'Declare Disaster Recovery Incident & Page DR Team', role: 'Incident Commander', expectedMinutes: 5 },
        { title: 'Promote Secondary Region / Restore Clean Snapshot', role: 'SRE Lead', expectedMinutes: 10 },
        { title: 'Shift Production Traffic & Validate Integrity', role: 'SRE Lead', expectedMinutes: 5 }
      ]);

  const stepLogs = sourceSteps.map((st, idx) => ({
    stepId: st.stepId || randomId('dst'),
    order: idx + 1,
    title: String(st.title || `Step ${idx + 1}`).trim(),
    role: String(st.role || 'SRE').trim(),
    expectedMinutes: Math.max(1, Math.round(Number(st.expectedMinutes) || 5)),
    verificationCheck: String(st.verificationCheck || '').trim(),
    status: 'PENDING',
    startedAt: null,
    completedAt: null,
    durationSeconds: null,
    actorEmail: null,
    notes: ''
  }));

  const participants = (Array.isArray(input.participants) ? input.participants : []).map((p) => ({
    email: String(p.email || '').trim().toLowerCase(),
    name: String(p.name || p.email || 'Participant').trim(),
    role: String(p.role || 'Responder').trim(),
    checkedInAt: null,
    signedOffAt: null,
    observations: []
  })).filter((p) => p.email);

  const drill = {
    id: input.id ? String(input.id).trim() : randomId('drl'),
    serviceId: service.id,
    serviceName: service.name,
    serviceTier: service.tier,
    runbookId: runbook ? runbook.id : null,
    runbookVersion: runbook ? runbook.version : null,
    title,
    scenario,
    mode,
    status: 'SCHEDULED',
    facilitatorEmail,
    scheduledAt: input.scheduledAt || now,
    startedAt: null,
    incidentInjectedAt: null,
    lastCleanBackupAt: null,
    serviceRestoredAt: null,
    completedAt: null,
    targetRtoMinutes: service.targetRtoMinutes,
    targetRpoMinutes: service.targetRpoMinutes,
    slaMetrics: null,
    stepLogs,
    participants,
    summaryNotes: String(input.summaryNotes || '').trim(),
    approverEmail: null,
    approvalNotes: null,
    approvedAt: null,
    certificateId: null,
    certificate: null,
    createdAt: now,
    updatedAt: now
  };

  if (!Array.isArray(state.drills)) state.drills = [];
  state.drills.unshift(drill);
  return drill;
}

function startDrill(state, drillId, input = {}) {
  const drill = (state.drills || []).find((d) => d.id === drillId);
  if (!drill) {
    const err = new Error(`Drill not found: ${drillId}`);
    err.statusCode = 404;
    err.code = 'DRILL_NOT_FOUND';
    throw err;
  }
  if (drill.status !== 'SCHEDULED') {
    const err = new Error(`Drill cannot be started from status ${drill.status}`);
    err.statusCode = 409;
    err.code = 'INVALID_DRILL_TRANSITION';
    throw err;
  }
  const now = input.startedAt ? new Date(input.startedAt).toISOString() : new Date().toISOString();
  drill.status = 'IN_PROGRESS';
  drill.startedAt = now;
  drill.incidentInjectedAt = input.incidentInjectedAt
    ? new Date(input.incidentInjectedAt).toISOString()
    : now;
  drill.lastCleanBackupAt = input.lastCleanBackupAt
    ? new Date(input.lastCleanBackupAt).toISOString()
    : new Date(Date.parse(drill.incidentInjectedAt) - 120 * 1000).toISOString();
  drill.updatedAt = new Date().toISOString();
  return drill;
}

function updateDrillStep(state, drillId, stepId, input = {}) {
  const drill = (state.drills || []).find((d) => d.id === drillId);
  if (!drill) {
    const err = new Error(`Drill not found: ${drillId}`);
    err.statusCode = 404;
    err.code = 'DRILL_NOT_FOUND';
    throw err;
  }
  if (drill.status !== 'IN_PROGRESS' && drill.status !== 'PENDING_SIGNOFF') {
    const err = new Error(`Cannot update steps while drill is ${drill.status}`);
    err.statusCode = 409;
    err.code = 'INVALID_DRILL_TRANSITION';
    throw err;
  }
  const step = (drill.stepLogs || []).find((s) => s.stepId === stepId);
  if (!step) {
    const err = new Error(`Drill step not found: ${stepId}`);
    err.statusCode = 404;
    err.code = 'DRILL_STEP_NOT_FOUND';
    throw err;
  }
  const status = String(input.status || step.status).toUpperCase();
  if (!VALID_STEP_STATUSES.has(status)) {
    const err = new Error(`Invalid step status: ${status}`);
    err.statusCode = 400;
    err.code = 'INVALID_STEP_STATUS';
    throw err;
  }

  const now = new Date().toISOString();
  if (status === 'IN_PROGRESS' && !step.startedAt) {
    step.startedAt = now;
  }
  if (status === 'COMPLETED' || status === 'FAILED' || status === 'SKIPPED') {
    if (!step.startedAt) step.startedAt = now;
    step.completedAt = now;
    if (input.durationSeconds !== undefined && Number.isFinite(Number(input.durationSeconds))) {
      step.durationSeconds = Math.max(0, Math.round(Number(input.durationSeconds)));
    } else {
      step.durationSeconds = Math.max(1, Math.round((Date.parse(step.completedAt) - Date.parse(step.startedAt)) / 1000));
    }
  }
  step.status = status;
  if (input.actorEmail) step.actorEmail = String(input.actorEmail).trim().toLowerCase();
  if (input.notes !== undefined) step.notes = String(input.notes).trim();
  drill.updatedAt = now;
  return { drill, step };
}

function finishDrillExecution(state, drillId, input = {}) {
  const drill = (state.drills || []).find((d) => d.id === drillId);
  if (!drill) {
    const err = new Error(`Drill not found: ${drillId}`);
    err.statusCode = 404;
    err.code = 'DRILL_NOT_FOUND';
    throw err;
  }
  if (drill.status !== 'IN_PROGRESS') {
    const err = new Error(`Drill must be IN_PROGRESS to conclude execution (current: ${drill.status})`);
    err.statusCode = 409;
    err.code = 'INVALID_DRILL_TRANSITION';
    throw err;
  }
  const service = (state.services || []).find((s) => s.id === drill.serviceId);
  if (!service) {
    const err = new Error(`Service not found: ${drill.serviceId}`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }

  const nowIso = new Date().toISOString();
  const restoredIso = input.serviceRestoredAt ? new Date(input.serviceRestoredAt).toISOString() : nowIso;
  if (input.lastCleanBackupAt) {
    drill.lastCleanBackupAt = new Date(input.lastCleanBackupAt).toISOString();
  }
  if (input.incidentInjectedAt) {
    drill.incidentInjectedAt = new Date(input.incidentInjectedAt).toISOString();
  }
  drill.serviceRestoredAt = restoredIso;

  let measuredRtoSeconds;
  if (input.measuredRtoSeconds !== undefined && Number.isFinite(Number(input.measuredRtoSeconds))) {
    measuredRtoSeconds = Math.max(0, Math.round(Number(input.measuredRtoSeconds)));
  } else {
    const startMs = Date.parse(drill.incidentInjectedAt || drill.startedAt || nowIso);
    measuredRtoSeconds = Math.max(1, Math.round((Date.parse(restoredIso) - startMs) / 1000));
  }

  let measuredRpoSeconds;
  if (input.measuredRpoSeconds !== undefined && Number.isFinite(Number(input.measuredRpoSeconds))) {
    measuredRpoSeconds = Math.max(0, Math.round(Number(input.measuredRpoSeconds)));
  } else {
    const injectMs = Date.parse(drill.incidentInjectedAt || drill.startedAt || nowIso);
    const backupMs = Date.parse(drill.lastCleanBackupAt || drill.startedAt || nowIso);
    measuredRpoSeconds = Math.max(0, Math.round((injectMs - backupMs) / 1000));
  }

  const slaMetrics = evaluateDrillSla(service, measuredRtoSeconds, measuredRpoSeconds);
  const failedSteps = (drill.stepLogs || []).filter((s) => s.status === 'FAILED').length;
  slaMetrics.failedStepCount = failedSteps;
  slaMetrics.requiresRemediation = !slaMetrics.slaPassed || failedSteps > 0;

  drill.slaMetrics = slaMetrics;
  if (input.summaryNotes !== undefined) drill.summaryNotes = String(input.summaryNotes).trim();
  drill.status = 'PENDING_SIGNOFF';
  drill.updatedAt = nowIso;
  return drill;
}

function createActionItem(state, input) {
  const title = String(input.title || '').trim();
  if (!title) {
    const err = new Error('Action item title is required');
    err.statusCode = 400;
    err.code = 'INVALID_ACTION_TITLE';
    throw err;
  }
  const severity = VALID_ACTION_SEVERITIES.has(input.severity) ? input.severity : 'P1_HIGH';
  const ownerEmail = String(input.ownerEmail || '').trim().toLowerCase();
  if (!ownerEmail) {
    const err = new Error('Action item ownerEmail is required');
    err.statusCode = 400;
    err.code = 'INVALID_ACTION_OWNER';
    throw err;
  }

  let serviceId = input.serviceId || null;
  if (input.drillId) {
    const drill = (state.drills || []).find((d) => d.id === input.drillId);
    if (!drill) {
      const err = new Error(`Drill not found: ${input.drillId}`);
      err.statusCode = 404;
      err.code = 'DRILL_NOT_FOUND';
      throw err;
    }
    serviceId = serviceId || drill.serviceId;
  }

  const now = new Date();
  const defaultDueMs = severity === 'P0_CRITICAL' ? 7 * 86400000 : severity === 'P1_HIGH' ? 14 * 86400000 : 30 * 86400000;
  const dueAt = input.dueAt ? new Date(input.dueAt).toISOString() : new Date(now.getTime() + defaultDueMs).toISOString();

  const item = {
    id: input.id ? String(input.id).trim() : randomId('act'),
    drillId: input.drillId || null,
    restoreId: input.restoreId || null,
    serviceId,
    title,
    description: String(input.description || '').trim(),
    severity,
    ownerEmail,
    status: 'OPEN',
    dueAt,
    resolutionNotes: '',
    resolvedBy: null,
    resolvedAt: null,
    verifiedBy: null,
    verifiedAt: null,
    createdAt: now.toISOString(),
    updatedAt: now.toISOString()
  };

  if (!Array.isArray(state.actionItems)) state.actionItems = [];
  state.actionItems.unshift(item);
  return item;
}

function updateActionItem(state, actionId, input = {}) {
  const item = (state.actionItems || []).find((a) => a.id === actionId);
  if (!item) {
    const err = new Error(`Action item not found: ${actionId}`);
    err.statusCode = 404;
    err.code = 'ACTION_NOT_FOUND';
    throw err;
  }
  const now = new Date().toISOString();
  if (input.status !== undefined) {
    const nextStatus = String(input.status).toUpperCase();
    if (!VALID_ACTION_STATUSES.has(nextStatus)) {
      const err = new Error(`Invalid action item status: ${nextStatus}`);
      err.statusCode = 400;
      err.code = 'INVALID_ACTION_STATUS';
      throw err;
    }
    if (nextStatus === 'RESOLVED') {
      item.resolvedBy = String(input.actorEmail || item.ownerEmail).trim().toLowerCase();
      item.resolvedAt = now;
    }
    if (nextStatus === 'VERIFIED') {
      const verifierEmail = String(input.verifierEmail || input.actorEmail || '').trim().toLowerCase();
      if (!verifierEmail) {
        const err = new Error('verifierEmail is required to verify a remediation action');
        err.statusCode = 400;
        err.code = 'VERIFIER_REQUIRED';
        throw err;
      }
      if (item.resolvedBy && verifierEmail === item.resolvedBy) {
        const err = new Error('Segregation of Duties violation: verifier cannot equal resolver');
        err.statusCode = 409;
        err.code = 'SELF_VERIFICATION_FORBIDDEN';
        throw err;
      }
      item.verifiedBy = verifierEmail;
      item.verifiedAt = now;
    }
    item.status = nextStatus;
  }
  if (input.resolutionNotes !== undefined) item.resolutionNotes = String(input.resolutionNotes).trim();
  if (input.dueAt !== undefined) item.dueAt = new Date(input.dueAt).toISOString();
  item.updatedAt = now;
  return item;
}

function certifyDrillSignOff(state, drillId, input = {}) {
  const drill = (state.drills || []).find((d) => d.id === drillId);
  if (!drill) {
    const err = new Error(`Drill not found: ${drillId}`);
    err.statusCode = 404;
    err.code = 'DRILL_NOT_FOUND';
    throw err;
  }
  if (drill.status !== 'PENDING_SIGNOFF') {
    const err = new Error(`Drill must be PENDING_SIGNOFF to certify (current: ${drill.status})`);
    err.statusCode = 409;
    err.code = 'INVALID_DRILL_TRANSITION';
    throw err;
  }

  const approverEmail = String(input.approverEmail || '').trim().toLowerCase();
  if (!approverEmail) {
    const err = new Error('approverEmail is required for independent SOC2 A1.3 sign-off');
    err.statusCode = 400;
    err.code = 'APPROVER_REQUIRED';
    throw err;
  }

  // Hard SOC2 A1.3 / DORA Segregation of Duties Guardrail
  if (approverEmail === String(drill.facilitatorEmail || '').trim().toLowerCase()) {
    const err = new Error('SOC2 A1.3 Segregation of Duties violation: drill approver cannot equal facilitator');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const linkedActions = (state.actionItems || []).filter((a) => a.drillId === drill.id);
  // Hard Remediation Gate: any RTO/RPO breach or failed runbook step requires >= 1 remediation action item
  if (drill.slaMetrics && drill.slaMetrics.requiresRemediation && linkedActions.length === 0) {
    const err = new Error('SOC2 A1.3 / DORA Remediation Gate blocked: RTO/RPO breach or failed step requires at least one linked remediation action item before sign-off');
    err.statusCode = 409;
    err.code = 'REMEDIATION_ACTION_REQUIRED';
    throw err;
  }

  const activeKey = (state.signingKeys || []).find((k) => k.kid === state.activeSigningKid) || (state.signingKeys || [])[0];
  if (!activeKey) {
    const err = new Error('No active Ed25519 signing key available');
    err.statusCode = 500;
    err.code = 'SIGNING_KEY_MISSING';
    throw err;
  }

  const now = new Date().toISOString();
  const outcomeStatus = drill.slaMetrics && drill.slaMetrics.slaPassed && (drill.slaMetrics.failedStepCount || 0) === 0
    ? 'COMPLETED_PASS'
    : 'COMPLETED_BREACH';

  const certId = randomId('bcfd');
  const certPayload = {
    certId,
    type: 'BCDR_DRILL_COMPLETION',
    frameworks: ['SOC2_A1.3', 'ISO27001_A5.30', 'EU_DORA_ART24'],
    workspace: state.workspace.name,
    drillId: drill.id,
    drillTitle: drill.title,
    serviceId: drill.serviceId,
    serviceName: drill.serviceName,
    serviceTier: drill.serviceTier,
    scenario: drill.scenario,
    mode: drill.mode,
    outcome: outcomeStatus,
    targetRtoMinutes: drill.targetRtoMinutes,
    targetRpoMinutes: drill.targetRpoMinutes,
    actualRtoMinutes: drill.slaMetrics ? drill.slaMetrics.actualRtoMinutes : 0,
    actualRpoMinutes: drill.slaMetrics ? drill.slaMetrics.actualRpoMinutes : 0,
    rtoBreached: Boolean(drill.slaMetrics && drill.slaMetrics.rtoBreached),
    rpoBreached: Boolean(drill.slaMetrics && drill.slaMetrics.rpoBreached),
    stepsTotal: (drill.stepLogs || []).length,
    stepsCompleted: (drill.stepLogs || []).filter((s) => s.status === 'COMPLETED').length,
    stepsFailed: (drill.stepLogs || []).filter((s) => s.status === 'FAILED').length,
    participantCount: (drill.participants || []).length,
    remediationActionIds: linkedActions.map((a) => a.id),
    facilitatorEmail: drill.facilitatorEmail,
    approverEmail,
    issuedAt: now
  };

  const signed = signEd25519Certificate(certPayload, activeKey, 'BCFD1');

  drill.status = outcomeStatus;
  drill.approverEmail = approverEmail;
  drill.approvalNotes = String(input.approvalNotes || '').trim();
  drill.approvedAt = now;
  drill.completedAt = now;
  drill.certificateId = certId;
  drill.certificate = signed.certificate;
  drill.updatedAt = now;

  if (!Array.isArray(state.certificates)) state.certificates = [];
  const certRecord = {
    id: certId,
    typ: 'BCFD1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    targetType: 'drill',
    targetId: drill.id,
    serviceId: drill.serviceId,
    issuedAt: now,
    payload: certPayload,
    certificate: signed.certificate
  };
  state.certificates.unshift(certRecord);

  return { drill, certificate: certRecord };
}

module.exports = {
  VALID_DRILL_MODES,
  VALID_STEP_STATUSES,
  VALID_ACTION_SEVERITIES,
  VALID_ACTION_STATUSES,
  evaluateDrillSla,
  createDrill,
  startDrill,
  updateDrillStep,
  finishDrillExecution,
  createActionItem,
  updateActionItem,
  certifyDrillSignOff
};
