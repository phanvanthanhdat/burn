'use strict';

const {
  randomId,
  sanitizeObject,
  signMilestoneCertificate
} = require('./security');
const { validateTaskDag, computeCriticalPath } = require('./schedule-engine');

const VALID_TASK_STATUSES = new Set(['not_started', 'in_progress', 'blocked', 'completed', 'skipped']);
const VALID_PLAN_STATUSES = new Set(['draft', 'active', 'at_risk', 'blocked', 'ready_for_golive', 'completed', 'archived']);

function validateIntakeSubmission(schema = [], submission = {}) {
  const clean = sanitizeObject(submission || {});
  const errors = [];
  const validated = {};

  for (const field of schema) {
    const raw = clean[field.key];
    const isEmpty = raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '');

    if (field.required && (isEmpty || (field.type === 'checkbox' && raw !== true))) {
      errors.push({ field: field.key, message: `${field.label} is required` });
      continue;
    }

    if (isEmpty) {
      validated[field.key] = field.type === 'checkbox' ? Boolean(raw) : '';
      continue;
    }

    if (field.type === 'email') {
      const s = String(raw).trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) {
        errors.push({ field: field.key, message: `${field.label} must be a valid email` });
        continue;
      }
      validated[field.key] = s;
    } else if (field.type === 'url') {
      const s = String(raw).trim();
      try {
        const u = new URL(s);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('bad scheme');
        validated[field.key] = u.toString();
      } catch {
        errors.push({ field: field.key, message: `${field.label} must be a valid http(s) URL` });
      }
    } else if (field.type === 'select') {
      const s = String(raw);
      if (Array.isArray(field.options) && field.options.length > 0 && !field.options.includes(s)) {
        errors.push({ field: field.key, message: `${field.label} must be one of: ${field.options.join(', ')}` });
        continue;
      }
      validated[field.key] = s;
    } else if (field.type === 'checkbox') {
      validated[field.key] = Boolean(raw);
    } else if (field.type === 'date') {
      const s = String(raw).slice(0, 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) {
        errors.push({ field: field.key, message: `${field.label} must be YYYY-MM-DD` });
        continue;
      }
      validated[field.key] = s;
    } else if (field.type === 'json') {
      if (typeof raw === 'string') {
        try {
          validated[field.key] = sanitizeObject(JSON.parse(raw));
        } catch {
          errors.push({ field: field.key, message: `${field.label} must be valid JSON` });
        }
      } else {
        validated[field.key] = sanitizeObject(raw);
      }
    } else {
      validated[field.key] = String(raw).trim();
    }
  }

  if (errors.length > 0) {
    throw Object.assign(new Error(`Intake validation failed: ${errors.map((e) => e.message).join('; ')}`), {
      statusCode: 400,
      code: 'INTAKE_VALIDATION_FAILED',
      errors
    });
  }

  return validated;
}

function getIncompleteDependencies(plan, task) {
  const deps = Array.isArray(task.dependsOn) ? task.dependsOn : [];
  if (deps.length === 0) return [];
  const taskMap = new Map((plan.tasks || []).map((t) => [t.id, t]));
  const blocking = [];
  for (const depId of deps) {
    const dep = taskMap.get(depId);
    if (dep && dep.status !== 'completed' && dep.status !== 'skipped') {
      blocking.push({ id: dep.id, title: dep.title, status: dep.status, dueDate: dep.dueDate });
    }
  }
  return blocking;
}

function recomputeMilestoneStatuses(plan) {
  const tasks = plan.tasks || [];
  for (const ms of plan.milestones || []) {
    if (ms.signOffId) {
      ms.status = 'signed_off';
      continue;
    }
    const members = tasks.filter((t) => t.milestoneId === ms.id);
    if (members.length === 0) {
      ms.status = 'pending';
      continue;
    }
    const allDone = members.every((t) => t.status === 'completed' || t.status === 'skipped');
    const anyBlocked = members.some((t) => t.status === 'blocked');
    const anyProgress = members.some((t) => t.status === 'in_progress' || t.status === 'completed');
    if (allDone) {
      ms.status = ms.requiresSignOff ? 'awaiting_signoff' : 'completed';
    } else if (anyBlocked) {
      ms.status = 'blocked';
    } else if (anyProgress) {
      ms.status = 'in_progress';
    } else {
      ms.status = 'pending';
    }
  }
}

function updateTaskStatus(plan, taskId, payload, options = {}) {
  const task = (plan.tasks || []).find((t) => t.id === taskId);
  if (!task) {
    throw Object.assign(new Error(`Task '${taskId}' not found`), { statusCode: 404, code: 'TASK_NOT_FOUND' });
  }
  const input = sanitizeObject(payload || {});
  const nextStatus = input.status || task.status;
  if (!VALID_TASK_STATUSES.has(nextStatus)) {
    throw Object.assign(new Error(`Invalid task status '${nextStatus}'`), { statusCode: 400, code: 'INVALID_STATUS' });
  }

  let overriddenDependencies = [];
  if (nextStatus === 'completed') {
    const blocking = getIncompleteDependencies(plan, task);
    if (blocking.length > 0) {
      if (!options.allowOverride || !input.overrideDependencies) {
        throw Object.assign(
          new Error(`Cannot complete '${task.title}' while dependencies are incomplete: ${blocking.map((b) => b.title).join(', ')}`),
          { statusCode: 409, code: 'DEPENDENCY_BLOCKED', blockingTasks: blocking }
        );
      }
      overriddenDependencies = blocking.map((b) => b.id);
    }

    if (Array.isArray(task.intakeSchema) && task.intakeSchema.length > 0) {
      const intakeData = input.intakeSubmission ?? task.intakeSubmission?.values;
      if (!intakeData) {
        throw Object.assign(new Error(`Task '${task.title}' requires intake form submission before completion`), {
          statusCode: 400,
          code: 'INTAKE_REQUIRED'
        });
      }
      const validated = validateIntakeSubmission(task.intakeSchema, intakeData);
      task.intakeSubmission = {
        values: validated,
        submittedAt: new Date().toISOString(),
        submittedBy: options.actor || 'unknown'
      };
    }
  }

  const now = new Date().toISOString();
  const previousStatus = task.status;
  task.status = nextStatus;

  if (nextStatus === 'completed') {
    task.completedAt = now;
    task.completedBy = options.actor || 'system';
    task.blocker = null;
  } else if (nextStatus === 'blocked') {
    const blockerOwner = ['client', 'vendor', 'third_party'].includes(input.blockerOwner)
      ? input.blockerOwner
      : options.isClientActor
        ? 'vendor'
        : 'client';
    task.blocker = {
      reason: String(input.blockerReason || 'Waiting on input').trim(),
      owner: blockerOwner,
      flaggedAt: now,
      flaggedBy: options.actor || 'system'
    };
    task.completedAt = null;
  } else {
    if (nextStatus !== 'completed') {
      task.completedAt = null;
    }
    if (previousStatus === 'blocked') {
      task.blocker = null;
    }
  }

  if (typeof input.title === 'string' && !options.isClientActor) task.title = input.title.trim() || task.title;
  if (typeof input.description === 'string' && !options.isClientActor) task.description = input.description;
  if (typeof input.assigneeName === 'string' && !options.isClientActor) task.assigneeName = input.assigneeName.trim();
  if (typeof input.assigneeEmail === 'string' && !options.isClientActor) task.assigneeEmail = input.assigneeEmail.trim().toLowerCase();
  if (typeof input.isClientVisible === 'boolean' && !options.isClientActor) task.isClientVisible = input.isClientVisible;
  if (Array.isArray(input.dependsOn) && !options.isClientActor) {
    const candidateTasks = plan.tasks.map((t) => (t.id === task.id ? { ...t, dependsOn: input.dependsOn } : t));
    validateTaskDag(candidateTasks, 'id');
    task.dependsOn = [...new Set(input.dependsOn.map(String))];
  }

  task.updatedAt = now;
  plan.updatedAt = now;
  if (options.isClientActor) {
    plan.lastClientActivityAt = now;
  }

  recomputeMilestoneStatuses(plan);
  const cpm = computeCriticalPath(plan, options.workspace || {});
  plan.projectedGoLiveDate = cpm.projectedGoLiveDate;
  plan.slipDays = cpm.slipDays;

  return { task, previousStatus, overriddenDependencies };
}

function submitTaskIntake(plan, taskId, values, options = {}) {
  const task = (plan.tasks || []).find((t) => t.id === taskId);
  if (!task) {
    throw Object.assign(new Error(`Task '${taskId}' not found`), { statusCode: 404, code: 'TASK_NOT_FOUND' });
  }
  if (!Array.isArray(task.intakeSchema) || task.intakeSchema.length === 0) {
    throw Object.assign(new Error(`Task '${task.title}' does not have an intake schema`), {
      statusCode: 400,
      code: 'NO_INTAKE_SCHEMA'
    });
  }
  const validated = validateIntakeSubmission(task.intakeSchema, values);
  const now = new Date().toISOString();
  task.intakeSubmission = {
    values: validated,
    submittedAt: now,
    submittedBy: options.actor || 'client'
  };
  task.updatedAt = now;
  plan.updatedAt = now;
  if (options.isClientActor) {
    plan.lastClientActivityAt = now;
  }

  if (options.autoComplete) {
    const blocking = getIncompleteDependencies(plan, task);
    if (blocking.length === 0) {
      task.status = 'completed';
      task.completedAt = now;
      task.completedBy = options.actor || 'client';
      task.blocker = null;
    } else {
      task.status = 'in_progress';
    }
  } else if (task.status === 'not_started') {
    task.status = 'in_progress';
  }

  recomputeMilestoneStatuses(plan);
  return task;
}

function addTaskComment(plan, taskId, payload, options = {}) {
  const task = (plan.tasks || []).find((t) => t.id === taskId);
  if (!task) {
    throw Object.assign(new Error(`Task '${taskId}' not found`), { statusCode: 404, code: 'TASK_NOT_FOUND' });
  }
  const input = sanitizeObject(payload || {});
  const body = String(input.body || '').trim();
  if (!body) {
    throw Object.assign(new Error('Comment body is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const visibility = options.isClientActor ? 'public' : input.visibility === 'internal' ? 'internal' : 'public';
  const now = new Date().toISOString();
  const comment = {
    id: randomId('cmt'),
    authorName: String(input.authorName || options.actor || 'Team Member').trim(),
    authorRole: options.isClientActor ? 'client' : 'vendor',
    visibility,
    body,
    createdAt: now
  };
  if (!Array.isArray(task.comments)) task.comments = [];
  task.comments.push(comment);
  task.updatedAt = now;
  plan.updatedAt = now;
  if (options.isClientActor) {
    plan.lastClientActivityAt = now;
  }
  return comment;
}

function signOffMilestone(state, plan, milestoneId, payload, options = {}) {
  const milestone = (plan.milestones || []).find((m) => m.id === milestoneId);
  if (!milestone) {
    throw Object.assign(new Error(`Milestone '${milestoneId}' not found`), { statusCode: 404, code: 'MILESTONE_NOT_FOUND' });
  }
  if (milestone.signOffId) {
    throw Object.assign(new Error(`Milestone '${milestone.title}' is already signed off`), {
      statusCode: 409,
      code: 'ALREADY_SIGNED_OFF'
    });
  }

  const input = sanitizeObject(payload || {});
  const signerName = String(input.signerName || '').trim();
  const signerEmail = String(input.signerEmail || '').trim().toLowerCase();
  if (!signerName || !signerEmail) {
    throw Object.assign(new Error('signerName and signerEmail are required for milestone sign-off'), {
      statusCode: 400,
      code: 'VALIDATION_ERROR'
    });
  }

  const members = (plan.tasks || []).filter((t) => t.milestoneId === milestone.id);
  const clientVisibleIncomplete = members.filter(
    (t) => t.status !== 'completed' && t.status !== 'skipped'
  );
  if (clientVisibleIncomplete.length > 0 && !input.forceSignOff) {
    throw Object.assign(
      new Error(`Cannot sign off milestone while ${clientVisibleIncomplete.length} tasks remain incomplete`),
      {
        statusCode: 409,
        code: 'MILESTONE_TASKS_INCOMPLETE',
        incompleteTaskIds: clientVisibleIncomplete.map((t) => t.id)
      }
    );
  }

  const activeKey = (state.signingKeys || []).find((k) => k.status === 'active');
  if (!activeKey) {
    throw Object.assign(new Error('No active Ed25519 signing key configured'), {
      statusCode: 500,
      code: 'SIGNING_KEY_MISSING'
    });
  }

  const signedAt = new Date().toISOString();
  const signOffId = randomId('sof');
  const claims = {
    signOffId,
    workspaceId: plan.workspaceId,
    planId: plan.id,
    planTitle: plan.title,
    clientName: plan.clientName,
    milestoneId: milestone.id,
    milestoneTitle: milestone.title,
    signerName,
    signerTitle: String(input.signerTitle || 'Authorized Representative').trim(),
    signerEmail,
    notes: String(input.notes || '').trim(),
    completedTaskCount: members.filter((t) => t.status === 'completed').length,
    totalTaskCount: members.length,
    signedAt
  };

  const sealed = signMilestoneCertificate(claims, activeKey);
  const record = {
    id: signOffId,
    workspaceId: plan.workspaceId,
    planId: plan.id,
    milestoneId: milestone.id,
    milestoneTitle: milestone.title,
    clientName: plan.clientName,
    signerName: claims.signerName,
    signerTitle: claims.signerTitle,
    signerEmail: claims.signerEmail,
    notes: claims.notes,
    signedAt,
    kid: sealed.kid,
    fingerprint: sealed.fingerprint,
    contentHash: sealed.contentHash,
    certificate: sealed.certificate,
    ipAddress: String(options.ipAddress || '127.0.0.1'),
    userAgent: String(options.userAgent || '')
  };

  if (!Array.isArray(state.signOffs)) state.signOffs = [];
  state.signOffs.push(record);
  milestone.signOffId = signOffId;
  milestone.status = 'signed_off';
  milestone.signedAt = signedAt;
  if (!Array.isArray(plan.signOffIds)) plan.signOffIds = [];
  plan.signOffIds.push(signOffId);
  plan.updatedAt = signedAt;
  plan.lastClientActivityAt = signedAt;

  // Check if all tasks and required sign-offs are complete -> ready_for_golive or completed
  const allTasksDone = (plan.tasks || []).every((t) => t.status === 'completed' || t.status === 'skipped');
  const allSignOffsDone = (plan.milestones || []).every((m) => !m.requiresSignOff || Boolean(m.signOffId));
  if (allTasksDone && allSignOffsDone && plan.status !== 'completed') {
    plan.status = 'ready_for_golive';
  }

  return record;
}

function transitionPlanStatus(plan, nextStatus) {
  if (!VALID_PLAN_STATUSES.has(nextStatus)) {
    throw Object.assign(new Error(`Invalid plan status '${nextStatus}'`), {
      statusCode: 400,
      code: 'INVALID_STATUS'
    });
  }
  const now = new Date().toISOString();
  plan.status = nextStatus;
  if (nextStatus === 'completed' && !plan.completedAt) {
    plan.completedAt = now;
  }
  plan.updatedAt = now;
  return plan;
}

function reorderPlanTasks(plan, orderedTaskIds = []) {
  const idOrder = new Map(orderedTaskIds.map((id, i) => [id, i + 1]));
  let fallback = orderedTaskIds.length + 1;
  for (const t of plan.tasks || []) {
    t.order = idOrder.has(t.id) ? idOrder.get(t.id) : fallback++;
  }
  plan.tasks.sort((a, b) => a.order - b.order);
  plan.updatedAt = new Date().toISOString();
  return plan.tasks;
}

function serializePlanForClientPortal(state, plan, workspace) {
  const visibleTasks = (plan.tasks || []).filter((t) => t.isClientVisible !== false);
  const visibleTaskIds = new Set(visibleTasks.map((t) => t.id));
  const completedCount = visibleTasks.filter((t) => t.status === 'completed' || t.status === 'skipped').length;
  const progressPct = visibleTasks.length > 0 ? Math.round((completedCount / visibleTasks.length) * 100) : 0;

  const signOffMap = new Map(
    (state.signOffs || [])
      .filter((s) => s.planId === plan.id)
      .map((s) => [
        s.id,
        {
          id: s.id,
          milestoneId: s.milestoneId,
          milestoneTitle: s.milestoneTitle,
          signerName: s.signerName,
          signerTitle: s.signerTitle,
          signedAt: s.signedAt,
          kid: s.kid,
          fingerprint: s.fingerprint,
          contentHash: s.contentHash,
          certificate: s.certificate
        }
      ])
  );

  // Zero-Leakage Guarantee: explicitly whitelist ONLY safe client-facing fields
  return {
    id: plan.id,
    title: plan.title,
    clientName: plan.clientName,
    clientContactName: plan.clientContactName,
    csmName: plan.csmName,
    csmEmail: plan.csmEmail,
    status: plan.status,
    kickoffDate: plan.kickoffDate,
    targetGoLiveDate: plan.targetGoLiveDate,
    projectedGoLiveDate: plan.projectedGoLiveDate,
    progressPct,
    completedCount,
    totalTasks: visibleTasks.length,
    workspace: {
      id: workspace.id,
      name: workspace.name,
      brandColor: workspace.brandColor || '#6366f1',
      supportEmail: workspace.supportEmail || 'onboarding@onboardforge.io'
    },
    resources: plan.resources || [],
    milestones: (plan.milestones || []).map((ms) => ({
      id: ms.id,
      title: ms.title,
      description: ms.description,
      order: ms.order,
      requiresSignOff: Boolean(ms.requiresSignOff),
      targetDate: ms.targetDate,
      status: ms.status,
      signOff: ms.signOffId ? signOffMap.get(ms.signOffId) || null : null
    })),
    tasks: visibleTasks.map((t) => ({
      id: t.id,
      milestoneId: t.milestoneId,
      order: t.order,
      title: t.title,
      description: t.description,
      ownerRole: t.ownerRole,
      assigneeName: t.assigneeName,
      status: t.status,
      priority: t.priority,
      dueDate: t.dueDate,
      dependsOn: (t.dependsOn || []).filter((depId) => visibleTaskIds.has(depId)),
      resourceUrl: t.resourceUrl || '',
      intakeSchema: t.intakeSchema || [],
      intakeSubmission: t.intakeSubmission || null,
      blocker: t.blocker
        ? {
            reason: t.blocker.reason,
            owner: t.blocker.owner,
            flaggedAt: t.blocker.flaggedAt
          }
        : null,
      comments: (t.comments || [])
        .filter((c) => c.visibility === 'public')
        .map((c) => ({
          id: c.id,
          authorName: c.authorName,
          authorRole: c.authorRole,
          body: c.body,
          createdAt: c.createdAt
        })),
      completedAt: t.completedAt
    }))
  };
}

module.exports = {
  VALID_TASK_STATUSES,
  VALID_PLAN_STATUSES,
  validateIntakeSubmission,
  getIncompleteDependencies,
  recomputeMilestoneStatuses,
  updateTaskStatus,
  submitTaskIntake,
  addTaskComment,
  signOffMilestone,
  transitionPlanStatus,
  reorderPlanTasks,
  serializePlanForClientPortal
};
