'use strict';

const { randomId, sanitizeObject } = require('./security');
const { addBusinessDays, validateTaskDag, computeCriticalPath } = require('./schedule-engine');

function normalizeIntakeField(field, idx) {
  const type = ['text', 'textarea', 'email', 'url', 'select', 'checkbox', 'date', 'json'].includes(field.type)
    ? field.type
    : 'text';
  return {
    key: String(field.key || `field_${idx + 1}`).trim(),
    label: String(field.label || field.key || `Field ${idx + 1}`).trim(),
    type,
    required: Boolean(field.required),
    placeholder: String(field.placeholder || ''),
    options: Array.isArray(field.options) ? field.options.map(String) : []
  };
}

function normalizePlaybookInput(raw, workspaceId, existing = null) {
  const data = sanitizeObject(raw || {});
  const name = String(data.name || existing?.name || '').trim();
  if (!name) {
    throw Object.assign(new Error('Playbook name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const milestonesIn = Array.isArray(data.milestones) ? data.milestones : existing?.milestones || [];
  const milestones = milestonesIn.map((ms, idx) => ({
    key: String(ms.key || `ms_${idx + 1}`).trim(),
    title: String(ms.title || `Phase ${idx + 1}`).trim(),
    description: String(ms.description || ''),
    order: Number.isFinite(Number(ms.order)) ? Number(ms.order) : idx + 1,
    requiresSignOff: Boolean(ms.requiresSignOff),
    targetOffsetBusinessDays: Math.max(1, Math.trunc(Number(ms.targetOffsetBusinessDays || (idx + 1) * 5)))
  }));

  const tasksIn = Array.isArray(data.tasks) ? data.tasks : existing?.tasks || [];
  const tasks = tasksIn.map((t, idx) => ({
    key: String(t.key || `task_${idx + 1}`).trim(),
    milestoneKey: String(t.milestoneKey || milestones[0]?.key || 'ms_1').trim(),
    title: String(t.title || `Task ${idx + 1}`).trim(),
    description: String(t.description || ''),
    ownerRole: ['vendor', 'client', 'shared'].includes(t.ownerRole) ? t.ownerRole : 'vendor',
    durationBusinessDays: Math.max(1, Math.trunc(Number(t.durationBusinessDays || 2))),
    offsetBusinessDays: Math.max(0, Math.trunc(Number(t.offsetBusinessDays ?? (idx + 1) * 2))),
    lagBusinessDays: Math.max(0, Math.trunc(Number(t.lagBusinessDays || 0))),
    dependsOn: Array.isArray(t.dependsOn) ? [...new Set(t.dependsOn.map(String))] : [],
    isClientVisible: t.isClientVisible !== false,
    priority: ['low', 'medium', 'high', 'critical'].includes(t.priority) ? t.priority : 'medium',
    resourceUrl: String(t.resourceUrl || ''),
    intakeSchema: Array.isArray(t.intakeSchema) ? t.intakeSchema.map(normalizeIntakeField) : []
  }));

  validateTaskDag(tasks, 'key');

  const now = new Date().toISOString();
  if (existing) {
    return {
      ...existing,
      name,
      category: String(data.category || existing.category || 'enterprise_saas'),
      description: String(data.description ?? existing.description ?? ''),
      targetDurationBusinessDays: Math.max(
        1,
        Math.trunc(Number(data.targetDurationBusinessDays || existing.targetDurationBusinessDays || 20))
      ),
      version: Number(existing.version || 1) + 1,
      milestones,
      tasks,
      resources: Array.isArray(data.resources) ? data.resources : existing.resources || [],
      updatedAt: now
    };
  }

  return {
    id: randomId('pbk'),
    workspaceId,
    name,
    category: String(data.category || 'enterprise_saas'),
    description: String(data.description || ''),
    targetDurationBusinessDays: Math.max(1, Math.trunc(Number(data.targetDurationBusinessDays || 20))),
    version: 1,
    milestones,
    tasks,
    resources: Array.isArray(data.resources) ? data.resources : [],
    createdAt: now,
    updatedAt: now
  };
}

function clonePlaybook(playbook, newName) {
  const now = new Date().toISOString();
  return {
    ...JSON.parse(JSON.stringify(playbook)),
    id: randomId('pbk'),
    name: String(newName || `${playbook.name} (Copy)`).trim(),
    version: 1,
    createdAt: now,
    updatedAt: now
  };
}

function instantiatePlanFromPlaybook(playbook, rawInput, workspace) {
  const input = sanitizeObject(rawInput || {});
  const clientName = String(input.clientName || '').trim();
  if (!clientName) {
    throw Object.assign(new Error('clientName is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const businessDays = workspace?.businessDays || [1, 2, 3, 4, 5];
  const holidays = workspace?.holidays || [];
  const todayIso = new Date().toISOString().slice(0, 10);
  const kickoffDate = String(input.kickoffDate || todayIso).slice(0, 10);
  const targetGoLiveDate = input.targetGoLiveDate
    ? String(input.targetGoLiveDate).slice(0, 10)
    : addBusinessDays(kickoffDate, playbook.targetDurationBusinessDays || 20, businessDays, holidays);

  const milestoneKeyToId = new Map();
  const milestones = (playbook.milestones || []).map((ms, idx) => {
    const id = randomId('ms');
    milestoneKeyToId.set(ms.key, id);
    return {
      id,
      templateKey: ms.key,
      title: ms.title,
      description: ms.description || '',
      order: ms.order ?? idx + 1,
      requiresSignOff: Boolean(ms.requiresSignOff),
      targetDate: addBusinessDays(kickoffDate, ms.targetOffsetBusinessDays || (idx + 1) * 5, businessDays, holidays),
      status: 'pending',
      signOffId: null
    };
  });

  const taskKeyToId = new Map();
  for (const t of playbook.tasks || []) {
    taskKeyToId.set(t.key, randomId('tsk'));
  }

  // Topologically resolve task due dates respecting business days + dependencies
  const { order } = validateTaskDag(playbook.tasks || [], 'key');
  const templateTaskMap = new Map((playbook.tasks || []).map((t) => [t.key, t]));
  const computedDueByKey = new Map();

  for (const key of order) {
    const t = templateTaskMap.get(key);
    let due = addBusinessDays(kickoffDate, t.offsetBusinessDays ?? t.durationBusinessDays ?? 2, businessDays, holidays);
    for (const depKey of t.dependsOn || []) {
      const depDue = computedDueByKey.get(depKey);
      if (depDue) {
        const minDue = addBusinessDays(
          depDue,
          Math.max(0, Number(t.lagBusinessDays || 0)) + Math.max(1, Number(t.durationBusinessDays || 1)),
          businessDays,
          holidays
        );
        if (minDue > due) due = minDue;
      }
    }
    computedDueByKey.set(key, due);
  }

  const now = new Date().toISOString();
  const tasks = (playbook.tasks || []).map((t, idx) => ({
    id: taskKeyToId.get(t.key),
    templateKey: t.key,
    milestoneId: milestoneKeyToId.get(t.milestoneKey) || milestones[0]?.id || null,
    order: idx + 1,
    title: t.title,
    description: t.description || '',
    ownerRole: t.ownerRole || 'vendor',
    assigneeName: t.ownerRole === 'client' ? String(input.clientContactName || 'Client Lead') : String(input.csmName || 'Implementation Lead'),
    assigneeEmail: t.ownerRole === 'client' ? String(input.clientContactEmail || '') : String(input.csmEmail || ''),
    status: 'not_started',
    priority: t.priority || 'medium',
    durationBusinessDays: Math.max(1, Math.trunc(Number(t.durationBusinessDays || 2))),
    offsetBusinessDays: Math.max(0, Math.trunc(Number(t.offsetBusinessDays ?? 2))),
    lagBusinessDays: Math.max(0, Math.trunc(Number(t.lagBusinessDays || 0))),
    dueDate: computedDueByKey.get(t.key),
    originalDueDate: computedDueByKey.get(t.key),
    dependsOn: (t.dependsOn || []).map((k) => taskKeyToId.get(k)).filter(Boolean),
    isClientVisible: t.isClientVisible !== false,
    resourceUrl: t.resourceUrl || '',
    intakeSchema: JSON.parse(JSON.stringify(t.intakeSchema || [])),
    intakeSubmission: null,
    blocker: null,
    comments: [],
    completedAt: null,
    completedBy: null,
    updatedAt: now
  }));

  const plan = {
    id: randomId('pln'),
    workspaceId: workspace.id,
    playbookId: playbook.id,
    playbookName: playbook.name,
    playbookVersion: playbook.version,
    title: String(input.title || `${clientName} — ${playbook.name}`).trim(),
    clientName,
    clientDomain: String(input.clientDomain || '').trim().toLowerCase(),
    clientContactName: String(input.clientContactName || 'Executive Sponsor').trim(),
    clientContactEmail: String(input.clientContactEmail || '').trim().toLowerCase(),
    csmName: String(input.csmName || 'Jordan Lee').trim(),
    csmEmail: String(input.csmEmail || 'csm@onboardforge.io').trim().toLowerCase(),
    arrCents: Math.max(0, Math.trunc(Number(input.arrCents || 0))),
    currency: String(input.currency || 'USD').toUpperCase(),
    status: input.status && ['draft', 'active'].includes(input.status) ? input.status : 'active',
    kickoffDate,
    targetGoLiveDate,
    projectedGoLiveDate: targetGoLiveDate,
    completedAt: null,
    slipDays: 0,
    internalNotes: String(input.internalNotes || ''),
    portalPinHash: null,
    portalPinEnabled: false,
    resources: JSON.parse(JSON.stringify(input.resources || playbook.resources || [])),
    milestones,
    tasks,
    signOffIds: [],
    lastClientActivityAt: now,
    createdAt: now,
    updatedAt: now
  };

  const cpm = computeCriticalPath(plan, workspace);
  plan.projectedGoLiveDate = cpm.projectedGoLiveDate;
  plan.slipDays = cpm.slipDays;

  return plan;
}

module.exports = {
  normalizePlaybookInput,
  clonePlaybook,
  instantiatePlanFromPlaybook
};
