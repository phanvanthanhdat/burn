import { randomId } from './security.js';

const FORBIDDEN_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

export const CONDITION_OPERATORS = Object.freeze([
  'eq',
  'neq',
  'gt',
  'gte',
  'lt',
  'lte',
  'contains',
  'not_contains',
  'starts_with',
  'in',
  'exists'
]);

export function resolveSafePath(obj, pathStr) {
  if (!obj || typeof obj !== 'object') return undefined;
  const segments = String(pathStr || '').split('.').filter(Boolean);
  let curr = obj;
  for (const seg of segments) {
    if (FORBIDDEN_SEGMENTS.has(seg)) return undefined;
    if (curr === null || curr === undefined || typeof curr !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(curr, seg)) return undefined;
    curr = curr[seg];
  }
  return curr;
}

export function evaluateCondition(cond, context) {
  if (!cond || typeof cond !== 'object') return false;
  const op = String(cond.op || 'eq');
  const actual = resolveSafePath(context, cond.field);
  const expected = cond.value;

  switch (op) {
    case 'exists':
      return actual !== undefined && actual !== null && String(actual).trim() !== '';
    case 'eq':
      return String(actual ?? '').toLowerCase() === String(expected ?? '').toLowerCase();
    case 'neq':
      return String(actual ?? '').toLowerCase() !== String(expected ?? '').toLowerCase();
    case 'gt':
      return Number.isFinite(Number(actual)) && Number(actual) > Number(expected);
    case 'gte':
      return Number.isFinite(Number(actual)) && Number(actual) >= Number(expected);
    case 'lt':
      return Number.isFinite(Number(actual)) && Number(actual) < Number(expected);
    case 'lte':
      return Number.isFinite(Number(actual)) && Number(actual) <= Number(expected);
    case 'contains':
      return String(actual ?? '').toLowerCase().includes(String(expected ?? '').toLowerCase());
    case 'not_contains':
      return !String(actual ?? '').toLowerCase().includes(String(expected ?? '').toLowerCase());
    case 'starts_with':
      return String(actual ?? '').toLowerCase().startsWith(String(expected ?? '').toLowerCase());
    case 'in': {
      const list = Array.isArray(expected)
        ? expected.map((v) => String(v).toLowerCase())
        : String(expected ?? '').split(',').map((s) => s.trim().toLowerCase());
      return list.includes(String(actual ?? '').toLowerCase());
    }
    default:
      return false;
  }
}

export function evaluateRuleConditions(rule, context) {
  const conditions = Array.isArray(rule.conditions) ? rule.conditions : [];
  if (conditions.length === 0) return true;
  const logic = rule.logic === 'any' ? 'any' : 'all';
  if (logic === 'any') {
    return conditions.some((c) => evaluateCondition(c, context));
  }
  return conditions.every((c) => evaluateCondition(c, context));
}

export function renderZeroEvalTemplate(templateStr, context) {
  return String(templateStr || '').replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_match, expr) => {
    const val = resolveSafePath(context, expr);
    if (val === undefined || val === null) return '';
    return Array.isArray(val) ? val.join(', ') : String(val);
  });
}

export function normalizeWorkflowRule(input, formId) {
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Workflow rule name is required');
    err.statusCode = 400;
    err.code = 'INVALID_RULE';
    throw err;
  }
  const conditions = Array.isArray(input.conditions) ? input.conditions : [];
  for (const c of conditions) {
    if (!c.field || !CONDITION_OPERATORS.includes(c.op || 'eq')) {
      const err = new Error(`Invalid rule condition operator: ${c.op}`);
      err.statusCode = 400;
      err.code = 'INVALID_RULE_CONDITION';
      throw err;
    }
  }
  const actions = Array.isArray(input.actions) ? input.actions : [];
  return {
    id: input.id || randomId('wf', 6),
    formId: formId || input.formId || null,
    name: name.slice(0, 120),
    enabled: input.enabled !== false,
    priority: Number.isFinite(Number(input.priority)) ? Number(input.priority) : 10,
    logic: input.logic === 'any' ? 'any' : 'all',
    conditions: conditions.map((c) => ({
      field: String(c.field).trim(),
      op: c.op || 'eq',
      value: c.value
    })),
    actions: actions.map((a) => ({
      type: String(a.type || 'tag'),
      tag: a.tag ? String(a.tag).trim().slice(0, 40) : undefined,
      assignee: a.assignee ? String(a.assignee).trim().slice(0, 120) : undefined,
      status: a.status ? String(a.status).trim() : undefined,
      webhookId: a.webhookId ? String(a.webhookId).trim() : undefined,
      subjectTemplate: a.subjectTemplate ? String(a.subjectTemplate).slice(0, 200) : undefined,
      bodyTemplate: a.bodyTemplate ? String(a.bodyTemplate).slice(0, 2000) : undefined
    })),
    hitCount: Number(input.hitCount) || 0,
    createdAt: input.createdAt || new Date().toISOString()
  };
}

export function runWorkflowEvaluation(rules, formId, submissionData, utm = {}) {
  const context = {
    ...submissionData,
    utm,
    meta: { formId }
  };
  const applicable = (rules || [])
    .filter((r) => r.enabled && (!r.formId || r.formId === formId))
    .sort((a, b) => (a.priority || 10) - (b.priority || 10));

  const matchedRules = [];
  const tagsToAdd = new Set();
  let assignee = null;
  let statusOverride = null;
  const webhookIds = new Set();
  const autoReplies = [];

  for (const rule of applicable) {
    if (!evaluateRuleConditions(rule, context)) continue;
    matchedRules.push({ id: rule.id, name: rule.name });
    for (const action of rule.actions || []) {
      if (action.type === 'tag' && action.tag) {
        tagsToAdd.add(action.tag);
      } else if (action.type === 'assign') {
        if (action.assignee) assignee = action.assignee;
        if (action.status) statusOverride = action.status;
      } else if (action.type === 'webhook' && action.webhookId) {
        webhookIds.add(action.webhookId);
      } else if (action.type === 'auto_reply') {
        autoReplies.push({
          ruleId: rule.id,
          to: submissionData.email || null,
          subject: renderZeroEvalTemplate(action.subjectTemplate || 'Thanks for reaching out', context),
          body: renderZeroEvalTemplate(action.bodyTemplate || 'We received your submission.', context),
          generatedAt: new Date().toISOString()
        });
      }
    }
  }

  return {
    matchedRules,
    tags: [...tagsToAdd],
    assignee,
    statusOverride,
    webhookIds: [...webhookIds],
    autoReplies
  };
}
