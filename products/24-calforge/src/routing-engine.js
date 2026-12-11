import { isForbiddenKey, sanitizePlainObject, validateHttpUrl } from './security.js';

const SUPPORTED_OPERATORS = new Set([
  'eq', 'neq', 'gt', 'gte', 'lt', 'lte',
  'in', 'not_in', 'contains', 'starts_with', 'ends_with',
  'domain_eq', 'regex_safe', 'exists'
]);

const SUPPORTED_ACTIONS = new Set([
  'route_event_type', 'route_host', 'redirect_url', 'disqualify'
]);

function isSafeRegexPattern(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 100) return false;
  // Block catastrophic backtracking patterns (nested quantifiers, backreferences, lookarounds)
  if (/(\+|\*|\{[^}]*\})\s*(\+|\*|\?|\{)/.test(pattern)) return false;
  if (/\([^)]*(\+|\*|\{[^}]*\})[^)]*\)\s*(\+|\*|\{)/.test(pattern)) return false;
  if (/\\[1-9]|\(\?[=!<]/.test(pattern)) return false;
  try {
    new RegExp(pattern, 'i');
    return true;
  } catch {
    return false;
  }
}

export function getAnswerValue(answers, fieldKey) {
  if (!answers || typeof answers !== 'object' || isForbiddenKey(fieldKey)) return undefined;
  return Object.prototype.hasOwnProperty.call(answers, fieldKey) ? answers[fieldKey] : undefined;
}

export function evaluateCondition(cond, answers) {
  const actual = getAnswerValue(answers, cond.field);
  const expected = cond.value;
  const op = cond.operator;

  if (op === 'exists') {
    const present = actual !== undefined && actual !== null && String(actual).trim() !== '';
    return expected === false ? !present : present;
  }
  if (actual === undefined || actual === null) return false;

  const actualStr = String(actual).trim();
  const actualLower = actualStr.toLowerCase();

  switch (op) {
    case 'eq':
      return actualLower === String(expected ?? '').trim().toLowerCase();
    case 'neq':
      return actualLower !== String(expected ?? '').trim().toLowerCase();
    case 'gt':
      return Number.isFinite(Number(actual)) && Number.isFinite(Number(expected)) && Number(actual) > Number(expected);
    case 'gte':
      return Number.isFinite(Number(actual)) && Number.isFinite(Number(expected)) && Number(actual) >= Number(expected);
    case 'lt':
      return Number.isFinite(Number(actual)) && Number.isFinite(Number(expected)) && Number(actual) < Number(expected);
    case 'lte':
      return Number.isFinite(Number(actual)) && Number.isFinite(Number(expected)) && Number(actual) <= Number(expected);
    case 'in': {
      const list = Array.isArray(expected) ? expected : String(expected ?? '').split(',').map((s) => s.trim());
      return list.map((x) => String(x).trim().toLowerCase()).includes(actualLower);
    }
    case 'not_in': {
      const list = Array.isArray(expected) ? expected : String(expected ?? '').split(',').map((s) => s.trim());
      return !list.map((x) => String(x).trim().toLowerCase()).includes(actualLower);
    }
    case 'contains':
      return actualLower.includes(String(expected ?? '').trim().toLowerCase());
    case 'starts_with':
      return actualLower.startsWith(String(expected ?? '').trim().toLowerCase());
    case 'ends_with':
      return actualLower.endsWith(String(expected ?? '').trim().toLowerCase());
    case 'domain_eq': {
      const atIdx = actualLower.lastIndexOf('@');
      const domain = atIdx >= 0 ? actualLower.slice(atIdx + 1) : actualLower;
      const targets = Array.isArray(expected) ? expected : String(expected ?? '').split(',').map((s) => s.trim());
      return targets.map((d) => String(d).trim().toLowerCase().replace(/^@/, '')).includes(domain);
    }
    case 'regex_safe': {
      if (!isSafeRegexPattern(String(expected ?? '')) || actualStr.length > 500) return false;
      return new RegExp(String(expected), 'i').test(actualStr);
    }
    default:
      return false;
  }
}

export function validateRoutingFormInput(input) {
  const name = String(input.name || '').trim();
  if (!name) return { valid: false, error: 'Routing form name is required' };

  const fields = Array.isArray(input.fields) ? input.fields : [];
  if (fields.length === 0) return { valid: false, error: 'Routing form must define at least one field' };

  const cleanFields = [];
  const fieldKeys = new Set();
  for (const f of fields) {
    const key = String(f?.key || '').trim();
    const label = String(f?.label || key).trim();
    const type = String(f?.type || 'text').trim();
    if (!key || isForbiddenKey(key) || !/^[a-zA-Z0-9_.-]{1,48}$/.test(key)) {
      return { valid: false, error: `Invalid routing field key "${key}"` };
    }
    if (fieldKeys.has(key)) return { valid: false, error: `Duplicate routing field key "${key}"` };
    fieldKeys.add(key);
    cleanFields.push({
      key,
      label,
      type: ['text', 'email', 'number', 'select', 'checkbox'].includes(type) ? type : 'text',
      required: Boolean(f.required),
      options: Array.isArray(f.options) ? f.options.map((o) => String(o)) : []
    });
  }

  const rules = Array.isArray(input.rules) ? input.rules : [];
  const cleanRules = [];
  for (const r of rules) {
    const matchMode = r?.matchMode === 'any' ? 'any' : 'all';
    const conditions = Array.isArray(r?.conditions) ? r.conditions : [];
    const cleanConds = [];
    for (const c of conditions) {
      if (!SUPPORTED_OPERATORS.has(c?.operator)) {
        return { valid: false, error: `Unsupported routing operator "${c?.operator}"` };
      }
      if (c.operator === 'regex_safe' && !isSafeRegexPattern(String(c.value ?? ''))) {
        return { valid: false, error: `Unsafe or invalid regex pattern in rule "${r.name || ''}"` };
      }
      if (!c.field || isForbiddenKey(c.field)) {
        return { valid: false, error: 'Routing condition requires a valid field key' };
      }
      cleanConds.push({
        field: String(c.field),
        operator: c.operator,
        value: c.value
      });
    }

    const action = r?.action || {};
    if (!SUPPORTED_ACTIONS.has(action.type)) {
      return { valid: false, error: `Unsupported routing action "${action.type}"` };
    }
    if (action.type === 'redirect_url') {
      const uCheck = validateHttpUrl(action.url);
      if (!uCheck.valid) return { valid: false, error: `Invalid redirect_url in rule "${r.name || ''}": ${uCheck.error}` };
      action.url = uCheck.url;
    }

    cleanRules.push({
      id: r.id || `rule_${cleanRules.length + 1}`,
      name: String(r.name || `Rule #${cleanRules.length + 1}`).trim(),
      priority: Number.isFinite(Number(r.priority)) ? Number(r.priority) : (cleanRules.length + 1) * 10,
      matchMode,
      conditions: cleanConds,
      action: sanitizePlainObject(action)
    });
  }

  cleanRules.sort((a, b) => a.priority - b.priority);

  const fallbackAction = sanitizePlainObject(input.fallbackAction || {
    type: 'disqualify',
    message: 'Thank you for your interest. Our self-serve docs are available anytime.'
  });
  if (!SUPPORTED_ACTIONS.has(fallbackAction.type)) {
    return { valid: false, error: `Unsupported fallbackAction "${fallbackAction.type}"` };
  }
  if (fallbackAction.type === 'redirect_url') {
    const uCheck = validateHttpUrl(fallbackAction.url);
    if (!uCheck.valid) return { valid: false, error: `Invalid fallback redirect_url: ${uCheck.error}` };
    fallbackAction.url = uCheck.url;
  }

  return {
    valid: true,
    name,
    description: String(input.description || '').trim(),
    fields: cleanFields,
    rules: cleanRules,
    fallbackAction
  };
}

export function validateRoutingAnswers(form, rawAnswers) {
  const answers = sanitizePlainObject(rawAnswers || {});
  const errors = [];
  for (const field of form.fields || []) {
    const val = getAnswerValue(answers, field.key);
    const isEmpty = val === undefined || val === null || String(val).trim() === '';
    if (field.required && isEmpty) {
      errors.push(`Field "${field.label}" (${field.key}) is required`);
      continue;
    }
    if (!isEmpty && field.type === 'number' && !Number.isFinite(Number(val))) {
      errors.push(`Field "${field.label}" must be a valid number`);
    }
    if (!isEmpty && field.type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(val).trim())) {
      errors.push(`Field "${field.label}" must be a valid email address`);
    }
    if (!isEmpty && field.type === 'select' && field.options?.length > 0 && !field.options.includes(String(val))) {
      errors.push(`Field "${field.label}" must be one of: ${field.options.join(', ')}`);
    }
  }
  return { valid: errors.length === 0, errors, answers };
}

export function evaluateRoutingForm(state, form, rawAnswers) {
  const validation = validateRoutingAnswers(form, rawAnswers);
  if (!validation.valid) {
    return { ok: false, errors: validation.errors };
  }
  const answers = validation.answers;
  const trace = [];
  let matchedRule = null;

  const sortedRules = [...(form.rules || [])].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));

  for (const rule of sortedRules) {
    const condResults = (rule.conditions || []).map((c) => ({
      field: c.field,
      operator: c.operator,
      expected: c.value,
      actual: getAnswerValue(answers, c.field),
      passed: evaluateCondition(c, answers)
    }));
    const ruleMatched = condResults.length === 0
      ? true
      : rule.matchMode === 'any'
        ? condResults.some((r) => r.passed)
        : condResults.every((r) => r.passed);

    trace.push({
      ruleId: rule.id,
      ruleName: rule.name,
      matchMode: rule.matchMode,
      matched: ruleMatched,
      conditions: condResults
    });

    if (ruleMatched && !matchedRule) {
      matchedRule = rule;
    }
  }

  const chosenAction = matchedRule ? matchedRule.action : form.fallbackAction;
  const qualified = chosenAction.type === 'route_event_type' || chosenAction.type === 'route_host';
  const resolved = {
    actionType: chosenAction.type,
    qualified,
    matchedRuleId: matchedRule ? matchedRule.id : null,
    matchedRuleName: matchedRule ? matchedRule.name : 'Fallback Default',
    eventTypeId: chosenAction.eventTypeId || null,
    preferredHostId: chosenAction.hostId || chosenAction.preferredHostId || null,
    restrictHostIds: Array.isArray(chosenAction.hostIds) ? chosenAction.hostIds : null,
    redirectUrl: chosenAction.url || null,
    message: chosenAction.message || null
  };

  if (resolved.eventTypeId) {
    const et = state.eventTypes.find((e) => e.id === resolved.eventTypeId);
    if (et) {
      resolved.eventTypeSlug = et.slug;
      resolved.eventTypeTitle = et.title;
      resolved.durationMinutes = et.durationMinutes;
    }
  }
  if (resolved.preferredHostId) {
    const host = state.hosts.find((h) => h.id === resolved.preferredHostId);
    if (host) {
      resolved.preferredHostName = host.name;
      resolved.preferredHostSlug = host.slug;
    }
  }

  return {
    ok: true,
    answers,
    outcome: resolved,
    trace
  };
}
