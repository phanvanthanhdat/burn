'use strict';

const { checkSafeRegex } = require('./security');

const VALID_OPERATORS = new Set([
  'eq',
  'neq',
  'contains',
  'not_contains',
  'starts_with',
  'ends_with',
  'in',
  'not_in',
  'gt',
  'gte',
  'lt',
  'lte',
  'regex',
  'domain_eq',
  'tag_has'
]);

function extractFieldValue(ticket, field) {
  const f = String(field || '').trim();
  if (!f || f.includes('__proto__') || f.includes('constructor') || f.includes('prototype')) {
    return undefined;
  }
  const map = {
    subject: ticket.subject,
    body: ticket.initialBody || ticket.messages?.[0]?.body || '',
    channel: ticket.channel,
    priority: ticket.priority,
    queue: ticket.queue,
    status: ticket.status,
    customerEmail: ticket.customer?.email || '',
    customerName: ticket.customer?.name || '',
    customerCompany: ticket.customer?.company || '',
    customerTier: ticket.customerTier || 'standard',
    tags: Array.isArray(ticket.tags) ? ticket.tags : []
  };
  if (Object.prototype.hasOwnProperty.call(map, f)) {
    return map[f];
  }
  if (f.startsWith('custom.')) {
    const key = f.slice(7);
    if (key && ticket.customFields && Object.prototype.hasOwnProperty.call(ticket.customFields, key)) {
      return ticket.customFields[key];
    }
  }
  return undefined;
}

function evaluateCondition(ticket, cond) {
  const op = String(cond?.operator || 'eq').toLowerCase();
  if (!VALID_OPERATORS.has(op)) {
    return { matched: false, reason: `Unsupported operator: ${op}` };
  }
  const actual = extractFieldValue(ticket, cond.field);
  const expected = cond.value;
  const actualStr = String(actual ?? '').toLowerCase();
  const expectedStr = String(expected ?? '').toLowerCase();

  switch (op) {
    case 'eq':
      return { matched: actualStr === expectedStr };
    case 'neq':
      return { matched: actualStr !== expectedStr };
    case 'contains':
      return { matched: actualStr.includes(expectedStr) };
    case 'not_contains':
      return { matched: !actualStr.includes(expectedStr) };
    case 'starts_with':
      return { matched: actualStr.startsWith(expectedStr) };
    case 'ends_with':
      return { matched: actualStr.endsWith(expectedStr) };
    case 'in': {
      const list = Array.isArray(expected)
        ? expected.map((v) => String(v).toLowerCase())
        : String(expected ?? '').split(',').map((s) => s.trim().toLowerCase());
      return { matched: list.includes(actualStr) };
    }
    case 'not_in': {
      const list = Array.isArray(expected)
        ? expected.map((v) => String(v).toLowerCase())
        : String(expected ?? '').split(',').map((s) => s.trim().toLowerCase());
      return { matched: !list.includes(actualStr) };
    }
    case 'gt':
      return { matched: Number(actual) > Number(expected) };
    case 'gte':
      return { matched: Number(actual) >= Number(expected) };
    case 'lt':
      return { matched: Number(actual) < Number(expected) };
    case 'lte':
      return { matched: Number(actual) <= Number(expected) };
    case 'domain_eq': {
      const domain = actualStr.includes('@') ? actualStr.split('@')[1] : actualStr;
      return { matched: domain === expectedStr.replace(/^@/, '') };
    }
    case 'tag_has': {
      const tags = Array.isArray(actual) ? actual.map((t) => String(t).toLowerCase()) : [];
      return { matched: tags.includes(expectedStr) };
    }
    case 'regex': {
      const check = checkSafeRegex(String(expected ?? ''));
      if (!check.safe) {
        return { matched: false, reason: `REDOS_GUARD: ${check.reason}` };
      }
      return { matched: check.regex.test(String(actual ?? '')) };
    }
    default:
      return { matched: false };
  }
}

function pickAgentByStrategy(state, workspaceId, strategy, queue) {
  const candidates = state.agents.filter((a) => {
    if (a.workspaceId !== workspaceId || a.active === false) return false;
    if (queue && Array.isArray(a.queues) && a.queues.length > 0 && !a.queues.includes(queue)) {
      return false;
    }
    return true;
  });
  if (candidates.length === 0) return null;

  if (strategy === 'least_busy') {
    const loads = candidates.map((agent) => {
      const activeCount = state.tickets.filter(
        (t) =>
          t.workspaceId === workspaceId &&
          t.assigneeId === agent.id &&
          (t.status === 'open' || t.status === 'pending' || t.status === 'on_hold')
      ).length;
      const weight = Math.max(1, Number(agent.weight) || 1);
      return { agent, ratio: activeCount / weight, activeCount };
    });
    loads.sort((a, b) => a.ratio - b.ratio || a.activeCount - b.activeCount || a.agent.id.localeCompare(b.agent.id));
    return loads[0].agent;
  }

  // round_robin
  const ws = state.workspaces.find((w) => w.id === workspaceId);
  const cursor = Number(ws?.roundRobinCursor || 0);
  const chosen = candidates[cursor % candidates.length];
  return chosen;
}

function validateTriageRule(ruleInput) {
  if (!ruleInput || !ruleInput.name) {
    throw Object.assign(new Error('Triage rule name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const conditions = Array.isArray(ruleInput.conditions) ? ruleInput.conditions : [];
  for (const cond of conditions) {
    const op = String(cond?.operator || 'eq').toLowerCase();
    if (!VALID_OPERATORS.has(op)) {
      throw Object.assign(new Error(`Invalid condition operator: ${op}`), { statusCode: 400, code: 'INVALID_OPERATOR' });
    }
    if (op === 'regex') {
      const check = checkSafeRegex(String(cond.value ?? ''));
      if (!check.safe) {
        throw Object.assign(new Error(`Unsafe regex rejected: ${check.reason}`), { statusCode: 400, code: 'REDOS_REJECTED' });
      }
    }
  }
}

function evaluateTriageRules(state, workspaceId, ticketDraft, options = {}) {
  const dryRun = Boolean(options.dryRun);
  const rules = state.triageRules
    .filter((r) => r.workspaceId === workspaceId && r.active !== false)
    .sort((a, b) => (a.order ?? 100) - (b.order ?? 100));

  const trace = [];
  const mutations = {
    priority: ticketDraft.priority || 'normal',
    queue: ticketDraft.queue || 'general',
    assigneeId: ticketDraft.assigneeId || null,
    slaPolicyId: ticketDraft.slaPolicyId || null,
    tags: new Set(Array.isArray(ticketDraft.tags) ? ticketDraft.tags : []),
    macroId: null,
    escalated: false
  };

  // Clone working view so later rules see earlier rule mutations
  const working = {
    ...ticketDraft,
    priority: mutations.priority,
    queue: mutations.queue,
    tags: Array.from(mutations.tags)
  };

  for (const rule of rules) {
    const conditions = Array.isArray(rule.conditions) ? rule.conditions : [];
    const matchMode = rule.matchMode === 'any' ? 'any' : 'all';
    const condResults = conditions.map((c) => ({
      field: c.field,
      operator: c.operator,
      value: c.value,
      ...evaluateCondition(working, c)
    }));

    const matched =
      conditions.length === 0
        ? true
        : matchMode === 'any'
          ? condResults.some((r) => r.matched)
          : condResults.every((r) => r.matched);

    trace.push({
      ruleId: rule.id,
      ruleName: rule.name,
      order: rule.order ?? 100,
      matchMode,
      matched,
      conditions: condResults
    });

    if (!matched) continue;

    const actions = rule.actions || {};
    if (actions.setPriority) {
      mutations.priority = actions.setPriority;
      working.priority = actions.setPriority;
    }
    if (actions.setQueue) {
      mutations.queue = actions.setQueue;
      working.queue = actions.setQueue;
    }
    if (actions.setSlaPolicyId) {
      mutations.slaPolicyId = actions.setSlaPolicyId;
    }
    if (Array.isArray(actions.addTags)) {
      for (const t of actions.addTags) {
        if (t) mutations.tags.add(String(t));
      }
      working.tags = Array.from(mutations.tags);
    }
    if (actions.assignAgentId) {
      mutations.assigneeId = actions.assignAgentId;
    } else if (actions.assignStrategy === 'least_busy' || actions.assignStrategy === 'round_robin') {
      const picked = pickAgentByStrategy(state, workspaceId, actions.assignStrategy, mutations.queue);
      if (picked) {
        mutations.assigneeId = picked.id;
        if (!dryRun && actions.assignStrategy === 'round_robin') {
          const ws = state.workspaces.find((w) => w.id === workspaceId);
          if (ws) ws.roundRobinCursor = (Number(ws.roundRobinCursor) || 0) + 1;
        }
      }
    }
    if (actions.applyMacroId) {
      mutations.macroId = actions.applyMacroId;
    }
    if (actions.escalate) {
      mutations.escalated = true;
    }

    if (!dryRun) {
      rule.hitCount = (Number(rule.hitCount) || 0) + 1;
      rule.lastMatchedAt = new Date().toISOString();
    }

    if (rule.stopOnMatch) break;
  }

  return {
    matchedRules: trace.filter((t) => t.matched).map((t) => ({ id: t.ruleId, name: t.ruleName })),
    trace,
    result: {
      priority: mutations.priority,
      queue: mutations.queue,
      assigneeId: mutations.assigneeId,
      slaPolicyId: mutations.slaPolicyId,
      tags: Array.from(mutations.tags),
      macroId: mutations.macroId,
      escalated: mutations.escalated
    }
  };
}

/**
 * Matches incoming email/channel headers or subject reference tokens (`[#TF-1001]`)
 * to an existing non-closed ticket so replies thread cleanly without creating duplicates.
 */
function findThreadMatch(state, workspaceId, incoming = {}) {
  const wsTickets = state.tickets.filter((t) => t.workspaceId === workspaceId && t.status !== 'closed');

  // 1. Check In-Reply-To / References message IDs
  const refIds = new Set();
  if (incoming.inReplyTo) refIds.add(String(incoming.inReplyTo).trim());
  if (Array.isArray(incoming.references)) {
    for (const r of incoming.references) {
      if (r) refIds.add(String(r).trim());
    }
  } else if (typeof incoming.references === 'string') {
    for (const part of incoming.references.split(/\s+/)) {
      if (part.trim()) refIds.add(part.trim());
    }
  }

  if (refIds.size > 0) {
    for (const ticket of wsTickets) {
      if (ticket.externalThreadId && refIds.has(ticket.externalThreadId)) return ticket;
      const foundMsg = (ticket.messages || []).find((m) => m.emailMessageId && refIds.has(m.emailMessageId));
      if (foundMsg) return ticket;
    }
  }

  // 2. Check subject token e.g. `[#TF-1001]` or `Re: [TF-1001] ...`
  const subject = String(incoming.subject || '');
  const tokenMatch = subject.match(/\[#?([A-Z]{2,6}-\d+)\]/i);
  if (tokenMatch) {
    const num = tokenMatch[1].toUpperCase();
    const byNum = wsTickets.find((t) => String(t.number || '').toUpperCase() === num);
    if (byNum) return byNum;
  }

  return null;
}

module.exports = {
  VALID_OPERATORS,
  validateTriageRule,
  evaluateCondition,
  evaluateTriageRules,
  pickAgentByStrategy,
  findThreadMatch
};
