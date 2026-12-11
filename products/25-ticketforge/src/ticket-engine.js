'use strict';

const { randomId, sanitizeObject, appendAudit } = require('./security');
const { initializeTicketSla, handleSlaStatusTransition, recordFirstResponseSla, evaluateTicketSla } = require('./sla-engine');
const { evaluateTriageRules, findThreadMatch } = require('./triage-engine');
const { renderTemplate, buildMacroContext } = require('./macro-engine');

const VALID_STATUSES = new Set(['open', 'pending', 'on_hold', 'solved', 'closed']);
const VALID_PRIORITIES = new Set(['urgent', 'high', 'normal', 'low']);
const VALID_CHANNELS = new Set(['email', 'widget', 'portal', 'api', 'slack', 'phone']);
const PRESENCE_TTL_MS = 45000;

/**
 * Strips ALL internal whisper notes, internal metadata, SLA internals, and private agent notes
 * before returning any ticket to Customer Help Portal or public widget endpoints.
 */
function sanitizeTicketForCustomer(ticket) {
  const publicMessages = (ticket.messages || [])
    .filter((m) => m.visibility === 'public')
    .map((m) => ({
      id: m.id,
      authorType: m.authorType,
      authorName: m.authorName,
      body: m.body,
      createdAt: m.createdAt
    }));

  return {
    id: ticket.id,
    number: ticket.number,
    subject: ticket.subject,
    status: ticket.status,
    priority: ticket.priority,
    channel: ticket.channel,
    createdAt: ticket.createdAt,
    updatedAt: ticket.updatedAt,
    customer: {
      name: ticket.customer?.name || '',
      email: ticket.customer?.email || '',
      company: ticket.customer?.company || ''
    },
    csat: ticket.csat
      ? {
          rating: ticket.csat.rating,
          comment: ticket.csat.comment,
          submittedAt: ticket.csat.submittedAt
        }
      : null,
    messages: publicMessages
  };
}

function getActivePresence(state, ticketId, nowMs = Date.now(), excludeAgentId = null) {
  if (!state.presence) state.presence = {};
  const list = Array.isArray(state.presence[ticketId]) ? state.presence[ticketId] : [];
  const alive = list.filter((p) => p.expiresAtMs > nowMs);
  state.presence[ticketId] = alive;
  return alive
    .filter((p) => !excludeAgentId || p.agentId !== excludeAgentId)
    .map((p) => ({
      agentId: p.agentId,
      agentName: p.agentName,
      mode: p.mode,
      updatedAt: p.updatedAt
    }));
}

function recordPresenceHeartbeat(state, { ticketId, agentId, agentName, mode = 'viewing', ttlMs = PRESENCE_TTL_MS, nowMs = Date.now() }) {
  if (!state.presence) state.presence = {};
  const list = Array.isArray(state.presence[ticketId]) ? state.presence[ticketId] : [];
  const alive = list.filter((p) => p.expiresAtMs > nowMs && p.agentId !== agentId);
  if (mode !== 'leave') {
    alive.push({
      agentId,
      agentName: agentName || agentId,
      mode: mode === 'typing' ? 'typing' : 'viewing',
      updatedAt: new Date(nowMs).toISOString(),
      expiresAtMs: nowMs + Math.max(5000, Number(ttlMs) || PRESENCE_TTL_MS)
    });
  }
  state.presence[ticketId] = alive;
  const others = alive.filter((p) => p.agentId !== agentId);
  return {
    ticketId,
    activeViewers: others.map((o) => ({ agentId: o.agentId, agentName: o.agentName, mode: o.mode, updatedAt: o.updatedAt })),
    collisionWarning: others.length > 0,
    typingCollision: others.some((o) => o.mode === 'typing')
  };
}

function nextTicketNumber(workspace) {
  workspace.ticketSeq = (Number(workspace.ticketSeq) || 1000) + 1;
  const prefix = (workspace.ticketPrefix || 'TF').toUpperCase();
  return `${prefix}-${workspace.ticketSeq}`;
}

function createOrThreadTicket(state, workspace, input, options = {}) {
  const clean = sanitizeObject(input || {});
  const nowIso = options.nowIso || new Date().toISOString();

  // Idempotency deduplication
  if (clean.idempotencyKey) {
    const existing = state.tickets.find(
      (t) => t.workspaceId === workspace.id && t.idempotencyKey === String(clean.idempotencyKey)
    );
    if (existing) {
      return { ticket: existing, deduplicated: true, threaded: false };
    }
  }

  // Email / reference thread matching
  if (clean.inReplyTo || clean.references || /\[#?[A-Z]{2,6}-\d+\]/i.test(String(clean.subject || ''))) {
    const matched = findThreadMatch(state, workspace.id, clean);
    if (matched) {
      const replyRes = addTicketMessage(state, workspace, matched, {
        body: clean.body || clean.message || '(empty reply)',
        visibility: 'public',
        authorType: 'customer',
        authorId: null,
        authorName: clean.customer?.name || clean.customerName || matched.customer?.name || 'Customer',
        authorEmail: clean.customer?.email || clean.customerEmail || matched.customer?.email || '',
        emailMessageId: clean.emailMessageId || null
      }, { actor: options.actor || 'customer', nowIso });
      return { ticket: matched, deduplicated: false, threaded: true, message: replyRes.message };
    }
  }

  const subject = String(clean.subject || '').trim();
  const body = String(clean.body || clean.message || '').trim();
  const customerEmail = String(clean.customer?.email || clean.customerEmail || '').trim().toLowerCase();
  const customerName = String(clean.customer?.name || clean.customerName || customerEmail.split('@')[0] || 'Customer').trim();
  const customerCompany = String(clean.customer?.company || clean.customerCompany || '').trim();

  if (!subject) {
    throw Object.assign(new Error('Ticket subject is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  if (!body) {
    throw Object.assign(new Error('Ticket body/message is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  if (!customerEmail || !customerEmail.includes('@')) {
    throw Object.assign(new Error('Valid customer email is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const channel = VALID_CHANNELS.has(String(clean.channel || 'api').toLowerCase())
    ? String(clean.channel || 'api').toLowerCase()
    : 'api';
  const priority = VALID_PRIORITIES.has(String(clean.priority || 'normal').toLowerCase())
    ? String(clean.priority || 'normal').toLowerCase()
    : 'normal';

  const draft = {
    subject,
    initialBody: body,
    channel,
    priority,
    queue: clean.queue || 'general',
    assigneeId: clean.assigneeId || null,
    slaPolicyId: clean.slaPolicyId || null,
    customerTier: clean.customerTier || clean.customer?.tier || 'standard',
    customer: {
      name: customerName,
      email: customerEmail,
      company: customerCompany
    },
    tags: Array.isArray(clean.tags) ? clean.tags.map(String) : [],
    customFields: clean.customFields && typeof clean.customFields === 'object' ? clean.customFields : {}
  };

  const triage = evaluateTriageRules(state, workspace.id, draft, { dryRun: false });

  const ticket = {
    id: randomId('tkt'),
    workspaceId: workspace.id,
    number: nextTicketNumber(workspace),
    subject,
    status: 'open',
    priority: triage.result.priority,
    channel,
    queue: triage.result.queue,
    assigneeId: triage.result.assigneeId,
    slaPolicyId: triage.result.slaPolicyId,
    customerTier: draft.customerTier,
    customer: draft.customer,
    cc: Array.isArray(clean.cc) ? clean.cc.map(String) : [],
    tags: triage.result.tags,
    customFields: draft.customFields,
    internalNotesSummary: clean.internalNotesSummary || '',
    idempotencyKey: clean.idempotencyKey ? String(clean.idempotencyKey) : null,
    externalThreadId: clean.emailMessageId || null,
    triageMatchedRules: triage.matchedRules,
    version: 1,
    mergedIntoTicketId: null,
    csat: null,
    createdAt: nowIso,
    updatedAt: nowIso,
    messages: [
      {
        id: randomId('msg'),
        visibility: 'public',
        authorType: 'customer',
        authorId: null,
        authorName: customerName,
        authorEmail: customerEmail,
        body,
        emailMessageId: clean.emailMessageId || null,
        createdAt: nowIso
      }
    ]
  };

  initializeTicketSla(state, ticket);
  state.tickets.push(ticket);

  appendAudit(state, {
    workspaceId: workspace.id,
    actor: options.actor || customerEmail,
    action: 'ticket.created',
    resourceType: 'ticket',
    resourceId: ticket.id,
    details: {
      number: ticket.number,
      priority: ticket.priority,
      queue: ticket.queue,
      assigneeId: ticket.assigneeId,
      matchedRules: triage.matchedRules.map((r) => r.name)
    }
  });

  // Auto-apply macro if triage requested one
  if (triage.result.macroId) {
    const macro = state.macros.find((m) => m.id === triage.result.macroId && m.workspaceId === workspace.id);
    if (macro) {
      applyMacroToTicket(state, workspace, ticket, macro, { actor: 'triage-engine', agent: null, nowIso });
    }
  }

  return { ticket, deduplicated: false, threaded: false, triage };
}

function addTicketMessage(state, workspace, ticket, input, options = {}) {
  const clean = sanitizeObject(input || {});
  const nowIso = options.nowIso || new Date().toISOString();

  if (ticket.status === 'closed') {
    throw Object.assign(new Error('Cannot reply to a closed ticket; create a follow-up ticket instead'), {
      statusCode: 409,
      code: 'TICKET_CLOSED'
    });
  }

  const body = String(clean.body || '').trim();
  if (!body) {
    throw Object.assign(new Error('Message body is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  // Optimistic Concurrency / Mid-Air Reply Collision Guard
  if (clean.expectedMessageCount !== undefined && clean.expectedMessageCount !== null) {
    const expected = Number(clean.expectedMessageCount);
    if (Number.isFinite(expected) && ticket.messages.length !== expected) {
      const err = new Error('Mid-air reply collision detected: new messages arrived since you opened this ticket');
      err.statusCode = 409;
      err.code = 'REPLY_COLLISION';
      err.details = {
        expectedMessageCount: expected,
        actualMessageCount: ticket.messages.length,
        latestMessages: ticket.messages.slice(-3)
      };
      throw err;
    }
  }
  if (clean.expectedVersion !== undefined && clean.expectedVersion !== null) {
    const expectedV = Number(clean.expectedVersion);
    if (Number.isFinite(expectedV) && ticket.version !== expectedV) {
      const err = new Error('Mid-air reply collision detected: ticket was modified by another agent');
      err.statusCode = 409;
      err.code = 'REPLY_COLLISION';
      err.details = {
        expectedVersion: expectedV,
        actualVersion: ticket.version,
        latestMessages: ticket.messages.slice(-3)
      };
      throw err;
    }
  }

  const authorType = clean.authorType === 'customer' ? 'customer' : clean.authorType === 'system' ? 'system' : 'agent';
  // Customer messages are ALWAYS public; agent/system may post 'internal' whisper notes
  const visibility = authorType === 'customer' ? 'public' : clean.visibility === 'internal' ? 'internal' : 'public';

  const message = {
    id: randomId('msg'),
    visibility,
    authorType,
    authorId: clean.authorId || null,
    authorName: clean.authorName || (authorType === 'customer' ? ticket.customer?.name : 'Support Agent'),
    authorEmail: clean.authorEmail || '',
    body,
    emailMessageId: clean.emailMessageId || null,
    createdAt: nowIso
  };

  ticket.messages.push(message);
  ticket.version = (Number(ticket.version) || 1) + 1;
  ticket.updatedAt = nowIso;

  // Record FRT only on first PUBLIC agent reply (internal whisper notes do NOT satisfy customer FRT!)
  if (authorType === 'agent' && visibility === 'public') {
    recordFirstResponseSla(state, ticket, nowIso);
  }

  // Customer reply re-opens pending/solved ticket automatically
  const prevStatus = ticket.status;
  let nextStatus = clean.status && VALID_STATUSES.has(clean.status) ? clean.status : ticket.status;
  if (authorType === 'customer' && (ticket.status === 'pending' || ticket.status === 'solved')) {
    nextStatus = 'open';
  }
  if (nextStatus !== prevStatus) {
    ticket.status = nextStatus;
    handleSlaStatusTransition(state, ticket, prevStatus, nextStatus, nowIso);
  }

  appendAudit(state, {
    workspaceId: workspace.id,
    actor: options.actor || message.authorName,
    action: visibility === 'internal' ? 'ticket.internal_note' : 'ticket.reply',
    resourceType: 'ticket',
    resourceId: ticket.id,
    details: {
      number: ticket.number,
      messageId: message.id,
      visibility,
      authorType,
      statusChanged: prevStatus !== ticket.status ? `${prevStatus}->${ticket.status}` : null
    }
  });

  return { ticket, message };
}

function updateTicket(state, workspace, ticket, patch, options = {}) {
  const clean = sanitizeObject(patch || {});
  const nowIso = options.nowIso || new Date().toISOString();
  const prevStatus = ticket.status;
  const changes = {};

  if (clean.status !== undefined) {
    if (!VALID_STATUSES.has(clean.status)) {
      throw Object.assign(new Error(`Invalid status: ${clean.status}`), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }
    if (clean.status !== ticket.status) {
      ticket.status = clean.status;
      handleSlaStatusTransition(state, ticket, prevStatus, clean.status, nowIso);
      changes.status = `${prevStatus}->${clean.status}`;
    }
  }

  if (clean.priority !== undefined) {
    if (!VALID_PRIORITIES.has(clean.priority)) {
      throw Object.assign(new Error(`Invalid priority: ${clean.priority}`), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }
    if (clean.priority !== ticket.priority) {
      changes.priority = `${ticket.priority}->${clean.priority}`;
      ticket.priority = clean.priority;
    }
  }

  if (clean.assigneeId !== undefined) {
    changes.assigneeId = `${ticket.assigneeId || 'unassigned'}->${clean.assigneeId || 'unassigned'}`;
    ticket.assigneeId = clean.assigneeId || null;
  }

  if (clean.queue !== undefined) {
    changes.queue = `${ticket.queue}->${clean.queue}`;
    ticket.queue = String(clean.queue);
  }

  if (Array.isArray(clean.tags)) {
    ticket.tags = Array.from(new Set(clean.tags.map(String)));
    changes.tags = ticket.tags;
  }

  if (clean.internalNotesSummary !== undefined) {
    ticket.internalNotesSummary = String(clean.internalNotesSummary);
    changes.internalNotesSummary = true;
  }

  ticket.version = (Number(ticket.version) || 1) + 1;
  ticket.updatedAt = nowIso;
  evaluateTicketSla(state, ticket, nowIso);

  appendAudit(state, {
    workspaceId: workspace.id,
    actor: options.actor || 'agent',
    action: 'ticket.updated',
    resourceType: 'ticket',
    resourceId: ticket.id,
    details: { number: ticket.number, changes }
  });

  return ticket;
}

function applyMacroToTicket(state, workspace, ticket, macro, options = {}) {
  const nowIso = options.nowIso || new Date().toISOString();
  const agent = options.agent || state.agents.find((a) => a.id === ticket.assigneeId) || null;
  const ctx = buildMacroContext({ workspace, ticket, agent });
  const actions = macro.actions || {};
  let addedMessage = null;

  if (actions.replyBody) {
    const rendered = renderTemplate(actions.replyBody, ctx);
    const res = addTicketMessage(
      state,
      workspace,
      ticket,
      {
        body: rendered,
        visibility: actions.visibility === 'internal' ? 'internal' : 'public',
        authorType: 'agent',
        authorId: agent?.id || null,
        authorName: agent?.name || 'Support Team',
        status: actions.setStatus || undefined
      },
      { actor: options.actor || agent?.email || 'macro', nowIso }
    );
    addedMessage = res.message;
  }

  const patch = {};
  if (actions.setStatus && actions.setStatus !== ticket.status) patch.status = actions.setStatus;
  if (actions.setPriority) patch.priority = actions.setPriority;
  if (actions.setQueue) patch.queue = actions.setQueue;
  if (actions.assignAgentId !== undefined) patch.assigneeId = actions.assignAgentId;
  if (Array.isArray(actions.addTags) || Array.isArray(actions.removeTags)) {
    const tagSet = new Set(ticket.tags || []);
    for (const t of actions.addTags || []) tagSet.add(String(t));
    for (const t of actions.removeTags || []) tagSet.delete(String(t));
    patch.tags = Array.from(tagSet);
  }
  if (Object.keys(patch).length > 0) {
    updateTicket(state, workspace, ticket, patch, { actor: options.actor || 'macro', nowIso });
  }

  macro.usageCount = (Number(macro.usageCount) || 0) + 1;
  macro.lastUsedAt = nowIso;

  appendAudit(state, {
    workspaceId: workspace.id,
    actor: options.actor || 'agent',
    action: 'macro.applied',
    resourceType: 'ticket',
    resourceId: ticket.id,
    details: { macroId: macro.id, macroName: macro.name, ticketNumber: ticket.number }
  });

  return { ticket, macro, message: addedMessage };
}

function mergeTickets(state, workspace, primaryTicket, secondaryTicket, options = {}) {
  if (primaryTicket.id === secondaryTicket.id) {
    throw Object.assign(new Error('Cannot merge a ticket into itself'), { statusCode: 400, code: 'MERGE_SELF' });
  }
  if (primaryTicket.workspaceId !== workspace.id || secondaryTicket.workspaceId !== workspace.id) {
    throw Object.assign(new Error('Tickets must belong to the same workspace'), { statusCode: 403, code: 'CROSS_WORKSPACE' });
  }
  if (secondaryTicket.mergedIntoTicketId) {
    throw Object.assign(new Error('Secondary ticket was already merged'), { statusCode: 409, code: 'ALREADY_MERGED' });
  }

  const nowIso = options.nowIso || new Date().toISOString();

  // Transfer all messages from secondary into primary with provenance tag
  for (const m of secondaryTicket.messages || []) {
    primaryTicket.messages.push({
      ...m,
      id: randomId('msg'),
      mergedFromTicketNumber: secondaryTicket.number
    });
  }
  primaryTicket.messages.sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));

  // Merge tags & CCs
  primaryTicket.tags = Array.from(new Set([...(primaryTicket.tags || []), ...(secondaryTicket.tags || []), 'merged']));
  const ccSet = new Set([...(primaryTicket.cc || []), ...(secondaryTicket.cc || [])]);
  if (secondaryTicket.customer?.email && secondaryTicket.customer.email !== primaryTicket.customer?.email) {
    ccSet.add(secondaryTicket.customer.email);
  }
  primaryTicket.cc = Array.from(ccSet);

  // Add internal audit note on primary
  primaryTicket.messages.push({
    id: randomId('msg'),
    visibility: 'internal',
    authorType: 'system',
    authorId: null,
    authorName: 'TicketForge System',
    body: `Merged ticket ${secondaryTicket.number} ("${secondaryTicket.subject}") into ${primaryTicket.number}.`,
    createdAt: nowIso
  });

  primaryTicket.version = (Number(primaryTicket.version) || 1) + 1;
  primaryTicket.updatedAt = nowIso;

  // Close secondary ticket
  const prevSecStatus = secondaryTicket.status;
  secondaryTicket.status = 'closed';
  secondaryTicket.mergedIntoTicketId = primaryTicket.id;
  secondaryTicket.version = (Number(secondaryTicket.version) || 1) + 1;
  secondaryTicket.updatedAt = nowIso;
  handleSlaStatusTransition(state, secondaryTicket, prevSecStatus, 'closed', nowIso);

  appendAudit(state, {
    workspaceId: workspace.id,
    actor: options.actor || 'agent',
    action: 'ticket.merged',
    resourceType: 'ticket',
    resourceId: primaryTicket.id,
    details: {
      primaryNumber: primaryTicket.number,
      secondaryId: secondaryTicket.id,
      secondaryNumber: secondaryTicket.number
    }
  });

  return { primaryTicket, secondaryTicket };
}

function submitCsat(state, workspace, ticket, { rating, comment = '' }, options = {}) {
  const score = Number(rating);
  if (!Number.isInteger(score) || score < 1 || score > 5) {
    throw Object.assign(new Error('CSAT rating must be an integer between 1 and 5'), {
      statusCode: 400,
      code: 'VALIDATION_ERROR'
    });
  }
  const nowIso = options.nowIso || new Date().toISOString();
  ticket.csat = {
    rating: score,
    comment: String(comment || '').slice(0, 1000),
    submittedAt: nowIso,
    submittedBy: options.actor || ticket.customer?.email || 'customer'
  };
  ticket.updatedAt = nowIso;

  appendAudit(state, {
    workspaceId: workspace.id,
    actor: ticket.csat.submittedBy,
    action: 'csat.submitted',
    resourceType: 'ticket',
    resourceId: ticket.id,
    details: { number: ticket.number, rating: score }
  });

  return ticket.csat;
}

module.exports = {
  VALID_STATUSES,
  VALID_PRIORITIES,
  VALID_CHANNELS,
  sanitizeTicketForCustomer,
  getActivePresence,
  recordPresenceHeartbeat,
  createOrThreadTicket,
  addTicketMessage,
  updateTicket,
  applyMacroToTicket,
  mergeTickets,
  submitCsat
};
