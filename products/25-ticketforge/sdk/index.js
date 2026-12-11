'use strict';

const crypto = require('node:crypto');

function timingSafeEqualHex(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verifies TicketForge dual-secret HMAC-SHA256 webhook signature header (`t=...,v1=...,v1_prev=...`).
 */
function verifyWebhookSignature(rawBody, signatureHeader, secret, options = {}) {
  const toleranceSec = Number(options.toleranceSeconds ?? 300);
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE' };
  }
  const parts = {};
  for (const seg of signatureHeader.split(',')) {
    const idx = seg.indexOf('=');
    if (idx > 0) parts[seg.slice(0, idx).trim()] = seg.slice(idx + 1).trim();
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor((options.nowMs || Date.now()) / 1000);
  if (toleranceSec > 0 && Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  const expected = crypto.createHmac('sha256', String(secret)).update(`${ts}.${bodyStr}`).digest('hex');

  if (parts.v1 && timingSafeEqualHex(parts.v1, expected)) {
    return { valid: true, matchedSlot: 'v1', timestamp: ts };
  }
  if (parts.v1_prev && timingSafeEqualHex(parts.v1_prev, expected)) {
    return { valid: true, matchedSlot: 'v1_prev', timestamp: ts };
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class TicketForgeClient {
  constructor({ baseUrl, apiKey }) {
    this.baseUrl = String(baseUrl || 'http://127.0.0.1:3025').replace(/\/+$/, '');
    this.apiKey = apiKey || '';
  }

  async request(method, reqPath, body = undefined, extraHeaders = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, extraHeaders);
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const res = await fetch(`${this.baseUrl}${reqPath}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let parsed;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed.error || `TicketForge HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = parsed.code;
      err.details = parsed.details;
      throw err;
    }
    return parsed;
  }

  health() {
    return this.request('GET', '/api/health');
  }

  listTickets(filters = {}) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
    }
    const qs = params.toString();
    return this.request('GET', `/api/tickets${qs ? `?${qs}` : ''}`);
  }

  getTicket(ticketId) {
    return this.request('GET', `/api/tickets/${encodeURIComponent(ticketId)}`);
  }

  createTicket(payload) {
    return this.request('POST', '/api/tickets', payload);
  }

  updateTicket(ticketId, patch) {
    return this.request('PATCH', `/api/tickets/${encodeURIComponent(ticketId)}`, patch);
  }

  replyTicket(ticketId, payload) {
    return this.request('POST', `/api/tickets/${encodeURIComponent(ticketId)}/messages`, payload);
  }

  heartbeatPresence(ticketId, payload) {
    return this.request('POST', `/api/tickets/${encodeURIComponent(ticketId)}/presence`, payload);
  }

  applyMacro(ticketId, macroId, agentId = undefined) {
    return this.request('POST', `/api/tickets/${encodeURIComponent(ticketId)}/apply-macro`, { macroId, agentId });
  }

  mergeTickets(primaryTicketId, secondaryTicketId) {
    return this.request('POST', `/api/tickets/${encodeURIComponent(primaryTicketId)}/merge`, { secondaryTicketId });
  }

  submitCsat(ticketId, rating, comment = '') {
    return this.request('POST', `/api/tickets/${encodeURIComponent(ticketId)}/csat`, { rating, comment });
  }

  runSlaTick(nowIso = undefined) {
    return this.request('POST', '/api/sla/tick', nowIso ? { nowIso } : {});
  }

  simulateTriage(payload) {
    return this.request('POST', '/api/triage-rules/simulate', payload);
  }

  searchKb(q, limit = 5) {
    return this.request('GET', `/api/public/kb/search?q=${encodeURIComponent(q || '')}&limit=${limit}`);
  }

  issuePortalLink(payload) {
    return this.request('POST', '/api/portal-links', payload);
  }

  revokePortalLink(jti) {
    return this.request('POST', `/api/portal-links/${encodeURIComponent(jti)}/revoke`, {});
  }

  getAnalytics() {
    return this.request('GET', '/api/analytics');
  }

  verifyAuditChain() {
    return this.request('GET', '/api/audit/verify');
  }
}

/**
 * Express/Connect middleware to verify signed TicketForge webhooks.
 */
function webhookVerifierMiddleware({ secret, toleranceSeconds = 300 }) {
  return function verifyTicketForgeWebhook(req, res, next) {
    const sig = req.headers['x-ticketforge-signature'];
    const raw = req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(raw, sig, secret, { toleranceSeconds });
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid TicketForge webhook signature', code: check.reason }));
      return;
    }
    req.ticketForgeWebhook = check;
    next();
  };
}

/**
 * Express/Connect helper middleware attaching widget embed snippet to `res.locals.ticketForgeWidgetTag`.
 */
function ticketForgeWidgetMiddleware({ baseUrl, workspaceKey }) {
  const safeBase = String(baseUrl || '').replace(/\/+$/, '');
  const tag = `<script src="${safeBase}/widget/${encodeURIComponent(workspaceKey)}.js" async></script>`;
  return function attachWidget(req, res, next) {
    if (!res.locals) res.locals = {};
    res.locals.ticketForgeWidgetTag = tag;
    next();
  };
}

module.exports = {
  TicketForgeClient,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  ticketForgeWidgetMiddleware
};
