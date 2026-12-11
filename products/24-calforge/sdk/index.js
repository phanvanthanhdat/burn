import { verifyWebhookSignature } from '../src/security.js';

export { verifyWebhookSignature };

export class CalForgeClient {
  constructor({ baseUrl, apiKey = null, fetchImpl = globalThis.fetch } = {}) {
    if (!baseUrl) throw new Error('CalForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.fetchImpl = fetchImpl;
  }

  async _request(method, path, { body = undefined, headers = {}, query = null, raw = false } = {}) {
    let url = `${this.baseUrl}${path}`;
    if (query) {
      const qs = new URLSearchParams();
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
      }
      const str = qs.toString();
      if (str) url += (url.includes('?') ? '&' : '?') + str;
    }

    const reqHeaders = {
      ...(this.apiKey ? { 'X-API-Key': this.apiKey } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers
    };

    const res = await this.fetchImpl(url, {
      method,
      headers: reqHeaders,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });

    if (raw) {
      const buf = Buffer.from(await res.arrayBuffer());
      if (!res.ok) {
        const err = new Error(`CalForge HTTP ${res.status}: ${buf.toString('utf8').slice(0, 200)}`);
        err.status = res.status;
        throw err;
      }
      return { status: res.status, headers: res.headers, buffer: buf, text: buf.toString('utf8') };
    }

    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) {
      const err = new Error(data.error || `CalForge HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.code || 'HTTP_ERROR';
      err.body = data;
      throw err;
    }
    return data;
  }

  health() { return this._request('GET', '/api/health'); }
  listWorkspaces() { return this._request('GET', '/api/workspaces'); }
  createWorkspace(payload) { return this._request('POST', '/api/workspaces', { body: payload }); }
  updateWorkspace(id, payload) { return this._request('PATCH', `/api/workspaces/${encodeURIComponent(id)}`, { body: payload }); }

  listSchedules(workspaceId) { return this._request('GET', '/api/schedules', { query: { workspaceId } }); }
  createSchedule(payload) { return this._request('POST', '/api/schedules', { body: payload }); }
  updateSchedule(id, payload) { return this._request('PATCH', `/api/schedules/${encodeURIComponent(id)}`, { body: payload }); }

  listHosts(workspaceId) { return this._request('GET', '/api/hosts', { query: { workspaceId } }); }
  createHost(payload) { return this._request('POST', '/api/hosts', { body: payload }); }
  importHostIcs(hostId, ics) { return this._request('POST', `/api/hosts/${encodeURIComponent(hostId)}/import-ics`, { body: { ics } }); }
  createBusyBlock(payload) { return this._request('POST', '/api/busy-blocks', { body: payload }); }

  listEventTypes(workspaceId) { return this._request('GET', '/api/event-types', { query: { workspaceId } }); }
  createEventType(payload) { return this._request('POST', '/api/event-types', { body: payload }); }

  getPublicWorkspace(slug) { return this._request('GET', `/api/public/workspaces/${encodeURIComponent(slug)}`); }
  getAvailableSlots(params) { return this._request('GET', '/api/public/slots', { query: params }); }
  createSlotHold(payload) { return this._request('POST', '/api/public/holds', { body: payload }); }
  createPublicBooking(payload, idempotencyKey = null) {
    return this._request('POST', '/api/public/bookings', {
      body: payload,
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}
    });
  }

  listBookings(query = {}) { return this._request('GET', '/api/bookings', { query }); }
  getBooking(id) { return this._request('GET', `/api/bookings/${encodeURIComponent(id)}`); }
  createBooking(payload, idempotencyKey = null) {
    return this._request('POST', '/api/bookings', {
      body: payload,
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}
    });
  }
  confirmBooking(id) { return this._request('POST', `/api/bookings/${encodeURIComponent(id)}/confirm`, { body: {} }); }
  declineBooking(id, reason) { return this._request('POST', `/api/bookings/${encodeURIComponent(id)}/decline`, { body: { reason } }); }
  rescheduleBooking(id, payload) { return this._request('POST', `/api/bookings/${encodeURIComponent(id)}/reschedule`, { body: payload }); }
  cancelBooking(id, reason) { return this._request('POST', `/api/bookings/${encodeURIComponent(id)}/cancel`, { body: { reason } }); }
  updateAttendance(id, payload) { return this._request('PATCH', `/api/bookings/${encodeURIComponent(id)}/attendance`, { body: payload }); }
  downloadBookingIcs(id) { return this._request('GET', `/api/bookings/${encodeURIComponent(id)}/ics`, { raw: true }); }
  revokeManageLink(id) { return this._request('POST', `/api/bookings/${encodeURIComponent(id)}/revoke-link`, { body: {} }); }

  listRoutingForms(workspaceId) { return this._request('GET', '/api/routing-forms', { query: { workspaceId } }); }
  createRoutingForm(payload) { return this._request('POST', '/api/routing-forms', { body: payload }); }
  simulateRouting(formId, answers) { return this._request('POST', `/api/routing-forms/${encodeURIComponent(formId)}/simulate`, { body: { answers } }); }
  submitRoutingForm(formIdOrSlug, answers) { return this._request('POST', `/api/public/routing-forms/${encodeURIComponent(formIdOrSlug)}/submit`, { body: { answers } }); }

  getAnalytics(workspaceId) { return this._request('GET', '/api/analytics', { query: { workspaceId } }); }
  runSystemTick(nowAt = null) { return this._request('POST', '/api/system/tick', { body: nowAt ? { nowAt } : {} }); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }

  createWebhook(payload) { return this._request('POST', '/api/webhooks', { body: payload }); }
  rotateWebhookSecret(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { body: {} }); }
  listWebhookDeliveries(workspaceId) { return this._request('GET', '/api/webhook-deliveries', { query: { workspaceId } }); }
  replayWebhookDelivery(id) { return this._request('POST', `/api/webhook-deliveries/${encodeURIComponent(id)}/replay`, { body: {} }); }

  mintPortalToken(payload) { return this._request('POST', '/api/portal-tokens', { body: payload }); }
  revokePortalToken(jti) { return this._request('POST', '/api/portal-tokens/revoke', { body: { jti } }); }
  exportBookingsCsv(workspaceId) { return this._request('GET', '/api/exports/bookings.csv', { query: { workspaceId }, raw: true }); }
  exportForensicBundle(workspaceId) { return this._request('GET', '/api/exports/forensic.json', { query: { workspaceId } }); }
}

export function webhookVerifierMiddleware({ secrets, toleranceSeconds = 300 } = {}) {
  return function calForgeWebhookVerifier(req, res, next) {
    const sigHeader = req.headers['x-calforge-signature'];
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sigHeader, secrets, { toleranceSeconds });
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: check.error, code: 'INVALID_WEBHOOK_SIGNATURE' }));
      return;
    }
    req.calForgeWebhook = {
      verified: true,
      event: req.headers['x-calforge-event'] || null,
      deliveryId: req.headers['x-calforge-delivery'] || null,
      timestamp: check.timestamp
    };
    if (typeof next === 'function') next();
  };
}

export function calForgeWidgetMiddleware({ baseUrl, workspaceKey } = {}) {
  const cleanOrigin = String(baseUrl || '').replace(/\/+$/, '');
  const snippet = `<script src="${cleanOrigin}/widget/${encodeURIComponent(workspaceKey || 'wgt_acme_rev_live')}.js" defer></script>`;
  return function injectCalForgeWidget(req, res, next) {
    res.locals = res.locals || {};
    res.locals.calForgeWidgetScript = snippet;
    if (typeof next === 'function') next();
  };
}
