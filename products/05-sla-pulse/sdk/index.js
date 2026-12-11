import { verifyAlertSignature } from '../src/alert-dispatcher.js';

export { verifyAlertSignature };

export class SLAPulseClient {
  constructor({ baseUrl = 'http://127.0.0.1:4050', apiKey = '', fetchImpl = globalThis.fetch } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.fetchImpl = fetchImpl;
  }

  async _request(method, route, { body = null, auth = true, expectText = false } = {}) {
    const headers = {};
    if (auth && this.apiKey) {
      headers['X-API-Key'] = this.apiKey;
    }
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await this.fetchImpl(`${this.baseUrl}${route}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    if (!res.ok) {
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { /* ignore */ }
      const err = new Error(parsed?.message || `SLAPulse API error HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = parsed?.error || 'API_ERROR';
      throw err;
    }
    if (expectText) return text;
    return text ? JSON.parse(text) : {};
  }

  health() {
    return this._request('GET', '/api/health', { auth: false });
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  listClients() {
    return this._request('GET', '/api/clients');
  }

  createClient(client) {
    return this._request('POST', '/api/clients', { body: client });
  }

  updateClient(clientId, patch) {
    return this._request('PATCH', `/api/clients/${encodeURIComponent(clientId)}`, { body: patch });
  }

  getClientSlaReport(clientId, { days = 30 } = {}) {
    return this._request('GET', `/api/clients/${encodeURIComponent(clientId)}/sla-report?days=${encodeURIComponent(days)}`);
  }

  getClientSlaReportHtml(clientId, { days = 30 } = {}) {
    return this._request('GET', `/api/clients/${encodeURIComponent(clientId)}/sla-report.html?days=${encodeURIComponent(days)}`, { expectText: true });
  }

  simulateSlaCredit(params) {
    return this._request('POST', '/api/sla/simulate', { body: params });
  }

  listMonitors({ clientId, status, type } = {}) {
    const params = new URLSearchParams();
    if (clientId) params.set('clientId', clientId);
    if (status) params.set('status', status);
    if (type) params.set('type', type);
    const qs = params.toString() ? `?${params.toString()}` : '';
    return this._request('GET', `/api/monitors${qs}`);
  }

  createMonitor(monitor) {
    return this._request('POST', '/api/monitors', { body: monitor });
  }

  probeMonitor(monitorId) {
    return this._request('POST', `/api/monitors/${encodeURIComponent(monitorId)}/probe`, { body: {} });
  }

  pingHeartbeat(token, metadata = {}) {
    return this._request('POST', `/api/heartbeat/${encodeURIComponent(token)}`, { body: metadata, auth: false });
  }

  /**
   * Wraps any async cron/worker function and automatically pings SLAPulse heartbeat on success.
   */
  async withHeartbeat(token, fn) {
    const started = Date.now();
    const output = await fn();
    const durationMs = Date.now() - started;
    await this.pingHeartbeat(token, { durationMs, status: 'ok' });
    return output;
  }

  listIncidents({ clientId, status } = {}) {
    const params = new URLSearchParams();
    if (clientId) params.set('clientId', clientId);
    if (status) params.set('status', status);
    const qs = params.toString() ? `?${params.toString()}` : '';
    return this._request('GET', `/api/incidents${qs}`);
  }

  createIncident(incident) {
    return this._request('POST', '/api/incidents', { body: incident });
  }

  addIncidentUpdate(incidentId, update) {
    return this._request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/updates`, { body: update });
  }

  createMaintenanceWindow(win) {
    return this._request('POST', '/api/maintenance', { body: win });
  }

  createAlertChannel(channel) {
    return this._request('POST', '/api/alerts/channels', { body: channel });
  }

  getPublicStatus(slug) {
    return this._request('GET', `/api/public/status/${encodeURIComponent(slug)}`, { auth: false });
  }

  getPublicBadgeSvg(slug) {
    return this._request('GET', `/api/public/badge/${encodeURIComponent(slug)}.svg`, { auth: false, expectText: true });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }
}
