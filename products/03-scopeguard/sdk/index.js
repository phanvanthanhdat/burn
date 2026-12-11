// ScopeGuard — Official Zero-Dependency Node.js 18+ SDK

import { verifyWebhookSignature } from '../src/webhook-dispatcher.js';

export class ScopeGuardClient {
  constructor({ baseUrl = 'http://127.0.0.1:4030', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  static verifyWebhookSignature(rawBody, signatureHeader, secret) {
    return verifyWebhookSignature(rawBody, signatureHeader, secret);
  }

  async _request(method, endpoint, body = null, { includeAuth = true } = {}) {
    const headers = { Accept: 'application/json' };
    if (includeAuth && this.apiKey) {
      headers['X-API-Key'] = this.apiKey;
    }
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });

    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = typeof data === 'object' && data?.error ? data.error : `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = data?.code || 'API_ERROR';
      throw err;
    }
    return data;
  }

  health() {
    return this._request('GET', '/api/health', null, { includeAuth: false });
  }

  getDashboard() {
    return this._request('GET', '/api/dashboard');
  }

  getSettings() {
    return this._request('GET', '/api/settings');
  }

  updateSettings(patch) {
    return this._request('PATCH', '/api/settings', patch);
  }

  listProjects() {
    return this._request('GET', '/api/projects');
  }

  createProject(project) {
    return this._request('POST', '/api/projects', project);
  }

  getProject(projectId) {
    return this._request('GET', `/api/projects/${encodeURIComponent(projectId)}`);
  }

  getProjectAuditBundle(projectId) {
    return this._request('GET', `/api/projects/${encodeURIComponent(projectId)}/audit-bundle`);
  }

  logScopeRequest(request) {
    return this._request('POST', '/api/requests', request);
  }

  convertRequestToChangeOrder(requestId, overrides = {}) {
    return this._request('POST', `/api/requests/${encodeURIComponent(requestId)}/convert`, overrides);
  }

  listChangeOrders(filters = {}) {
    const params = new URLSearchParams();
    if (filters.projectId) params.set('projectId', filters.projectId);
    if (filters.status) params.set('status', filters.status);
    const qs = params.toString();
    return this._request('GET', `/api/change-orders${qs ? `?${qs}` : ''}`);
  }

  createChangeOrder(payload) {
    return this._request('POST', '/api/change-orders', payload);
  }

  sendChangeOrder(changeOrderId, options = {}) {
    return this._request('POST', `/api/change-orders/${encodeURIComponent(changeOrderId)}/send`, options);
  }

  reviseChangeOrder(changeOrderId, patch = {}) {
    return this._request('POST', `/api/change-orders/${encodeURIComponent(changeOrderId)}/revise`, patch);
  }

  getPortalView(token) {
    return this._request('GET', `/api/portal/${encodeURIComponent(token)}`, null, { includeAuth: false });
  }

  respondToPortal(token, decisionPayload) {
    return this._request(
      'POST',
      `/api/portal/${encodeURIComponent(token)}/respond`,
      decisionPayload,
      { includeAuth: false }
    );
  }

  verifyAudit() {
    return this._request('GET', '/api/audit/verify');
  }

  exportCsv() {
    return this._request('GET', '/api/reports/export.csv');
  }
}

export default ScopeGuardClient;
