import { verifyWebhookSignature } from '../src/security.js';

export { verifyWebhookSignature };

export class SearchForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3019', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async _request(method, endpoint, body = null) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (body !== null) headers['Content-Type'] = 'application/json';

    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(json?.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = json?.code;
      err.body = json;
      throw err;
    }
    return json;
  }

  health() {
    return this._request('GET', '/api/health');
  }

  listIndices() {
    return this._request('GET', '/api/indices');
  }

  createIndex(payload) {
    return this._request('POST', '/api/indices', payload);
  }

  updateSettings(index, settings) {
    return this._request('PATCH', `/api/indices/${encodeURIComponent(index)}/settings`, settings);
  }

  deleteIndex(index) {
    return this._request('DELETE', `/api/indices/${encodeURIComponent(index)}`);
  }

  upsertDocuments(index, documents, primaryKey = 'objectID') {
    return this._request('POST', `/api/indices/${encodeURIComponent(index)}/documents`, { documents, primaryKey });
  }

  patchDocument(index, objectID, patch) {
    return this._request('PATCH', `/api/indices/${encodeURIComponent(index)}/documents/${encodeURIComponent(objectID)}`, patch);
  }

  deleteDocument(index, objectID) {
    return this._request('DELETE', `/api/indices/${encodeURIComponent(index)}/documents/${encodeURIComponent(objectID)}`);
  }

  search(index, params = {}) {
    return this._request('POST', `/api/indices/${encodeURIComponent(index)}/search`, params);
  }

  multiSearch(queries) {
    return this._request('POST', '/api/multi-search', { queries });
  }

  suggest(index, q, limit = 8) {
    return this._request('POST', `/api/indices/${encodeURIComponent(index)}/suggest`, { q, limit });
  }

  upsertSynonym(index, payload) {
    return this._request('POST', `/api/indices/${encodeURIComponent(index)}/synonyms`, payload);
  }

  upsertRule(index, payload) {
    return this._request('POST', `/api/indices/${encodeURIComponent(index)}/rules`, payload);
  }

  trackClick({ index, queryId, objectID, position, userToken }) {
    return this._request('POST', '/api/events', { type: 'click', index, queryId, objectID, position, userToken });
  }

  trackConversion({ index, queryId, objectID, revenueCents = 0, userToken }) {
    return this._request('POST', '/api/events', { type: 'conversion', index, queryId, objectID, revenueCents, userToken });
  }

  getAnalytics(index = null) {
    const qs = index ? `?index=${encodeURIComponent(index)}` : '';
    return this._request('GET', `/api/analytics/summary${qs}`);
  }

  createApiKey(payload) {
    return this._request('POST', '/api/keys', payload);
  }

  issuePortalToken(payload) {
    return this._request('POST', '/api/portal/tokens', payload);
  }

  verifyAudit() {
    return this._request('GET', '/api/audit');
  }
}

/**
 * Express/Connect middleware to verify incoming SearchForge dual-secret HMAC-SHA256 webhooks.
 */
export function webhookVerifierMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers['x-searchforge-signature'];
    const prevSig = req.headers['x-searchforge-signature-previous'];

    let check = verifyWebhookSignature(rawBody, sig, secrets, toleranceSec);
    if (!check.valid && prevSig) {
      check = verifyWebhookSignature(rawBody, prevSig, secrets, toleranceSec);
    }
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid SearchForge webhook signature', reason: check.reason }));
      return;
    }
    req.searchForgeWebhook = check;
    next();
  };
}

/**
 * Express/Connect middleware that safely proxies tenant search queries while injecting a mandatory
 * server-side tenant filter (`resolveTenantFilter(req)`) that the client cannot override.
 */
export function searchProxyMiddleware({ client, index, resolveTenantFilter } = {}) {
  return async (req, res) => {
    try {
      const body = req.body || {};
      const tenantFilter = typeof resolveTenantFilter === 'function' ? await resolveTenantFilter(req) : '';
      const combined = tenantFilter && body.filter
        ? `(${tenantFilter}) AND (${body.filter})`
        : (tenantFilter || body.filter || '');
      const result = await client.search(index || body.index, {
        ...body,
        filter: combined
      });
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(result));
    } catch (err) {
      res.statusCode = err.status || 500;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: err.message }));
    }
  };
}
