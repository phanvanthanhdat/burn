import {
  signCustomerSsoToken,
  verifyCustomerSsoToken
} from '../src/security.js';
import { verifyWebhookSignature } from '../src/webhook-engine.js';

export { signCustomerSsoToken, verifyCustomerSsoToken, verifyWebhookSignature };

/**
 * Official Zero-Dependency Node.js SDK for PulseBoard.
 */
export class PulseBoardClient {
  constructor({ baseUrl = 'http://127.0.0.1:3023', apiKey = '', timeoutMs = 8000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = String(apiKey || '');
    this.timeoutMs = timeoutMs;
  }

  async _request(method, endpoint, { query = null, body = null, raw = false } = {}) {
    const url = new URL(`${this.baseUrl}${endpoint}`);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
      }
    }
    const headers = { 'User-Agent': 'PulseBoard-SDK/1.0' };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (body !== null) headers['Content-Type'] = 'application/json';

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    try {
      const resp = await fetch(url, {
        method,
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      if (raw) {
        const buf = Buffer.from(await resp.arrayBuffer());
        if (!resp.ok) throw Object.assign(new Error(`HTTP ${resp.status}: ${buf.toString('utf8')}`), { statusCode: resp.status });
        return { status: resp.status, headers: resp.headers, buffer: buf };
      }
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw Object.assign(new Error(data.error || `HTTP ${resp.status}`), { statusCode: resp.status, data });
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health');
  }

  getOverview(workspaceId = null) {
    return this._request('GET', '/api/overview', { query: { workspaceId } });
  }

  listWorkspaces() {
    return this._request('GET', '/api/workspaces');
  }

  createWorkspace(payload) {
    return this._request('POST', '/api/workspaces', { body: payload });
  }

  listBoards(workspaceId = null) {
    return this._request('GET', '/api/boards', { query: { workspaceId } });
  }

  createBoard(payload) {
    return this._request('POST', '/api/boards', { body: payload });
  }

  upsertCustomer(payload) {
    return this._request('POST', '/api/customers', { body: payload });
  }

  listCustomers(query = {}) {
    return this._request('GET', '/api/customers', { query });
  }

  listPosts(query = {}) {
    return this._request('GET', '/api/posts', { query });
  }

  getPost(postId) {
    return this._request('GET', `/api/posts/${encodeURIComponent(postId)}`);
  }

  createPost(payload) {
    return this._request('POST', '/api/posts', { body: payload });
  }

  updatePost(postId, patch) {
    return this._request('PATCH', `/api/posts/${encodeURIComponent(postId)}`, { body: patch });
  }

  votePost(postId, payload) {
    return this._request('POST', `/api/posts/${encodeURIComponent(postId)}/vote`, { body: payload });
  }

  unvotePost(postId, payload) {
    return this._request('DELETE', `/api/posts/${encodeURIComponent(postId)}/vote`, { body: payload });
  }

  addComment(postId, payload) {
    return this._request('POST', `/api/posts/${encodeURIComponent(postId)}/comments`, { body: payload });
  }

  mergePost(sourcePostId, targetPostId) {
    return this._request('POST', `/api/posts/${encodeURIComponent(sourcePostId)}/merge`, { body: { targetPostId } });
  }

  suggestDuplicates(workspaceId, title, description = '') {
    return this._request('POST', '/api/posts/suggest-duplicates', {
      body: { workspaceId, title, description }
    });
  }

  getRoadmap(workspaceId = null) {
    return this._request('GET', '/api/roadmap', { query: { workspaceId } });
  }

  listChangelogs(query = {}) {
    return this._request('GET', '/api/changelogs', { query });
  }

  createChangelog(payload) {
    return this._request('POST', '/api/changelogs', { body: payload });
  }

  publishChangelog(changelogId) {
    return this._request('POST', `/api/changelogs/${encodeURIComponent(changelogId)}/publish`, { body: {} });
  }

  mintPortalLink(workspaceId, ttlHours = 168) {
    return this._request('POST', `/api/workspaces/${encodeURIComponent(workspaceId)}/portal-link`, { body: { ttlHours } });
  }

  revokePortalSession(jti) {
    return this._request('POST', '/api/portal-sessions/revoke', { body: { jti } });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }

  exportPostsCsv(workspaceId = null) {
    return this._request('GET', '/api/exports/posts.csv', { query: { workspaceId }, raw: true });
  }

  /**
   * Generates a Customer SSO token locally with zero network round-trip.
   */
  mintCustomerSsoToken(customerClaims, ssoSecret, ttlMs = 3600 * 1000) {
    return signCustomerSsoToken(customerClaims, ssoSecret, ttlMs);
  }
}

/**
 * Express/Connect middleware to verify inbound PulseBoard HMAC-SHA256 webhooks.
 */
export function webhookVerifierMiddleware({ secret, toleranceSec = 300 } = {}) {
  return (req, res, next) => {
    const sig = req.headers['x-pulseboard-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secret, { toleranceSec });
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: check.error }));
      return;
    }
    req.pulseboardWebhook = { verified: true, event: req.headers['x-pulseboard-event'], timestampSec: check.timestampSec };
    next();
  };
}

/**
 * Express/Connect middleware that attaches a fresh signed Customer SSO token
 * to `res.locals.pulseboardSsoToken` for seamless widget & portal embedding.
 */
export function pulseBoardWidgetMiddleware({ ssoSecret, getCustomer, ttlMs = 3600 * 1000 } = {}) {
  return (req, res, next) => {
    try {
      const claims = typeof getCustomer === 'function' ? getCustomer(req) : null;
      if (claims && ssoSecret) {
        if (!res.locals) res.locals = {};
        res.locals.pulseboardSsoToken = signCustomerSsoToken(claims, ssoSecret, ttlMs);
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}
