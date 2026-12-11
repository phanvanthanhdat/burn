// Official Zero-Dependency LinkForge Node.js 18+ SDK & Express/Connect Middlewares
import { verifyWebhookSignature } from '../src/webhook-engine.js';

export { verifyWebhookSignature };

export class LinkForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3022', apiKey = '', timeoutMs = 8000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = String(apiKey || '');
    this.timeoutMs = timeoutMs;
  }

  async _request(method, route, { body = null, headers = {}, raw = false } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
    try {
      const reqHeaders = { Accept: 'application/json', ...headers };
      if (this.apiKey) reqHeaders.Authorization = `Bearer ${this.apiKey}`;
      if (body !== null && body !== undefined) reqHeaders['Content-Type'] = 'application/json';
      const res = await fetch(`${this.baseUrl}${route}`, {
        method,
        headers: reqHeaders,
        body: body !== null && body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      if (raw) {
        if (!res.ok) throw new Error(`LinkForge HTTP ${res.status}: ${await res.text()}`);
        return Buffer.from(await res.arrayBuffer());
      }
      const text = await res.text();
      let data = {};
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text };
      }
      if (!res.ok) {
        const err = new Error(data.error || `LinkForge HTTP ${res.status}`);
        err.status = res.status;
        err.code = data.code;
        err.data = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this._request('GET', '/api/health'); }
  listWorkspaces() { return this._request('GET', '/api/workspaces'); }
  createWorkspace(payload) { return this._request('POST', '/api/workspaces', { body: payload }); }
  listDomains(workspaceId) {
    const qs = workspaceId ? `?workspaceId=${encodeURIComponent(workspaceId)}` : '';
    return this._request('GET', `/api/domains${qs}`);
  }
  registerDomain(payload) { return this._request('POST', '/api/domains', { body: payload }); }
  verifyDomain(domainId, txtValue) { return this._request('POST', `/api/domains/${encodeURIComponent(domainId)}/verify`, { body: { txtValue } }); }

  listLinks(params = {}) {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null)).toString();
    return this._request('GET', `/api/links${qs ? `?${qs}` : ''}`);
  }
  createLink(payload) { return this._request('POST', '/api/links', { body: payload }); }
  bulkCreateLinks(workspaceId, links) { return this._request('POST', '/api/links/bulk', { body: { workspaceId, links } }); }
  getLink(linkId) { return this._request('GET', `/api/links/${encodeURIComponent(linkId)}`); }
  updateLink(linkId, patch) { return this._request('PATCH', `/api/links/${encodeURIComponent(linkId)}`, { body: patch }); }
  deleteLink(linkId) { return this._request('DELETE', `/api/links/${encodeURIComponent(linkId)}`); }
  simulateRoute(linkId, context) { return this._request('POST', `/api/links/${encodeURIComponent(linkId)}/simulate`, { body: context }); }
  resolveLink(linkId, context) { return this._request('POST', `/api/links/${encodeURIComponent(linkId)}/resolve`, { body: context }); }
  getQrSvg(linkId, options = {}) {
    const qs = new URLSearchParams(Object.entries(options).filter(([, v]) => v !== undefined && v !== null)).toString();
    return this._request('GET', `/api/links/${encodeURIComponent(linkId)}/qr${qs ? `?${qs}` : ''}`);
  }

  getOverviewAnalytics(workspaceId) {
    const qs = workspaceId ? `?workspaceId=${encodeURIComponent(workspaceId)}` : '';
    return this._request('GET', `/api/analytics/overview${qs}`);
  }
  getLinkAnalytics(linkId) { return this._request('GET', `/api/links/${encodeURIComponent(linkId)}/analytics`); }
  recordConversion(payload) { return this._request('POST', '/api/conversions', { body: payload }); }
  issuePortalToken(payload) { return this._request('POST', '/api/portal/tokens', { body: payload }); }
  revokePortalToken(jti) { return this._request('POST', `/api/portal/tokens/${encodeURIComponent(jti)}/revoke`); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
  exportLinksCsv(workspaceId) {
    const qs = workspaceId ? `?workspaceId=${encodeURIComponent(workspaceId)}` : '';
    return this._request('GET', `/api/export/links.csv${qs}`, { raw: true });
  }
}

/**
 * Extracts signed LinkForge attribution cookie (`lf_clk`) from an incoming HTTP request.
 */
export function extractAttributionClickToken(req) {
  const cookieHeader = String(req?.headers?.cookie || '');
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    if (key === 'lf_clk') {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return part.slice(idx + 1).trim();
      }
    }
  }
  return null;
}

/**
 * Express/Connect middleware to verify LinkForge HMAC-SHA256 webhook signatures.
 */
export function webhookVerifierMiddleware({ secret, toleranceSec = 300 } = {}) {
  return (req, res, next) => {
    const sig = req.headers['x-linkforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: check.error, code: 'INVALID_WEBHOOK_SIGNATURE' }));
      return;
    }
    req.linkforgeWebhook = check;
    next();
  };
}

/**
 * Express/Connect middleware that proxies short-link redirects from your app (e.g. `/go/:slug`)
 * through LinkForge while preserving User-Agent, Geo headers, and attribution cookies.
 */
export function linkProxyMiddleware({ baseUrl, mountPath = '/go' } = {}) {
  const targetBase = String(baseUrl || '').replace(/\/+$/, '');
  const prefix = mountPath.endsWith('/') ? mountPath : `${mountPath}/`;
  return async (req, res, next) => {
    const urlPath = (req.url || '').split('?')[0];
    if (!urlPath.startsWith(prefix)) return next();
    const slug = urlPath.slice(prefix.length).replace(/^\/+|\/+$/g, '');
    if (!slug || slug.includes('/')) return next();
    try {
      const upstream = await fetch(`${targetBase}/r/${encodeURIComponent(slug)}`, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'user-agent': req.headers['user-agent'] || 'LinkForge-Proxy/1.0',
          referer: req.headers.referer || '',
          'x-linkforge-country': req.headers['x-linkforge-country'] || req.headers['cf-ipcountry'] || '',
          'accept-language': req.headers['accept-language'] || ''
        }
      });
      const loc = upstream.headers.get('location');
      const setCookie = upstream.headers.get('set-cookie');
      if (setCookie) res.setHeader('Set-Cookie', setCookie);
      if (loc && upstream.status >= 300 && upstream.status < 400) {
        res.statusCode = upstream.status;
        res.setHeader('Location', loc);
        res.end();
        return;
      }
      res.statusCode = upstream.status;
      res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/json');
      res.end(await upstream.text());
    } catch (err) {
      res.statusCode = 502;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: `LinkForge proxy failed: ${err.message}` }));
    }
  };
}
