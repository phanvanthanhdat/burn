import { verifyInclusionProof, verifyTenantChain, buildMerkleTree, generateInclusionProof } from '../src/merkle-chain.js';
import { verifySiemWebhookSignature, buildSiemSignatureHeader, formatCefLine } from '../src/siem-streamer.js';
import { computeStateDiff } from '../src/diff-engine.js';
import { redactPii } from '../src/pii-redactor.js';

function normalizeBaseUrl(baseUrl) {
  return String(baseUrl || process.env.AUDITLEDGER_URL || 'http://127.0.0.1:4100').trim().replace(/\/+$/, '');
}

export class AuditLedgerClient {
  constructor({
    baseUrl = process.env.AUDITLEDGER_URL || 'http://127.0.0.1:4100',
    apiKey = process.env.AUDITLEDGER_API_KEY || '',
    defaultTenantId = '',
    timeoutMs = 8000
  } = {}) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.apiKey = String(apiKey || '');
    this.defaultTenantId = String(defaultTenantId || '');
    this.timeoutMs = Math.max(200, Number(timeoutMs) || 8000);
  }

  async _request(method, endpoint, { body, query = null } = {}) {
    const url = new URL(`${this.baseUrl}${endpoint}`);
    if (query && typeof query === 'object') {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
      }
    }

    const headers = { accept: 'application/json' };
    if (this.apiKey) headers['x-api-key'] = this.apiKey;
    let payload;
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      payload = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(url, { method, headers, body: payload, signal: controller.signal });
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = text;
      }
      if (!res.ok) {
        const err = new Error(data?.error || `AuditLedger HTTP ${res.status}`);
        err.status = res.status;
        err.payload = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  log(event) {
    const tenantId = event?.tenantId || this.defaultTenantId;
    return this._request('POST', '/api/events', { body: { ...event, tenantId } });
  }

  logBatch(events) {
    const mapped = (events || []).map((ev) => ({
      ...ev,
      tenantId: ev?.tenantId || this.defaultTenantId
    }));
    return this._request('POST', '/api/events/batch', { body: { events: mapped } });
  }

  queryEvents(filters = {}) {
    return this._request('GET', '/api/events', { query: filters });
  }

  getEventProof(eventId) {
    return this._request('GET', `/api/events/${encodeURIComponent(eventId)}/proof`);
  }

  createCheckpoint(tenantId = this.defaultTenantId) {
    return this._request('POST', '/api/checkpoints', { body: { tenantId } });
  }

  verifyTenant(tenantId = this.defaultTenantId) {
    return this._request('GET', '/api/verify', { query: tenantId ? { tenantId } : null });
  }

  createPortalSession(tenantId = this.defaultTenantId, opts = {}) {
    return this._request('POST', `/api/tenants/${encodeURIComponent(tenantId)}/portal-session`, { body: opts });
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }
}

export function expressAuditMiddleware(client, {
  resolveTenant = (req) => req.headers['x-tenant-id'] || client.defaultTenantId,
  resolveActor = (req) => ({
    id: req.user?.id || req.headers['x-actor-id'] || 'anonymous',
    email: req.user?.email || req.headers['x-actor-email'] || '',
    role: req.user?.role || ''
  }),
  actionMapper = (req) => `http.${String(req.method || 'GET').toLowerCase()}.${String(req.path || req.url || '/').replace(/^\/+/, '').replace(/[^a-zA-Z0-9._-]+/g, '_') || 'root'}`,
  onlyMutating = true,
  onError = () => {}
} = {}) {
  return function auditMiddleware(req, res, next) {
    const method = String(req.method || 'GET').toUpperCase();
    if (onlyMutating && !['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      return next();
    }

    const t0 = Date.now();
    res.on('finish', () => {
      const tenantId = resolveTenant(req);
      if (!tenantId) return;
      const status = res.statusCode || 200;
      const outcome = status >= 400 ? (status === 401 || status === 403 ? 'denied' : 'failure') : 'success';
      const severity = status >= 500 ? 'high' : (status === 403 ? 'medium' : 'info');

      client.log({
        tenantId,
        action: actionMapper(req),
        category: 'api',
        severity,
        outcome,
        actor: resolveActor(req),
        target: { type: 'http_endpoint', id: req.path || req.url || '/', name: `${method} ${req.path || req.url || '/'}` },
        context: {
          ip: req.ip || req.socket?.remoteAddress || '',
          userAgent: req.headers['user-agent'] || '',
          requestId: req.headers['x-request-id'] || ''
        },
        metadata: {
          method,
          statusCode: status,
          durationMs: Date.now() - t0
        }
      }).catch(onError);
    });

    return next();
  };
}

export {
  verifyInclusionProof as verifyMerkleInclusionProof,
  verifyTenantChain,
  buildMerkleTree,
  generateInclusionProof,
  verifySiemWebhookSignature,
  buildSiemSignatureHeader,
  formatCefLine,
  computeStateDiff,
  redactPii
};
