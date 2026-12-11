import { verifyJwt } from '../src/security.js';
import { verifyWebhookSignature } from '../src/webhook-engine.js';

export class TenantGateClient {
  constructor({ baseUrl, apiKey, fetchImpl = globalThis.fetch } = {}) {
    if (!baseUrl) throw new Error('TenantGateClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey || '';
    this.fetch = fetchImpl;
    this._jwksCache = null;
    this._jwksFetchedAt = 0;
  }

  async _request(method, route, { body = undefined, headers = {}, raw = false } = {}) {
    const reqHeaders = {
      ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers
    };
    const res = await this.fetch(`${this.baseUrl}${route}`, {
      method,
      headers: reqHeaders,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    if (raw) {
      const text = await res.text();
      if (!res.ok) throw Object.assign(new Error(`TenantGate HTTP ${res.status}: ${text}`), { status: res.status });
      return text;
    }
    const data = res.status === 204 ? null : await res.json();
    if (!res.ok) {
      const err = new Error(data?.message || data?.detail || `TenantGate HTTP ${res.status}`);
      err.status = res.status;
      err.code = data?.error || data?.scimType;
      err.body = data;
      throw err;
    }
    return data;
  }

  // --- Discovery & JWKS (Local Offline Sub-ms Verification) ---
  async fetchJwks(force = false) {
    if (!force && this._jwksCache && Date.now() - this._jwksFetchedAt < 300_000) {
      return this._jwksCache;
    }
    this._jwksCache = await this._request('GET', '/.well-known/jwks.json');
    this._jwksFetchedAt = Date.now();
    return this._jwksCache;
  }

  async verifySessionJwtLocal(token, options = {}) {
    const jwks = await this.fetchJwks(Boolean(options.forceRefreshJwks));
    const resolver = (header) => (jwks.keys || []).find((k) => !header.kid || k.kid === header.kid) || null;
    let res = verifyJwt(token, resolver, {
      allowedAlgs: ['EdDSA', 'RS256'],
      issuer: options.issuer || this.baseUrl,
      audience: options.audience
    });
    // Auto-refresh JWKS once on unknown kid (supports seamless zero-downtime key rotation!)
    if (!res.valid && res.error === 'JWT_UNKNOWN_KID' && !options.forceRefreshJwks) {
      const refreshed = await this.fetchJwks(true);
      res = verifyJwt(
        token,
        (header) => (refreshed.keys || []).find((k) => !header.kid || k.kid === header.kid) || null,
        {
          allowedAlgs: ['EdDSA', 'RS256'],
          issuer: options.issuer || this.baseUrl,
          audience: options.audience
        }
      );
    }
    return res;
  }

  // --- Tenants & SSO ---
  listTenants() {
    return this._request('GET', '/api/tenants');
  }

  createTenant(payload) {
    return this._request('POST', '/api/tenants', { body: payload });
  }

  discoverSso(email) {
    return this._request('POST', '/api/sso/discover', { body: { email } });
  }

  authorizeSso(payload) {
    return this._request('POST', '/api/sso/authorize', { body: payload });
  }

  simulateSsoLogin(payload) {
    return this._request('POST', '/api/sso/simulate', { body: payload });
  }

  verifySessionOnline(token) {
    return this._request('POST', '/api/sessions/verify', { body: { token } });
  }

  generatePortalLink(tenantId, options = {}) {
    return this._request('POST', `/api/tenants/${encodeURIComponent(tenantId)}/portal-link`, { body: options });
  }

  // --- RBAC / ReBAC Policy Checks ---
  addRelationTuple(payload) {
    return this._request('POST', '/api/policy/tuples', { body: payload });
  }

  checkAccess({ tenantId, userId, permission, resource = null, context = {} }) {
    return this._request('POST', '/api/policy/check', {
      body: { tenantId, userId, permission, resource, context }
    });
  }

  batchCheckAccess(checks) {
    return this._request('POST', '/api/policy/batch-check', { body: { checks } });
  }

  // --- Audited Support Impersonation ---
  requestImpersonation(payload) {
    return this._request('POST', '/api/impersonation/request', { body: payload });
  }

  approveImpersonation(impersonationId, approverEmail) {
    return this._request('POST', `/api/impersonation/${encodeURIComponent(impersonationId)}/approve`, {
      body: { approverEmail }
    });
  }

  revokeImpersonation(impersonationId, reason = 'Revoked by SDK') {
    return this._request('POST', `/api/impersonation/${encodeURIComponent(impersonationId)}/revoke`, {
      body: { reason }
    });
  }

  introspectImpersonation(token) {
    return this._request('POST', '/api/impersonation/introspect', { body: { token } });
  }

  // --- Audit & Keys ---
  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }

  rotateSigningKeys() {
    return this._request('POST', '/api/jwks/rotate');
  }

  // --- Express / Connect Middlewares ---

  requireSession(options = {}) {
    return async (req, res, next) => {
      try {
        const auth = String(req.headers?.authorization || '');
        const token = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : null;
        if (!token) {
          return res.status(401).json({ error: 'MISSING_SESSION_TOKEN' });
        }
        const verified = options.online
          ? await this.verifySessionOnline(token)
          : await this.verifySessionJwtLocal(token, options);
        const ok = options.online ? verified.active : verified.valid;
        if (!ok) {
          return res.status(401).json({ error: verified.code || verified.error || 'INVALID_SESSION' });
        }
        req.tenantGate = {
          token,
          claims: options.online ? verified.claims : verified.payload,
          isImpersonation: Boolean((options.online ? verified.claims : verified.payload)?.act)
        };
        return next();
      } catch (err) {
        return res.status(500).json({ error: 'AUTH_MIDDLEWARE_ERROR', message: err.message });
      }
    };
  }

  requirePermission(permission, resourceExtractor = null) {
    return async (req, res, next) => {
      try {
        const claims = req.tenantGate?.claims;
        if (!claims) {
          return res.status(401).json({ error: 'SESSION_NOT_ATTACHED' });
        }
        const resource = typeof resourceExtractor === 'function' ? resourceExtractor(req) : resourceExtractor;
        const decision = await this.checkAccess({
          tenantId: claims.tid,
          userId: claims.sub,
          permission,
          resource,
          context: {
            authMethod: claims.amr?.[0] || 'sso',
            impersonation: claims.act || null
          }
        });
        if (!decision.allowed) {
          return res.status(403).json({
            error: 'ACCESS_DENIED',
            matchedBy: decision.matchedBy,
            reason: decision.reason
          });
        }
        req.tenantGate.decision = decision;
        return next();
      } catch (err) {
        return res.status(500).json({ error: 'POLICY_MIDDLEWARE_ERROR', message: err.message });
      }
    };
  }

  blockDuringImpersonation() {
    return (req, res, next) => {
      if (req.tenantGate?.claims?.act) {
        return res.status(403).json({
          error: 'BLOCKED_DURING_IMPERSONATION',
          message: 'This sensitive endpoint cannot be executed under a support impersonation session'
        });
      }
      return next();
    };
  }
}

export function verifyTenantGateWebhook(secret, toleranceSec = 300) {
  return (req, res, next) => {
    const header = req.headers?.['x-tenantgate-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body ?? {});
    const check = verifyWebhookSignature(header, rawBody, secret, toleranceSec);
    if (!check.valid) {
      return res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
    }
    return next();
  };
}

export { verifyWebhookSignature };
