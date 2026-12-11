'use strict';

const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

class QuotaForgeError extends Error {
  constructor(message, statusCode, code, body) {
    super(message);
    this.name = 'QuotaForgeError';
    this.statusCode = statusCode;
    this.code = code;
    this.body = body;
  }
}

class LocalEntitlementEvaluator {
  constructor(client, opts = {}) {
    this.client = client;
    this.ttlMs = opts.ttlMs || 60000;
    this.cache = new Map();
    this.jwks = null;
  }

  async refreshJwks() {
    this.jwks = await this.client.getJwks();
    return this.jwks;
  }

  async syncTenantSnapshot(tenantId, ttlSeconds = 3600) {
    if (!this.jwks) await this.refreshJwks();
    const { certificate } = await this.client.issueSnapshot(tenantId, ttlSeconds);
    const verified = verifyCertificateWithJwks(certificate, this.jwks);
    if (!verified.valid) {
      throw new QuotaForgeError(`Snapshot signature verification failed: ${verified.reason}`, 422, 'INVALID_SNAPSHOT_SIGNATURE', verified);
    }
    this.cache.set(tenantId, {
      certificate,
      payload: certificate.payload,
      cachedAt: Date.now(),
      expiresAtMs: Date.parse(certificate.payload.expiresAt) || (Date.now() + this.ttlMs),
    });
    return certificate;
  }

  invalidate(tenantId = null) {
    if (tenantId) {
      this.cache.delete(tenantId);
    } else {
      this.cache.clear();
    }
  }

  evaluateLocal(tenantId, featureKey, amount = 1) {
    const entry = this.cache.get(tenantId);
    if (!entry) return { hit: false, reason: 'CACHE_MISS' };
    if (Date.now() >= entry.expiresAtMs || (Date.now() - entry.cachedAt) > this.ttlMs) {
      this.cache.delete(tenantId);
      return { hit: false, reason: 'CACHE_EXPIRED' };
    }
    const ent = entry.payload.entitlements?.[featureKey];
    if (!ent) {
      return { hit: true, allowed: false, code: 'FEATURE_NOT_FOUND', tenantId, featureKey };
    }
    if (!ent.enabled) {
      return { hit: true, allowed: false, code: 'FEATURE_NOT_ENTITLED', tenantId, featureKey };
    }
    if (ent.type === 'boolean' || ent.unlimited) {
      return { hit: true, allowed: true, code: 'ENTITLED', tenantId, featureKey, remaining: null };
    }
    const projected = Number(ent.used || 0) + Number(amount || 1);
    const limit = Number(ent.limit || 0);
    if (projected <= limit) {
      return { hit: true, allowed: true, code: 'ENTITLED', tenantId, featureKey, remaining: limit - projected };
    }
    if (ent.overageMode === 'grace_buffer' && ent.graceCap !== null && projected <= ent.graceCap) {
      return { hit: true, allowed: true, code: 'QUOTA_GRACE_BUFFER', tenantId, featureKey, remaining: 0, inGraceBuffer: true };
    }
    if (ent.overageMode === 'soft_warn' || ent.overageMode === 'payg_overage') {
      return { hit: true, allowed: true, code: 'QUOTA_SOFT_OVERAGE', tenantId, featureKey, remaining: 0 };
    }
    return { hit: true, allowed: false, code: 'QUOTA_EXCEEDED', tenantId, featureKey, remaining: 0 };
  }
}

class QuotaForgeClient {
  constructor(opts = {}) {
    if (!opts.baseUrl) throw new Error('QuotaForgeClient requires baseUrl');
    this.baseUrl = String(opts.baseUrl).replace(/\/+$/, '');
    this.apiKey = opts.apiKey || null;
  }

  async _request(method, routePath, body = undefined, opts = {}) {
    const url = `${this.baseUrl}${routePath}`;
    const headers = { ...(opts.headers || {}) };
    if (this.apiKey && !opts.noAuth) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    const fetchOpts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      fetchOpts.body = JSON.stringify(body);
    }

    const res = await fetch(url, fetchOpts);
    const rawBuf = Buffer.from(await res.arrayBuffer());
    const text = rawBuf.toString('utf8');

    if (opts.rawText) {
      if (!res.ok) {
        throw new QuotaForgeError(`HTTP ${res.status}`, res.status, 'HTTP_ERROR', text);
      }
      return text;
    }

    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = { raw: text };
    }

    if (!res.ok && !opts.allowErrorStatus) {
      throw new QuotaForgeError(
        parsed?.error || `QuotaForge HTTP ${res.status}`,
        res.status,
        parsed?.code || 'HTTP_ERROR',
        parsed
      );
    }
    return opts.withStatus ? { status: res.status, data: parsed } : parsed;
  }

  createLocalEvaluator(opts = {}) {
    return new LocalEntitlementEvaluator(this, opts);
  }

  health() { return this._request('GET', '/health', undefined, { noAuth: true }); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json', undefined, { noAuth: true }); }
  getPublicSummary() { return this._request('GET', '/api/public/summary', undefined, { noAuth: true }); }
  getWorkspace() { return this._request('GET', '/api/workspace'); }
  setGlobalFreeze(frozen, reason) { return this._request('POST', '/api/workspace/freeze', { frozen, reason }); }

  // Catalog
  listFeatures() { return this._request('GET', '/api/features'); }
  createFeature(input) { return this._request('POST', '/api/features', input); }
  updateFeature(key, patch) { return this._request('PATCH', `/api/features/${encodeURIComponent(key)}`, patch); }
  listPlans() { return this._request('GET', '/api/plans'); }
  lintPlan(spec) { return this._request('POST', '/api/plans/lint', spec); }
  createPlan(input) { return this._request('POST', '/api/plans', input); }
  updatePlan(key, patch) { return this._request('PATCH', `/api/plans/${encodeURIComponent(key)}`, patch); }
  previewMigration(fromKey, toPlanKey) { return this._request('POST', `/api/plans/${encodeURIComponent(fromKey)}/migrate/preview`, { toPlanKey }); }
  executeMigration(fromKey, toPlanKey, opts = {}) { return this._request('POST', `/api/plans/${encodeURIComponent(fromKey)}/migrate/execute`, { toPlanKey, ...opts }); }
  listAddons() { return this._request('GET', '/api/addons'); }
  createAddon(input) { return this._request('POST', '/api/addons', input); }

  // Customers, Entitlements & Seats
  listCustomers() { return this._request('GET', '/api/customers'); }
  createCustomer(input) { return this._request('POST', '/api/customers', input); }
  getCustomer(tenantId) { return this._request('GET', `/api/customers/${encodeURIComponent(tenantId)}`); }
  updateCustomer(tenantId, patch) { return this._request('PATCH', `/api/customers/${encodeURIComponent(tenantId)}`, patch); }
  getEntitlements(tenantId) { return this._request('GET', `/api/customers/${encodeURIComponent(tenantId)}/entitlements`); }
  issueSnapshot(tenantId, ttlSeconds = 3600) { return this._request('POST', `/api/customers/${encodeURIComponent(tenantId)}/snapshot`, { ttlSeconds }); }
  resetUsage(tenantId, featureKey = null) { return this._request('POST', `/api/customers/${encodeURIComponent(tenantId)}/reset-usage`, { featureKey }); }
  listSeats(tenantId) { return this._request('GET', `/api/customers/${encodeURIComponent(tenantId)}/seats`); }
  allocateSeat(tenantId, input) { return this._request('POST', `/api/customers/${encodeURIComponent(tenantId)}/seats/allocate`, input); }
  releaseSeat(tenantId, featureKey, userId) { return this._request('POST', `/api/customers/${encodeURIComponent(tenantId)}/seats/release`, { featureKey, userId }); }

  check(tenantId, featureKey, amount = 1) {
    return this._request('POST', '/api/entitlements/check', { tenantId, featureKey, amount });
  }
  batchCheck(tenantId, features) {
    return this._request('POST', '/api/entitlements/batch-check', { tenantId, features });
  }
  consume(input) {
    return this._request('POST', '/api/entitlements/consume', input, { allowErrorStatus: true, withStatus: true });
  }
  evaluateGate(input) {
    return this._request('POST', '/api/gates/evaluate', input, { allowErrorStatus: true, withStatus: true });
  }

  // Overrides
  listOverrides() { return this._request('GET', '/api/overrides'); }
  requestOverride(input) { return this._request('POST', '/api/overrides', input); }
  approveOverride(id, notes) { return this._request('POST', `/api/overrides/${encodeURIComponent(id)}/approve`, { notes }); }
  rejectOverride(id, reason) { return this._request('POST', `/api/overrides/${encodeURIComponent(id)}/reject`, { reason }); }
  revokeOverride(id, reason) { return this._request('POST', `/api/overrides/${encodeURIComponent(id)}/revoke`, { reason }); }

  // Radar & Posture
  getRadar() { return this._request('GET', '/api/radar'); }
  runSweep(opts = {}) { return this._request('POST', '/api/radar/sweep', opts); }
  issuePostureCertificate() { return this._request('POST', '/api/posture/certificate', {}); }

  // Vault & Portals
  listVaultArtifacts() { return this._request('GET', '/api/vault/artifacts'); }
  storeVaultArtifact(input) { return this._request('POST', '/api/vault/artifacts', input); }
  decryptVaultArtifact(id, reason) { return this._request('POST', `/api/vault/artifacts/${encodeURIComponent(id)}/decrypt`, { reason }); }
  rotateVaultKek() { return this._request('POST', '/api/vault/rotate-kek', {}); }
  listPortals() { return this._request('GET', '/api/portals'); }
  createPortal(input) { return this._request('POST', '/api/portals', input); }
  revokePortalTokens(id) { return this._request('POST', `/api/portals/${encodeURIComponent(id)}/revoke-tokens`, {}); }

  // Governance, Keys, Webhooks & Exports
  listCertificates(type = null) { return this._request('GET', type ? `/api/certificates?type=${encodeURIComponent(type)}` : '/api/certificates'); }
  verifyCertificate(certificate) { return this._request('POST', '/api/certificates/verify', { certificate }); }
  rotateJwks() { return this._request('POST', '/api/jwks/rotate', {}); }
  createApiKey(input) { return this._request('POST', '/api/api-keys', input); }
  revokeApiKey(id) { return this._request('POST', `/api/api-keys/${encodeURIComponent(id)}/revoke`, {}); }
  registerWebhook(input) { return this._request('POST', '/api/webhooks', input); }
  rotateWebhookSecret(id, graceHours = 24) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { graceHours }); }
  listWebhookDeliveries() { return this._request('GET', '/api/webhooks/deliveries'); }
  replayWebhookDelivery(id) { return this._request('POST', `/api/webhooks/deliveries/${encodeURIComponent(id)}/replay`, {}); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
  exportEntitlementsCsv() { return this._request('GET', '/api/exports/entitlements.csv', undefined, { rawText: true }); }
  exportOverridesCsv() { return this._request('GET', '/api/exports/overrides.csv', undefined, { rawText: true }); }
  exportEntitlementPackHtml() { return this._request('GET', '/api/exports/entitlement-pack.html', undefined, { rawText: true }); }
}

function verifyCertificateOffline(cert, jwks, expectedType = null) {
  if (expectedType && cert?.certType !== expectedType) {
    return { valid: false, reason: `EXPECTED_${expectedType}_GOT_${cert?.certType || 'NONE'}` };
  }
  return verifyCertificateWithJwks(cert, jwks);
}

const verifyEntitlementSnapshot = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'QFEN1');
const verifyOverrideCertificate = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'QFOV1');
const verifyMigrationCertificate = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'QFMG1');
const verifyPostureCertificate = (cert, jwks) => verifyCertificateOffline(cert, jwks, 'QFPS1');

function requireEntitlement({ client, featureKey, tenantIdResolver, amount = 1, consume = false }) {
  if (!client || !featureKey) {
    throw new Error('requireEntitlement requires client and featureKey');
  }
  return async function quotaForgeEntitlementMiddleware(req, res, next) {
    try {
      const tenantId = typeof tenantIdResolver === 'function'
        ? tenantIdResolver(req)
        : (req.headers?.['x-tenant-id'] || req.params?.tenantId || req.user?.tenantId);
      if (!tenantId) {
        return res.status(400).json({ error: 'Tenant ID is required for entitlement check', code: 'MISSING_TENANT_ID' });
      }
      let result;
      if (consume) {
        const resp = await client.consume({
          tenantId,
          featureKey,
          amount,
          idempotencyKey: req.headers?.['idempotency-key'] || undefined,
        });
        result = resp.data;
      } else {
        result = await client.check(tenantId, featureKey, amount);
      }

      if (result.remainingAfter !== undefined && result.remainingAfter !== null) {
        res.setHeader('X-QuotaForge-Remaining', String(result.remainingAfter));
      }
      if (result.upgradeSuggestion?.planKey) {
        res.setHeader('X-QuotaForge-Upgrade-Plan', String(result.upgradeSuggestion.planKey));
      }
      if (!result.allowed) {
        return res.status(result.httpStatus || 403).json({
          error: result.reason,
          code: result.code,
          upgradeSuggestion: result.upgradeSuggestion || null,
        });
      }
      req.quotaForgeEntitlement = result;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

function quotaForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSec = 300 }) {
  return function verifyQuotaForgeWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (Buffer.isBuffer(req.rawBody) ? req.rawBody.toString('utf8') : JSON.stringify(req.body || {}));
    const sig = req.headers?.['x-quotaforge-signature'];
    const result = verifyWebhookSignature(rawBody, sig, secret, { previousSecret, toleranceSec });
    if (!result.valid) {
      return res.status(401).json({ error: 'Invalid QuotaForge webhook signature', code: result.reason });
    }
    req.quotaForgeWebhook = result;
    return next();
  };
}

module.exports = {
  QuotaForgeClient,
  QuotaForgeError,
  LocalEntitlementEvaluator,
  verifyCertificateOffline,
  verifyEntitlementSnapshot,
  verifyOverrideCertificate,
  verifyMigrationCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireEntitlement,
  quotaForgeWebhookMiddleware,
};
