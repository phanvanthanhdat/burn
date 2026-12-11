'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class FinOpsForgeError extends Error {
  constructor(message, status, code, body) {
    super(message);
    this.name = 'FinOpsForgeError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

class FinOpsForgeClient {
  constructor({ baseUrl, apiKey, actorEmail, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('FinOpsForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.actorEmail = actorEmail || '';
    this.timeoutMs = timeoutMs;
  }

  async _request(method, endpoint, { body, headers = {}, rawText = false } = {}) {
    const url = `${this.baseUrl}${endpoint}`;
    const reqHeaders = { ...headers };
    if (this.apiKey && !reqHeaders['X-API-Key'] && !reqHeaders.Authorization) {
      reqHeaders['X-API-Key'] = this.apiKey;
    }
    if (this.actorEmail && !reqHeaders['X-Actor-Email']) {
      reqHeaders['X-Actor-Email'] = this.actorEmail;
    }

    let payload;
    if (body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res;
    try {
      res = await fetch(url, {
        method,
        headers: reqHeaders,
        body: payload,
        signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
    }

    // Preserve exact UTF-8 bytes including BOM (0xEF 0xBB 0xBF) on CSV exports
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');

    if (!res.ok) {
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { parsed = { error: text }; }
      throw new FinOpsForgeError(
        (parsed && parsed.error) || `HTTP ${res.status}`,
        res.status,
        (parsed && parsed.code) || `HTTP_${res.status}`,
        parsed
      );
    }

    if (rawText) return text;
    if (!text) return null;
    try { return JSON.parse(text); } catch { return text; }
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getPublicPosture() { return this._request('GET', '/api/public/posture'); }
  getSummary() { return this._request('GET', '/api/summary'); }

  // Cost Ingest & AI Metering
  listCosts(filters = {}) {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/costs${suffix}`);
  }

  ingestFocus({ items, csv }) {
    return this._request('POST', '/api/ingest/focus', { body: { items, csv } });
  }

  ingestCur({ items, csv }) {
    return this._request('POST', '/api/ingest/cur', { body: { items, csv } });
  }

  getAiRates() { return this._request('GET', '/api/ai/rates'); }
  upsertAiRate(rate) { return this._request('POST', '/api/ai/rates', { body: rate }); }
  estimateAiUsage(usage) { return this._request('POST', '/api/ai/estimate', { body: usage }); }
  meterAiUsage(usage) { return this._request('POST', '/api/ai/meter', { body: usage }); }

  // Allocation & Unit Economics
  getAllocationReport(filters = {}) {
    const qs = new URLSearchParams();
    if (filters.startDate) qs.set('startDate', filters.startDate);
    if (filters.endDate) qs.set('endDate', filters.endDate);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/allocation/report${suffix}`);
  }

  listAllocationRules() { return this._request('GET', '/api/allocation/rules'); }
  upsertAllocationRule(rule) { return this._request('POST', '/api/allocation/rules', { body: rule }); }
  updateSharedCostPolicy(policy) { return this._request('POST', '/api/allocation/shared-policy', { body: policy }); }

  getTenantMargins(filters = {}) {
    const qs = new URLSearchParams();
    if (filters.startDate) qs.set('startDate', filters.startDate);
    if (filters.endDate) qs.set('endDate', filters.endDate);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/tenants/margins${suffix}`);
  }

  upsertTenant(tenant) { return this._request('POST', '/api/tenants', { body: tenant }); }

  // Anomalies, Budgets & Kill-Switch Gate
  listAnomalies(status = null) {
    const suffix = status ? `?status=${encodeURIComponent(status)}` : '';
    return this._request('GET', `/api/anomalies${suffix}`);
  }
  scanAnomalies(options = {}) { return this._request('POST', '/api/anomalies/scan', { body: options }); }
  triageAnomaly(id, patch) { return this._request('PATCH', `/api/anomalies/${encodeURIComponent(id)}`, { body: patch }); }

  listBudgets() { return this._request('GET', '/api/budgets'); }
  createBudget(budget) { return this._request('POST', '/api/budgets', { body: budget }); }
  overrideBudget(budgetId, input) {
    return this._request('POST', `/api/budgets/${encodeURIComponent(budgetId)}/override`, { body: input });
  }
  evaluateBudgetGate(input) { return this._request('POST', '/api/budgets/gate', { body: input }); }

  // Savings & AES-256-GCM Vault
  listSavings() { return this._request('GET', '/api/savings'); }
  createSavings(input) { return this._request('POST', '/api/savings', { body: input }); }
  discoverSavings() { return this._request('POST', '/api/savings/discover', { body: {} }); }
  implementSavings(id, input = {}) {
    return this._request('POST', `/api/savings/${encodeURIComponent(id)}/implement`, { body: input });
  }
  verifySavings(id, input = {}) {
    return this._request('POST', `/api/savings/${encodeURIComponent(id)}/verify`, { body: input });
  }

  listVaultDocuments() { return this._request('GET', '/api/vault'); }
  storeVaultDocument(doc) { return this._request('POST', '/api/vault', { body: doc }); }
  revealVaultDocument(id) { return this._request('POST', `/api/vault/${encodeURIComponent(id)}/reveal`, { body: {} }); }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-kek', { body: {} }); }

  // Portals, Certificates, Governance, Webhooks, Exports
  listPortals() { return this._request('GET', '/api/portals'); }
  createPortal(input) { return this._request('POST', '/api/portals', { body: input }); }
  revokePortal(id) { return this._request('POST', `/api/portals/${encodeURIComponent(id)}/revoke`, { body: {} }); }
  getPortalShowback(token, pin = '') {
    const headers = { 'X-Portal-Token': token };
    if (pin) headers['X-Portal-PIN'] = pin;
    return this._request('GET', '/api/portal/showback', { headers });
  }
  certifyShowback(input) { return this._request('POST', '/api/showback/certify', { body: input }); }

  listCertificates() { return this._request('GET', '/api/certificates'); }
  verifyCertificateOnline(token, expectedType = null) {
    return this._request('POST', '/api/certificates/verify', { body: { token, expectedType } });
  }
  rotateJwks() { return this._request('POST', '/api/jwks/rotate', { body: {} }); }

  runSweep(force = false) { return this._request('POST', '/api/sweep', { body: { force } }); }

  listWebhooks() { return this._request('GET', '/api/webhooks'); }
  registerWebhook(input) { return this._request('POST', '/api/webhooks', { body: input }); }
  rotateWebhookSecret(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { body: {} }); }
  testWebhook(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/test`, { body: {} }); }

  listApiKeys() { return this._request('GET', '/api/keys'); }
  createApiKey(input) { return this._request('POST', '/api/keys', { body: input }); }

  getAuditLog(limit = 50) { return this._request('GET', `/api/audit?limit=${limit}`); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }

  exportFocusCsv(filters = {}) {
    const qs = new URLSearchParams();
    if (filters.costCenter) qs.set('costCenter', filters.costCenter);
    if (filters.tenantId) qs.set('tenantId', filters.tenantId);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/export/focus.csv${suffix}`, { rawText: true });
  }
  exportMarginsCsv() { return this._request('GET', '/api/export/margins.csv', { rawText: true }); }
  exportSavingsCsv() { return this._request('GET', '/api/export/savings.csv', { rawText: true }); }
  exportBoardPackHtml() { return this._request('GET', '/api/export/board-pack.html', { rawText: true }); }
}

function verifyCertificateOffline(token, jwksOrKey, expectedType = null) {
  return verifyEd25519Certificate(token, jwksOrKey, expectedType);
}
function verifySavingsCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'FFSV1');
}
function verifyBudgetCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'FFBG1');
}
function verifyShowbackCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'FFSH1');
}
function verifyPostureAttestation(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'FFPS1');
}

/**
 * Express/Connect middleware enforcing real-time FinOpsForge Budget Kill-Switch Gate.
 * Returns HTTP 402 Payment Required when the target tenant/costCenter budget is triggered.
 */
function requireWithinBudget(client, {
  resolveScope = (req) => ({
    tenantId: req.headers['x-tenant-id'] || (req.body && req.body.tenantId) || null,
    costCenter: req.headers['x-cost-center'] || (req.body && req.body.costCenter) || null,
    aiModel: req.headers['x-ai-model'] || (req.body && req.body.model) || null,
    estimatedAdditionalMicros: Number(req.headers['x-est-cost-micros'] || 0)
  }),
  blockStatus = 402,
  failOpen = false
} = {}) {
  return async function finOpsBudgetGateMiddleware(req, res, next) {
    try {
      const scope = resolveScope(req) || {};
      const gate = await client.evaluateBudgetGate(scope);
      req.finOpsBudgetGate = gate;
      if (typeof res.setHeader === 'function') {
        res.setHeader('X-FinOpsForge-Decision', gate.decision);
      }
      if (!gate.allowed) {
        res.statusCode = blockStatus;
        if (typeof res.setHeader === 'function') {
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
        }
        res.end(JSON.stringify({
          error: 'Request blocked by FinOpsForge Budget Kill-Switch',
          code: 'BUDGET_KILL_SWITCH_TRIGGERED',
          decision: gate.decision,
          blockingReasons: gate.blockingReasons
        }));
        return;
      }
      return next();
    } catch (err) {
      if (failOpen) return next();
      res.statusCode = 503;
      if (typeof res.setHeader === 'function') {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
      }
      res.end(JSON.stringify({ error: err.message, code: 'FINOPS_GATE_UNAVAILABLE' }));
    }
  };
}

/**
 * Express/Connect middleware verifying incoming FinOpsForge HMAC-SHA256 webhooks
 * with zero-downtime dual-secret support.
 */
function finOpsForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 }) {
  return function verifyFinOpsWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sigHeader = req.headers['x-finopsforge-signature'];
    let check = verifyWebhookSignature(rawBody, sigHeader, secret, toleranceSeconds);
    if (!check.valid && previousSecret) {
      check = verifyWebhookSignature(rawBody, sigHeader, previousSecret, toleranceSeconds);
    }
    if (!check.valid) {
      res.statusCode = 401;
      if (typeof res.setHeader === 'function') {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
      }
      res.end(JSON.stringify({ error: check.error, code: check.code }));
      return;
    }
    req.finOpsWebhook = check;
    return next();
  };
}

module.exports = {
  FinOpsForgeError,
  FinOpsForgeClient,
  verifyCertificateOffline,
  verifySavingsCertificate,
  verifyBudgetCertificate,
  verifyShowbackCertificate,
  verifyPostureAttestation,
  verifyWebhookSignature,
  requireWithinBudget,
  finOpsForgeWebhookMiddleware
};
