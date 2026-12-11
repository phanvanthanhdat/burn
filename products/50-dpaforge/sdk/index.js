'use strict';

const crypto = require('node:crypto');
const { verifyEd25519Certificate, timingSafeEqualStr } = require('../src/security');

class DPAForgeError extends Error {
  constructor(message, { status = 500, code = 'DPAFORGE_ERROR', body = null } = {}) {
    super(message);
    this.name = 'DPAForgeError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

class DPAForgeClient {
  constructor({ baseUrl, apiKey, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('DPAForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey || null;
    this.timeoutMs = timeoutMs;
  }

  async _request(method, routePath, { body, headers = {}, rawText = false, auth = true } = {}) {
    const url = `${this.baseUrl}${routePath}`;
    const reqHeaders = { ...headers };
    if (auth && this.apiKey) {
      reqHeaders.Authorization = `Bearer ${this.apiKey}`;
    }
    let payload;
    if (body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    try {
      const res = await fetch(url, {
        method,
        headers: reqHeaders,
        body: payload,
        signal: controller.signal
      });
      // Decode from ArrayBuffer so UTF-8 BOM (0xEF 0xBB 0xBF) is preserved on CSV exports
      const buf = Buffer.from(await res.arrayBuffer());
      const text = buf.toString('utf8');

      if (!res.ok) {
        let parsed = null;
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = { error: text || `HTTP ${res.status}` };
        }
        throw new DPAForgeError(parsed.error || `HTTP ${res.status}`, {
          status: res.status,
          code: parsed.code || 'HTTP_ERROR',
          body: parsed
        });
      }
      if (rawText) return text;
      return text ? JSON.parse(text) : {};
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health', { auth: false });
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json', { auth: false });
  }

  getPublicSubprocessors() {
    return this._request('GET', '/public/subprocessors.json', { auth: false });
  }

  getWorkspace() {
    return this._request('GET', '/api/v1/workspace');
  }

  listTemplates() {
    return this._request('GET', '/api/v1/templates');
  }

  createTemplate(input) {
    return this._request('POST', '/api/v1/templates', { body: input });
  }

  listAgreements(filters = {}) {
    const qs = new URLSearchParams();
    if (filters.status) qs.set('status', filters.status);
    if (filters.customerSlug) qs.set('customerSlug', filters.customerSlug);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/v1/agreements${suffix}`);
  }

  createAgreement(input) {
    return this._request('POST', '/api/v1/agreements', { body: input });
  }

  getAgreement(id) {
    return this._request('GET', `/api/v1/agreements/${encodeURIComponent(id)}`);
  }

  sendAgreement(id) {
    return this._request('POST', `/api/v1/agreements/${encodeURIComponent(id)}/send`, { body: {} });
  }

  recordCustomerSignature(id, input) {
    return this._request('POST', `/api/v1/agreements/${encodeURIComponent(id)}/customer-sign`, { body: input });
  }

  counterSignAgreement(id, input = {}) {
    return this._request('POST', `/api/v1/agreements/${encodeURIComponent(id)}/countersign`, { body: input });
  }

  getAgreementA4Html(id) {
    return this._request('GET', `/api/v1/agreements/${encodeURIComponent(id)}/dpa.html`, { rawText: true });
  }

  listSubprocessors() {
    return this._request('GET', '/api/v1/subprocessors');
  }

  registerSubprocessor(input) {
    return this._request('POST', '/api/v1/subprocessors', { body: input });
  }

  publishSubprocessorNotice(subprocessorId, input = {}) {
    return this._request('POST', `/api/v1/subprocessors/${encodeURIComponent(subprocessorId)}/notices`, { body: input });
  }

  getSubprocessorReadiness(subprocessorId, evaluateAt = null) {
    const q = evaluateAt ? `?evaluateAt=${encodeURIComponent(evaluateAt)}` : '';
    return this._request('GET', `/api/v1/subprocessors/${encodeURIComponent(subprocessorId)}/readiness${q}`);
  }

  activateSubprocessor(subprocessorId, input = {}) {
    return this._request('POST', `/api/v1/subprocessors/${encodeURIComponent(subprocessorId)}/activate`, { body: input });
  }

  fileObjection(input) {
    return this._request('POST', '/api/v1/objections', { body: input });
  }

  resolveObjection(objectionId, input) {
    return this._request('POST', `/api/v1/objections/${encodeURIComponent(objectionId)}/resolve`, { body: input });
  }

  requestRedlineWaiver(input) {
    return this._request('POST', '/api/v1/waivers', { body: input });
  }

  decideRedlineWaiver(waiverId, input) {
    return this._request('POST', `/api/v1/waivers/${encodeURIComponent(waiverId)}/decide`, { body: input });
  }

  evaluateDealGate(input) {
    return this._request('POST', '/api/v1/gates/evaluate', { body: input });
  }

  runSweep(input = {}) {
    return this._request('POST', '/api/v1/radar/sweep', { body: input });
  }

  certifyPosture() {
    return this._request('POST', '/api/v1/posture/certify', { body: {} });
  }

  storeVaultDocument(input) {
    return this._request('POST', '/api/v1/vault', { body: input });
  }

  decryptVaultDocument(docId) {
    return this._request('POST', `/api/v1/vault/${encodeURIComponent(docId)}/decrypt`, { body: {} });
  }

  rotateVaultKey() {
    return this._request('POST', '/api/v1/vault/rotate-key', { body: {} });
  }

  createPortal(input) {
    return this._request('POST', '/api/v1/portals', { body: input });
  }

  revokePortal(jti) {
    return this._request('POST', `/api/v1/portals/${encodeURIComponent(jti)}/revoke`, { body: {} });
  }

  rotateJwks() {
    return this._request('POST', '/api/v1/jwks/rotate', { body: {} });
  }

  createApiKey(input) {
    return this._request('POST', '/api/v1/api-keys', { body: input });
  }

  registerWebhook(input) {
    return this._request('POST', '/api/v1/webhooks', { body: input });
  }

  rotateWebhookSecret(webhookId, input = {}) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: input });
  }

  testWebhook(webhookId) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/test`, { body: {} });
  }

  exportCsv(kind = 'agreements') {
    const map = {
      agreements: '/api/v1/exports/agreements.csv',
      subprocessors: '/api/v1/exports/subprocessors.csv',
      objections: '/api/v1/exports/objections-waivers.csv',
      audit: '/api/v1/exports/audit.csv'
    };
    const route = map[kind] || map.agreements;
    return this._request('GET', route, { rawText: true });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/v1/audit/verify');
  }
}

function verifyDpaCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'DPAC1');
}

function verifySubprocessorNoticeCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'DPAS1');
}

function verifyWaiverCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'DPAO1');
}

function verifyPostureCertificate(token, jwksOrKey) {
  return verifyEd25519Certificate(token, jwksOrKey, 'DPPS1');
}

function verifyWebhookSignatureHeader(rawBody, sigHeader, { secret, previousSecret = null, toleranceSeconds = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!sigHeader || typeof sigHeader !== 'string') {
    return { valid: false, code: 'WEBHOOK_SIG_MISSING', error: 'Missing X-DPAForge-Signature header' };
  }
  const parsed = {};
  for (const part of sigHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      parsed[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  const ts = Number(parsed.t);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, code: 'WEBHOOK_TIMESTAMP_OUT_OF_WINDOW', error: 'Webhook timestamp outside replay tolerance window' };
  }
  const payload = `${ts}.${rawBody}`;
  const candidates = [parsed.v1, parsed.v1_prev].filter(Boolean);
  const secrets = [secret, previousSecret].filter(Boolean);

  for (const sec of secrets) {
    const expected = crypto.createHmac('sha256', sec).update(payload).digest('hex');
    for (const sig of candidates) {
      if (timingSafeEqualStr(sig, expected)) {
        return { valid: true, timestamp: ts, matchedSecret: sec === secret ? 'primary' : 'previous' };
      }
    }
  }
  return { valid: false, code: 'WEBHOOK_SIG_MISMATCH', error: 'Webhook HMAC-SHA256 signature mismatch' };
}

function requireExecutedDpa(client, options = {}) {
  const resolveCustomerSlug =
    typeof options.resolveCustomerSlug === 'function'
      ? options.resolveCustomerSlug
      : (req) => (req.headers && req.headers['x-customer-slug']) || (req.params && req.params.customerSlug) || (req.query && req.query.customerSlug);

  const requiredJurisdictions = options.requiredJurisdictions || [];
  const blockOnOpenObjection = Boolean(options.blockOnOpenObjection);

  return async function dpaGateMiddleware(req, res, next) {
    try {
      const customerSlug = resolveCustomerSlug(req);
      if (!customerSlug) {
        return res.status(400).json({
          error: 'Customer slug could not be resolved for DPA compliance gate',
          code: 'CUSTOMER_SLUG_MISSING'
        });
      }
      const result = await client.evaluateDealGate({
        customerSlug,
        requiredJurisdictions,
        blockOnOpenObjection,
        enforce: false
      });
      if (!result.passed) {
        return res.status(451).json({
          error: `Processing blocked for tenant "${customerSlug}": executed DPA requirements not satisfied`,
          code: 'DPA_COMPLIANCE_BLOCKED',
          evaluation: result.evaluation
        });
      }
      req.dpaCompliance = result.evaluation;
      return next();
    } catch (err) {
      return res.status(503).json({
        error: `DPAForge compliance gate unavailable: ${err.message}`,
        code: 'DPA_GATE_UNAVAILABLE'
      });
    }
  };
}

function dpaForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 } = {}) {
  return function verifyDpaForgeWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const sigHeader = req.headers && (req.headers['x-dpaforge-signature'] || req.headers['X-DPAForge-Signature']);
    const result = verifyWebhookSignatureHeader(rawBody, sigHeader, { secret, previousSecret, toleranceSeconds });
    if (!result.valid) {
      return res.status(401).json({ error: result.error, code: result.code });
    }
    req.dpaForgeWebhook = result;
    return next();
  };
}

module.exports = {
  DPAForgeClient,
  DPAForgeError,
  verifyEd25519Certificate,
  verifyDpaCertificate,
  verifySubprocessorNoticeCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignatureHeader,
  requireExecutedDpa,
  dpaForgeWebhookMiddleware
};
