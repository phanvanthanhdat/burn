'use strict';

const crypto = require('node:crypto');
const { verifyCertificate, timingSafeEqualStr } = require('../src/security');

class RetainerForgeClient {
  constructor({ baseUrl, apiKey }) {
    if (!baseUrl) throw new Error('RetainerForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
  }

  async request(method, pathname, body = null, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.apiKey && !headers.Authorization) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    const opts = { method, headers };
    if (body !== null && method !== 'GET' && method !== 'HEAD') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${pathname}`, opts);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = data?.code;
      err.details = data?.details;
      throw err;
    }
    return data;
  }

  health() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/retainerforge-keys.json'); }
  getWorkspace() { return this.request('GET', '/api/workspace'); }
  listRetainers() { return this.request('GET', '/api/retainers'); }
  getRetainer(id) { return this.request('GET', `/api/retainers/${encodeURIComponent(id)}`); }
  createRetainer(payload) { return this.request('POST', '/api/retainers', payload); }
  updateRetainer(id, patch) { return this.request('PATCH', `/api/retainers/${encodeURIComponent(id)}`, patch); }
  closePeriod(id, options = {}) { return this.request('POST', `/api/retainers/${encodeURIComponent(id)}/close-period`, options); }
  issuePortalLink(id, options = {}) { return this.request('POST', `/api/retainers/${encodeURIComponent(id)}/portal-link`, options); }

  listEntries(query = {}) {
    const qs = new URLSearchParams(query).toString();
    return this.request('GET', `/api/entries${qs ? `?${qs}` : ''}`);
  }
  logTime(payload) { return this.request('POST', '/api/entries', payload); }
  approveEntry(id) { return this.request('POST', `/api/entries/${encodeURIComponent(id)}/approve`, {}); }
  voidEntry(id, reason = '') { return this.request('POST', `/api/entries/${encodeURIComponent(id)}/void`, { reason }); }

  startTimer(payload) { return this.request('POST', '/api/timers/start', payload); }
  stopTimer(id, payload = {}) { return this.request('POST', `/api/timers/${encodeURIComponent(id)}/stop`, payload); }

  listOverages(query = {}) {
    const qs = new URLSearchParams(query).toString();
    return this.request('GET', `/api/overages${qs ? `?${qs}` : ''}`);
  }
  createOverageRequest(payload) { return this.request('POST', '/api/overages', payload); }
  sweepOverages(asOf = null) { return this.request('POST', '/api/overages/sweep', asOf ? { asOf } : {}); }

  getAnalytics() { return this.request('GET', '/api/analytics'); }
  verifyAuditChain() { return this.request('GET', '/api/audit/verify'); }
  rotateSigningKey() { return this.request('POST', '/api/signing-keys/rotate', {}); }
}

/**
 * Air-gapped offline Ed25519 verification for RFOAC1 (Overage Pre-Approval)
 * and RFMSC1 (Monthly Retainer Statement) certificates using fetched JWKS.
 */
function verifyCertificateOffline(certificate, jwksOrKeys, expectedType = null) {
  const keys = Array.isArray(jwksOrKeys) ? jwksOrKeys : (jwksOrKeys?.keys || []);
  return verifyCertificate(certificate, keys, expectedType);
}

/**
 * Verify X-RetainerForge-Signature header (supports dual-secret rotation v1 & v0).
 */
function verifyWebhookSignature(rawBody, signatureHeader, secret, toleranceSeconds = 300) {
  if (!signatureHeader || !secret) return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  const parts = Object.fromEntries(
    String(signatureHeader)
      .split(',')
      .map((kv) => kv.trim().split('='))
      .filter((pair) => pair.length === 2)
  );
  const ts = Number(parts.t);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const expected = crypto
    .createHmac('sha256', String(secret))
    .update(`${ts}.${rawBody}`)
    .digest('hex');

  const candidates = [parts.v1, parts.v0].filter(Boolean);
  for (const sig of candidates) {
    if (timingSafeEqualStr(sig, expected)) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function webhookVerifierMiddleware(secret, toleranceSeconds = 300) {
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers['x-retainerforge-signature'];
    const result = verifyWebhookSignature(rawBody, sig, secret, toleranceSeconds);
    if (!result.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid RetainerForge webhook signature', reason: result.reason }));
      return;
    }
    req.retainerForgeEvent = req.headers['x-retainerforge-event'] || null;
    next();
  };
}

function retainerWidgetMiddleware({ baseUrl, slug, token = '' }) {
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  return (req, res, next) => {
    const tokenAttr = token ? ` data-token="${token.replace(/"/g, '&quot;')}"` : '';
    res.locals = res.locals || {};
    res.locals.retainerForgeWidgetSnippet = `<script src="${cleanBase}/widget/${encodeURIComponent(slug)}.js"${tokenAttr} async></script>`;
    next();
  };
}

module.exports = {
  RetainerForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  retainerWidgetMiddleware
};
