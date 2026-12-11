'use strict';

const crypto = require('node:crypto');

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, toleranceSec = 300) {
  if (!signatureHeader || !secret) return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  const parts = String(signatureHeader).split(',').map((s) => s.trim());
  let timestamp = null;
  const signatures = [];
  for (const part of parts) {
    if (part.startsWith('t=')) timestamp = Number(part.slice(2));
    else if (part.startsWith('v1=')) signatures.push(part.slice(3));
  }
  if (!timestamp || Number.isNaN(timestamp) || signatures.length === 0) {
    return { valid: false, reason: 'MALFORMED_HEADER' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (toleranceSec > 0 && Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
  const matched = signatures.some((sig) => timingSafeEqualStr(sig, expected));
  return matched ? { valid: true, timestamp } : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function verifyNdaReceiptOffline(receipt, jwksOrKeys) {
  if (!receipt || typeof receipt !== 'string') {
    return { valid: false, reason: 'MISSING_RECEIPT' };
  }
  const parts = receipt.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'MALFORMED_RECEIPT' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_ENCODING' };
  }
  if (!header || header.alg !== 'EdDSA' || header.typ !== 'TFN1' || !header.kid) {
    return { valid: false, reason: 'UNSUPPORTED_HEADER' };
  }
  const keys = Array.isArray(jwksOrKeys) ? jwksOrKeys : (jwksOrKeys && Array.isArray(jwksOrKeys.keys) ? jwksOrKeys.keys : []);
  const key = keys.find((k) => k.kid === header.kid);
  if (!key) {
    return { valid: false, reason: 'UNKNOWN_KEY_ID', kid: header.kid };
  }
  let publicKeyObj;
  try {
    if (key.publicPem) {
      publicKeyObj = crypto.createPublicKey(key.publicPem);
    } else if (key.kty === 'OKP' && key.x) {
      publicKeyObj = crypto.createPublicKey({ key, format: 'jwk' });
    } else if (key.publicJwk) {
      publicKeyObj = crypto.createPublicKey({ key: key.publicJwk, format: 'jwk' });
    } else {
      return { valid: false, reason: 'MISSING_PUBLIC_KEY' };
    }
  } catch {
    return { valid: false, reason: 'INVALID_PUBLIC_KEY' };
  }
  const signingInput = `${headerB64}.${payloadB64}`;
  const valid = crypto.verify(null, Buffer.from(signingInput, 'utf8'), publicKeyObj, Buffer.from(sigB64, 'base64url'));
  if (!valid) {
    return { valid: false, reason: 'SIGNATURE_INVALID', kid: header.kid };
  }
  return { valid: true, kid: header.kid, header, claims };
}

class TrustForgeClient {
  constructor({ baseUrl, apiKey, workspaceId = null }) {
    if (!baseUrl) throw new Error('TrustForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.workspaceId = workspaceId;
  }

  async _request(method, route, { body = null, query = null, headers = {}, raw = false } = {}) {
    const url = new URL(`${this.baseUrl}${route}`);
    if (this.workspaceId && !url.searchParams.has('workspaceId') && !route.startsWith('/.well-known') && route !== '/health') {
      url.searchParams.set('workspaceId', this.workspaceId);
    }
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
      }
    }
    const reqHeaders = { ...headers };
    if (this.apiKey && !reqHeaders.Authorization) {
      reqHeaders.Authorization = `Bearer ${this.apiKey}`;
    }
    if (body !== null && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    const res = await fetch(url.toString(), {
      method,
      headers: reqHeaders,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    if (raw) {
      const buf = Buffer.from(await res.arrayBuffer());
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${buf.toString('utf8')}`);
      return { status: res.status, headers: res.headers, buffer: buf, text: buf.toString('utf8') };
    }
    const text = await res.text();
    let parsed = {};
    try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    if (!res.ok) {
      const err = new Error(parsed.error || `TrustForge HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = parsed.code;
      throw err;
    }
    return parsed;
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/trustforge-keys.json'); }
  getOverview() { return this._request('GET', '/api/overview'); }
  listFrameworks() { return this._request('GET', '/api/frameworks'); }
  createFramework(payload) { return this._request('POST', '/api/frameworks', { body: payload }); }
  listControls() { return this._request('GET', '/api/controls'); }
  createControl(payload) { return this._request('POST', '/api/controls', { body: payload }); }
  updateControl(id, payload) { return this._request('PATCH', `/api/controls/${encodeURIComponent(id)}`, { body: payload }); }
  runFreshnessSweep(payload = {}) { return this._request('POST', '/api/compliance/sweep', { body: payload }); }

  listDocuments() { return this._request('GET', '/api/documents'); }
  uploadDocument(payload) { return this._request('POST', '/api/documents', { body: payload }); }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }
  rotateSigningKey() { return this._request('POST', '/api/keys/signing/rotate', { body: {} }); }

  listAccessRequests() { return this._request('GET', '/api/access-requests'); }
  approveAccessRequest(id, payload = {}) { return this._request('POST', `/api/access-requests/${encodeURIComponent(id)}/approve`, { body: payload }); }
  denyAccessRequest(id, reason) { return this._request('POST', `/api/access-requests/${encodeURIComponent(id)}/deny`, { body: { reason } }); }
  revokeAccessRequest(id, reason) { return this._request('POST', `/api/access-requests/${encodeURIComponent(id)}/revoke`, { body: { reason } }); }
  verifyNdaReceipt(receipt) { return this._request('POST', '/api/nda/verify', { body: { receipt } }); }

  listAnswerBank() { return this._request('GET', '/api/answer-bank'); }
  addAnswerBankEntry(payload) { return this._request('POST', '/api/answer-bank', { body: payload }); }
  searchAnswerBank(query, limit = 5) { return this._request('POST', '/api/answer-bank/search', { body: { query, limit } }); }
  listQuestionnaires() { return this._request('GET', '/api/questionnaires'); }
  createQuestionnaire(payload) { return this._request('POST', '/api/questionnaires', { body: payload }); }
  autofillQuestionnaire(id, payload = {}) { return this._request('POST', `/api/questionnaires/${encodeURIComponent(id)}/autofill`, { body: payload }); }
  approveAllQuestionnaireItems(id) { return this._request('POST', `/api/questionnaires/${encodeURIComponent(id)}/approve-all`, { body: {} }); }
  exportQuestionnaire(id, format = 'csv') { return this._request('GET', `/api/questionnaires/${encodeURIComponent(id)}/export`, { query: { format }, raw: format === 'csv' }); }

  listSubprocessors() { return this._request('GET', '/api/subprocessors'); }
  addSubprocessor(payload) { return this._request('POST', '/api/subprocessors', { body: payload }); }
  publishSubprocessorNotice(payload) { return this._request('POST', '/api/subprocessor-notices', { body: payload }); }

  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
  exportCsv(type = 'controls') { return this._request('GET', '/api/exports/csv', { query: { type }, raw: true }); }
  exportSecurityPack(mode = 'buyer') { return this._request('GET', '/api/exports/security-pack', { query: { mode }, raw: true }); }
  exportForensicBundle() { return this._request('GET', '/api/exports/forensic'); }

  getPublicTrustCenter(slug) { return this._request('GET', '/api/portal/trust', { query: { slug } }); }
  submitPublicAccessRequest(slug, payload) { return this._request('POST', '/api/portal/access-requests', { query: { slug }, body: payload }); }
}

function webhookVerifierMiddleware(secret, options = {}) {
  const toleranceSec = options.toleranceSec !== undefined ? options.toleranceSec : 300;
  return function trustForgeWebhookMiddleware(req, res, next) {
    const header = req.headers && (req.headers['x-trustforge-signature'] || req.headers['X-TrustForge-Signature']);
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : Buffer.isBuffer(req.rawBody)
        ? req.rawBody.toString('utf8')
        : typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, header, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid TrustForge webhook signature', reason: check.reason }));
      return;
    }
    req.trustForgeWebhook = check;
    if (typeof next === 'function') next();
  };
}

function trustForgeBadgeMiddleware({ baseUrl, workspaceSlug }) {
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  const slug = encodeURIComponent(workspaceSlug || 'cloudpulse');
  const scriptTag = `<script src="${cleanBase}/widget/${slug}.js" async></script>`;
  return function injectTrustForgeBadge(req, res, next) {
    res.locals = res.locals || {};
    res.locals.trustForgeBadgeScript = scriptTag;
    if (typeof res.setHeader === 'function') {
      res.setHeader('X-TrustForge-Portal', `${cleanBase}/portal?slug=${slug}`);
    }
    if (typeof next === 'function') next();
  };
}

module.exports = {
  TrustForgeClient,
  verifyNdaReceiptOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  trustForgeBadgeMiddleware
};
