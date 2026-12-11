'use strict';

const crypto = require('node:crypto');

function timingSafeHex(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Offline Ed25519 verification for ProposalForge PFAC1 Acceptance Certificates.
 * Works completely air-gapped using either JWKS ({ keys: [...] }) or PEM keys.
 */
function verifyAcceptanceCertificateOffline(certificate, jwksOrKeys) {
  if (!certificate || typeof certificate !== 'string') {
    return { valid: false, reason: 'MISSING_CERTIFICATE' };
  }
  const parts = certificate.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE' };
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
  if (!header || header.alg !== 'EdDSA' || header.typ !== 'PFAC1' || !header.kid) {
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

/**
 * Verifies X-ProposalForge-Signature header with dual-secret rotation & replay window guard.
 */
function verifyWebhookSignature(rawBody, signatureHeader, secrets, toleranceSec = 300) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE' };
  }
  const parts = {};
  for (const seg of signatureHeader.split(',')) {
    const idx = seg.indexOf('=');
    if (idx > 0) {
      parts[seg.slice(0, idx).trim()] = seg.slice(idx + 1).trim();
    }
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_RANGE' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  const candidateSigs = [parts.v1, parts.v1_prev].filter(Boolean);

  for (const secret of secretList) {
    const expected = crypto.createHmac('sha256', secret).update(`${ts}.${bodyStr}`).digest('hex');
    for (const cand of candidateSigs) {
      if (timingSafeHex(expected, cand)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function webhookVerifierMiddleware(secrets, options = {}) {
  const toleranceSec = options.toleranceSec || 300;
  return function proposalForgeWebhookGuard(req, res, next) {
    const header = req.headers['x-proposalforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, header, secrets, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid ProposalForge webhook signature', reason: check.reason }));
      return;
    }
    req.proposalForgeWebhook = check;
    next();
  };
}

function proposalWidgetMiddleware(baseUrl) {
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  return function renderSnippet(_req, res, next) {
    res.locals = res.locals || {};
    res.locals.proposalForgeEmbed = (slug, portalUrl = '') =>
      `<div data-proposalforge-widget data-base-url="${cleanBase}" data-proposal="${slug}"${portalUrl ? ` data-portal-url="${portalUrl}"` : ''}></div><script src="${cleanBase}/widget/${encodeURIComponent(slug)}.js" async></script>`;
    next();
  };
}

class ProposalForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3029', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async _request(method, route, body = undefined) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${route}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    if (!res.ok) {
      const err = new Error((json && json.error) || `HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = json && json.code;
      err.details = json && json.details;
      throw err;
    }
    return json;
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/proposalforge-keys.json'); }
  getAnalytics() { return this._request('GET', '/api/analytics'); }
  listCatalog() { return this._request('GET', '/api/catalog'); }
  createCatalogItem(payload) { return this._request('POST', '/api/catalog', payload); }
  listTemplates() { return this._request('GET', '/api/templates'); }
  listProposals(query = '') { return this._request('GET', `/api/proposals${query ? `?${query}` : ''}`); }
  getProposal(id) { return this._request('GET', `/api/proposals/${encodeURIComponent(id)}`); }
  previewPricing(payload) { return this._request('POST', '/api/proposals/preview-pricing', payload); }
  createProposal(payload) { return this._request('POST', '/api/proposals', payload); }
  updateProposal(id, payload) { return this._request('PATCH', `/api/proposals/${encodeURIComponent(id)}`, payload); }
  requestApproval(id, notes = '') { return this._request('POST', `/api/proposals/${encodeURIComponent(id)}/request-approval`, { notes }); }
  approveProposal(id, notes = '') { return this._request('POST', `/api/proposals/${encodeURIComponent(id)}/approve`, { notes }); }
  sendProposal(id, opts = {}) { return this._request('POST', `/api/proposals/${encodeURIComponent(id)}/send`, opts); }
  revokeProposal(id, reason = '') { return this._request('POST', `/api/proposals/${encodeURIComponent(id)}/revoke`, { reason }); }
  getTelemetry(id) { return this._request('GET', `/api/proposals/${encodeURIComponent(id)}/telemetry`); }
  sweepExpiry() { return this._request('POST', '/api/proposals/sweep-expiry', {}); }
  verifyCertificate(certificate) { return this._request('POST', '/api/certificates/verify', { certificate }); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
}

module.exports = {
  ProposalForgeClient,
  verifyAcceptanceCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  proposalWidgetMiddleware
};
