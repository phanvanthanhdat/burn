'use strict';

const crypto = require('node:crypto');

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyReviewCertificateOffline(certString, jwks, expectedTyp = 'VFRA1') {
  if (!certString || typeof certString !== 'string') {
    return { valid: false, error: 'Missing certificate string' };
  }
  const parts = certString.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'Malformed certificate' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'Invalid base64url JSON encoding' };
  }
  if (!header || header.alg !== 'EdDSA') {
    return { valid: false, error: 'Unsupported algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, error: `Unexpected certificate type: ${header.typ}` };
  }
  const keys = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
  const matched = keys.find((k) => k.kid === header.kid);
  if (!matched) {
    return { valid: false, error: `Unknown key id: ${header.kid}` };
  }
  let publicKeyObj;
  try {
    if (matched.publicPem) {
      publicKeyObj = crypto.createPublicKey(matched.publicPem);
    } else {
      publicKeyObj = crypto.createPublicKey({
        key: { kty: matched.kty || 'OKP', crv: matched.crv || 'Ed25519', x: matched.x },
        format: 'jwk'
      });
    }
  } catch (err) {
    return { valid: false, error: `Invalid JWK: ${err.message}` };
  }
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const sigBuf = Buffer.from(sigB64, 'base64url');
  const valid = crypto.verify(null, signingInput, publicKeyObj, sigBuf);
  if (!valid) {
    return { valid: false, error: 'Ed25519 signature verification failed' };
  }
  return { valid: true, header, payload, kid: header.kid, typ: header.typ };
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, toleranceSec = 300) {
  if (!signatureHeader || !secret) {
    return { valid: false, error: 'Missing signature header or secret' };
  }
  const parts = {};
  for (const segment of String(signatureHeader).split(',')) {
    const [k, v] = segment.split('=');
    if (k && v) parts[k.trim()] = v.trim();
  }
  const timestampSec = Number(parts.t);
  if (!Number.isFinite(timestampSec)) {
    return { valid: false, error: 'Missing timestamp in signature header' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - timestampSec) > toleranceSec) {
    return { valid: false, error: 'Webhook signature timestamp outside tolerance window' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  const expected = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${bodyStr}`)
    .digest('hex');
  const candidates = [parts.v1, parts.v1_prev].filter(Boolean);
  const matched = candidates.some((sig) => timingSafeEqualStr(sig, expected));
  if (!matched) {
    return { valid: false, error: 'Signature mismatch' };
  }
  return { valid: true, timestampSec };
}

function webhookVerifierMiddleware(secret, options = {}) {
  const toleranceSec = options.toleranceSec || 300;
  return function vendorForgeWebhookVerifier(req, res, next) {
    const sigHeader = req.headers['x-vendorforge-signature'];
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, sigHeader, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: check.error, code: 'INVALID_WEBHOOK_SIGNATURE' }));
      return;
    }
    req.vendorForgeWebhook = {
      event: req.headers['x-vendorforge-event'] || null,
      deliveryId: req.headers['x-vendorforge-delivery'] || null,
      timestampSec: check.timestampSec
    };
    if (typeof next === 'function') next();
  };
}

function subprocessorWidgetMiddleware(baseUrl, workspaceSlug = 'acme-cloud') {
  const cleanBase = String(baseUrl || '').replace(/\/$/, '');
  const safeSlug = String(workspaceSlug || 'acme-cloud').replace(/[^a-zA-Z0-9_-]/g, '');
  const scriptTag = `<div id="vendorforge-subprocessors"></div><script src="${cleanBase}/widget/${safeSlug}.js" data-target="#vendorforge-subprocessors" async></script>`;
  return function vendorForgeWidgetInjector(req, res, next) {
    res.locals = res.locals || {};
    res.locals.vendorForgeSubprocessorWidget = scriptTag;
    if (typeof next === 'function') next();
  };
}

class VendorForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || process.env.VENDORFORGE_URL || 'http://127.0.0.1:3200').replace(/\/$/, '');
    this.apiKey = options.apiKey || process.env.VENDORFORGE_API_KEY || '';
  }

  async request(method, pathname, body = undefined, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${pathname}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data && data.code;
      err.details = data;
      throw err;
    }
    return data;
  }

  health() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/vendorforge-keys.json'); }
  getPublicSubprocessors() { return this.request('GET', '/api/public/subprocessors'); }
  getOverview() { return this.request('GET', '/api/overview'); }
  listVendors(query = '') { return this.request('GET', `/api/vendors${query ? `?${query}` : ''}`); }
  createVendor(payload) { return this.request('POST', '/api/vendors', payload); }
  getVendor(vendorId) { return this.request('GET', `/api/vendors/${encodeURIComponent(vendorId)}`); }
  updateVendor(vendorId, payload) { return this.request('PATCH', `/api/vendors/${encodeURIComponent(vendorId)}`, payload); }
  decideVendor(vendorId, payload) { return this.request('POST', `/api/vendors/${encodeURIComponent(vendorId)}/decision`, payload); }
  uploadEvidence(vendorId, payload) { return this.request('POST', `/api/vendors/${encodeURIComponent(vendorId)}/evidence`, payload); }
  verifyEvidence(evidenceId, payload = { verified: true }) { return this.request('POST', `/api/evidence/${encodeURIComponent(evidenceId)}/verify`, payload); }
  readEvidenceContent(evidenceId) { return this.request('GET', `/api/evidence/${encodeURIComponent(evidenceId)}/content`); }
  listContracts() { return this.request('GET', '/api/contracts'); }
  createContract(payload) { return this.request('POST', '/api/contracts', payload); }
  decideContract(contractId, payload) { return this.request('POST', `/api/contracts/${encodeURIComponent(contractId)}/decision`, payload); }
  issueKillSwitchLink(contractId, payload = {}) { return this.request('POST', `/api/contracts/${encodeURIComponent(contractId)}/killswitch-link`, payload); }
  runRadarSweep(payload = {}) { return this.request('POST', '/api/radar/tick', payload); }
  dispatchAssessment(payload) { return this.request('POST', '/api/assessments', payload); }
  listAssessments() { return this.request('GET', '/api/assessments'); }
  listFindings() { return this.request('GET', '/api/findings'); }
  createFinding(payload) { return this.request('POST', '/api/findings', payload); }
  updateFinding(findingId, payload) { return this.request('PATCH', `/api/findings/${encodeURIComponent(findingId)}`, payload); }
  listCertificates() { return this.request('GET', '/api/certificates'); }
  verifyCertificateOnline(certificate) { return this.request('POST', '/api/certificates/verify', { certificate }); }
  rotateSigningKey() { return this.request('POST', '/api/keys/rotate-signing', {}); }
  rotateVaultKey() { return this.request('POST', '/api/keys/rotate-vault', {}); }
  getAudit() { return this.request('GET', '/api/audit'); }
  getForensicBundle() { return this.request('GET', '/api/exports/forensic-bundle.json'); }
}

module.exports = {
  VendorForgeClient,
  verifyReviewCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  subprocessorWidgetMiddleware
};
