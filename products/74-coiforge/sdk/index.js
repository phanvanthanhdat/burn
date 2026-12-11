'use strict';

const crypto = require('node:crypto');

function base64UrlDecode(str) {
  const padded = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Offline Ed25519 certificate verification against JWKS (zero network call required).
 */
function verifyCertificateOffline(token, jwks, expectedPrefix = null) {
  if (typeof token !== 'string') {
    return { valid: false, reason: 'INVALID_TOKEN_TYPE' };
  }
  const parts = token.split('.');
  if (parts.length !== 4) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE_FORMAT' };
  }
  const [prefix, h64, p64, s64] = parts;
  if (expectedPrefix && prefix !== expectedPrefix) {
    return { valid: false, reason: `UNEXPECTED_PREFIX:${prefix}` };
  }
  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(h64).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(p64).toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_JSON_ENCODING' };
  }
  if (!header || header.alg !== 'EdDSA' || header.typ !== prefix) {
    return { valid: false, reason: 'HEADER_MISMATCH' };
  }
  const keys = jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
  const keyRec = keys.find((k) => k.kid === header.kid);
  if (!keyRec) {
    return { valid: false, reason: 'UNKNOWN_KID' };
  }
  try {
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: keyRec.x },
      format: 'jwk',
    });
    const signingInput = `${prefix}.${h64}.${p64}`;
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, base64UrlDecode(s64));
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    return { valid: true, prefix, kid: header.kid, header, payload };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

const verifyCoiComplianceCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'CIVR1');
const verifyPaymentGateCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'CIGT1');
const verifyWaiverCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'CIWA1');
const verifyRadarCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'CIPS1');

/**
 * Verify COIForge dual-secret HMAC-SHA256 webhook signature header.
 */
function verifyWebhookSignature(rawBody, signatureHeader, secrets, toleranceSeconds = 300) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (secretList.length === 0) {
    return { valid: false, reason: 'MISSING_SECRETS' };
  }
  const pairs = signatureHeader.split(',').map((s) => s.trim().split('='));
  const tsPair = pairs.find(([k]) => k === 't');
  if (!tsPair || !tsPair[1]) {
    return { valid: false, reason: 'MISSING_TIMESTAMP' };
  }
  const ts = Number(tsPair[1]);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const providedSigs = pairs.filter(([k]) => k === 'v1' || k === 'v1_prev').map(([, v]) => v);
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');

  for (const secret of secretList) {
    const expected = crypto.createHmac('sha256', secret).update(`${ts}.${bodyStr}`).digest('hex');
    for (const sig of providedSigs) {
      if (timingSafeEqualHex(expected, sig)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class COIForgeClient {
  constructor({ baseUrl, apiKey }) {
    this.baseUrl = String(baseUrl || 'http://localhost:4740').replace(/\/+$/, '');
    this.apiKey = apiKey || '';
  }

  async request(method, reqPath, body = undefined) {
    const headers = {};
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${reqPath}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      const err = new Error((json && json.error) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = (json && json.code) || 'HTTP_ERROR';
      err.body = json;
      throw err;
    }
    return json;
  }

  getJwks() {
    return this.request('GET', '/.well-known/coiforge-keys.json');
  }

  getPortfolioSummary(entityId = undefined) {
    const q = entityId ? `?entityId=${encodeURIComponent(entityId)}` : '';
    return this.request('GET', `/api/portfolio/summary${q}`);
  }

  getVendorCompliance(vendorId, asOfDate = undefined) {
    const q = asOfDate ? `?asOfDate=${encodeURIComponent(asOfDate)}` : '';
    return this.request('GET', `/api/vendors/${encodeURIComponent(vendorId)}/compliance${q}`);
  }

  submitCoi(payload) {
    return this.request('POST', '/api/cois', payload);
  }

  verifyCoi(coiId) {
    return this.request('POST', `/api/cois/${encodeURIComponent(coiId)}/verify`, {});
  }

  checkPaymentGate(vendorId, options = {}) {
    return this.request('POST', '/api/gate/payment-check', {
      vendorId,
      invoiceId: options.invoiceId || undefined,
      amountCents: options.amountCents || 0,
      requireVerifiedSeal: Boolean(options.requireVerifiedSeal),
      asOfDate: options.asOfDate || undefined,
    });
  }

  lintTemplate(template) {
    return this.request('POST', '/api/templates/lint', template);
  }

  registerWebhook(payload) {
    return this.request('POST', '/api/webhooks', payload);
  }
}

/**
 * Express Middleware: Blocks ERP/AP Vendor Payout with HTTP 451
 * when the vendor fails COIForge coverage, endorsement, or expiry compliance.
 */
function requireVendorCoiCompliant(options = {}) {
  const client = options.client || new COIForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  const resolveVendor =
    typeof options.vendorId === 'function' ? options.vendorId : (req) => options.vendorId || (req.params && req.params.vendorId);
  const requireVerifiedSeal = Boolean(options.requireVerifiedSeal);

  return async function coiPaymentGateMiddleware(req, res, next) {
    try {
      const vendorId = resolveVendor(req);
      const gate = await client.checkPaymentGate(vendorId, {
        invoiceId: req.body && req.body.invoiceId,
        amountCents: (req.body && req.body.amountCents) || 0,
        requireVerifiedSeal,
      });
      req.coiGate = gate;
      return next();
    } catch (err) {
      const status = err && (err.status === 451 || err.status === 423) ? err.status : 503;
      const body = (err && err.body) || { error: err.message, code: 'COI_PAYMENT_GATE_BLOCKED' };
      if (typeof res.status === 'function') {
        return res.status(status).json(body);
      }
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    }
  };
}

/**
 * Express Middleware: Verifies dual-secret COIForge HMAC-SHA256 webhook signatures.
 */
function coiForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret];
  const toleranceSeconds = options.toleranceSeconds ?? 300;
  return function verifyCoiWebhook(req, res, next) {
    const sig = req.headers['x-coiforge-signature'];
    const rawBody =
      req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secrets, toleranceSeconds);
    if (!check.valid) {
      const payload = { error: 'Invalid COIForge webhook signature', code: check.reason };
      if (typeof res.status === 'function') return res.status(401).json(payload);
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
      return;
    }
    req.coiWebhookVerified = check;
    return next();
  };
}

module.exports = {
  COIForgeClient,
  verifyCertificateOffline,
  verifyCoiComplianceCert,
  verifyPaymentGateCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireVendorCoiCompliant,
  coiForgeWebhookMiddleware,
};
