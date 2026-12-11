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

function verifyCertificateOffline(token, jwks, expectedPrefix = null) {
  if (typeof token !== 'string') return { valid: false, reason: 'INVALID_TOKEN_TYPE' };
  const parts = token.split('.');
  if (parts.length !== 4) return { valid: false, reason: 'MALFORMED_CERTIFICATE_FORMAT' };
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
  if (!keyRec) return { valid: false, reason: 'UNKNOWN_KID' };
  try {
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: keyRec.x },
      format: 'jwk',
    });
    const ok = crypto.verify(null, Buffer.from(`${prefix}.${h64}.${p64}`, 'utf8'), pubKey, base64UrlDecode(s64));
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    return { valid: true, prefix, kid: header.kid, header, payload };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

const verifyRoyaltyAgreementCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'RFAG1');
const verifyRoyaltyStatementCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'RFST1');
const verifyTrueUpCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'RFRT1');
const verifyWaiverCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'RFWA1');
const verifyPostureCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'RFPS1');

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secrets, maxAgeSeconds = 300) {
  const tsNum = Number(timestampHeader);
  if (!Number.isFinite(tsNum)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > maxAgeSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
  }
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (secretList.length === 0) return { valid: false, reason: 'NO_SECRETS_CONFIGURED' };
  const sigTokens = String(signatureHeader || '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));
  if (sigTokens.length === 0) return { valid: false, reason: 'MISSING_V1_SIGNATURE' };

  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  for (const sec of secretList) {
    const expected = crypto.createHmac('sha256', sec).update(`${timestampHeader}.${bodyStr}`).digest('hex');
    for (const candidate of sigTokens) {
      if (timingSafeEqualHex(expected, candidate)) {
        return { valid: true };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class RoyaltyForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3080').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, reqPath, body = null) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const opts = { method, headers };
    if (body !== null && method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${reqPath}`, opts);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error((data && data.error) || `RoyaltyForge HTTP ${res.status}`);
      err.status = res.status;
      err.code = (data && data.code) || 'HTTP_ERROR';
      err.response = data;
      throw err;
    }
    return data;
  }

  health() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this.request('GET', '/api/overview'); }
  listLicensors() { return this.request('GET', '/api/licensors'); }
  createLicensor(payload) { return this.request('POST', '/api/licensors', payload); }
  lintAgreement(payload) { return this.request('POST', '/api/agreements/lint', payload); }
  listAgreements() { return this.request('GET', '/api/agreements'); }
  createAgreement(payload) { return this.request('POST', '/api/agreements', payload); }
  certifyAgreement(id) { return this.request('POST', `/api/agreements/${encodeURIComponent(id)}/certify`, {}); }
  listSales(params = {}) {
    const qs = new URLSearchParams(params).toString();
    return this.request('GET', `/api/sales${qs ? `?${qs}` : ''}`);
  }
  ingestSale(payload) { return this.request('POST', '/api/sales', payload); }
  previewStatement(payload) { return this.request('POST', '/api/statements/preview', payload); }
  listStatements() { return this.request('GET', '/api/statements'); }
  prepareStatement(payload) { return this.request('POST', '/api/statements', payload); }
  certifyStatement(id) { return this.request('POST', `/api/statements/${encodeURIComponent(id)}/certify`, {}); }
  evaluateGate(agreementId = null) {
    const qs = agreementId ? `?agreementId=${encodeURIComponent(agreementId)}` : '';
    return this.request('GET', `/api/gate${qs}`);
  }
  openDispute(payload) { return this.request('POST', '/api/disputes', payload); }
  resolveDispute(id, payload) { return this.request('POST', `/api/disputes/${encodeURIComponent(id)}/resolve`, payload); }
  createWaiver(payload) { return this.request('POST', '/api/waivers', payload); }
  approveWaiver(id) { return this.request('POST', `/api/waivers/${encodeURIComponent(id)}/approve`, {}); }
  revokeWaiver(id) { return this.request('POST', `/api/waivers/${encodeURIComponent(id)}/revoke`, {}); }
  runRadarSweep(force = false) { return this.request('POST', '/api/radar/sweep', { force }); }
  verifyAudit() { return this.request('GET', '/api/audit/verify'); }
}

/**
 * Express/Connect middleware enforcing RoyaltyForge Payout / ERP Close Compliance Gate.
 * Returns HTTP 451 Unavailable For Legal Reasons when royalty compliance blockers exist.
 */
function requireRoyaltyCompliant(options = {}) {
  const client = options.client || new RoyaltyForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  const agreementIdResolver = typeof options.getAgreementId === 'function'
    ? options.getAgreementId
    : (req) => (req.params && req.params.agreementId) || (req.query && req.query.agreementId) || options.agreementId || null;

  return async function royaltyComplianceGateMiddleware(req, res, next) {
    try {
      const agrId = agreementIdResolver(req);
      const gate = await client.evaluateGate(agrId);
      req.royaltyGate = gate;
      if (!gate.cleared) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: 'Royalty compliance gate blocked payout/close operation',
          code: 'ROYALTY_COMPLIANCE_BLOCKED',
          gate,
        }));
        return;
      }
      next();
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({
        error: `RoyaltyForge gate unavailable: ${err.message}`,
        code: 'ROYALTY_GATE_UNAVAILABLE',
      }));
    }
  };
}

function royaltyForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxAgeSeconds = Number(options.maxAgeSeconds || 300);

  return function verifyRoyaltyWebhook(req, res, next) {
    const sigHeader = req.headers['x-royaltyforge-signature'];
    const tsHeader = req.headers['x-royaltyforge-timestamp'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, sigHeader, tsHeader, secrets, maxAgeSeconds);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({
        error: `Invalid RoyaltyForge webhook signature: ${check.reason}`,
        code: 'INVALID_WEBHOOK_SIGNATURE',
      }));
      return;
    }
    req.royaltyWebhookVerified = true;
    next();
  };
}

module.exports = {
  RoyaltyForgeClient,
  verifyCertificateOffline,
  verifyRoyaltyAgreementCert,
  verifyRoyaltyStatementCert,
  verifyTrueUpCert,
  verifyWaiverCert,
  verifyPostureCert,
  verifyWebhookSignature,
  requireRoyaltyCompliant,
  royaltyForgeWebhookMiddleware,
};
