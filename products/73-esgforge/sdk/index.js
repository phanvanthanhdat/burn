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

const verifyGhgInventoryCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'ESGG1');
const verifyCsrdDisclosureCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'ESGC1');
const verifyWaiverCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'ESGW1');
const verifyRadarCert = (token, jwks) => verifyCertificateOffline(token, jwks, 'ESGP1');

/**
 * Verify ESGForge dual-secret HMAC-SHA256 webhook signature header.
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

class ESGForgeClient {
  constructor({ baseUrl, apiKey }) {
    this.baseUrl = String(baseUrl || 'http://localhost:4730').replace(/\/+$/, '');
    this.apiKey = apiKey || '';
  }

  async request(method, path, body = undefined) {
    const headers = {};
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${path}`, {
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
    return this.request('GET', '/.well-known/esgforge-keys.json');
  }

  getInventorySummary(entityId, period = 'FY2026') {
    const q = new URLSearchParams();
    if (entityId) q.set('entityId', entityId);
    if (period) q.set('period', period);
    return this.request('GET', `/api/inventory/summary?${q.toString()}`);
  }

  recordActivity(payload) {
    return this.request('POST', '/api/activities', payload);
  }

  registerRec(payload) {
    return this.request('POST', '/api/recs', payload);
  }

  retireRec(payload) {
    return this.request('POST', '/api/recs/retire', payload);
  }

  getCsrdReadiness(entityId, period = 'FY2026') {
    return this.request(
      'GET',
      `/api/assurance/readiness?entityId=${encodeURIComponent(entityId)}&period=${encodeURIComponent(period)}`
    );
  }

  checkRfpGate(entityId, period = 'FY2026', options = {}) {
    const q = new URLSearchParams({
      entityId,
      period,
      minReadinessBps: String(options.minReadinessBps ?? 7500),
      requireAssuredLock: String(Boolean(options.requireAssuredLock)),
    });
    return this.request('GET', `/api/gate/rfp-check?${q.toString()}`);
  }
}

/**
 * Express Middleware: Blocks enterprise RFP/procurement release with HTTP 451
 * if the entity fails CSRD/ISSB S2 sustainability readiness gate.
 */
function requireEsgComplianceGate(options = {}) {
  const client = options.client || new ESGForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  const resolveEntity =
    typeof options.entityId === 'function'
      ? options.entityId
      : () => options.entityId || 'ent_us_hq';
  const period = options.period || 'FY2026';
  const minReadinessBps = options.minReadinessBps ?? 7500;
  const requireAssuredLock = Boolean(options.requireAssuredLock);

  return async function esgComplianceGateMiddleware(req, res, next) {
    try {
      const entityId = resolveEntity(req);
      const gate = await client.checkRfpGate(entityId, period, { minReadinessBps, requireAssuredLock });
      req.esgGate = gate;
      return next();
    } catch (err) {
      const status = err && err.status === 451 ? 451 : 503;
      const body = (err && err.body) || { error: err.message, code: 'ESG_GATE_BLOCKED' };
      if (typeof res.status === 'function') {
        return res.status(status).json(body);
      }
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    }
  };
}

/**
 * Express Middleware: Verifies dual-secret ESGForge HMAC-SHA256 webhook signatures.
 */
function esgForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret];
  const toleranceSeconds = options.toleranceSeconds ?? 300;
  return function verifyEsgWebhook(req, res, next) {
    const sig = req.headers['x-esgforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secrets, toleranceSeconds);
    if (!check.valid) {
      const payload = { error: 'Invalid ESGForge webhook signature', code: check.reason };
      if (typeof res.status === 'function') return res.status(401).json(payload);
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
      return;
    }
    req.esgWebhookVerified = check;
    return next();
  };
}

module.exports = {
  ESGForgeClient,
  verifyCertificateOffline,
  verifyGhgInventoryCert,
  verifyCsrdDisclosureCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireEsgComplianceGate,
  esgForgeWebhookMiddleware,
};
