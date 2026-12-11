'use strict';

const crypto = require('node:crypto');

const CERT_PREFIXES = new Set(['GFQR1', 'GFCR1', 'GFWA1', 'GFPS1']);

function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function verifyCertificate(token, jwks, expectedPrefix = null) {
  try {
    if (typeof token !== 'string') return { valid: false, reason: 'TOKEN_NOT_STRING' };
    const parts = token.split('.');
    if (parts.length !== 4) return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    if (!CERT_PREFIXES.has(prefix)) return { valid: false, reason: 'UNKNOWN_PREFIX' };
    if (expectedPrefix && prefix !== expectedPrefix) return { valid: false, reason: 'PREFIX_MISMATCH' };
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const keys = Array.isArray(jwks && jwks.keys) ? jwks.keys : [];
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return { valid: false, reason: 'UNKNOWN_KID' };
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk'
    });
    const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, Buffer.from(sigB64, 'base64url'));
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    return { valid: true, prefix, header, payload };
  } catch (err) {
    return { valid: false, reason: 'VERIFY_EXCEPTION', detail: err.message };
  }
}

function verifyQreCertificate(token, jwks) {
  return verifyCertificate(token, jwks, 'GFQR1');
}

function verifyCreditCertificate(token, jwks) {
  return verifyCertificate(token, jwks, 'GFCR1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificate(token, jwks, 'GFWA1');
}

function verifyPostureCertificate(token, jwks) {
  return verifyCertificate(token, jwks, 'GFPS1');
}

function verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds = 300 }) {
  if (!secret || !timestamp || !signatureHeader) return { valid: false, reason: 'MISSING_HEADERS' };
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${bodyStr}`).digest('hex');
  const candidates = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));
  for (const sig of candidates) {
    if (timingSafeEqualStr(sig, expected)) return { valid: true };
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class GrantForgeClient {
  constructor({ baseUrl, apiKey }) {
    this.baseUrl = String(baseUrl || 'http://127.0.0.1:3064').replace(/\/$/, '');
    this.apiKey = apiKey || '';
  }

  async request(method, path, body = null, extraHeaders = {}) {
    const headers = Object.assign({}, extraHeaders);
    if (this.apiKey) headers['Authorization'] = `Bearer ${this.apiKey}`;
    const opts = { method, headers };
    if (body !== null && body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${path}`, opts);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const err = new Error((data && data.message) || `GrantForge HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = data && data.error;
      err.data = data;
      throw err;
    }
    return data;
  }

  health() { return this.request('GET', '/api/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview(taxYearId) { return this.request('GET', taxYearId ? `/api/overview?taxYearId=${encodeURIComponent(taxYearId)}` : '/api/overview'); }
  listTaxYears() { return this.request('GET', '/api/tax-years'); }
  createTaxYear(input) { return this.request('POST', '/api/tax-years', input); }
  calculateTaxYear(taxYearId) { return this.request('GET', `/api/tax-years/${encodeURIComponent(taxYearId)}/calculate`); }
  lintTaxYear(taxYearId) { return this.request('GET', `/api/tax-years/${encodeURIComponent(taxYearId)}/lint`); }
  getFilingGate(taxYearId) { return this.request('GET', `/api/tax-years/${encodeURIComponent(taxYearId)}/filing-gate`); }
  certifyTaxYear(taxYearId, input) { return this.request('POST', `/api/tax-years/${encodeURIComponent(taxYearId)}/certify`, input || {}); }
  getForm6765(taxYearId) { return this.request('GET', `/api/exports/tax-years/${encodeURIComponent(taxYearId)}/form-6765.json`); }
  createProject(input) { return this.request('POST', '/api/projects', input); }
  addTimeAllocation(input) { return this.request('POST', '/api/time-allocations', input); }
  addExpense(input) { return this.request('POST', '/api/expenses', input); }
  addEvidence(input) { return this.request('POST', '/api/evidence', input); }
  createGrant(input) { return this.request('POST', '/api/grants', input); }
  issuePostureCertificate() { return this.request('POST', '/api/certificates/posture', {}); }
}

function requireGrantComplianceGate({ baseUrl, apiKey, taxYearId }) {
  const client = new GrantForgeClient({ baseUrl, apiKey });
  return async function grantForgeGateMiddleware(req, res, next) {
    try {
      const targetYear = typeof taxYearId === 'function' ? taxYearId(req) : taxYearId;
      const gate = await client.getFilingGate(targetYear);
      if (!gate.allowed) {
        return res.status(451).json({
          error: 'GRANT_COMPLIANCE_GATE_BLOCKED',
          decision: gate.decision,
          taxYearId: gate.taxYearId,
          blockers: gate.blockers
        });
      }
      req.grantForgeGate = gate;
      return next();
    } catch (err) {
      return res.status(502).json({ error: 'GRANTFORGE_UNAVAILABLE', message: err.message });
    }
  };
}

function grantForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return function verifyGrantForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const timestamp = req.headers['x-grantforge-timestamp'];
    const signatureHeader = req.headers['x-grantforge-signature'];
    const check = verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds });
    if (!check.valid) {
      return res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
    }
    req.grantForgeEvent = req.headers['x-grantforge-event'];
    return next();
  };
}

module.exports = {
  GrantForgeClient,
  verifyCertificate,
  verifyQreCertificate,
  verifyCreditCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireGrantComplianceGate,
  grantForgeWebhookMiddleware
};
