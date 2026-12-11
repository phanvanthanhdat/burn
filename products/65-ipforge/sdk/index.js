'use strict';

const crypto = require('node:crypto');

const ALLOWED_PREFIXES = new Set(['IPAS1', 'IPCR1', 'IPDD1', 'IPWA1', 'IPPS1']);

function verifyCertificateOffline(token, jwks, expectedPrefix) {
  try {
    if (typeof token !== 'string') return { valid: false, reason: 'TOKEN_NOT_STRING' };
    const parts = token.split('.');
    if (parts.length !== 4) return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    if (!ALLOWED_PREFIXES.has(prefix)) return { valid: false, reason: 'UNKNOWN_PREFIX' };
    if (expectedPrefix && prefix !== expectedPrefix) {
      return { valid: false, reason: 'PREFIX_MISMATCH', expected: expectedPrefix, actual: prefix };
    }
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

function verifyAssignmentCertificate(token, jwks) {
  return verifyCertificateOffline(token, jwks, 'IPAS1');
}

function verifyCleanRoomCertificate(token, jwks) {
  return verifyCertificateOffline(token, jwks, 'IPCR1');
}

function verifyDiligenceCertificate(token, jwks) {
  return verifyCertificateOffline(token, jwks, 'IPDD1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateOffline(token, jwks, 'IPWA1');
}

function verifyPostureCertificate(token, jwks) {
  return verifyCertificateOffline(token, jwks, 'IPPS1');
}

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secrets, toleranceSec = 300) {
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (!signatureHeader || !timestampHeader || secretList.length === 0) {
    return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  }
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const provided = String(signatureHeader)
    .split(',')
    .map((s) => s.trim().replace(/^v1=/, ''))
    .filter(Boolean);
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');

  for (const secret of secretList) {
    const expected = crypto.createHmac('sha256', secret).update(`${timestampHeader}.${bodyStr}`).digest('hex');
    const expBuf = Buffer.from(expected, 'utf8');
    for (const candidate of provided) {
      const candBuf = Buffer.from(candidate, 'utf8');
      if (candBuf.length === expBuf.length && crypto.timingSafeEqual(candBuf, expBuf)) {
        return { valid: true };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class IPForgeClient {
  constructor({ baseUrl, apiKey, fetchImpl } = {}) {
    if (!baseUrl) throw new Error('IPForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey || '';
    this.fetchImpl = fetchImpl || fetch;
  }

  async _request(method, pathname, body, extraHeaders = {}) {
    const headers = Object.assign({}, extraHeaders);
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await this.fetchImpl(`${this.baseUrl}${pathname}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    return { status: res.status, ok: res.ok, data };
  }

  async getHealth() {
    return (await this._request('GET', '/api/health')).data;
  }

  async getJwks() {
    return (await this._request('GET', '/.well-known/jwks.json')).data;
  }

  async getOverview() {
    const r = await this._request('GET', '/api/overview');
    if (!r.ok) throw new Error(r.data.error || `HTTP ${r.status}`);
    return r.data;
  }

  async getCoverage(repoId) {
    const q = repoId ? `?repoId=${encodeURIComponent(repoId)}` : '';
    const r = await this._request('GET', `/api/coverage${q}`);
    if (!r.ok) throw new Error(r.data.error || `HTTP ${r.status}`);
    return r.data;
  }

  async lintAssignment(payload) {
    const r = await this._request('POST', '/api/assignments/lint', payload);
    if (!r.ok) throw new Error(r.data.error || `HTTP ${r.status}`);
    return r.data;
  }

  async evaluateDiligenceGate(options = {}) {
    const r = await this._request('POST', '/api/gate/evaluate', options);
    return { httpStatus: r.status, result: r.data };
  }
}

function requireIpDiligenceGate({ client, packId, repoId } = {}) {
  if (!client) throw new Error('requireIpDiligenceGate requires an IPForgeClient instance');
  return async function ipDiligenceGateMiddleware(req, res, next) {
    try {
      const { result } = await client.evaluateDiligenceGate({ packId, repoId });
      if (!result || !result.allowed) {
        return res.status(451).json({
          error: 'IP Chain-of-Title Diligence Gate Blocked',
          code: (result && result.code) || 'IP_DILIGENCE_BLOCKED',
          blockerCount: result ? result.blockerCount : 1,
          blockers: result ? result.blockers : []
        });
      }
      req.ipForgeGate = result;
      return next();
    } catch (err) {
      return res.status(503).json({ error: err.message, code: 'IPFORGE_GATE_UNAVAILABLE' });
    }
  };
}

function ipForgeWebhookMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return function verifyIpForgeWebhook(req, res, next) {
    const sig = req.headers['x-ipforge-signature'];
    const ts = req.headers['x-ipforge-timestamp'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, toleranceSec);
    if (!check.valid) {
      return res.status(401).json({ error: 'Invalid IPForge webhook signature', code: check.reason });
    }
    return next();
  };
}

module.exports = {
  IPForgeClient,
  verifyCertificateOffline,
  verifyAssignmentCertificate,
  verifyCleanRoomCertificate,
  verifyDiligenceCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireIpDiligenceGate,
  ipForgeWebhookMiddleware
};
