'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks, timingSafeEqualHex } = require('../src/security');

class SOXForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3076').replace(/\/+$/, '');
    this.apiKey = String(options.apiKey || '');
  }

  async _request(method, reqPath, body = undefined) {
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
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    if (!res.ok && res.status !== 423) {
      const err = new Error((json && json.error) || `SOXForge HTTP ${res.status}`);
      err.status = res.status;
      err.code = (json && json.code) || 'HTTP_ERROR';
      err.body = json;
      throw err;
    }
    return { status: res.status, data: json };
  }

  async getJwks() {
    const r = await this._request('GET', '/.well-known/soxforge-keys.json');
    return r.data;
  }

  async getPortfolioSummary(period = '2026-FY', entityId = null) {
    const params = new URLSearchParams({ period });
    if (entityId) params.set('entityId', entityId);
    const r = await this._request('GET', `/api/portfolio/summary?${params.toString()}`);
    return r.data;
  }

  async calculateSampleSize(payload) {
    const r = await this._request('POST', '/api/sampling/calculate', payload);
    return r.data;
  }

  async lintControl(payload) {
    const r = await this._request('POST', '/api/controls/lint', payload);
    return r.data;
  }

  async evaluateFilingGate(period = '2026-FY', requireSubCertification = false) {
    const r = await this._request('POST', '/api/gate/evaluate', { period, requireSubCertification });
    return r.data;
  }

  async getDeficiencies(period = '2026-FY') {
    const r = await this._request('GET', `/api/deficiencies?period=${encodeURIComponent(period)}`);
    return r.data;
  }
}

function verifyWalkthroughCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'SXWT1');
}

function verifyTestCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'SXTE1');
}

function verifySubCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'SXSC1');
}

function verifyWaiverCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'SXWA1');
}

function verifyRadarCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'SXPS1');
}

function verifyWebhookSignature(rawBody, signatureHeader, secrets, toleranceSeconds = 300) {
  if (typeof signatureHeader !== 'string' || !signatureHeader) {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  if (secretList.length === 0) {
    return { valid: false, reason: 'MISSING_SECRETS' };
  }
  const parts = {};
  for (const item of signatureHeader.split(',')) {
    const idx = item.indexOf('=');
    if (idx > 0) {
      parts[item.slice(0, idx).trim()] = item.slice(idx + 1).trim();
    }
  }
  const ts = parts.t;
  if (!ts || !/^\d+$/.test(ts)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - Number(ts)) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const providedSigs = [parts.v1, parts.v1_prev].filter(Boolean);
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  for (const secret of secretList) {
    const expected = crypto.createHmac('sha256', secret).update(`${ts}.${bodyStr}`).digest('hex');
    for (const sig of providedSigs) {
      if (timingSafeEqualHex(expected, sig)) {
        return { valid: true, timestamp: Number(ts) };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// Express / Connect SOX 404 Filing & ERP Close Gate Middleware (HTTP 451 Unavailable For Legal Reasons on BLOCK)
function requireSox404Compliant(options = {}) {
  const client = options.client || new SOXForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  const requireSubCertification = Boolean(options.requireSubCertification);
  const getPeriod =
    typeof options.getPeriod === 'function'
      ? options.getPeriod
      : (req) => (req.body && req.body.period) || (req.query && req.query.period) || req.headers['x-fiscal-period'] || '2026-FY';

  return async function sox404GateMiddleware(req, res, next) {
    try {
      const period = getPeriod(req);
      const verdict = await client.evaluateFilingGate(period, requireSubCertification);
      req.sox404Gate = verdict;
      if (verdict.decision !== 'ALLOW') {
        res.status(451).json({
          error: 'SEC Filing / ERP Period Close blocked by SOXForge SOX 404 ICFR Gate',
          code: verdict.code || 'SOX_404_GATE_BLOCKED',
          period,
          reasons: verdict.reasons || [],
        });
        return;
      }
      next();
    } catch (err) {
      res.status(503).json({
        error: `SOXForge gate evaluation unavailable: ${err.message}`,
        code: 'SOX_GATE_UNAVAILABLE',
      });
    }
  };
}

function soxForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret].filter(Boolean);
  const toleranceSeconds = Number(options.toleranceSeconds || 300);
  return function verifySoxForgeWebhook(req, res, next) {
    const sig = req.headers['x-soxforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secrets, toleranceSeconds);
    if (!check.valid) {
      res.status(401).json({ error: 'Invalid SOXForge webhook signature', code: check.reason });
      return;
    }
    req.soxForgeWebhook = check;
    next();
  };
}

module.exports = {
  SOXForgeClient,
  verifyWalkthroughCert,
  verifyTestCert,
  verifySubCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireSox404Compliant,
  soxForgeWebhookMiddleware,
};
