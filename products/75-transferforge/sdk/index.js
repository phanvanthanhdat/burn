'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks, timingSafeEqualHex } = require('../src/security');

class TransferForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3075').replace(/\/+$/, '');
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
      const err = new Error((json && json.error) || `TransferForge HTTP ${res.status}`);
      err.status = res.status;
      err.code = (json && json.code) || 'HTTP_ERROR';
      err.body = json;
      throw err;
    }
    return { status: res.status, data: json };
  }

  async getJwks() {
    const r = await this._request('GET', '/.well-known/transferforge-keys.json');
    return r.data;
  }

  async getPortfolioSummary(entityId = null) {
    const q = entityId ? `?entityId=${encodeURIComponent(entityId)}` : '';
    const r = await this._request('GET', `/api/portfolio/summary${q}`);
    return r.data;
  }

  async getEliminations(period) {
    const r = await this._request('GET', `/api/eliminations?period=${encodeURIComponent(period)}`);
    return r.data;
  }

  async getCbcr(period) {
    const r = await this._request('GET', `/api/cbcr?period=${encodeURIComponent(period)}`);
    return r.data;
  }

  async evaluateCloseGate(period) {
    const r = await this._request('POST', '/api/gate/evaluate', { period });
    return r.data;
  }

  async lintAgreement(payload) {
    const r = await this._request('POST', '/api/agreements/lint', payload);
    return r.data;
  }

  async recordTransaction(payload) {
    const r = await this._request('POST', '/api/transactions', payload);
    return r.data;
  }

  async applyTrueUp(txId, reason = '') {
    const r = await this._request('POST', `/api/transactions/${encodeURIComponent(txId)}/true-up`, { reason });
    return r.data;
  }
}

function verifyLocalFileCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TPLC1');
}

function verifyBenchmarkCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TPBM1');
}

function verifyWaiverCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TPWA1');
}

function verifyRadarCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TPPS1');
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

// Express / Connect ERP Consolidation Close Gate Middleware (HTTP 451 Unavailable For Legal Reasons on BLOCK)
function requireTransferPricingCompliant(options = {}) {
  const client = options.client || new TransferForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  const getPeriod =
    typeof options.getPeriod === 'function'
      ? options.getPeriod
      : (req) => (req.body && req.body.period) || (req.query && req.query.period) || req.headers['x-fiscal-period'] || '2026-Q3';

  return async function transferPricingGateMiddleware(req, res, next) {
    try {
      const period = getPeriod(req);
      const verdict = await client.evaluateCloseGate(period);
      req.transferPricingGate = verdict;
      if (verdict.decision !== 'ALLOW') {
        res.status(451).json({
          error: 'Fiscal period close / intercompany settlement blocked by TransferForge OECD TP Gate',
          code: verdict.code || 'TP_GATE_BLOCKED',
          period,
          reasons: verdict.reasons || [],
        });
        return;
      }
      next();
    } catch (err) {
      res.status(503).json({
        error: `TransferForge gate evaluation unavailable: ${err.message}`,
        code: 'TP_GATE_UNAVAILABLE',
      });
    }
  };
}

function transferForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret].filter(Boolean);
  const toleranceSeconds = Number(options.toleranceSeconds || 300);
  return function verifyTransferForgeWebhook(req, res, next) {
    const sig = req.headers['x-transferforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secrets, toleranceSeconds);
    if (!check.valid) {
      res.status(401).json({ error: 'Invalid TransferForge webhook signature', code: check.reason });
      return;
    }
    req.transferForgeWebhook = check;
    next();
  };
}

module.exports = {
  TransferForgeClient,
  verifyLocalFileCert,
  verifyBenchmarkCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireTransferPricingCompliant,
  transferForgeWebhookMiddleware,
};
