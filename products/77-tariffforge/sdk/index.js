'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks, timingSafeEqualHex } = require('../src/security');

class TariffForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3077').replace(/\/+$/, '');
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
      const err = new Error((json && json.error) || `TariffForge HTTP ${res.status}`);
      err.status = res.status;
      err.code = (json && json.code) || 'HTTP_ERROR';
      err.body = json;
      throw err;
    }
    return { status: res.status, data: json };
  }

  async getJwks() {
    const r = await this._request('GET', '/.well-known/tariffforge-keys.json');
    return r.data;
  }

  async getPortfolioSummary(importerId = null) {
    const qs = importerId ? `?importerId=${encodeURIComponent(importerId)}` : '';
    const r = await this._request('GET', `/api/portfolio/summary${qs}`);
    return r.data;
  }

  async classifyProduct(payload) {
    const r = await this._request('POST', '/api/classify', payload);
    return r.data;
  }

  async lintSku(payload) {
    const r = await this._request('POST', '/api/skus/lint', payload);
    return r.data;
  }

  async evaluateOrigin(payload) {
    const r = await this._request('POST', '/api/origin/evaluate', payload);
    return r.data;
  }

  async simulateLandedCost(payload) {
    const r = await this._request('POST', '/api/landed-cost/simulate', payload);
    return r.data;
  }

  async compareCorridors(payload) {
    const r = await this._request('POST', '/api/landed-cost/compare', payload);
    return r.data;
  }

  async evaluateCustomsGate(payload = {}) {
    const r = await this._request('POST', '/api/gate/evaluate', payload);
    return r.data;
  }

  async getSkus(importerId = null) {
    const qs = importerId ? `?importerId=${encodeURIComponent(importerId)}` : '';
    const r = await this._request('GET', `/api/skus${qs}`);
    return r.data;
  }

  async getShipments(importerId = null) {
    const qs = importerId ? `?importerId=${encodeURIComponent(importerId)}` : '';
    const r = await this._request('GET', `/api/shipments${qs}`);
    return r.data;
  }
}

function verifyOriginCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TFCO1');
}

function verifyLandedCostCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TFLC1');
}

function verifyWaiverCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TFWA1');
}

function verifyRadarCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'TFPS1');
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

// Express / Connect Customs Clearance & Shipment Dispatch Gate Middleware (HTTP 451 Unavailable For Legal Reasons on BLOCK)
function requireCustomsCleared(options = {}) {
  const client = options.client || new TariffForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  const requireEntryCert = Boolean(options.requireEntryCert);
  const getTarget =
    typeof options.getTarget === 'function'
      ? options.getTarget
      : (req) => ({
          shipmentId: (req.body && req.body.shipmentId) || (req.query && req.query.shipmentId) || req.headers['x-shipment-id'] || undefined,
          skuId: (req.body && req.body.skuId) || (req.query && req.query.skuId) || req.headers['x-sku-id'] || undefined,
          importerId: (req.body && req.body.importerId) || (req.query && req.query.importerId) || req.headers['x-importer-id'] || undefined,
          requireEntryCert,
        });

  return async function customsGateMiddleware(req, res, next) {
    try {
      const target = getTarget(req);
      const verdict = await client.evaluateCustomsGate(target);
      req.customsGate = verdict;
      if (verdict.decision !== 'ALLOW') {
        res.status(451).json({
          error: 'Shipment dispatch / customs entry blocked by TariffForge Trade Compliance Gate',
          code: 'CUSTOMS_CLEARANCE_BLOCKED',
          importerId: verdict.importerId,
          shipmentId: verdict.shipmentId,
          skuId: verdict.skuId,
          blockers: verdict.blockers || [],
        });
        return;
      }
      next();
    } catch (err) {
      res.status(503).json({
        error: `TariffForge customs gate unavailable: ${err.message}`,
        code: 'CUSTOMS_GATE_UNAVAILABLE',
      });
    }
  };
}

function tariffForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret].filter(Boolean);
  const toleranceSeconds = Number(options.toleranceSeconds || 300);
  return function verifyTariffForgeWebhook(req, res, next) {
    const sig = req.headers['x-tariffforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secrets, toleranceSeconds);
    if (!check.valid) {
      res.status(401).json({ error: 'Invalid TariffForge webhook signature', code: check.reason });
      return;
    }
    req.tariffForgeWebhook = check;
    next();
  };
}

module.exports = {
  TariffForgeClient,
  verifyOriginCert,
  verifyLandedCostCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireCustomsCleared,
  tariffForgeWebhookMiddleware,
};
