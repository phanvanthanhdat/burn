'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class ConflictForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3088', apiKey = 'cf_admin_key' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async _request(method, route, body = null) {
    const headers = { 'X-Api-Key': this.apiKey };
    const opts = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${route}`, opts);
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = parsed.code || `HTTP_${res.status}`;
      err.payload = parsed;
      throw err;
    }
    return parsed;
  }

  getHealth() {
    return this._request('GET', '/api/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getOverview(year = 2026) {
    return this._request('GET', `/api/overview?year=${encodeURIComponent(year)}`);
  }

  listProducts(year = 2026) {
    return this._request('GET', `/api/products?year=${encodeURIComponent(year)}`);
  }

  registerProduct(payload) {
    return this._request('POST', '/api/products', payload);
  }

  listSuppliers() {
    return this._request('GET', '/api/suppliers');
  }

  registerSupplier(payload) {
    return this._request('POST', '/api/suppliers', payload);
  }

  listSmelters() {
    return this._request('GET', '/api/smelters');
  }

  registerSmelter(payload) {
    return this._request('POST', '/api/smelters', payload);
  }

  certifySmelter(idOrCid, payload = {}) {
    return this._request('POST', `/api/smelters/${encodeURIComponent(idOrCid)}/certify`, payload);
  }

  submitDeclaration(payload) {
    return this._request('POST', '/api/declarations', payload);
  }

  certifyDeclaration(declarationId) {
    return this._request('POST', `/api/declarations/${encodeURIComponent(declarationId)}/certify`, {});
  }

  lintDeclaration(payload) {
    return this._request('POST', '/api/declarations/lint', payload);
  }

  getSupplyChainGate({ productSku, reportingYear = 2026 }) {
    return this._request(
      'GET',
      `/api/gate/release?productSku=${encodeURIComponent(productSku)}&year=${encodeURIComponent(reportingYear)}`
    );
  }

  submitFormSd(payload) {
    return this._request('POST', '/api/form-sd', payload);
  }

  certifyFormSd(filingId, payload = {}) {
    return this._request('POST', `/api/form-sd/${encodeURIComponent(filingId)}/certify`, payload);
  }

  runPostureRadar(payload = {}) {
    return this._request('POST', '/api/radar/sweep', payload);
  }
}

function verifySmelterCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CFSM1');
}

function verifyDeclarationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CFCM1');
}

function verifyFormSdCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CFSD1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CFWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'CFPS1');
}

function verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds = 300 }) {
  if (!rawBody || !timestamp || !signatureHeader || !secret) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSeconds) return false;
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
  const expectedBuf = Buffer.from(expected, 'hex');
  const candidates = String(signatureHeader)
    .split(',')
    .map((part) => part.trim().replace(/^v1=/, ''))
    .filter(Boolean);
  for (const hex of candidates) {
    const actualBuf = Buffer.from(hex, 'hex');
    if (actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      return true;
    }
  }
  return false;
}

function requireConflictMineralsCleared({
  client,
  getProductSku = (req) => req.params?.sku || req.query?.productSku || req.body?.productSku,
  getReportingYear = (req) => Number(req.query?.year || req.body?.reportingYear || 2026),
}) {
  return async function conflictMineralsGateMiddleware(req, res, next) {
    try {
      const productSku = getProductSku(req);
      const reportingYear = getReportingYear(req);
      if (!productSku) {
        return res.status(400).json({ error: 'Missing productSku for ConflictForge gate', code: 'MISSING_PRODUCT_SKU' });
      }
      const gate = await client.getSupplyChainGate({ productSku, reportingYear });
      req.conflictForgeGate = gate;
      if (gate.gateStatus !== 'PASS') {
        return res.status(451).json({
          error: 'Shipment/PO blocked by ConflictForge 3TG/UFLPA Supply-Chain Compliance Gate',
          code: 'CONFLICT_MINERALS_GATE_BLOCKED',
          gate,
        });
      }
      return next();
    } catch (err) {
      return res.status(err.status || 503).json({
        error: err.message || 'ConflictForge gate check failed',
        code: err.code || 'GATE_ERROR',
      });
    }
  };
}

function conflictForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return function verifyConflictForgeWebhook(req, res, next) {
    const ts = req.headers['x-conflictforge-timestamp'];
    const sig = req.headers['x-conflictforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const ok = verifyWebhookSignature({ rawBody, timestamp: ts, signatureHeader: sig, secret, toleranceSeconds });
    if (!ok) {
      return res.status(401).json({ error: 'Invalid ConflictForge webhook signature', code: 'INVALID_WEBHOOK_SIGNATURE' });
    }
    return next();
  };
}

module.exports = {
  ConflictForgeClient,
  verifySmelterCertificate,
  verifyDeclarationCertificate,
  verifyFormSdCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireConflictMineralsCleared,
  conflictForgeWebhookMiddleware,
};
