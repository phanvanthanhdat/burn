'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class ReachForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3089', apiKey = 'rf_admin_key' } = {}) {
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

  listSubstances() {
    return this._request('GET', '/api/substances');
  }

  registerSubstance(payload) {
    return this._request('POST', '/api/substances', payload);
  }

  certifySubstance(idOrCas) {
    return this._request('POST', `/api/substances/${encodeURIComponent(idOrCas)}/certify`, {});
  }

  listExemptions(asOf = null) {
    const q = asOf ? `?asOf=${encodeURIComponent(asOf)}` : '';
    return this._request('GET', `/api/exemptions${q}`);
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

  getMarketGate({ productSku, reportingYear = 2026 }) {
    return this._request(
      'GET',
      `/api/gate/release?productSku=${encodeURIComponent(productSku)}&year=${encodeURIComponent(reportingYear)}`
    );
  }

  compileScipDossier(payload) {
    return this._request('POST', '/api/scip', payload);
  }

  certifyScipDossier(dossierId) {
    return this._request('POST', `/api/scip/${encodeURIComponent(dossierId)}/certify`, {});
  }

  runPostureRadar(payload = {}) {
    return this._request('POST', '/api/radar/sweep', payload);
  }
}

function verifySubstanceCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFSB1');
}

function verifyFmdCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFFM1');
}

function verifyScipCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFSC1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFPS1');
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

function requireChemicalComplianceCleared({
  client,
  getProductSku = (req) => req.params?.sku || req.query?.productSku || req.body?.productSku,
  getReportingYear = (req) => Number(req.query?.year || req.body?.reportingYear || 2026),
}) {
  return async function chemicalComplianceGateMiddleware(req, res, next) {
    try {
      const productSku = getProductSku(req);
      const reportingYear = getReportingYear(req);
      if (!productSku) {
        return res.status(400).json({ error: 'Missing productSku for ReachForge compliance gate', code: 'MISSING_PRODUCT_SKU' });
      }
      const gate = await client.getMarketGate({ productSku, reportingYear });
      req.reachForgeGate = gate;
      if (gate.gateStatus !== 'PASS') {
        return res.status(451).json({
          error: 'Shipment/ERP Release blocked by ReachForge EU REACH / RoHS 3 / TSCA Chemical Compliance Gate',
          code: 'CHEMICAL_COMPLIANCE_GATE_BLOCKED',
          gate,
        });
      }
      return next();
    } catch (err) {
      return res.status(err.status || 503).json({
        error: err.message || 'ReachForge gate check failed',
        code: err.code || 'GATE_ERROR',
      });
    }
  };
}

function reachForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return function verifyReachForgeWebhook(req, res, next) {
    const ts = req.headers['x-reachforge-timestamp'];
    const sig = req.headers['x-reachforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const ok = verifyWebhookSignature({ rawBody, timestamp: ts, signatureHeader: sig, secret, toleranceSeconds });
    if (!ok) {
      return res.status(401).json({ error: 'Invalid ReachForge webhook signature', code: 'INVALID_WEBHOOK_SIGNATURE' });
    }
    return next();
  };
}

module.exports = {
  ReachForgeClient,
  verifySubstanceCertificate,
  verifyFmdCertificate,
  verifyScipCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireChemicalComplianceCleared,
  reachForgeWebhookMiddleware,
};
