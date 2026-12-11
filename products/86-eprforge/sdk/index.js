'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class EPRForgeClient {
  constructor({ baseUrl, apiKey }) {
    this.baseUrl = String(baseUrl || 'http://localhost:3086').replace(/\/$/, '');
    this.apiKey = apiKey || '';
  }

  async _request(method, endpoint, body = null, { raw = false } = {}) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    if (raw) {
      const text = Buffer.from(await res.arrayBuffer()).toString('utf8');
      if (!res.ok) {
        const err = new Error(text || `HTTP ${res.status}`);
        err.status = res.status;
        throw err;
      }
      return text;
    }
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.message || data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.error;
      err.details = data.details;
      throw err;
    }
    return data;
  }

  getHealth() {
    return this._request('GET', '/api/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  listRegimes() {
    return this._request('GET', '/api/regimes');
  }

  calculateEcoFee(input) {
    return this._request('POST', '/api/regimes/calc-fee', input);
  }

  evaluateDeMinimis(input) {
    return this._request('POST', '/api/regimes/de-minimis', input);
  }

  lintBom(input) {
    return this._request('POST', '/api/regimes/lint-bom', input);
  }

  registerPro(input) {
    return this._request('POST', '/api/registrations', input);
  }

  createBom(input) {
    return this._request('POST', '/api/boms', input);
  }

  certifyBom(bomId) {
    return this._request('POST', `/api/boms/${encodeURIComponent(bomId)}/certify`, {});
  }

  ingestSales(input) {
    return this._request('POST', '/api/sales', input);
  }

  prepareDeclaration(input) {
    return this._request('POST', '/api/declarations/prepare', input);
  }

  certifyDeclaration(declarationId) {
    return this._request('POST', `/api/declarations/${encodeURIComponent(declarationId)}/certify`, {});
  }

  getMarketplaceGate({ skuCode, jurisdictionCode, reportingPeriod } = {}) {
    const q = new URLSearchParams();
    if (skuCode) q.set('skuCode', skuCode);
    if (jurisdictionCode) q.set('jurisdictionCode', jurisdictionCode);
    if (reportingPeriod) q.set('reportingPeriod', reportingPeriod);
    return this._request('GET', `/api/gate/marketplace?${q.toString()}`);
  }

  runRadar(opts = {}) {
    return this._request('POST', '/api/radar/run', opts);
  }

  exportBomsCsv() {
    return this._request('GET', '/api/exports/boms.csv', null, { raw: true });
  }

  exportProDossier(declarationId) {
    return this._request('GET', `/api/exports/pro-dossier/${encodeURIComponent(declarationId)}`, null, { raw: true });
  }
}

function verifyBomCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EPRB1');
}

function verifyDeclarationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EPRD1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EPRW1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EPRS1');
}

function verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds = 300 }) {
  if (!rawBody || !timestamp || !signatureHeader || !secret) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSeconds) {
    return false;
  }
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest();
  const candidates = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));
  for (const hex of candidates) {
    const actual = Buffer.from(hex, 'hex');
    if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
      return true;
    }
  }
  return false;
}

function eprForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const ok = verifyWebhookSignature({
      rawBody,
      timestamp: req.headers['x-eprforge-timestamp'],
      signatureHeader: req.headers['x-eprforge-signature'],
      secret,
      toleranceSeconds,
    });
    if (!ok) {
      res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE' });
      return;
    }
    next();
  };
}

function requireEprMarketplaceCleared({ baseUrl, apiKey, resolveTarget }) {
  const client = new EPRForgeClient({ baseUrl, apiKey });
  return async (req, res, next) => {
    try {
      const target =
        typeof resolveTarget === 'function'
          ? resolveTarget(req)
          : {
              skuCode: req.query?.skuCode || req.body?.skuCode,
              jurisdictionCode: req.query?.jurisdictionCode || req.body?.jurisdictionCode || 'DE',
              reportingPeriod: req.query?.reportingPeriod || req.body?.reportingPeriod || undefined,
            };
      const gate = await client.getMarketplaceGate(target);
      req.eprForgeGate = gate;
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'EPR_MARKETPLACE_LISTING_BLOCKED',
          message: 'SKU marketplace listing/shipment blocked until PRO UIN, EPRB1 BOM, and statutory material checks pass.',
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(502).json({ error: 'EPRFORGE_GATE_ERROR', message: err.message });
    }
  };
}

module.exports = {
  EPRForgeClient,
  verifyBomCertificate,
  verifyDeclarationCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  eprForgeWebhookMiddleware,
  requireEprMarketplaceCleared,
};
