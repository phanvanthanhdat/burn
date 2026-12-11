'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class EUDRForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3090', apiKey = 'ed_admin_key' } = {}) {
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

  listShipments(year = 2026) {
    return this._request('GET', `/api/shipments?year=${encodeURIComponent(year)}`);
  }

  registerShipment(payload) {
    return this._request('POST', '/api/shipments', payload);
  }

  listPlots() {
    return this._request('GET', '/api/plots');
  }

  validateGeoJson(payload) {
    return this._request('POST', '/api/plots/validate', payload);
  }

  registerPlot(payload) {
    return this._request('POST', '/api/plots', payload);
  }

  certifyPlot(plotId) {
    return this._request('POST', `/api/plots/${encodeURIComponent(plotId)}/certify`, {});
  }

  compileDds(payload) {
    return this._request('POST', '/api/dds', payload);
  }

  certifyDds(ddsId) {
    return this._request('POST', `/api/dds/${encodeURIComponent(ddsId)}/certify`, {});
  }

  getCustomsGate({ shipmentRef, reportingYear = 2026 }) {
    return this._request(
      'GET',
      `/api/gate/customs?shipmentRef=${encodeURIComponent(shipmentRef)}&year=${encodeURIComponent(reportingYear)}`
    );
  }

  runPostureRadar(payload = {}) {
    return this._request('POST', '/api/radar/sweep', payload);
  }
}

function verifyPlotCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EDPL1');
}

function verifyRiskCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EDRA1');
}

function verifyDdsCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EDDS1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EDWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EDPS1');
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

function requireEudrCustomsCleared({
  client,
  getShipmentRef = (req) => req.params?.shipmentRef || req.query?.shipmentRef || req.body?.shipmentRef,
  getReportingYear = (req) => Number(req.query?.year || req.body?.reportingYear || 2026),
}) {
  return async function eudrCustomsGateMiddleware(req, res, next) {
    try {
      const shipmentRef = getShipmentRef(req);
      const reportingYear = getReportingYear(req);
      if (!shipmentRef) {
        return res.status(400).json({ error: 'Missing shipmentRef for EUDRForge customs gate', code: 'MISSING_SHIPMENT_REF' });
      }
      const gate = await client.getCustomsGate({ shipmentRef, reportingYear });
      req.eudrForgeGate = gate;
      if (gate.gateStatus !== 'PASS') {
        return res.status(451).json({
          error: 'EU Customs Release blocked by EUDRForge (EU 2023/1115) Due Diligence Gate',
          code: 'EUDR_CUSTOMS_GATE_BLOCKED',
          gate,
        });
      }
      return next();
    } catch (err) {
      return res.status(err.status || 503).json({
        error: err.message || 'EUDRForge customs gate check failed',
        code: err.code || 'GATE_ERROR',
      });
    }
  };
}

function eudrForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return function verifyEudrForgeWebhook(req, res, next) {
    const ts = req.headers['x-eudrforge-timestamp'];
    const sig = req.headers['x-eudrforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const ok = verifyWebhookSignature({ rawBody, timestamp: ts, signatureHeader: sig, secret, toleranceSeconds });
    if (!ok) {
      return res.status(401).json({ error: 'Invalid EUDRForge webhook signature', code: 'INVALID_WEBHOOK_SIGNATURE' });
    }
    return next();
  };
}

module.exports = {
  EUDRForgeClient,
  verifyPlotCertificate,
  verifyRiskCertificate,
  verifyDdsCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireEudrCustomsCleared,
  eudrForgeWebhookMiddleware,
};
