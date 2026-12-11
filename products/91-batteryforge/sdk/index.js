'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class BatteryForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3091', apiKey = 'bp_admin_key' } = {}) {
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

  listBatteries(year = 2026) {
    return this._request('GET', `/api/batteries?year=${encodeURIComponent(year)}`);
  }

  registerBattery(payload) {
    return this._request('POST', '/api/batteries', payload);
  }

  updateBmsTelemetry(batteryId, payload) {
    return this._request('POST', `/api/batteries/${encodeURIComponent(batteryId)}/bms`, payload);
  }

  submitCarbonDeclaration(payload) {
    return this._request('POST', '/api/carbon', payload);
  }

  certifyCarbonDeclaration(declId) {
    return this._request('POST', `/api/carbon/${encodeURIComponent(declId)}/certify`, {});
  }

  submitRecycledDeclaration(payload) {
    return this._request('POST', '/api/recycled', payload);
  }

  certifyRecycledDeclaration(declId) {
    return this._request('POST', `/api/recycled/${encodeURIComponent(declId)}/certify`, {});
  }

  compilePassport(payload) {
    return this._request('POST', '/api/passports', payload);
  }

  certifyPassport(passportId) {
    return this._request('POST', `/api/passports/${encodeURIComponent(passportId)}/certify`, {});
  }

  getMarketGate({ ubi, batteryId }) {
    const key = ubi ? `ubi=${encodeURIComponent(ubi)}` : `batteryId=${encodeURIComponent(batteryId)}`;
    return this._request('GET', `/api/gate/market?${key}`);
  }

  runPostureRadar(payload = {}) {
    return this._request('POST', '/api/radar/sweep', payload);
  }
}

function verifyCarbonCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'BPCF1');
}

function verifyRecycledCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'BPRC1');
}

function verifyPassportCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'BPDP1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'BPWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'BPPS1');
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

function requireBatteryPassportCleared({
  client,
  getUbi = (req) => req.params?.ubi || req.query?.ubi || req.body?.ubi,
}) {
  return async function batteryPassportGateMiddleware(req, res, next) {
    try {
      const ubi = getUbi(req);
      if (!ubi) {
        return res.status(400).json({ error: 'Missing ubi for BatteryForge EU market gate', code: 'MISSING_UBI' });
      }
      const gate = await client.getMarketGate({ ubi });
      req.batteryForgeGate = gate;
      if (gate.gateStatus !== 'PASS') {
        return res.status(451).json({
          error: 'EU Market Placement blocked by BatteryForge (EU 2023/1542) Digital Passport Gate',
          code: 'BATTERY_MARKET_GATE_BLOCKED',
          gate,
        });
      }
      return next();
    } catch (err) {
      return res.status(err.status || 503).json({
        error: err.message || 'BatteryForge market gate check failed',
        code: err.code || 'GATE_ERROR',
      });
    }
  };
}

function batteryForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return function verifyBatteryForgeWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const timestamp = req.headers['x-batteryforge-timestamp'];
    const signatureHeader = req.headers['x-batteryforge-signature'];
    const ok = verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds });
    if (!ok) {
      return res.status(401).json({
        error: 'Invalid BatteryForge HMAC webhook signature',
        code: 'INVALID_WEBHOOK_SIGNATURE',
      });
    }
    return next();
  };
}

module.exports = {
  BatteryForgeClient,
  verifyCarbonCertificate,
  verifyRecycledCertificate,
  verifyPassportCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireBatteryPassportCleared,
  batteryForgeWebhookMiddleware,
};
