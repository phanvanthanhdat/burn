'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateEvseId,
  validateEmaid,
  validateStationRegistryId,
} = require('../src/evsec-engine');

class EVSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4123').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, route, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${route}`, {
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
    return { status: res.status, ok: res.ok, json, raw: text };
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }
  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }
  listStations() {
    return this.request('GET', '/api/stations');
  }
  createStation(payload) {
    return this.request('POST', '/api/stations', payload);
  }
  certifyStation(stationId, payload) {
    return this.request('POST', `/api/stations/${encodeURIComponent(stationId)}/certify`, payload);
  }
  checkStationGate(stationId) {
    return this.request('GET', `/api/stations/${encodeURIComponent(stationId)}/gate`);
  }
  listEvseAssets(stationId) {
    const q = stationId ? `?stationId=${encodeURIComponent(stationId)}` : '';
    return this.request('GET', `/api/evse-assets${q}`);
  }
  createEvseAsset(payload) {
    return this.request('POST', '/api/evse-assets', payload);
  }
  approveEvseAsset(assetId, payload) {
    return this.request('POST', `/api/evse-assets/${encodeURIComponent(assetId)}/approve`, payload);
  }
  runRadar() {
    return this.request('POST', '/api/radar/run', {});
  }
  getDossier(stationId) {
    const q = stationId ? `?stationId=${encodeURIComponent(stationId)}` : '';
    return this.request('GET', `/api/exports/dossier.json${q}`);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyStationCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVST1', jwks);
}
function verifyEvseAssetCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVSE1', jwks);
}
function verifyEvAuditCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVAU1', jwks);
}
function verifyFirmwarePkiCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVFW1', jwks);
}
function verifyIncidentClosureCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVIN1', jwks);
}
function verifyEvVendorCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVVN1', jwks);
}
function verifyEvWaiverCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVWA1', jwks);
}
function verifyPostureRadarCert(token, jwks) {
  return verifyCertificateWithJwks(token, 'EVPR1', jwks);
}

// Express Middleware: Charging Station Energization / Plug&Charge Release Gate (HTTP 200 / 451 / 423)
function requireEvStationCleared(options = {}) {
  const client = options.client || new EVSecForgeClient(options);
  const resolveStationId =
    typeof options.getStationId === 'function'
      ? options.getStationId
      : (req) =>
          (req.params && req.params.stationId) ||
          (req.headers && req.headers['x-ev-station-id']) ||
          options.stationId;

  return async function evStationGateMiddleware(req, res, next) {
    try {
      const stationId = resolveStationId(req);
      if (!stationId) {
        return res.status(400).json({ error: 'MISSING_STATION_ID', message: 'EV stationId is required' });
      }
      const result = await client.checkStationGate(stationId);
      req.evSecGate = result.json;
      if (result.status === 200 && result.json && result.json.status === 'PASS') {
        return next();
      }
      const code = result.status === 423 ? 423 : 451;
      return res.status(code).json({
        error: code === 423 ? 'GRID_CYBER_FROZEN' : 'EV_STATION_GATE_BLOCKED',
        gate: result.json,
      });
    } catch (err) {
      return res.status(503).json({ error: 'EVSECFORGE_UNREACHABLE', message: err.message });
    }
  };
}

// Express Middleware: Dual-Secret HMAC-SHA256 Webhook Verifier (HTTP 200 / 401)
function evSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyEvSecWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const sig = req.headers['x-evsecforge-signature'];
    const ts = req.headers['x-evsecforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!check.valid) {
      return res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
    }
    req.evSecWebhookVerified = check;
    return next();
  };
}

module.exports = {
  EVSecForgeClient,
  verifyCertificateWithJwks,
  verifyStationCert,
  verifyEvseAssetCert,
  verifyEvAuditCert,
  verifyFirmwarePkiCert,
  verifyIncidentClosureCert,
  verifyEvVendorCert,
  verifyEvWaiverCert,
  verifyPostureRadarCert,
  requireEvStationCleared,
  evSecForgeWebhookMiddleware,
  validateEvseId,
  validateEmaid,
  validateStationRegistryId,
};
