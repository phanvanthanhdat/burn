'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { validateImoNumber, validateMmsi } = require('../src/marsec-engine');

class MarSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3111').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
  }

  async _request(method, route, body) {
    const headers = {};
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
      json = null;
    }
    if (!res.ok) {
      const err = new Error((json && json.error) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = json && json.code;
      err.body = json || text;
      throw err;
    }
    return json !== null ? json : text;
  }

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  listVessels() {
    return this._request('GET', '/api/vessels');
  }

  createVessel(payload) {
    return this._request('POST', '/api/vessels', payload);
  }

  evaluateGate(vesselId) {
    return this._request('GET', `/api/vessels/${encodeURIComponent(vesselId)}/gate`);
  }

  certifyVessel(vesselId, payload) {
    return this._request('POST', `/api/vessels/${encodeURIComponent(vesselId)}/certify`, payload);
  }

  getClassSurveyPack(vesselId) {
    return this._request('GET', `/api/vessels/${encodeURIComponent(vesselId)}/survey-pack`);
  }

  registerCbs(payload) {
    return this._request('POST', '/api/cbs', payload);
  }

  approveCbs(cbsId, payload) {
    return this._request('POST', `/api/cbs/${encodeURIComponent(cbsId)}/approve`, payload);
  }

  submitSeaTrial(payload) {
    return this._request('POST', '/api/trials', payload);
  }

  approveSeaTrial(trialId, payload) {
    return this._request('POST', `/api/trials/${encodeURIComponent(trialId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyVesselReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSVS1', jwks);
}
function verifyCbsEquipmentCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSCB1', jwks);
}
function verifySeaTrialGateCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSST1', jwks);
}
function verifyRemoteMaintenanceCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSRM1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSIN1', jwks);
}
function verifyMarineOemVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSOE1', jwks);
}
function verifyCocDispensationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSWA1', jwks);
}
function verifyFleetPostureRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'MSPR1', jwks);
}

// Express Middleware: Gate Vessel Sailing / Shipyard Sea-Trial Release Pipelines (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireVesselSailingCleared(options = {}) {
  const client = new MarSecForgeClient(options);
  const extractVesselId =
    options.extractVesselId ||
    ((req) => (req.params && req.params.vesselId) || (req.query && req.query.vesselId) || (req.body && req.body.vesselId));

  return async function marSecGateMiddleware(req, res, next) {
    try {
      const vesselId = extractVesselId(req);
      if (!vesselId) {
        return res.status(400).json({ error: 'vesselId required for IACS UR E26 vessel sailing/delivery gate' });
      }
      const gate = await client.evaluateGate(vesselId);
      req.marSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Vessel "${vesselId}" is ${gate.decision} under IACS UR E26 / UR E27 compliance gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify MarSecForge Dual-Secret HMAC-SHA256 Webhooks
function marSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyMarSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-marsecforge-signature'];
    const ts = req.headers['x-marsecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid MarSecForge webhook signature: ${result.reason}` });
    }
    req.marSecWebhook = result;
    return next();
  };
}

module.exports = {
  MarSecForgeClient,
  validateImoNumber,
  validateMmsi,
  verifyVesselReadinessCertificate,
  verifyCbsEquipmentCertificate,
  verifySeaTrialGateCertificate,
  verifyRemoteMaintenanceCertificate,
  verifyIncidentClosureCertificate,
  verifyMarineOemVendorCertificate,
  verifyCocDispensationCertificate,
  verifyFleetPostureRadarCertificate,
  requireVesselSailingCleared,
  marSecForgeWebhookMiddleware,
};
