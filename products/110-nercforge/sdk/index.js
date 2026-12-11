'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class NERCForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3110').replace(/\/$/, '');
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

  listFacilities() {
    return this._request('GET', '/api/facilities');
  }

  createFacility(payload) {
    return this._request('POST', '/api/facilities', payload);
  }

  evaluateGate(facilityId) {
    return this._request('GET', `/api/facilities/${encodeURIComponent(facilityId)}/gate`);
  }

  certifyFacility(facilityId, payload) {
    return this._request('POST', `/api/facilities/${encodeURIComponent(facilityId)}/certify`, payload);
  }

  getRsawBundle(facilityId) {
    return this._request('GET', `/api/facilities/${encodeURIComponent(facilityId)}/rsaw-bundle`);
  }

  createPatch(payload) {
    return this._request('POST', '/api/patches', payload);
  }

  approvePatch(patchId, payload) {
    return this._request('POST', `/api/patches/${encodeURIComponent(patchId)}/approve`, payload);
  }

  submitBaseline(payload) {
    return this._request('POST', '/api/baselines', payload);
  }

  approveBaseline(baselineId, payload) {
    return this._request('POST', `/api/baselines/${encodeURIComponent(baselineId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyBesClassificationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCBS1', jwks);
}
function verifyPatchMitigationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCPT1', jwks);
}
function verifyAccessRevocationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCAR1', jwks);
}
function verifyBaselineGateCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCBL1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCIN1', jwks);
}
function verifySupplyChainVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCSC1', jwks);
}
function verifyTfeWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCWA1', jwks);
}
function verifyPostureRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NCPR1', jwks);
}

// Express Middleware: Gate BES Substation / Control Center Energization & OT Change Pipelines (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireBesEnergizationCleared(options = {}) {
  const client = new NERCForgeClient(options);
  const extractFacilityId =
    options.extractFacilityId ||
    ((req) => (req.params && req.params.facilityId) || (req.query && req.query.facilityId) || (req.body && req.body.facilityId));

  return async function nercGateMiddleware(req, res, next) {
    try {
      const facilityId = extractFacilityId(req);
      if (!facilityId) {
        return res.status(400).json({ error: 'facilityId required for NERC CIP BES energization gate' });
      }
      const gate = await client.evaluateGate(facilityId);
      req.nercGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `BES facility "${facilityId}" is ${gate.decision} under NERC CIP compliance gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify NERCForge Dual-Secret HMAC-SHA256 Webhooks
function nercForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyNercWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-nercforge-signature'];
    const ts = req.headers['x-nercforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid NERCForge webhook signature: ${result.reason}` });
    }
    req.nercWebhook = result;
    return next();
  };
}

module.exports = {
  NERCForgeClient,
  verifyBesClassificationCertificate,
  verifyPatchMitigationCertificate,
  verifyAccessRevocationCertificate,
  verifyBaselineGateCertificate,
  verifyIncidentClosureCertificate,
  verifySupplyChainVendorCertificate,
  verifyTfeWaiverCertificate,
  verifyPostureRadarCertificate,
  requireBesEnergizationCleared,
  nercForgeWebhookMiddleware,
};
