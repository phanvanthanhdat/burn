'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateNrcDocket,
  validateIaeaPrisId,
  validateLicenseNumber,
} = require('../src/nucsec-engine');

class NucSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3117').replace(/\/$/, '');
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

  getDossier(facilityId) {
    return this._request('GET', `/api/facilities/${encodeURIComponent(facilityId)}/dossier`);
  }

  registerCda(payload) {
    return this._request('POST', '/api/cdas', payload);
  }

  approveCda(cdaId, payload) {
    return this._request('POST', `/api/cdas/${encodeURIComponent(cdaId)}/approve`, payload);
  }

  submitAudit(payload) {
    return this._request('POST', '/api/audits', payload);
  }

  approveAudit(auditId, payload) {
    return this._request('POST', `/api/audits/${encodeURIComponent(auditId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyFacilityReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSFC1', jwks);
}
function verifyCdaAssetCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSCD1', jwks);
}
function verifyCspAuditCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSAU1', jwks);
}
function verifyPmmdChangeCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSPM1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSIN1', jwks);
}
function verifyClass1eVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSVN1', jwks);
}
function verifyCompensatingWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSWA1', jwks);
}
function verifyFleetRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'NSPR1', jwks);
}

// Express Middleware: Gate Nuclear Reactor / SMR Outage & CDA Deployments (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireNuclearFacilityCleared(options = {}) {
  const client = new NucSecForgeClient(options);
  const extractFacilityId =
    options.extractFacilityId ||
    ((req) =>
      (req.params && req.params.facilityId) ||
      (req.query && req.query.facilityId) ||
      (req.body && req.body.facilityId));

  return async function nucSecGateMiddleware(req, res, next) {
    try {
      const facilityId = extractFacilityId(req);
      if (!facilityId) {
        return res.status(400).json({ error: 'facilityId required for US NRC 10 CFR 73.54 / IAEA NSS-17 CSP gate' });
      }
      const gate = await client.evaluateGate(facilityId);
      req.nucSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Nuclear facility "${facilityId}" is ${gate.decision} under US NRC 10 CFR 73.54 / RG 5.71 & IAEA NSS-17 CSP gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify NucSecForge Dual-Secret HMAC-SHA256 Webhooks
function nucSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyNucSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-nucsecforge-signature'];
    const ts = req.headers['x-nucsecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid NucSecForge webhook signature: ${result.reason}` });
    }
    req.nucSecWebhook = result;
    return next();
  };
}

module.exports = {
  NucSecForgeClient,
  validateNrcDocket,
  validateIaeaPrisId,
  validateLicenseNumber,
  verifyFacilityReadinessCertificate,
  verifyCdaAssetCertificate,
  verifyCspAuditCertificate,
  verifyPmmdChangeCertificate,
  verifyIncidentClosureCertificate,
  verifyClass1eVendorCertificate,
  verifyCompensatingWaiverCertificate,
  verifyFleetRadarCertificate,
  requireNuclearFacilityCleared,
  nucSecForgeWebhookMiddleware,
};
