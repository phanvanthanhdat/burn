'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateFsapEntityId,
  validateCliaIsoLabId,
  validateNcbiTaxId,
} = require('../src/biosec-engine');

class BioSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3121').replace(/\/$/, '');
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

  registerLabOtAsset(payload) {
    return this._request('POST', '/api/lab-ot-assets', payload);
  }

  approveLabOtAsset(assetId, payload) {
    return this._request('POST', `/api/lab-ot-assets/${encodeURIComponent(assetId)}/approve`, payload);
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
function verifyFacilityClearanceCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSFC1', jwks);
}
function verifyLabOtAssetCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSOT1', jwks);
}
function verifyBioriskAuditCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSAU1', jwks);
}
function verifyDnaPatchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSDN1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSIN1', jwks);
}
function verifyBioVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSVN1', jwks);
}
function verifyCompensatingWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSWA1', jwks);
}
function verifyBioriskRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'BSPR1', jwks);
}

// Express Middleware: Gate BSL-3/4 Bioreactor / DNA Synthesis Releases (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireBioFacilityCleared(options = {}) {
  const client = new BioSecForgeClient(options);
  const extractFacilityId =
    options.extractFacilityId ||
    ((req) =>
      (req.params && req.params.facilityId) ||
      (req.query && req.query.facilityId) ||
      (req.body && req.body.facilityId));

  return async function bioSecGateMiddleware(req, res, next) {
    try {
      const facilityId = extractFacilityId(req);
      if (!facilityId) {
        return res.status(400).json({ error: 'facilityId required for CDC/USDA 42 CFR Part 73 / HHS DNA Screening gate' });
      }
      const gate = await client.evaluateGate(facilityId);
      req.bioSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Biosecurity facility "${facilityId}" is ${gate.decision} under CDC/USDA FSAP 42 CFR Part 73 / HHS DNA Screening gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify BioSecForge Dual-Secret HMAC-SHA256 Webhooks
function bioSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyBioSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-biosecforge-signature'];
    const ts = req.headers['x-biosecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid BioSecForge webhook signature: ${result.reason}` });
    }
    req.bioSecWebhook = result;
    return next();
  };
}

module.exports = {
  BioSecForgeClient,
  validateFsapEntityId,
  validateCliaIsoLabId,
  validateNcbiTaxId,
  verifyFacilityClearanceCertificate,
  verifyLabOtAssetCertificate,
  verifyBioriskAuditCertificate,
  verifyDnaPatchCertificate,
  verifyIncidentClosureCertificate,
  verifyBioVendorCertificate,
  verifyCompensatingWaiverCertificate,
  verifyBioriskRadarCertificate,
  requireBioFacilityCleared,
  bioSecForgeWebhookMiddleware,
};
