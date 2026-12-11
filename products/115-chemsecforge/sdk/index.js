'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { validateEpaRmpId, validateCasNumber } = require('../src/chemsec-engine');

class ChemSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3115').replace(/\/$/, '');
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

  getRmpDossier(facilityId) {
    return this._request('GET', `/api/facilities/${encodeURIComponent(facilityId)}/rmp-dossier`);
  }

  registerSisAsset(payload) {
    return this._request('POST', '/api/sis-assets', payload);
  }

  approveSisAsset(assetId, payload) {
    return this._request('POST', `/api/sis-assets/${encodeURIComponent(assetId)}/approve`, payload);
  }

  submitPhaReview(payload) {
    return this._request('POST', '/api/pha-reviews', payload);
  }

  approvePhaReview(reviewId, payload) {
    return this._request('POST', `/api/pha-reviews/${encodeURIComponent(reviewId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyFacilityReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSFC1', jwks);
}
function verifySisAssetCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSIS1', jwks);
}
function verifyPhaReviewCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSPH1', jwks);
}
function verifyMocPatchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSMC1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSIN1', jwks);
}
function verifySisVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSVN1', jwks);
}
function verifyComplianceWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSWA1', jwks);
}
function verifyFacilityRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'CSPR1', jwks);
}

// Express Middleware: Gate Chemical DCS / IEC 61511 SIS Deployments (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireChemFacilityCleared(options = {}) {
  const client = new ChemSecForgeClient(options);
  const extractFacilityId =
    options.extractFacilityId ||
    ((req) =>
      (req.params && req.params.facilityId) ||
      (req.query && req.query.facilityId) ||
      (req.body && req.body.facilityId));

  return async function chemSecGateMiddleware(req, res, next) {
    try {
      const facilityId = extractFacilityId(req);
      if (!facilityId) {
        return res.status(400).json({ error: 'facilityId required for DHS CFATS / EPA RMP / IEC 61511 compliance gate' });
      }
      const gate = await client.evaluateGate(facilityId);
      req.chemSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Chemical facility "${facilityId}" is ${gate.decision} under DHS CFATS / EPA RMP / IEC 61511 SIS gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify ChemSecForge Dual-Secret HMAC-SHA256 Webhooks
function chemSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyChemSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-chemsecforge-signature'];
    const ts = req.headers['x-chemsecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid ChemSecForge webhook signature: ${result.reason}` });
    }
    req.chemSecWebhook = result;
    return next();
  };
}

module.exports = {
  ChemSecForgeClient,
  validateEpaRmpId,
  validateCasNumber,
  verifyFacilityReadinessCertificate,
  verifySisAssetCertificate,
  verifyPhaReviewCertificate,
  verifyMocPatchCertificate,
  verifyIncidentClosureCertificate,
  verifySisVendorCertificate,
  verifyComplianceWaiverCertificate,
  verifyFacilityRadarCertificate,
  requireChemFacilityCleared,
  chemSecForgeWebhookMiddleware,
};
