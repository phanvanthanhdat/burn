'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { validateEpaPwsid, validateNpdesPermitId } = require('../src/watersec-engine');

class WaterSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3114').replace(/\/$/, '');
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

  listUtilities() {
    return this._request('GET', '/api/utilities');
  }

  createUtility(payload) {
    return this._request('POST', '/api/utilities', payload);
  }

  evaluateGate(utilityId) {
    return this._request('GET', `/api/utilities/${encodeURIComponent(utilityId)}/gate`);
  }

  certifyUtility(utilityId, payload) {
    return this._request('POST', `/api/utilities/${encodeURIComponent(utilityId)}/certify`, payload);
  }

  getEpaDossier(utilityId) {
    return this._request('GET', `/api/utilities/${encodeURIComponent(utilityId)}/epa-dossier`);
  }

  registerOtAsset(payload) {
    return this._request('POST', '/api/assets', payload);
  }

  approveOtAsset(assetId, payload) {
    return this._request('POST', `/api/assets/${encodeURIComponent(assetId)}/approve`, payload);
  }

  submitSurvey(payload) {
    return this._request('POST', '/api/surveys', payload);
  }

  approveSurvey(surveyId, payload) {
    return this._request('POST', `/api/surveys/${encodeURIComponent(surveyId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyUtilityReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSUT1', jwks);
}
function verifyChemDosingAssetCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSOT1', jwks);
}
function verifySanitarySurveyCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSSV1', jwks);
}
function verifyOtAccessPatchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSAC1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSIN1', jwks);
}
function verifyScadaIntegratorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSVN1', jwks);
}
function verifyComplianceScheduleCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSWA1', jwks);
}
function verifyUtilityRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'WSPR1', jwks);
}

// Express Middleware: Gate Water SCADA / Chemical-Dosing Change Deployments (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireWaterUtilityCleared(options = {}) {
  const client = new WaterSecForgeClient(options);
  const extractUtilityId =
    options.extractUtilityId ||
    ((req) =>
      (req.params && req.params.utilityId) ||
      (req.query && req.query.utilityId) ||
      (req.body && req.body.utilityId));

  return async function waterSecGateMiddleware(req, res, next) {
    try {
      const utilityId = extractUtilityId(req);
      if (!utilityId) {
        return res.status(400).json({ error: 'utilityId required for US EPA AWIA §2013 / SDWA compliance gate' });
      }
      const gate = await client.evaluateGate(utilityId);
      req.waterSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Water utility "${utilityId}" is ${gate.decision} under US EPA AWIA §2013 / Sanitary Survey gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify WaterSecForge Dual-Secret HMAC-SHA256 Webhooks
function waterSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyWaterSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-watersecforge-signature'];
    const ts = req.headers['x-watersecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid WaterSecForge webhook signature: ${result.reason}` });
    }
    req.waterSecWebhook = result;
    return next();
  };
}

module.exports = {
  WaterSecForgeClient,
  validateEpaPwsid,
  validateNpdesPermitId,
  verifyUtilityReadinessCertificate,
  verifyChemDosingAssetCertificate,
  verifySanitarySurveyCertificate,
  verifyOtAccessPatchCertificate,
  verifyIncidentClosureCertificate,
  verifyScadaIntegratorCertificate,
  verifyComplianceScheduleCertificate,
  verifyUtilityRadarCertificate,
  requireWaterUtilityCleared,
  waterSecForgeWebhookMiddleware,
};
