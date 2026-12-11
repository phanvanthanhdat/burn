'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { validateUicEvn, validateRinfCorridor } = require('../src/railsec-engine');

class RailSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3112').replace(/\/$/, '');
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

  listSucs() {
    return this._request('GET', '/api/sucs');
  }

  createSuc(payload) {
    return this._request('POST', '/api/sucs', payload);
  }

  evaluateGate(sucId) {
    return this._request('GET', `/api/sucs/${encodeURIComponent(sucId)}/gate`);
  }

  certifySuc(sucId, payload) {
    return this._request('POST', `/api/sucs/${encodeURIComponent(sucId)}/certify`, payload);
  }

  getIsaSecurityCase(sucId) {
    return this._request('GET', `/api/sucs/${encodeURIComponent(sucId)}/isa-case`);
  }

  registerZone(payload) {
    return this._request('POST', '/api/zones', payload);
  }

  approveZone(zoneId, payload) {
    return this._request('POST', `/api/zones/${encodeURIComponent(zoneId)}/approve`, payload);
  }

  submitIsaRelease(payload) {
    return this._request('POST', '/api/releases', payload);
  }

  approveIsaRelease(releaseId, payload) {
    return this._request('POST', `/api/releases/${encodeURIComponent(releaseId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifySucReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSUC1', jwks);
}
function verifyZoneConduitCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSZC1', jwks);
}
function verifyIsaReleaseCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSIS1', jwks);
}
function verifyMaintenancePatchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSRM1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSIN1', jwks);
}
function verifySignallingOemCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSOE1', jwks);
}
function verifyIsaDispensationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSWA1', jwks);
}
function verifyCorridorRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'RSPR1', jwks);
}

// Express Middleware: Gate ETCS/CBTC Revenue-Service & Wayside Release Pipelines (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireRailServiceCleared(options = {}) {
  const client = new RailSecForgeClient(options);
  const extractSucId =
    options.extractSucId ||
    ((req) => (req.params && req.params.sucId) || (req.query && req.query.sucId) || (req.body && req.body.sucId));

  return async function railSecGateMiddleware(req, res, next) {
    try {
      const sucId = extractSucId(req);
      if (!sucId) {
        return res.status(400).json({ error: 'sucId required for CENELEC TS 50701 rail service release gate' });
      }
      const gate = await client.evaluateGate(sucId);
      req.railSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Rail SuC "${sucId}" is ${gate.decision} under CENELEC TS 50701 / IEC 62443 compliance gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify RailSecForge Dual-Secret HMAC-SHA256 Webhooks
function railSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyRailSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-railsecforge-signature'];
    const ts = req.headers['x-railsecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid RailSecForge webhook signature: ${result.reason}` });
    }
    req.railSecWebhook = result;
    return next();
  };
}

module.exports = {
  RailSecForgeClient,
  validateUicEvn,
  validateRinfCorridor,
  verifySucReadinessCertificate,
  verifyZoneConduitCertificate,
  verifyIsaReleaseCertificate,
  verifyMaintenancePatchCertificate,
  verifyIncidentClosureCertificate,
  verifySignallingOemCertificate,
  verifyIsaDispensationCertificate,
  verifyCorridorRadarCertificate,
  requireRailServiceCleared,
  railSecForgeWebhookMiddleware,
};
