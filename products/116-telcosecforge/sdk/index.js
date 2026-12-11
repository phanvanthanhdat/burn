'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { validateAsn, validatePlmnId, validateFccFrn } = require('../src/telcosec-engine');

class TelcoSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3116').replace(/\/$/, '');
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

  listNetworks() {
    return this._request('GET', '/api/networks');
  }

  createNetwork(payload) {
    return this._request('POST', '/api/networks', payload);
  }

  evaluateGate(networkId) {
    return this._request('GET', `/api/networks/${encodeURIComponent(networkId)}/gate`);
  }

  certifyNetwork(networkId, payload) {
    return this._request('POST', `/api/networks/${encodeURIComponent(networkId)}/certify`, payload);
  }

  getDossier(networkId) {
    return this._request('GET', `/api/networks/${encodeURIComponent(networkId)}/dossier`);
  }

  registerNode(payload) {
    return this._request('POST', '/api/network-nodes', payload);
  }

  approveNode(nodeId, payload) {
    return this._request('POST', `/api/network-nodes/${encodeURIComponent(nodeId)}/approve`, payload);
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
function verifyNetworkReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSNW1', jwks);
}
function verifyNetworkNodeCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSND1', jwks);
}
function verifyComplianceAuditCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSAU1', jwks);
}
function verifyChangePatchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSCH1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSIN1', jwks);
}
function verifyRanCoreVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSVN1', jwks);
}
function verifyComplianceWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSWA1', jwks);
}
function verifyCarrierRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'TSPR1', jwks);
}

// Express Middleware: Gate Telecom Core / BGP / 5G Deployments (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireTelcoNetworkCleared(options = {}) {
  const client = new TelcoSecForgeClient(options);
  const extractNetworkId =
    options.extractNetworkId ||
    ((req) =>
      (req.params && req.params.networkId) ||
      (req.query && req.query.networkId) ||
      (req.body && req.body.networkId));

  return async function telcoSecGateMiddleware(req, res, next) {
    try {
      const networkId = extractNetworkId(req);
      if (!networkId) {
        return res.status(400).json({ error: 'networkId required for UK TSA / EU 5G / US FCC CPNI & BGP RPKI gate' });
      }
      const gate = await client.evaluateGate(networkId);
      req.telcoSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Telecom network "${networkId}" is ${gate.decision} under UK TSA / EU 5G Toolbox / FCC BGP RPKI gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify TelcoSecForge Dual-Secret HMAC-SHA256 Webhooks
function telcoSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyTelcoSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-telcosecforge-signature'];
    const ts = req.headers['x-telcosecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid TelcoSecForge webhook signature: ${result.reason}` });
    }
    req.telcoSecWebhook = result;
    return next();
  };
}

module.exports = {
  TelcoSecForgeClient,
  validateAsn,
  validatePlmnId,
  validateFccFrn,
  verifyNetworkReadinessCertificate,
  verifyNetworkNodeCertificate,
  verifyComplianceAuditCertificate,
  verifyChangePatchCertificate,
  verifyIncidentClosureCertificate,
  verifyRanCoreVendorCertificate,
  verifyComplianceWaiverCertificate,
  verifyCarrierRadarCertificate,
  requireTelcoNetworkCleared,
  telcoSecForgeWebhookMiddleware,
};
