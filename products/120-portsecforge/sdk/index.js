'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateUnLocode,
  validateImoGisisId,
  validateUscgFspId,
} = require('../src/portsec-engine');

class PortSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3120').replace(/\/$/, '');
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

  listTerminals() {
    return this._request('GET', '/api/terminals');
  }

  createTerminal(payload) {
    return this._request('POST', '/api/terminals', payload);
  }

  evaluateGate(terminalId) {
    return this._request('GET', `/api/terminals/${encodeURIComponent(terminalId)}/gate`);
  }

  certifyTerminal(terminalId, payload) {
    return this._request('POST', `/api/terminals/${encodeURIComponent(terminalId)}/certify`, payload);
  }

  getDossier(terminalId) {
    return this._request('GET', `/api/terminals/${encodeURIComponent(terminalId)}/dossier`);
  }

  registerOtAsset(payload) {
    return this._request('POST', '/api/ot-assets', payload);
  }

  approveOtAsset(assetId, payload) {
    return this._request('POST', `/api/ot-assets/${encodeURIComponent(assetId)}/approve`, payload);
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
function verifyTerminalReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTPF1', jwks);
}
function verifyOtAssetCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTOT1', jwks);
}
function verifyCspAuditCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTAU1', jwks);
}
function verifyRemotePatchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTRM1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTIN1', jwks);
}
function verifyCraneVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTVN1', jwks);
}
function verifyCompensatingWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTWA1', jwks);
}
function verifyFleetRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PTPR1', jwks);
}

// Express Middleware: Gate Maritime Terminal Berth/Crane TOS Releases (200 PASS, 451 BLOCKED, 423 FROZEN)
function requirePortTerminalCleared(options = {}) {
  const client = new PortSecForgeClient(options);
  const extractTerminalId =
    options.extractTerminalId ||
    ((req) =>
      (req.params && req.params.terminalId) ||
      (req.query && req.query.terminalId) ||
      (req.body && req.body.terminalId));

  return async function portSecGateMiddleware(req, res, next) {
    try {
      const terminalId = extractTerminalId(req);
      if (!terminalId) {
        return res.status(400).json({ error: 'terminalId required for USCG MTSA 33 CFR 101 Subpart F / ISPS gate' });
      }
      const gate = await client.evaluateGate(terminalId);
      req.portSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Maritime terminal "${terminalId}" is ${gate.decision} under USCG MTSA 33 CFR 101 Subpart F / MARSEC 105-4 gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify PortSecForge Dual-Secret HMAC-SHA256 Webhooks
function portSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyPortSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-portsecforge-signature'];
    const ts = req.headers['x-portsecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid PortSecForge webhook signature: ${result.reason}` });
    }
    req.portSecWebhook = result;
    return next();
  };
}

module.exports = {
  PortSecForgeClient,
  validateUnLocode,
  validateImoGisisId,
  validateUscgFspId,
  verifyTerminalReadinessCertificate,
  verifyOtAssetCertificate,
  verifyCspAuditCertificate,
  verifyRemotePatchCertificate,
  verifyIncidentClosureCertificate,
  verifyCraneVendorCertificate,
  verifyCompensatingWaiverCertificate,
  verifyFleetRadarCertificate,
  requirePortTerminalCleared,
  portSecForgeWebhookMiddleware,
};
