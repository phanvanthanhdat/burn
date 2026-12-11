'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class AutoSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3108').replace(/\/$/, '');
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

  listPrograms() {
    return this._request('GET', '/api/programs');
  }

  createProgram(payload) {
    return this._request('POST', '/api/programs', payload);
  }

  evaluateGate(programId) {
    return this._request('GET', `/api/programs/${encodeURIComponent(programId)}/gate`);
  }

  certifyCsms(programId, payload) {
    return this._request('POST', `/api/programs/${encodeURIComponent(programId)}/certify-csms`, payload);
  }

  getTypeApprovalBundle(programId) {
    return this._request('GET', `/api/programs/${encodeURIComponent(programId)}/type-approval-bundle`);
  }

  createTara(payload) {
    return this._request('POST', '/api/tara', payload);
  }

  approveTara(taraId, payload) {
    return this._request('POST', `/api/tara/${encodeURIComponent(taraId)}/approve`, payload);
  }

  submitOta(payload) {
    return this._request('POST', '/api/ota', payload);
  }

  approveOta(otaId, payload) {
    return this._request('POST', `/api/ota/${encodeURIComponent(otaId)}/approve`, payload);
  }

  runRadar() {
    return this._request('POST', '/api/radar/run', {});
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyCsmsCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASCS1', jwks);
}
function verifyTaraCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASTA1', jwks);
}
function verifyOtaReleaseCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASOT1', jwks);
}
function verifySupplierCiaCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASCI1', jwks);
}
function verifyPsirtClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASPS1', jwks);
}
function verifyPentestCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASPN1', jwks);
}
function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASWA1', jwks);
}
function verifyPostureRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'ASPR1', jwks);
}

// Express Middleware: Gate OEM OTA / Vehicle Dispatch endpoints (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireVehicleTypeApprovalCleared(options = {}) {
  const client = new AutoSecForgeClient(options);
  const extractProgramId =
    options.extractProgramId ||
    ((req) => (req.params && req.params.programId) || (req.query && req.query.programId) || (req.body && req.body.programId));

  return async function autoSecGateMiddleware(req, res, next) {
    try {
      const programId = extractProgramId(req);
      if (!programId) {
        return res.status(400).json({ error: 'programId required for UNECE R155/R156 release gate' });
      }
      const gate = await client.evaluateGate(programId);
      req.autoSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Vehicle program "${programId}" is ${gate.decision} under ISO/SAE 21434 & UNECE R155/R156`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify AutoSecForge Dual-Secret HMAC-SHA256 Webhooks
function autoSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyAutoSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-autosecforge-signature'];
    const ts = req.headers['x-autosecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid AutoSecForge webhook signature: ${result.reason}` });
    }
    req.autoSecWebhook = result;
    return next();
  };
}

module.exports = {
  AutoSecForgeClient,
  verifyCsmsCertificate,
  verifyTaraCertificate,
  verifyOtaReleaseCertificate,
  verifySupplierCiaCertificate,
  verifyPsirtClosureCertificate,
  verifyPentestCertificate,
  verifyWaiverCertificate,
  verifyPostureRadarCertificate,
  requireVehicleTypeApprovalCleared,
  autoSecForgeWebhookMiddleware,
};
