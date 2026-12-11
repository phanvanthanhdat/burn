'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class AvSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3109').replace(/\/$/, '');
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

  certifyIsms(programId, payload) {
    return this._request('POST', `/api/programs/${encodeURIComponent(programId)}/certify-isms`, payload);
  }

  getCertificationBundle(programId) {
    return this._request('GET', `/api/programs/${encodeURIComponent(programId)}/certification-bundle`);
  }

  createSra(payload) {
    return this._request('POST', '/api/sra', payload);
  }

  approveSra(sraId, payload) {
    return this._request('POST', `/api/sra/${encodeURIComponent(sraId)}/approve`, payload);
  }

  submitFls(payload) {
    return this._request('POST', '/api/fls', payload);
  }

  approveFls(flsId, payload) {
    return this._request('POST', `/api/fls/${encodeURIComponent(flsId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyIsmsCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVIS1', jwks);
}
function verifySraCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVSR1', jwks);
}
function verifyFlsReleaseCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVFL1', jwks);
}
function verifySupplierCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVSP1', jwks);
}
function verifyOccurrenceClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVOC1', jwks);
}
function verifyPentestCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVPT1', jwks);
}
function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVWA1', jwks);
}
function verifyPostureRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'AVPR1', jwks);
}

// Express Middleware: Gate Airborne FLS / Aircraft Dispatch endpoints (200 PASS, 451 BLOCKED, 423 FROZEN)
function requireAirworthinessCleared(options = {}) {
  const client = new AvSecForgeClient(options);
  const extractProgramId =
    options.extractProgramId ||
    ((req) => (req.params && req.params.programId) || (req.query && req.query.programId) || (req.body && req.body.programId));

  return async function avSecGateMiddleware(req, res, next) {
    try {
      const programId = extractProgramId(req);
      if (!programId) {
        return res.status(400).json({ error: 'programId required for EASA Part-IS & DO-355 airworthiness release gate' });
      }
      const gate = await client.evaluateGate(programId);
      req.avSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Aircraft program "${programId}" is ${gate.decision} under EASA Part-IS & DO-326A/DO-355`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify AvSecForge Dual-Secret HMAC-SHA256 Webhooks
function avSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyAvSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-avsecforge-signature'];
    const ts = req.headers['x-avsecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid AvSecForge webhook signature: ${result.reason}` });
    }
    req.avSecWebhook = result;
    return next();
  };
}

module.exports = {
  AvSecForgeClient,
  verifyIsmsCertificate,
  verifySraCertificate,
  verifyFlsReleaseCertificate,
  verifySupplierCertificate,
  verifyOccurrenceClosureCertificate,
  verifyPentestCertificate,
  verifyWaiverCertificate,
  verifyPostureRadarCertificate,
  requireAirworthinessCleared,
  avSecForgeWebhookMiddleware,
};
