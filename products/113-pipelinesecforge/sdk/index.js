'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { validatePhmsaOpid, validateApi1164ZoneId } = require('../src/pipesec-engine');

class PipeSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3113').replace(/\/$/, '');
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

  listCorridors() {
    return this._request('GET', '/api/corridors');
  }

  createCorridor(payload) {
    return this._request('POST', '/api/corridors', payload);
  }

  evaluateGate(corridorId) {
    return this._request('GET', `/api/corridors/${encodeURIComponent(corridorId)}/gate`);
  }

  certifyCorridor(corridorId, payload) {
    return this._request('POST', `/api/corridors/${encodeURIComponent(corridorId)}/certify`, payload);
  }

  getTsaDossier(corridorId) {
    return this._request('GET', `/api/corridors/${encodeURIComponent(corridorId)}/tsa-dossier`);
  }

  registerCcs(payload) {
    return this._request('POST', '/api/ccs', payload);
  }

  approveCcs(ccsId, payload) {
    return this._request('POST', `/api/ccs/${encodeURIComponent(ccsId)}/approve`, payload);
  }

  submitAssessment(payload) {
    return this._request('POST', '/api/assessments', payload);
  }

  approveAssessment(assessmentId, payload) {
    return this._request('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/approve`, payload);
  }

  runRadar(payload = {}) {
    return this._request('POST', '/api/radar/run', payload);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifyCorridorReadinessCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSCR1', jwks);
}
function verifyCcsSegmentationCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSCS1', jwks);
}
function verifyCapAssessmentCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSCP1', jwks);
}
function verifyOtAccessPatchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSOT1', jwks);
}
function verifyIncidentClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSIN1', jwks);
}
function verifyScadaVendorCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSVN1', jwks);
}
function verifyAlternativeMeasureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSWA1', jwks);
}
function verifyCorridorRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, 'PSPR1', jwks);
}

// Express Middleware: Gate SCADA Change / Dispatch Pipelines (200 PASS, 451 BLOCKED, 423 FROZEN)
function requirePipelineCleared(options = {}) {
  const client = new PipeSecForgeClient(options);
  const extractCorridorId =
    options.extractCorridorId ||
    ((req) =>
      (req.params && req.params.corridorId) ||
      (req.query && req.query.corridorId) ||
      (req.body && req.body.corridorId));

  return async function pipeSecGateMiddleware(req, res, next) {
    try {
      const corridorId = extractCorridorId(req);
      if (!corridorId) {
        return res.status(400).json({ error: 'corridorId required for TSA SD Pipeline-2021-02E compliance gate' });
      }
      const gate = await client.evaluateGate(corridorId);
      req.pipeSecGate = gate;
      if (gate.decision === 'PASS') {
        return next();
      }
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Pipeline corridor "${corridorId}" is ${gate.decision} under TSA SD Pipeline-2021-02E / API 1164 gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

// Express Middleware: Verify PipeSecForge Dual-Secret HMAC-SHA256 Webhooks
function pipeSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyPipeSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-pipesecforge-signature'];
    const ts = req.headers['x-pipesecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid PipeSecForge webhook signature: ${result.reason}` });
    }
    req.pipeSecWebhook = result;
    return next();
  };
}

module.exports = {
  PipeSecForgeClient,
  validatePhmsaOpid,
  validateApi1164ZoneId,
  verifyCorridorReadinessCertificate,
  verifyCcsSegmentationCertificate,
  verifyCapAssessmentCertificate,
  verifyOtAccessPatchCertificate,
  verifyIncidentClosureCertificate,
  verifyScadaVendorCertificate,
  verifyAlternativeMeasureCertificate,
  verifyCorridorRadarCertificate,
  requirePipelineCleared,
  pipeSecForgeWebhookMiddleware,
};
