'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateDdtcCode,
  validateUsmlOrEccn,
  validateCageCode,
  isProscribed1261Country,
} = require('../src/itar-engine');

class ITARForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3122').replace(/\/$/, '');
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

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this._request('GET', '/api/overview'); }
  listPrograms() { return this._request('GET', '/api/programs'); }
  createProgram(payload) { return this._request('POST', '/api/programs', payload); }
  evaluateGate(programId) { return this._request('GET', `/api/programs/${encodeURIComponent(programId)}/gate`); }
  certifyProgram(programId, payload) { return this._request('POST', `/api/programs/${encodeURIComponent(programId)}/certify`, payload); }
  getDossier(programId) { return this._request('GET', `/api/programs/${encodeURIComponent(programId)}/dossier`); }
  runRadar(payload = {}) { return this._request('POST', '/api/radar/run', payload); }
}

function verifyProgramReadinessCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITPR1', jwks); }
function verifyEnclaveCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITEN1', jwks); }
function verifyTcpAuditCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITAU1', jwks); }
function verifyDeemedExportCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITDE1', jwks); }
function verifyVsdIncidentCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITIN1', jwks); }
function verifyDefenseVendorCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITVN1', jwks); }
function verifyExportWaiverCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITWA1', jwks); }
function verifyExportRadarCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'ITRD1', jwks); }

function requireItarExportCleared(options = {}) {
  const client = new ITARForgeClient(options);
  const extractProgramId =
    options.extractProgramId ||
    ((req) => (req.params && req.params.programId) || (req.query && req.query.programId) || (req.body && req.body.programId));

  return async function itarGateMiddleware(req, res, next) {
    try {
      const programId = extractProgramId(req);
      if (!programId) {
        return res.status(400).json({ error: 'programId required for US ITAR / EAR technical data gate' });
      }
      const gate = await client.evaluateGate(programId);
      req.itarGate = gate;
      if (gate.decision === 'PASS') return next();
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Export program "${programId}" is ${gate.decision} under US ITAR / EAR gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

function itarForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyItarWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-itarforge-signature'];
    const ts = req.headers['x-itarforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid ITARForge webhook signature: ${result.reason}` });
    }
    req.itarWebhook = result;
    return next();
  };
}

module.exports = {
  ITARForgeClient,
  validateDdtcCode,
  validateUsmlOrEccn,
  validateCageCode,
  isProscribed1261Country,
  verifyProgramReadinessCertificate,
  verifyEnclaveCertificate,
  verifyTcpAuditCertificate,
  verifyDeemedExportCertificate,
  verifyVsdIncidentCertificate,
  verifyDefenseVendorCertificate,
  verifyExportWaiverCertificate,
  verifyExportRadarCertificate,
  requireItarExportCleared,
  itarForgeWebhookMiddleware,
};
