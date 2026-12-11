'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateFdaSubmissionId,
  validateUdiDi,
  validateMds2DocId,
  computeGs1Gtin14CheckDigit,
} = require('../src/medsec-engine');

class MedSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3124').replace(/\/$/, '');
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
  listDevices() { return this._request('GET', '/api/devices'); }
  createDevice(payload) { return this._request('POST', '/api/devices', payload); }
  evaluateGate(deviceLineId) { return this._request('GET', `/api/devices/${encodeURIComponent(deviceLineId)}/gate`); }
  certifyDevice(deviceLineId, payload) { return this._request('POST', `/api/devices/${encodeURIComponent(deviceLineId)}/certify`, payload); }
  getDossier(deviceLineId) { return this._request('GET', `/api/devices/${encodeURIComponent(deviceLineId)}/dossier`); }
  runRadar(payload = {}) { return this._request('POST', '/api/radar/run', payload); }
}

function verifyDeviceLineCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSDL1', jwks); }
function verifyIomtNodeCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSND1', jwks); }
function verifySbomPackageCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSSB1', jwks); }
function verifyKevPatchCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSKV1', jwks); }
function verifyMedWatchIncidentCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSIN1', jwks); }
function verifySoupVendorCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSSP1', jwks); }
function verifyMedSecWaiverCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSWA1', jwks); }
function verifyMedSecRadarCertificate(token, jwks) { return verifyCertificateWithJwks(token, 'MSRD1', jwks); }

function requireMedicalDeviceCleared(options = {}) {
  const client = new MedSecForgeClient(options);
  const extractDeviceLineId =
    options.extractDeviceLineId ||
    ((req) => (req.params && req.params.deviceLineId) || (req.query && req.query.deviceLineId) || (req.body && req.body.deviceLineId));

  return async function medSecGateMiddleware(req, res, next) {
    try {
      const deviceLineId = extractDeviceLineId(req);
      if (!deviceLineId) {
        return res.status(400).json({ error: 'deviceLineId required for FDA §524B / EU MDR clinical gate' });
      }
      const gate = await client.evaluateGate(deviceLineId);
      req.medSecGate = gate;
      if (gate.decision === 'PASS') return next();
      const status = gate.decision === 'FROZEN' ? 423 : 451;
      return res.status(status).json({
        error: `Medical device line "${deviceLineId}" is ${gate.decision} under FDA §524B / EU MDR gate`,
        decision: gate.decision,
        blockers: gate.blockers,
      });
    } catch (err) {
      return res.status(err.status || 502).json({ error: err.message });
    }
  };
}

function medSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyMedSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-medsecforge-signature'];
    const ts = req.headers['x-medsecforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: `Invalid MedSecForge webhook signature: ${result.reason}` });
    }
    req.medSecWebhook = result;
    return next();
  };
}

module.exports = {
  MedSecForgeClient,
  validateFdaSubmissionId,
  validateUdiDi,
  validateMds2DocId,
  computeGs1Gtin14CheckDigit,
  verifyDeviceLineCertificate,
  verifyIomtNodeCertificate,
  verifySbomPackageCertificate,
  verifyKevPatchCertificate,
  verifyMedWatchIncidentCertificate,
  verifySoupVendorCertificate,
  verifyMedSecWaiverCertificate,
  verifyMedSecRadarCertificate,
  requireMedicalDeviceCleared,
  medSecForgeWebhookMiddleware,
};
