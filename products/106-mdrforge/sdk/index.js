'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateUdiDi,
  validateBasicUdiDi,
  validateEudamedSrn,
  validateFdaSubmissionId,
  scanDeviceTextForPhi,
  classifyMedicalDevice,
  evaluateIso14971Risk,
  computeRegulatoryExposure,
} = require('../src/mdr-engine');

class MDRForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3106').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, routePath, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${routePath}`, init);
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      const err = new Error((json && json.message) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = json && json.error;
      err.body = json;
      throw err;
    }
    return json;
  }

  health() {
    return this.request('GET', '/api/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  listDevices() {
    return this.request('GET', '/api/devices');
  }

  createDevice(payload) {
    return this.request('POST', '/api/devices', payload);
  }

  getReleaseGate(deviceId) {
    return this.request('GET', `/api/devices/${encodeURIComponent(deviceId)}/release-gate`);
  }

  certifyTechFile(deviceId, payload) {
    return this.request('POST', `/api/devices/${encodeURIComponent(deviceId)}/certify`, payload);
  }

  getEudamedPayload(deviceId) {
    return this.request('GET', `/api/devices/${encodeURIComponent(deviceId)}/eudamed`);
  }

  getFda510kSummary(deviceId) {
    return this.request('GET', `/api/devices/${encodeURIComponent(deviceId)}/fda-510k`);
  }

  createRisk(payload) {
    return this.request('POST', '/api/risks', payload);
  }

  certifyRisk(riskId, payload) {
    return this.request('POST', `/api/risks/${encodeURIComponent(riskId)}/certify`, payload);
  }

  createSoftwareRelease(payload) {
    return this.request('POST', '/api/software-releases', payload);
  }

  certifySoftwareRelease(releaseId, payload) {
    return this.request('POST', `/api/software-releases/${encodeURIComponent(releaseId)}/certify`, payload);
  }

  createVigilance(payload) {
    return this.request('POST', '/api/vigilance', payload);
  }

  closeVigilance(reportId, payload) {
    return this.request('POST', `/api/vigilance/${encodeURIComponent(reportId)}/close`, payload);
  }

  runPostureRadar() {
    return this.request('POST', '/api/radar/run');
  }
}

// 8 Offline Ed25519 Certificate Verifiers
const verifyTechFileCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDTF1', jwks);
const verifyRiskCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDRK1', jwks);
const verifyVigilanceCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDVG1', jwks);
const verifyPsurCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDPD1', jwks);
const verifyClinicalCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDCE1', jwks);
const verifySoftwareCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDSP1', jwks);
const verifyWaiverCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDWA1', jwks);
const verifyPostureCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'MDPS1', jwks);

function requireDeviceCleared(options = {}) {
  const client = new MDRForgeClient({
    baseUrl: options.baseUrl,
    apiKey: options.apiKey,
  });
  return async function mdrGateMiddleware(req, res, next) {
    try {
      const deviceId =
        typeof options.resolveDeviceId === 'function'
          ? options.resolveDeviceId(req)
          : options.deviceId || (req.params && req.params.deviceId) || (req.headers && req.headers['x-device-id']);
      const gate = await client.getReleaseGate(deviceId);
      req.mdrGate = gate;
      if (gate.freezeActive || gate.decision === 'FROZEN') {
        res.status(423).json({
          error: 'INSPECTION_FREEZE_ACTIVE',
          message: 'Release blocked: Notified Body / FDA Inspection Freeze active',
          gate,
        });
        return;
      }
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'MDR_RELEASE_GATE_BLOCKED',
          message: 'Device blocked from market release under EU MDR / FDA QMSR gate',
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(err.status || 503).json({
        error: err.code || 'MDR_GATE_UNAVAILABLE',
        message: err.message,
      });
    }
  };
}

function mdrForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifyMdrWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body || {});
    const sig = req.headers['x-mdrforge-signature'];
    const ts = req.headers['x-mdrforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!check.valid) {
      res.status(401).json({
        error: 'INVALID_WEBHOOK_SIGNATURE',
        reason: check.reason,
      });
      return;
    }
    req.mdrWebhookVerified = check;
    next();
  };
}

module.exports = {
  MDRForgeClient,
  verifyTechFileCertificate,
  verifyRiskCertificate,
  verifyVigilanceCertificate,
  verifyPsurCertificate,
  verifyClinicalCertificate,
  verifySoftwareCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireDeviceCleared,
  mdrForgeWebhookMiddleware,
  verifyWebhookSignature,
  validateUdiDi,
  validateBasicUdiDi,
  validateEudamedSrn,
  validateFdaSubmissionId,
  scanDeviceTextForPhi,
  classifyMedicalDevice,
  evaluateIso14971Risk,
  computeRegulatoryExposure,
};
