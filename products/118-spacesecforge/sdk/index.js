'use strict';

const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateNoradCatId,
  validateCosparId,
  validateSpaceFilingId,
} = require('../src/spacesec-engine');

class SpaceSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3118').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, reqPath, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${reqPath}`, init);
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    if (!res.ok) {
      const msg = json && json.error ? json.error.message : `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = json && json.error ? json.error.code : 'HTTP_ERROR';
      err.body = json;
      throw err;
    }
    return json !== null ? json : text;
  }

  getHealth() {
    return this.request('GET', '/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  listMissions() {
    return this.request('GET', '/api/missions');
  }

  getMission(missionId) {
    return this.request('GET', `/api/missions/${encodeURIComponent(missionId)}`);
  }

  getMissionGate(missionId) {
    return this.request('GET', `/api/missions/${encodeURIComponent(missionId)}/gate`);
  }

  getDossier(missionId) {
    return this.request('GET', `/api/exports/dossier.json?missionId=${encodeURIComponent(missionId)}`);
  }

  runRadar(force = false) {
    return this.request('POST', '/api/radar/run', { force: Boolean(force) });
  }
}

const verifyMissionCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPMS1', jwks);
const verifySpaceAssetCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPSD1', jwks);
const verifySpaceAuditCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPAU1', jwks);
const verifyUplinkCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPUP1', jwks);
const verifyIncidentCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPIN1', jwks);
const verifyVendorCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPVN1', jwks);
const verifyWaiverCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPWA1', jwks);
const verifyRadarCertificate = (token, jwks) => verifyCertificateWithJwks(token, 'SPPR1', jwks);

function requireMissionCleared(options = {}) {
  const client = options.client || new SpaceSecForgeClient(options);
  const resolveMissionId = options.resolveMissionId || ((req) => (req.params && req.params.missionId) || (req.headers && req.headers['x-mission-id']) || options.missionId);

  return async function spaceSecForgeGateMiddleware(req, res, next) {
    try {
      const missionId = resolveMissionId(req);
      const gate = await client.getMissionGate(missionId);
      req.spaceSecGate = gate;
      if (gate.decision === 'FROZEN') {
        return res.status(423).json({
          error: {
            code: 'SPACE_OPERATIONS_FROZEN',
            message: 'Global Orbital RF Uplink Freeze is active',
            gate,
          },
        });
      }
      if (gate.decision !== 'PASS') {
        return res.status(451).json({
          error: {
            code: 'ORBITAL_COMPLIANCE_BLOCKED',
            message: `Space mission "${missionId}" failed SPD-5 / CCSDS SDLS operational gate`,
            gate,
          },
        });
      }
      return next();
    } catch (err) {
      return res.status(err.status || 502).json({
        error: {
          code: err.code || 'GATE_CHECK_FAILED',
          message: err.message,
        },
      });
    }
  };
}

function spaceSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret].filter(Boolean);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifySpaceSecWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-spacesecforge-signature'];
    const ts = req.headers['x-spacesecforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!check.valid) {
      return res.status(401).json({
        error: {
          code: 'INVALID_WEBHOOK_SIGNATURE',
          message: `SpaceSecForge webhook verification failed: ${check.reason}`,
        },
      });
    }
    req.spaceSecWebhookVerified = check;
    return next();
  };
}

module.exports = {
  SpaceSecForgeClient,
  validateNoradCatId,
  validateCosparId,
  validateSpaceFilingId,
  verifyCertificateWithJwks,
  verifyMissionCertificate,
  verifySpaceAssetCertificate,
  verifySpaceAuditCertificate,
  verifyUplinkCertificate,
  verifyIncidentCertificate,
  verifyVendorCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireMissionCleared,
  spaceSecForgeWebhookMiddleware,
};
