'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  validateFabEquipmentId,
  validateSemiLotId,
  validateSiteRegistrationId,
} = require('../src/semisec-engine');

class SemiSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3119').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async _request(method, routePath, body = null) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${routePath}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!res.ok) {
      const err = new Error((data && data.message) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data && data.error ? data.error : 'HTTP_ERROR';
      err.body = data;
      throw err;
    }
    return data;
  }

  health() {
    return this._request('GET', '/api/health');
  }

  jwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  overview() {
    return this._request('GET', '/api/overview');
  }

  listFabs() {
    return this._request('GET', '/api/fabs');
  }

  getFab(fabId) {
    return this._request('GET', `/api/fabs/${encodeURIComponent(fabId)}`);
  }

  getFabGate(fabId) {
    return this._request('GET', `/api/fabs/${encodeURIComponent(fabId)}/gate`);
  }

  getRegulatoryDossier(fabId) {
    return this._request('GET', `/api/exports/fabs/${encodeURIComponent(fabId)}/dossier.json`);
  }

  runRadar(force = false) {
    return this._request('POST', '/api/radar/run', { force: Boolean(force) });
  }
}

function verifyFabCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMFB1');
}
function verifyToolCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMTL1');
}
function verifyMfeiCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMMF1');
}
function verifyPatchCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMPT1');
}
function verifyIncidentCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMIN1');
}
function verifyVendorCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMVN1');
}
function verifyWaiverCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMWA1');
}
function verifyRadarCertificate(token, jwks) {
  return verifyEd25519Certificate(token, jwks, 'SMPR1');
}

function requireFabCleared(options = {}) {
  const client = options.client || new SemiSecForgeClient(options);
  const fabIdResolver =
    typeof options.fabId === 'function'
      ? options.fabId
      : (req) =>
          options.fabId ||
          (req.params && req.params.fabId) ||
          (req.headers && req.headers['x-semisec-fab-id']);

  return async function semiSecForgeFabGateMiddleware(req, res, next) {
    try {
      const fabId = fabIdResolver(req);
      if (!fabId) {
        res.status(400).json({ error: 'FAB_ID_REQUIRED', message: 'Missing fabId for SEMI E187/E188 gate' });
        return;
      }
      const gate = await client.getFabGate(fabId);
      req.semiSecGate = gate;
      if (gate.gateStatus === 'FROZEN') {
        res.status(423).json({
          error: 'CLEANROOM_MOVEIN_FROZEN',
          message: 'Cleanroom tool move-in blocked: global semiconductor security freeze active',
          gate,
        });
        return;
      }
      if (!gate.cleared) {
        res.status(451).json({
          error: 'SEMI_E187_E188_GATE_BLOCKED',
          message: `Cleanroom move-in blocked by SEMI E187/E188 compliance gate (${gate.blockers.length} blockers)`,
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(err.status || 502).json({
        error: err.code || 'SEMISEC_GATE_ERROR',
        message: err.message,
      });
    }
  };
}

function semiSecForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxSkewSeconds = options.maxSkewSeconds || 300;
  return function verifySemiSecWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
        ? req.rawBody.toString('utf8')
        : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body || {});
    const sig = req.headers && (req.headers['x-semisecforge-signature'] || req.headers['X-SemiSecForge-Signature']);
    const ts = req.headers && (req.headers['x-semisecforge-timestamp'] || req.headers['X-SemiSecForge-Timestamp']);
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, maxSkewSeconds);
    if (!check.valid) {
      res.status(401).json({
        error: 'INVALID_WEBHOOK_SIGNATURE',
        reason: check.reason,
      });
      return;
    }
    req.semiSecWebhookVerified = check;
    next();
  };
}

module.exports = {
  SemiSecForgeClient,
  validateFabEquipmentId,
  validateSemiLotId,
  validateSiteRegistrationId,
  verifyEd25519Certificate,
  verifyFabCertificate,
  verifyToolCertificate,
  verifyMfeiCertificate,
  verifyPatchCertificate,
  verifyIncidentCertificate,
  verifyVendorCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireFabCleared,
  semiSecForgeWebhookMiddleware,
};
