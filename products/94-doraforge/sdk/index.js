'use strict';

const crypto = require('node:crypto');
const { verifyCertificateOffline } = require('../src/security');

class DORAForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3094').replace(/\/+$/, '');
    this.role = options.role || 'ADMIN';
    this.actorId = options.actorId || 'sdk_client';
    this.memberStateScope = options.memberStateScope || null;
  }

  async request(method, reqPath, body) {
    const headers = {
      'x-role': this.role,
      'x-actor-id': this.actorId,
    };
    if (this.memberStateScope) headers['x-member-state-scope'] = this.memberStateScope;
    const init = { method, headers };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${reqPath}`, init);
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data && data.code;
      err.payload = data;
      throw err;
    }
    return data;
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

  validateLei(lei) {
    return this.request('POST', '/api/validate/lei', { lei });
  }

  lintContract(payload) {
    return this.request('POST', '/api/calc/lint-contract', payload);
  }

  classifyIncident(payload) {
    return this.request('POST', '/api/calc/classify-incident', payload);
  }

  checkDoraGate({ entityId, contractId } = {}) {
    const params = new URLSearchParams();
    if (entityId) params.set('entityId', entityId);
    if (contractId) params.set('contractId', contractId);
    const qs = params.toString();
    return this.request('GET', `/api/dora-gate${qs ? `?${qs}` : ''}`);
  }

  listRoiFilings() {
    return this.request('GET', '/api/roi');
  }

  listIncidents() {
    return this.request('GET', '/api/incidents');
  }

  listTlptExercises() {
    return this.request('GET', '/api/tlpt');
  }
}

function verifyRoiCertificate(certStr, jwks) {
  return verifyCertificateOffline(certStr, 'DRRI1', jwks);
}

function verifyIncidentCertificate(certStr, jwks) {
  return verifyCertificateOffline(certStr, 'DRIN1', jwks);
}

function verifyTlptCertificate(certStr, jwks) {
  return verifyCertificateOffline(certStr, 'DRTL1', jwks);
}

function verifyWaiverCertificate(certStr, jwks) {
  return verifyCertificateOffline(certStr, 'DRWA1', jwks);
}

function verifyPostureCertificate(certStr, jwks) {
  return verifyCertificateOffline(certStr, 'DRPS1', jwks);
}

function requireDoraCompliant(options = {}) {
  const client = options.client || new DORAForgeClient({ baseUrl: options.baseUrl });
  const resolver =
    options.resolveTarget ||
    ((req) => ({
      entityId: (req.query && req.query.entityId) || (req.params && req.params.entityId),
      contractId: (req.query && req.query.contractId) || (req.params && req.params.contractId),
    }));

  return async function doraComplianceGateMiddleware(req, res, next) {
    try {
      const target = resolver(req) || {};
      const gate = await client.checkDoraGate(target);
      req.doraGate = gate;
      if (gate.decision !== 'PASS') {
        const status = gate.frozen ? 423 : 451;
        return res.status(status).json({
          error: 'Blocked by EU DORA (2022/2554) Operational Resilience Gate',
          code: gate.frozen ? 'SUPERVISORY_FREEZE_ACTIVE' : 'DORA_COMPLIANCE_BLOCKED',
          gate,
        });
      }
      return next();
    } catch (err) {
      return res.status(503).json({
        error: `DORAForge gate unavailable: ${err.message}`,
        code: 'DORA_GATE_UNAVAILABLE',
      });
    }
  };
}

function verifyWebhookSignature(rawBody, signatureHeader, secrets) {
  const secretList = Array.isArray(secrets) ? secrets : [secrets];
  const parts = String(signatureHeader || '').split(',');
  const kv = {};
  for (const p of parts) {
    const [k, v] = p.split('=');
    if (k && v) kv[k.trim()] = v.trim();
  }
  if (!kv.t || !kv.v1) return false;
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  const candidateSigs = [kv.v1, kv.v1_prev].filter(Boolean);
  for (const secret of secretList) {
    if (!secret) continue;
    const expected = crypto.createHmac('sha256', secret).update(`${kv.t}.${bodyStr}`).digest('hex');
    const expBuf = Buffer.from(expected, 'hex');
    for (const sig of candidateSigs) {
      try {
        const actBuf = Buffer.from(sig, 'hex');
        if (actBuf.length === expBuf.length && crypto.timingSafeEqual(actBuf, expBuf)) {
          return true;
        }
      } catch {
        // ignore invalid hex
      }
    }
  }
  return false;
}

function doraForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  return function verifyDoraWebhook(req, res, next) {
    const sigHeader = req.headers && (req.headers['x-doraforge-signature'] || req.headers['X-DORAForge-Signature']);
    const rawBody = req.rawBody !== undefined ? req.rawBody : typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    if (!verifyWebhookSignature(rawBody, sigHeader, secrets)) {
      return res.status(401).json({
        error: 'Invalid or tampered DORAForge webhook HMAC signature',
        code: 'INVALID_WEBHOOK_SIGNATURE',
      });
    }
    return next();
  };
}

module.exports = {
  DORAForgeClient,
  verifyRoiCertificate,
  verifyIncidentCertificate,
  verifyTlptCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireDoraCompliant,
  verifyWebhookSignature,
  doraForgeWebhookMiddleware,
};
