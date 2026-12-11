'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

class LienForgeClient {
  constructor({ baseUrl, apiKey }) {
    this.baseUrl = String(baseUrl || 'http://localhost:3084').replace(/\/$/, '');
    this.apiKey = apiKey || '';
  }

  async _request(method, endpoint, body = null, { raw = false } = {}) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    if (raw) {
      const text = Buffer.from(await res.arrayBuffer()).toString('utf8');
      if (!res.ok) {
        const err = new Error(text || `HTTP ${res.status}`);
        err.status = res.status;
        throw err;
      }
      return text;
    }
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.message || data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.error;
      err.details = data.details;
      throw err;
    }
    return data;
  }

  getHealth() {
    return this._request('GET', '/api/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  listStatutes() {
    return this._request('GET', '/api/statutes');
  }

  calculateDeadlines(input) {
    return this._request('POST', '/api/statutes/deadlines', input);
  }

  lintSubcontract(input) {
    return this._request('POST', '/api/statutes/lint', input);
  }

  listProjects() {
    return this._request('GET', '/api/projects');
  }

  createProject(input) {
    return this._request('POST', '/api/projects', input);
  }

  registerSubcontract(input) {
    return this._request('POST', '/api/subcontracts', input);
  }

  issueNotice(input) {
    return this._request('POST', '/api/notices', input);
  }

  certifyNotice(noticeId) {
    return this._request('POST', `/api/notices/${encodeURIComponent(noticeId)}/certify`, {});
  }

  submitPayApplication(input) {
    return this._request('POST', '/api/pay-apps', input);
  }

  clearPayAppPayment(payAppId, paymentClearanceRef) {
    return this._request('POST', `/api/pay-apps/${encodeURIComponent(payAppId)}/clear-payment`, { paymentClearanceRef });
  }

  submitLienWaiver(input) {
    return this._request('POST', '/api/waivers', input);
  }

  approveLienWaiver(waiverId) {
    return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, {});
  }

  prepareDraw(input) {
    return this._request('POST', '/api/draws/prepare', input);
  }

  certifyDraw(drawId) {
    return this._request('POST', `/api/draws/${encodeURIComponent(drawId)}/certify`, {});
  }

  getDrawGate({ projectId, projectCode, drawNumber = 1 }) {
    const q = new URLSearchParams();
    if (projectId) q.set('projectId', projectId);
    if (projectCode) q.set('projectCode', projectCode);
    q.set('drawNumber', String(drawNumber));
    return this._request('GET', `/api/gate/draw?${q.toString()}`);
  }

  runRadar({ force = false } = {}) {
    return this._request('POST', '/api/radar/run', { force });
  }

  exportProjectsCsv() {
    return this._request('GET', '/api/exports/projects.csv', null, { raw: true });
  }

  exportDrawDossier(drawId) {
    return this._request('GET', `/api/exports/draw-dossier/${encodeURIComponent(drawId)}`, null, { raw: true });
  }
}

function verifyNtoCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'LFNW1');
}

function verifyLienWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'LFWV1');
}

function verifyDrawPackageCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'LFDR1');
}

function verifyExceptionWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'LFWA1');
}

function verifyRadarCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'LFPS1');
}

function verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds = 300 }) {
  if (!rawBody || !timestamp || !signatureHeader || !secret) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSeconds) {
    return false;
  }
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest();
  const candidates = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));
  for (const hex of candidates) {
    const actual = Buffer.from(hex, 'hex');
    if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
      return true;
    }
  }
  return false;
}

function lienForgeWebhookMiddleware({ secret, toleranceSeconds = 300 }) {
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const ok = verifyWebhookSignature({
      rawBody,
      timestamp: req.headers['x-lienforge-timestamp'],
      signatureHeader: req.headers['x-lienforge-signature'],
      secret,
      toleranceSeconds,
    });
    if (!ok) {
      res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE' });
      return;
    }
    next();
  };
}

function requireDrawWaiversCleared({ baseUrl, apiKey, resolveTarget }) {
  const client = new LienForgeClient({ baseUrl, apiKey });
  return async (req, res, next) => {
    try {
      const target = typeof resolveTarget === 'function'
        ? resolveTarget(req)
        : {
            projectId: req.query?.projectId || req.body?.projectId,
            projectCode: req.query?.projectCode || req.body?.projectCode,
            drawNumber: Number(req.query?.drawNumber || req.body?.drawNumber || 1),
          };
      const gate = await client.getDrawGate(target);
      req.lienForgeGate = gate;
      if (gate.decision !== 'PASS') {
        res.status(451).json({
          error: 'DRAW_LIEN_WAIVERS_INCOMPLETE',
          message: 'Lender draw disbursement blocked until statutory mechanics lien waivers and title clearance pass.',
          gate,
        });
        return;
      }
      next();
    } catch (err) {
      res.status(502).json({ error: 'LIENFORGE_GATE_ERROR', message: err.message });
    }
  };
}

module.exports = {
  LienForgeClient,
  verifyNtoCertificate,
  verifyLienWaiverCertificate,
  verifyDrawPackageCertificate,
  verifyExceptionWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  lienForgeWebhookMiddleware,
  requireDrawWaiversCleared,
};
