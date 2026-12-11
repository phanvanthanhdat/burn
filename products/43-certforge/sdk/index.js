'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class CertForgeError extends Error {
  constructor(message, status, code, body) {
    super(message);
    this.name = 'CertForgeError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

class CertForgeClient {
  constructor({ baseUrl, apiKey, actorEmail, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('CertForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.actorEmail = actorEmail || '';
    this.timeoutMs = timeoutMs;
  }

  async _request(method, endpoint, { body, headers = {}, rawText = false } = {}) {
    const url = `${this.baseUrl}${endpoint}`;
    const reqHeaders = { ...headers };
    if (this.apiKey && !reqHeaders['X-API-Key'] && !reqHeaders.Authorization) {
      reqHeaders['X-API-Key'] = this.apiKey;
    }
    if (this.actorEmail && !reqHeaders['X-Actor-Email']) {
      reqHeaders['X-Actor-Email'] = this.actorEmail;
    }
    let payload;
    if (body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res;
    try {
      res = await fetch(url, {
        method,
        headers: reqHeaders,
        body: payload,
        signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
    }

    // Preserve exact UTF-8 bytes including BOM (0xEF 0xBB 0xBF) on CSV exports
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');

    if (!res.ok) {
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { parsed = { error: text }; }
      throw new CertForgeError(
        (parsed && parsed.error) || `HTTP ${res.status}`,
        res.status,
        (parsed && parsed.code) || `HTTP_${res.status}`,
        parsed
      );
    }

    if (rawText) return text;
    if (!text) return null;
    try { return JSON.parse(text); } catch { return text; }
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getPublicPosture() { return this._request('GET', '/api/public/posture'); }
  getSummary() { return this._request('GET', '/api/summary'); }

  inspectPem(pem, options = {}) {
    return this._request('POST', '/api/inspect', { body: { pem, ...options } });
  }

  probeTls(host, port = 443, options = {}) {
    return this._request('POST', '/api/probe', { body: { host, port, ...options } });
  }

  listCertificates(filters = {}) {
    const qs = new URLSearchParams();
    if (filters.category) qs.set('category', filters.category);
    if (filters.expiryTier) qs.set('expiryTier', filters.expiryTier);
    if (filters.environment) qs.set('environment', filters.environment);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/certificates${suffix}`);
  }

  getCertificate(certId) {
    return this._request('GET', `/api/certificates/${encodeURIComponent(certId)}`);
  }

  registerCertificate(input) {
    return this._request('POST', '/api/certificates', { body: input });
  }

  updateCertificate(certId, patch) {
    return this._request('PATCH', `/api/certificates/${encodeURIComponent(certId)}`, { body: patch });
  }

  verifyCertificateChain(certId, hostname = null) {
    return this._request('POST', `/api/certificates/${encodeURIComponent(certId)}/verify-chain`, { body: { hostname } });
  }

  getBlastRadius(certId) {
    return this._request('GET', `/api/certificates/${encodeURIComponent(certId)}/blast-radius`);
  }

  getPriorityQueue() {
    return this._request('GET', '/api/blast-radius/priority-queue');
  }

  listServices() { return this._request('GET', '/api/services'); }
  createService(input) { return this._request('POST', '/api/services', { body: input }); }

  listRotations() { return this._request('GET', '/api/rotations'); }
  initiateRotation(input) { return this._request('POST', '/api/rotations', { body: input }); }
  completeRotationStep(rotationId, stepNumber) {
    return this._request('POST', `/api/rotations/${encodeURIComponent(rotationId)}/steps/${Number(stepNumber)}/complete`, { body: {} });
  }
  stageRotationPem(rotationId, pem) {
    return this._request('POST', `/api/rotations/${encodeURIComponent(rotationId)}/stage`, { body: { pem } });
  }
  approveRotation(rotationId, notes = '') {
    return this._request('POST', `/api/rotations/${encodeURIComponent(rotationId)}/approve`, { body: { notes } });
  }

  listVault() { return this._request('GET', '/api/vault'); }
  storeVault(input) { return this._request('POST', '/api/vault', { body: input }); }
  decryptVault(artifactId, reason = 'sdk_audit') {
    return this._request('POST', `/api/vault/${encodeURIComponent(artifactId)}/decrypt`, { body: { reason } });
  }

  listWaivers() { return this._request('GET', '/api/waivers'); }
  requestWaiver(input) { return this._request('POST', '/api/waivers', { body: input }); }
  decideWaiver(waiverId, decision = 'APPROVE') {
    return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/decide`, { body: { decision } });
  }

  getCompliance() { return this._request('GET', '/api/compliance'); }
  createPostureSnapshot() { return this._request('POST', '/api/compliance/snapshot', { body: {} }); }
  evaluateHealthGate(input = {}) { return this._request('POST', '/api/health-gate', { body: input }); }
  runSweep(input = {}) { return this._request('POST', '/api/sweep', { body: input }); }

  listPortals() { return this._request('GET', '/api/portals'); }
  mintPortal(input) { return this._request('POST', '/api/portals', { body: input }); }
  revokePortal(jti) { return this._request('POST', `/api/portals/${encodeURIComponent(jti)}/revoke`, { body: {} }); }
  unlockPortal(token, pin) { return this._request('POST', '/api/portal/unlock', { body: { token, pin } }); }
  submitPortalPem(token, pin, pem, notes = '') {
    return this._request('POST', '/api/portal/submit-pem', { body: { token, pin, pem, notes } });
  }

  rotateEd25519Key() { return this._request('POST', '/api/keys/rotate-ed25519', { body: {} }); }
  rotateVaultKey() { return this._request('POST', '/api/keys/rotate-vault', { body: {} }); }
  createApiKey(input) { return this._request('POST', '/api/api-keys', { body: input }); }

  listWebhooks() { return this._request('GET', '/api/webhooks'); }
  registerWebhook(input) { return this._request('POST', '/api/webhooks', { body: input }); }
  rotateWebhookSecret(webhookId, input = { graceHours: 24 }) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: input });
  }
  testWebhook(webhookId) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, { body: {} });
  }
  deleteWebhook(webhookId) {
    return this._request('DELETE', `/api/webhooks/${encodeURIComponent(webhookId)}`);
  }

  verifyAudit() { return this._request('GET', '/api/audit/verify'); }

  exportCertificatesCsv() { return this._request('GET', '/api/exports/certificates.csv', { rawText: true }); }
  exportRotationsCsv() { return this._request('GET', '/api/exports/rotations.csv', { rawText: true }); }
  exportBlastRadiusCsv() { return this._request('GET', '/api/exports/blast-radius.csv', { rawText: true }); }
  exportAuditCsv() { return this._request('GET', '/api/exports/audit.csv', { rawText: true }); }
  exportComplianceJson() { return this._request('GET', '/api/exports/compliance.json'); }
  getAuditPackHtml(certId = null) {
    const endpoint = certId ? `/api/certificates/${encodeURIComponent(certId)}/audit-pack` : '/api/audit-pack';
    return this._request('GET', endpoint, { rawText: true });
  }
}

// Offline Ed25519 Certificate Verifiers
function verifyRotationCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'CFRC1');
}
function verifyChainCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'CFCA1');
}
function verifyExceptionCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'CFEX1');
}
function verifyPostureCertificate(certString, jwks) {
  return verifyEd25519Certificate(certString, jwks, 'CFPS1');
}

// Express / Connect Middlewares
function requireHealthyCertificate(client, { certId = null, serviceId = null, minDaysRemaining = 14, blockStatus = 503 } = {}) {
  return async function certForgeGateMiddleware(req, res, next) {
    try {
      const gate = await client.evaluateHealthGate({ certId, serviceId, minDaysRemaining });
      req.certForgeGate = gate;
      if (gate.decision !== 'ALLOW') {
        res.statusCode = blockStatus;
        if (typeof res.setHeader === 'function') {
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
        }
        res.end(JSON.stringify({
          code: 'CERTFORGE_HEALTH_GATE_BLOCKED',
          error: 'Certificate health gate blocked request/deployment',
          blockingReasons: gate.blockingReasons
        }));
        return;
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}

function certForgeWebhookMiddleware(secret, { toleranceSec = 300 } = {}) {
  return function verifyCertForgeWebhook(req, res, next) {
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers || {}, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      if (typeof res.setHeader === 'function') {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
      }
      res.end(JSON.stringify({ code: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.certForgeWebhook = check;
    next();
  };
}

module.exports = {
  CertForgeClient,
  CertForgeError,
  verifyEd25519Certificate,
  verifyRotationCertificate,
  verifyChainCertificate,
  verifyExceptionCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireHealthyCertificate,
  certForgeWebhookMiddleware
};
