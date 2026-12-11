'use strict';

const http = require('http');
const https = require('https');
const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

function httpRequestJson(baseUrl, method, urlPath, { apiKey = null, portalToken = null, body = null, timeoutMs = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const fullUrl = new URL(urlPath, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
    const transport = fullUrl.protocol === 'https:' ? https : http;
    const payloadStr = body !== null && body !== undefined ? JSON.stringify(body) : null;
    const headers = {
      Accept: 'application/json',
      'User-Agent': 'EvidenceForge-SDK/1.0',
    };
    if (apiKey) headers['X-API-Key'] = apiKey;
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (payloadStr !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payloadStr, 'utf8');
    }

    const req = transport.request(
      {
        protocol: fullUrl.protocol,
        hostname: fullUrl.hostname,
        port: fullUrl.port || (fullUrl.protocol === 'https:' ? 443 : 80),
        path: `${fullUrl.pathname}${fullUrl.search}`,
        method,
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let parsed = null;
          try {
            parsed = raw ? JSON.parse(raw) : null;
          } catch {
            parsed = raw;
          }
          if (res.statusCode >= 200 && res.statusCode < 300) {
            return resolve({ status: res.statusCode, data: parsed, headers: res.headers });
          }
          const err = new Error((parsed && (parsed.message || parsed.error)) || `HTTP ${res.statusCode}`);
          err.statusCode = res.statusCode;
          err.code = (parsed && parsed.error) || 'HTTP_ERROR';
          err.data = parsed;
          return reject(err);
        });
      }
    );

    req.on('timeout', () => req.destroy(new Error('REQUEST_TIMEOUT')));
    req.on('error', reject);
    if (payloadStr !== null) req.write(payloadStr);
    req.end();
  });
}

class EvidenceForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4054', apiKey = '', timeoutMs = 8000 } = {}) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  _req(method, urlPath, body = null, extra = {}) {
    return httpRequestJson(this.baseUrl, method, urlPath, {
      apiKey: extra.apiKey !== undefined ? extra.apiKey : this.apiKey,
      portalToken: extra.portalToken || null,
      body,
      timeoutMs: this.timeoutMs,
    }).then((r) => r.data);
  }

  health() {
    return this._req('GET', '/health', null, { apiKey: null });
  }

  getJwks() {
    return this._req('GET', '/.well-known/jwks.json', null, { apiKey: null });
  }

  getPublicSummary() {
    return this._req('GET', '/api/public/summary', null, { apiKey: null });
  }

  getWorkspace() {
    return this._req('GET', '/api/workspace');
  }

  setAuditFreeze(enabled, reason = '') {
    return this._req('POST', '/api/workspace/freeze', { enabled: Boolean(enabled), reason });
  }

  listFrameworks() {
    return this._req('GET', '/api/frameworks');
  }

  listAuditWindows() {
    return this._req('GET', '/api/audit-windows');
  }

  createAuditWindow(payload) {
    return this._req('POST', '/api/audit-windows', payload);
  }

  getAuditWindowCoverage(windowId) {
    return this._req('GET', `/api/audit-windows/${encodeURIComponent(windowId)}/coverage`);
  }

  issueAuditReadinessCertificate(windowId) {
    return this._req('POST', `/api/audit-windows/${encodeURIComponent(windowId)}/readiness-certificate`, {});
  }

  lintAssertionRules(assertionRules) {
    return this._req('POST', '/api/controls/lint-rules', { assertionRules });
  }

  listControls(filters = {}) {
    const q = new URLSearchParams();
    if (filters.framework) q.set('framework', filters.framework);
    if (filters.status) q.set('status', filters.status);
    const qs = q.toString() ? `?${q.toString()}` : '';
    return this._req('GET', `/api/controls${qs}`);
  }

  getControl(controlId) {
    return this._req('GET', `/api/controls/${encodeURIComponent(controlId)}`);
  }

  createControl(payload) {
    return this._req('POST', '/api/controls', payload);
  }

  updateControl(controlId, patch) {
    return this._req('PATCH', `/api/controls/${encodeURIComponent(controlId)}`, patch);
  }

  runControlTest(controlId, snapshot, opts = {}) {
    return this._req('POST', `/api/controls/${encodeURIComponent(controlId)}/test`, {
      snapshot,
      collectorSource: opts.collectorSource,
      evaluatedAt: opts.evaluatedAt,
    });
  }

  submitManualEvidence(controlId, payload) {
    return this._req('POST', `/api/controls/${encodeURIComponent(controlId)}/evidence`, payload);
  }

  listPbcRequests(filters = {}) {
    const q = new URLSearchParams();
    if (filters.framework) q.set('framework', filters.framework);
    if (filters.status) q.set('status', filters.status);
    const qs = q.toString() ? `?${q.toString()}` : '';
    return this._req('GET', `/api/pbc${qs}`);
  }

  createPbcRequest(payload) {
    return this._req('POST', '/api/pbc', payload);
  }

  submitPbcEvidence(pbcId, payload) {
    return this._req('POST', `/api/pbc/${encodeURIComponent(pbcId)}/submit`, payload);
  }

  reviewPbcRequest(pbcId, payload) {
    return this._req('POST', `/api/pbc/${encodeURIComponent(pbcId)}/review`, payload);
  }

  requestException(payload) {
    return this._req('POST', '/api/exceptions', payload);
  }

  decideException(exceptionId, payload) {
    return this._req('POST', `/api/exceptions/${encodeURIComponent(exceptionId)}/decide`, payload);
  }

  getRadar() {
    return this._req('GET', '/api/radar');
  }

  runSweep() {
    return this._req('POST', '/api/radar/sweep', {});
  }

  issuePostureCertificate() {
    return this._req('POST', '/api/certificates/posture', {});
  }

  evaluateComplianceGate(payload = {}) {
    return this._req('POST', '/api/gates/evaluate', payload);
  }

  createVaultArtifact(payload) {
    return this._req('POST', '/api/vault', payload);
  }

  decryptVaultArtifact(artifactId) {
    return this._req('POST', `/api/vault/${encodeURIComponent(artifactId)}/decrypt`, {});
  }

  rotateVaultKek() {
    return this._req('POST', '/api/vault/rotate-kek', {});
  }

  createAuditorPortal(payload) {
    return this._req('POST', '/api/portals', payload);
  }

  unlockAuditorPortal(slug, pin) {
    return this._req('POST', `/api/public/portals/${encodeURIComponent(slug)}/unlock`, { pin }, { apiKey: null });
  }

  getAuditorPortalView(slug, portalToken) {
    return this._req('GET', `/api/public/portals/${encodeURIComponent(slug)}/view`, null, { apiKey: null, portalToken });
  }

  revokePortalToken(jti, reason = 'sdk_revocation') {
    return this._req('POST', '/api/portals/revoke-token', { jti, reason });
  }

  registerWebhook(payload) {
    return this._req('POST', '/api/webhooks', payload);
  }

  rotateWebhookSecret(webhookId, graceHours = 24) {
    return this._req('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { graceHours });
  }

  testWebhook(webhookId) {
    return this._req('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, {});
  }

  replayWebhookDelivery(deliveryId) {
    return this._req('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, {});
  }

  createApiKey(payload) {
    return this._req('POST', '/api/api-keys', payload);
  }

  rotateSigningKey() {
    return this._req('POST', '/api/signing-keys/rotate', {});
  }

  verifyAuditChain() {
    return this._req('GET', '/api/audit-log/verify');
  }
}

function verifyCertificateOffline(cert, jwks, expectedType = null) {
  if (expectedType && cert && cert.type !== expectedType) {
    return { valid: false, reason: `UNEXPECTED_CERT_TYPE:${cert.type}` };
  }
  return verifyCertificateWithJwks(cert, jwks);
}

function verifyControlTestCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'EFCT1');
}

function verifyPbcCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'EFPB1');
}

function verifyReadinessCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'EFAR1');
}

function verifyExceptionCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'EFEX1');
}

function verifyPostureCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, jwks, 'EFPS1');
}

function sendMiddlewareJson(res, statusCode, payload) {
  if (typeof res.status === 'function') {
    const chain = res.status(statusCode);
    if (chain && typeof chain.json === 'function') {
      return chain.json(payload);
    }
    if (typeof res.json === 'function') {
      return res.json(payload);
    }
  }
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function requireComplianceGate({
  client,
  framework = 'SOC2',
  minScore = 85,
  maxStaleControls = 0,
  strictPbc = false,
  blockStatusCode = 451,
} = {}) {
  if (!client) throw new Error('requireComplianceGate requires an EvidenceForgeClient instance');
  return async function complianceGateMiddleware(req, res, next) {
    try {
      const result = await client.evaluateComplianceGate({
        framework,
        minScore,
        maxStaleControls,
        strictPbc,
        soft: true,
      });
      const evaluation = result.evaluation;
      req.evidenceForgeGate = evaluation;
      if (evaluation && evaluation.decision === 'ALLOW') {
        return next();
      }
      return sendMiddlewareJson(res, blockStatusCode, {
        error: 'COMPLIANCE_GATE_BLOCKED',
        framework,
        evaluation,
      });
    } catch (err) {
      if (err && err.statusCode === 409 && err.data && err.data.evaluation) {
        req.evidenceForgeGate = err.data.evaluation;
        return sendMiddlewareJson(res, blockStatusCode, {
          error: 'COMPLIANCE_GATE_BLOCKED',
          framework,
          evaluation: err.data.evaluation,
        });
      }
      if (typeof next === 'function') return next(err);
      return sendMiddlewareJson(res, 502, { error: 'COMPLIANCE_GATE_ERROR', message: err.message });
    }
  };
}

function evidenceForgeWebhookMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return function verifyEvidenceForgeWebhook(req, res, next) {
    const header = req.headers && (req.headers['x-evidenceforge-signature'] || req.headers['X-EvidenceForge-Signature']);
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : Buffer.isBuffer(req.rawBody)
        ? req.rawBody.toString('utf8')
        : typeof req.body === 'string'
          ? req.body
          : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, header, secrets, toleranceSec);
    if (!check.valid) {
      sendMiddlewareJson(res, 401, { error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
      return;
    }
    req.evidenceForgeWebhook = check;
    return next();
  };
}

module.exports = {
  EvidenceForgeClient,
  verifyCertificateOffline,
  verifyControlTestCertificate,
  verifyPbcCertificate,
  verifyReadinessCertificate,
  verifyExceptionCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireComplianceGate,
  evidenceForgeWebhookMiddleware,
};
