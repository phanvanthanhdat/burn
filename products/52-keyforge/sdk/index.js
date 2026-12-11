'use strict';

const http = require('http');
const https = require('https');
const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

function rawHttpRequest(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const transport = parsed.protocol === 'https:' ? https : http;
    const method = (opts.method || 'GET').toUpperCase();
    const bodyStr = opts.body !== undefined ? (typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body)) : null;

    const headers = {
      Accept: 'application/json',
      ...(opts.headers || {}),
    };
    if (bodyStr !== null) {
      headers['Content-Type'] = headers['Content-Type'] || 'application/json';
      headers['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
    }

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers,
        timeout: opts.timeoutMs || 10000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const contentType = String(res.headers['content-type'] || '');
          const text = buf.toString('utf8');
          let data = text;
          if (contentType.includes('application/json')) {
            try {
              data = JSON.parse(text);
            } catch {
              data = text;
            }
          }
          resolve({ status: res.statusCode, headers: res.headers, data, rawBuffer: buf });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('KEYFORGE_SDK_TIMEOUT')));
    req.on('error', reject);
    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

class KeyForgeClient {
  constructor({ baseUrl, apiKey, timeoutMs = 10000 }) {
    if (!baseUrl) throw new Error('KeyForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || null;
    this.timeoutMs = timeoutMs;
  }

  async _request(method, route, body = undefined, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.apiKey && !headers.Authorization) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    const resp = await rawHttpRequest(`${this.baseUrl}${route}`, {
      method,
      body,
      headers,
      timeoutMs: this.timeoutMs,
    });
    if (resp.status >= 400) {
      const msg = (resp.data && resp.data.error && resp.data.error.message) || `HTTP ${resp.status}`;
      const err = new Error(msg);
      err.statusCode = resp.status;
      err.code = (resp.data && resp.data.error && resp.data.error.code) || 'KEYFORGE_HTTP_ERROR';
      err.body = resp.data;
      throw err;
    }
    return resp.data;
  }

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/keyforge-keys.json');
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  setGlobalKillSwitch(active, reason = '') {
    return this._request('POST', '/api/kill-switch', { active: Boolean(active), reason });
  }

  listOwners() {
    return this._request('GET', '/api/owners');
  }

  createOwner(payload) {
    return this._request('POST', '/api/owners', payload);
  }

  offboardOwner(ownerId, payload = {}) {
    return this._request('POST', `/api/owners/${encodeURIComponent(ownerId)}/offboard`, payload);
  }

  listIdentities(filters = {}) {
    const qs = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/identities${suffix}`);
  }

  createIdentity(payload) {
    return this._request('POST', '/api/identities', payload);
  }

  getIdentity(identityId) {
    return this._request('GET', `/api/identities/${encodeURIComponent(identityId)}`);
  }

  getBlastRadius(identityId) {
    return this._request('GET', `/api/identities/${encodeURIComponent(identityId)}/blast-radius`);
  }

  reassignOwner(identityId, ownerId) {
    return this._request('POST', `/api/identities/${encodeURIComponent(identityId)}/reassign`, { ownerId });
  }

  revokeIdentity(identityId, payload = {}) {
    return this._request('POST', `/api/identities/${encodeURIComponent(identityId)}/revoke`, payload);
  }

  initiateRotation(identityId, payload = {}) {
    return this._request('POST', `/api/identities/${encodeURIComponent(identityId)}/rotate`, payload);
  }

  verifyRotationCutover(rotationId, payload = {}) {
    return this._request('POST', `/api/rotations/${encodeURIComponent(rotationId)}/verify-cutover`, payload);
  }

  completeRotation(rotationId, payload = {}) {
    return this._request('POST', `/api/rotations/${encodeURIComponent(rotationId)}/complete`, payload);
  }

  abortRotation(rotationId, payload = {}) {
    return this._request('POST', `/api/rotations/${encodeURIComponent(rotationId)}/abort`, payload);
  }

  requestWaiver(payload) {
    return this._request('POST', '/api/waivers', payload);
  }

  approveWaiver(waiverId, payload = {}) {
    return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, payload);
  }

  rejectWaiver(waiverId, payload = {}) {
    return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/reject`, payload);
  }

  evaluateEntropy(secret, minEntropyBits) {
    return this._request('POST', '/api/scanner/entropy', { secret, minEntropyBits });
  }

  scanText(content, { source = 'sdk_scan', createFindings = false } = {}) {
    return this._request('POST', '/api/scanner/scan', { content, source, createFindings });
  }

  evaluateGate(payload = {}) {
    return this._request('POST', '/api/gates/evaluate', payload);
  }

  runRadarSweep(payload = {}) {
    return this._request('POST', '/api/radar/tick', payload);
  }

  listCertificates() {
    return this._request('GET', '/api/certificates');
  }

  issuePostureCertificate() {
    return this._request('POST', '/api/certificates/posture', {});
  }

  rotateSigningKey() {
    return this._request('POST', '/api/signing-keys/rotate', {});
  }

  storeVaultDocument(payload) {
    return this._request('POST', '/api/vault/documents', payload);
  }

  decryptVaultDocument(documentId, version) {
    return this._request('POST', `/api/vault/documents/${encodeURIComponent(documentId)}/decrypt`, { version });
  }

  rotateVaultKek() {
    return this._request('POST', '/api/vault/rotate-key', {});
  }

  createPortal(payload) {
    return this._request('POST', '/api/portals', payload);
  }

  revokePortalToken(jti, reason = 'sdk_revocation') {
    return this._request('POST', '/api/portals/revoke-token', { jti, reason });
  }

  registerWebhook(payload) {
    return this._request('POST', '/api/webhooks', payload);
  }

  rotateWebhookSecret(webhookId, graceHours = 24) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { graceHours });
  }

  testWebhook(webhookId) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, {});
  }

  createApiKey(payload) {
    return this._request('POST', '/api/api-keys', payload);
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }
}

function verifyCertificateOffline(certificate, jwks) {
  return verifyCertificateWithJwks(certificate, jwks);
}

function requireNhiHygieneGate(client, { service = null, environment = 'production', team = null, failClosed = true } = {}) {
  return async function keyForgeNhiGateMiddleware(req, res, next) {
    try {
      const resp = await client.evaluateGate({ service, environment, team, enforce: false });
      const evaluation = resp.evaluation || resp;
      req.keyForgeGate = evaluation;
      if (evaluation.decision !== 'PASS') {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            error: {
              code: 'NHI_HYGIENE_GATE_BLOCKED',
              message: `Request blocked by KeyForge NHI Hygiene Gate (${evaluation.blockerCount} violation(s))`,
              evaluation,
            },
          })
        );
        return;
      }
      if (typeof next === 'function') next();
    } catch (err) {
      if (!failClosed && typeof next === 'function') {
        req.keyForgeGateError = err;
        return next();
      }
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          error: {
            code: 'KEYFORGE_GATE_UNAVAILABLE',
            message: err.message,
          },
        })
      );
    }
  };
}

function keyForgeWebhookMiddleware(secretOrSecrets, { toleranceSec = 300 } = {}) {
  return function verifyKeyForgeWebhook(req, res, next) {
    const sigHeader = req.headers['x-keyforge-signature'];
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
        ? req.rawBody.toString('utf8')
        : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sigHeader, secretOrSecrets, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          error: {
            code: 'INVALID_WEBHOOK_SIGNATURE',
            message: check.reason,
          },
        })
      );
      return;
    }
    req.keyForgeWebhookVerified = true;
    req.keyForgeWebhookTimestamp = check.timestamp;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  KeyForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireNhiHygieneGate,
  keyForgeWebhookMiddleware,
};
