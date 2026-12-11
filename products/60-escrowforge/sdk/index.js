'use strict';

const http = require('http');
const https = require('https');
const {
  verifyCertificateWithJwks,
  verifyWebhookSignature,
} = require('../src/security');

class EscrowForgeClient {
  constructor({ baseUrl, apiKey, actorId = null, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('EscrowForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.actorId = actorId || null;
    this.timeoutMs = timeoutMs;
  }

  _request(method, routePath, { body = null, headers = {}, rawBuffer = false } = {}) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${routePath}`);
      const lib = target.protocol === 'https:' ? https : http;
      const bodyStr = body !== null && body !== undefined ? JSON.stringify(body) : null;
      const reqHeaders = { ...headers };
      if (this.apiKey && !reqHeaders.Authorization) {
        reqHeaders.Authorization = `Bearer ${this.apiKey}`;
      }
      if (this.actorId && !reqHeaders['X-Actor-Id']) {
        reqHeaders['X-Actor-Id'] = this.actorId;
      }
      if (bodyStr !== null) {
        reqHeaders['Content-Type'] = 'application/json';
        reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
      }

      const req = lib.request(
        {
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method,
          headers: reqHeaders,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const buf = Buffer.concat(chunks);
            if (rawBuffer) {
              return resolve({ status: res.statusCode, headers: res.headers, buffer: buf });
            }
            const text = buf.toString('utf8');
            let json = null;
            try {
              json = text ? JSON.parse(text) : {};
            } catch (_) {
              json = { raw: text };
            }
            resolve({ status: res.statusCode, headers: res.headers, data: json, raw: text, buffer: buf });
          });
        }
      );
      req.on('timeout', () => req.destroy(new Error('Request timeout')));
      req.on('error', reject);
      if (bodyStr !== null) req.write(bodyStr);
      req.end();
    });
  }

  health() { return this._request('GET', '/health'); }
  publicSummary(slug = null) {
    const q = slug ? `?slug=${encodeURIComponent(slug)}` : '';
    return this._request('GET', `/api/public/summary${q}`);
  }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getSummary() { return this._request('GET', '/api/summary'); }

  lintAgreement(spec) { return this._request('POST', '/api/agreements/lint', { body: spec }); }
  listAgreements() { return this._request('GET', '/api/agreements'); }
  createAgreement(spec) { return this._request('POST', '/api/agreements', { body: spec }); }
  setLegalHold(agreementId, legalHold, reason = '') {
    return this._request('POST', `/api/agreements/${encodeURIComponent(agreementId)}/legal-hold`, {
      body: { legalHold, reason },
    });
  }
  enrollBeneficiary(agreementId, payload) {
    return this._request('POST', `/api/agreements/${encodeURIComponent(agreementId)}/beneficiaries`, { body: payload });
  }
  listBeneficiaries(agreementId = null) {
    const q = agreementId ? `?agreementId=${encodeURIComponent(agreementId)}` : '';
    return this._request('GET', `/api/beneficiaries${q}`);
  }

  submitDeposit(payload) { return this._request('POST', '/api/deposits', { body: payload }); }
  listDeposits(agreementId = null) {
    const q = agreementId ? `?agreementId=${encodeURIComponent(agreementId)}` : '';
    return this._request('GET', `/api/deposits${q}`);
  }
  verifyDeposit(depositId, payload) {
    return this._request('POST', `/api/deposits/${encodeURIComponent(depositId)}/verify`, { body: payload });
  }

  requestRelease(payload) { return this._request('POST', '/api/releases', { body: payload }); }
  objectToRelease(releaseId, payload) {
    return this._request('POST', `/api/releases/${encodeURIComponent(releaseId)}/object`, { body: payload });
  }
  arbitrateRelease(releaseId, payload) {
    return this._request('POST', `/api/releases/${encodeURIComponent(releaseId)}/arbitrate`, { body: payload });
  }
  executeRelease(releaseId, payload = {}) {
    return this._request('POST', `/api/releases/${encodeURIComponent(releaseId)}/execute`, { body: payload });
  }
  downloadReleasePackage(token) {
    return this._request('GET', `/api/release-downloads/${encodeURIComponent(token)}`, { rawBuffer: true });
  }

  requestWaiver(payload) { return this._request('POST', '/api/waivers', { body: payload }); }
  decideWaiver(waiverId, decision, notes = '') {
    return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/decide`, { body: { decision, notes } });
  }

  evaluateGate(payload = {}, { strict = false } = {}) {
    const q = strict ? '?strict=1' : '';
    return this._request('POST', `/api/gate/evaluate${q}`, { body: payload });
  }
  setWorkspaceFreeze(frozen, reason = '') {
    return this._request('POST', '/api/freeze/workspace', { body: { frozen, reason } });
  }
  setAgreementFreeze(agreementId, frozen, reason = '') {
    return this._request('POST', `/api/freeze/agreements/${encodeURIComponent(agreementId)}`, { body: { frozen, reason } });
  }

  runRadarSweep(nowIso = null) { return this._request('POST', '/api/radar/sweep', { body: nowIso ? { nowIso } : {} }); }
  rotateSigningKey() { return this._request('POST', '/api/signing-keys/rotate', { body: {} }); }
  verifyCertificate(certificate) { return this._request('POST', '/api/certs/verify', { body: { certificate } }); }

  storeVaultArtifact(payload) { return this._request('POST', '/api/vault', { body: payload }); }
  decryptVaultArtifact(id, reason, custodianShares = null) {
    return this._request('POST', `/api/vault/${encodeURIComponent(id)}/decrypt`, {
      body: { reason, ...(custodianShares ? { custodianShares } : {}) },
    });
  }
  shredVaultArtifact(id, reason = 'Contractual retention expiry') {
    return this._request('POST', `/api/vault/${encodeURIComponent(id)}/shred`, { body: { reason } });
  }
  rotateVaultKey() { return this._request('POST', '/api/vault/rotate-key', { body: {} }); }

  createPortal(payload) { return this._request('POST', '/api/portals', { body: payload }); }
  unlockPortal(slug, pin) {
    return this._request('POST', `/api/portals/${encodeURIComponent(slug)}/unlock`, { body: { pin } });
  }
  getPortalBundle(slug, portalToken) {
    return this._request('GET', `/api/portals/${encodeURIComponent(slug)}/bundle`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
  }
  revokePortalToken(jti) { return this._request('POST', '/api/portals/tokens/revoke', { body: { jti } }); }

  registerWebhook(payload) { return this._request('POST', '/api/webhooks', { body: payload }); }
  rotateWebhookSecret(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { body: {} }); }
  testWebhook(id) { return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/test`, { body: {} }); }
  replayDelivery(deliveryId) { return this._request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, { body: {} }); }

  createApiKey(payload) { return this._request('POST', '/api/keys', { body: payload }); }
  revokeApiKey(id) { return this._request('POST', `/api/keys/${encodeURIComponent(id)}/revoke`, { body: {} }); }

  exportDepositsCsvRaw() { return this._request('GET', '/api/exports/deposits.csv', { rawBuffer: true }); }
  exportContinuityPackHtml() { return this._request('GET', '/api/exports/continuity-pack.html'); }
  exportForensicBundle() { return this._request('GET', '/api/exports/forensic-bundle.json'); }
  verifyAuditChain() { return this._request('GET', '/api/audit/verify'); }
}

function verifyCertificateOffline(certificate, jwks) {
  return verifyCertificateWithJwks(certificate, jwks);
}

function requireEscrowReadiness({ client, agreementId = null, strictWarn = false } = {}) {
  if (!client) throw new Error('requireEscrowReadiness requires an EscrowForgeClient instance');
  return async function escrowReadinessMiddleware(req, res, next) {
    try {
      const targetId = typeof agreementId === 'function' ? agreementId(req) : agreementId;
      const result = await client.evaluateGate({ agreementId: targetId, strictWarn });
      if (result.status !== 200 || !result.data || !result.data.allowed) {
        const body = {
          error: 'Enterprise software escrow continuity gate blocked this operation',
          code: 'ESCROW_READINESS_BLOCKED',
          gate: result.data,
        };
        if (typeof res.status === 'function') {
          return res.status(451).json(body);
        }
        res.writeHead(451, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(body));
        return;
      }
      req.escrowGate = result.data;
      if (typeof next === 'function') next();
    } catch (err) {
      if (typeof next === 'function') next(err);
    }
  };
}

function escrowForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 } = {}) {
  return function verifyEscrowWebhook(req, res, next) {
    const sigHeader = req.headers['x-escrowforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, sigHeader, secret, { previousSecret, toleranceSeconds });
    if (!check.valid) {
      const body = { error: 'Invalid EscrowForge webhook signature', code: check.error };
      if (typeof res.status === 'function') {
        return res.status(401).json(body);
      }
      res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(body));
      return;
    }
    req.escrowWebhookVerified = check;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  EscrowForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireEscrowReadiness,
  escrowForgeWebhookMiddleware,
};
