'use strict';

const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');
const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class DriftForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4848', apiKey = '', actorEmail = null, timeoutMs = 10_000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.actorEmail = actorEmail;
    this.timeoutMs = timeoutMs;
  }

  request(method, endpoint, body = null, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${endpoint}`);
      const lib = target.protocol === 'https:' ? https : http;
      const bodyStr = body !== null && body !== undefined ? JSON.stringify(body) : null;
      const headers = {
        Accept: 'application/json',
        ...extraHeaders
      };
      if (this.apiKey) headers['X-API-Key'] = this.apiKey;
      if (this.actorEmail) headers['X-Actor-Email'] = this.actorEmail;
      if (bodyStr !== null) {
        headers['Content-Type'] = 'application/json; charset=utf-8';
        headers['Content-Length'] = Buffer.byteLength(bodyStr);
      }

      const req = lib.request(
        {
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method,
          headers,
          timeout: this.timeoutMs
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            const ct = res.headers['content-type'] || '';
            let parsed = raw;
            if (ct.includes('application/json')) {
              try {
                parsed = JSON.parse(raw);
              } catch {
                parsed = raw;
              }
            }
            if (res.statusCode >= 200 && res.statusCode < 300) {
              resolve(parsed);
            } else {
              const err = new Error(
                typeof parsed === 'object' && parsed && parsed.error
                  ? parsed.error
                  : `DriftForge HTTP ${res.statusCode}`
              );
              err.statusCode = res.statusCode;
              err.code = typeof parsed === 'object' && parsed ? parsed.code : 'HTTP_ERROR';
              err.response = parsed;
              reject(err);
            }
          });
        }
      );

      req.on('timeout', () => {
        req.destroy();
        const err = new Error('DriftForge request timed out');
        err.code = 'REQUEST_TIMEOUT';
        reject(err);
      });
      req.on('error', reject);
      if (bodyStr !== null) req.write(bodyStr);
      req.end();
    });
  }

  health() {
    return this.request('GET', '/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/driftforge-keys.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  listEnvironments() {
    return this.request('GET', '/api/environments');
  }

  registerEnvironment(payload) {
    return this.request('POST', '/api/environments', payload);
  }

  setChangeFreeze(envSlug, payload) {
    return this.request('POST', `/api/environments/${encodeURIComponent(envSlug)}/freeze`, payload);
  }

  updateBaseline(envSlug, desiredBaseline) {
    return this.request('PUT', `/api/environments/${encodeURIComponent(envSlug)}/baseline`, { desiredBaseline });
  }

  createCustomPolicy(payload) {
    return this.request('POST', '/api/policies', payload);
  }

  previewPlan(plan, envTier = 'tier0_prod') {
    return this.request('POST', '/api/plans/preview', { plan, envTier });
  }

  submitPlan(payload) {
    return this.request('POST', '/api/plans', payload);
  }

  evaluatePlanGate(payload) {
    return this.request('POST', '/api/ci/plan-gate', payload);
  }

  approvePlan(planId, actorEmail = null) {
    return this.request('POST', `/api/plans/${encodeURIComponent(planId)}/approve`, actorEmail ? { actorEmail } : {});
  }

  requestWaiver(payload) {
    return this.request('POST', '/api/waivers', payload);
  }

  reviewWaiver(waiverId, payload) {
    return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/review`, payload);
  }

  scanDrift(payload) {
    return this.request('POST', '/api/drifts/scan', payload);
  }

  reconcileDrift(driftId, payload = {}) {
    return this.request('POST', `/api/drifts/${encodeURIComponent(driftId)}/reconcile`, payload);
  }

  runRadarSweep(payload = {}) {
    return this.request('POST', '/api/radar/sweep', payload);
  }

  issuePostureCertificate() {
    return this.request('POST', '/api/certificates/posture', {});
  }

  verifyCertificateOnline(token, expectedType = null) {
    return this.request('POST', '/api/certificates/verify', { token, expectedType });
  }

  rotateSigningKey() {
    return this.request('POST', '/api/keys/rotate-signing', {});
  }

  storeVaultDocument(payload) {
    return this.request('POST', '/api/vault/documents', payload);
  }

  retrieveVaultDocument(docId) {
    return this.request('GET', `/api/vault/documents/${encodeURIComponent(docId)}`);
  }

  rotateVaultKey() {
    return this.request('POST', '/api/vault/rotate-key', {});
  }

  createPortal(payload) {
    return this.request('POST', '/api/portals', payload);
  }

  revokePortal(portalId) {
    return this.request('POST', `/api/portals/${encodeURIComponent(portalId)}/revoke`, {});
  }

  registerWebhook(payload) {
    return this.request('POST', '/api/webhooks', payload);
  }

  rotateWebhookSecret(webhookId, graceHours = 24) {
    return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { graceHours });
  }

  testWebhook(webhookId) {
    return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/test`, {});
  }

  createApiKey(payload) {
    return this.request('POST', '/api/api-keys', payload);
  }

  verifyAuditChain() {
    return this.request('GET', '/api/audit/verify');
  }
}

function verifyCertificateOffline(token, jwksOrPublicKey, expectedType = null) {
  return verifyEd25519Certificate(token, jwksOrPublicKey, expectedType);
}

/**
 * Express/Connect middleware verifying incoming DriftForge dual-secret HMAC-SHA256 webhooks.
 */
function driftForgeWebhookMiddleware({ secrets, toleranceSec = 300 }) {
  return (req, res, next) => {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : JSON.stringify(req.body || {}));
    const sigHeader = req.headers['x-driftforge-signature'];
    const result = verifyWebhookSignature(rawBody, sigHeader, secrets, toleranceSec);
    if (!result.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ok: false, code: result.code, error: result.error }));
      return;
    }
    req.driftForgeWebhook = {
      event: req.headers['x-driftforge-event'] || 'unknown',
      deliveryId: req.headers['x-driftforge-delivery'] || null,
      timestamp: result.timestamp
    };
    next();
  };
}

/**
 * Express/Connect deployment protection middleware: blocks mutations (451 Unavailable For Legal/Compliance Reasons)
 * if the target cloud environment is under Change Freeze or has open Critical Drift.
 */
function requireCleanDriftGate({ client, envSlug, blockOnChangeFreeze = true }) {
  return async (req, res, next) => {
    try {
      const targetEnv = typeof envSlug === 'function' ? envSlug(req) : envSlug;
      const widgetRes = await client.request('GET', `/api/widget/${encodeURIComponent(targetEnv)}`);
      const w = widgetRes && widgetRes.widget;
      if (!w) {
        res.statusCode = 503;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ ok: false, code: 'ENV_POSTURE_UNAVAILABLE', error: 'Environment posture unavailable' }));
        return;
      }
      if ((blockOnChangeFreeze && w.changeFreezeActive) || w.openDriftsCount > 0) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            ok: false,
            code: w.changeFreezeActive ? 'CHANGE_FREEZE_ACTIVE' : 'OPEN_INFRA_DRIFT_BLOCKED',
            error: w.changeFreezeActive
              ? `Environment "${targetEnv}" is frozen for changes`
              : `Environment "${targetEnv}" has ${w.openDriftsCount} unresolved infrastructure drift(s)`,
            environment: w
          })
        );
        return;
      }
      req.driftForgePosture = w;
      next();
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ok: false, code: 'DRIFTFORGE_UNREACHABLE', error: err.message }));
    }
  };
}

module.exports = {
  DriftForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  driftForgeWebhookMiddleware,
  requireCleanDriftGate
};
