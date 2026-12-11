'use strict';

const http = require('node:http');
const https = require('node:https');
const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class SLOForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4949', apiKey = '', actorEmail = 'sdk@company.com', timeoutMs = 8000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.actorEmail = actorEmail;
    this.timeoutMs = timeoutMs;
  }

  _request(method, pathname, body = null, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${pathname}`);
      const lib = target.protocol === 'https:' ? https : http;
      const bodyStr = body !== null && body !== undefined ? JSON.stringify(body) : null;
      const headers = {
        Accept: 'application/json',
        'X-API-Key': this.apiKey,
        'X-Actor-Email': this.actorEmail,
        ...extraHeaders
      };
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
            let parsed = raw;
            const ct = String(res.headers['content-type'] || '');
            if (ct.includes('application/json')) {
              try {
                parsed = raw ? JSON.parse(raw) : {};
              } catch {
                parsed = { raw };
              }
            }
            if (res.statusCode >= 400) {
              const err = new Error(
                (parsed && typeof parsed === 'object' && parsed.error) || `SLOForge HTTP ${res.statusCode}`
              );
              err.statusCode = res.statusCode;
              err.code = (parsed && typeof parsed === 'object' && parsed.code) || 'HTTP_ERROR';
              err.body = parsed;
              reject(err);
              return;
            }
            resolve(parsed);
          });
        }
      );

      req.on('timeout', () => {
        req.destroy();
        const err = new Error('SLOForge request timeout');
        err.code = 'TIMEOUT';
        reject(err);
      });
      req.on('error', reject);
      if (bodyStr !== null) req.write(bodyStr);
      req.end();
    });
  }

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/sloforge-keys.json');
  }

  getDashboard() {
    return this._request('GET', '/api/v1/dashboard');
  }

  listServices() {
    return this._request('GET', '/api/v1/services');
  }

  createService(payload) {
    return this._request('POST', '/api/v1/services', payload);
  }

  setServiceFreeze(serviceSlug, { frozen = true, reason = '' } = {}) {
    return this._request('POST', `/api/v1/services/${encodeURIComponent(serviceSlug)}/freeze`, { frozen, reason });
  }

  listSlos(serviceSlug = null) {
    const qs = serviceSlug ? `?service=${encodeURIComponent(serviceSlug)}` : '';
    return this._request('GET', `/api/v1/slos${qs}`);
  }

  createSlo(payload) {
    return this._request('POST', '/api/v1/slos', payload);
  }

  importOpenSlo(document) {
    return this._request('POST', '/api/v1/slos/import-openslo', { document });
  }

  ingestSamples(sloId, samples) {
    return this._request('POST', `/api/v1/slos/${encodeURIComponent(sloId)}/samples`, {
      samples: Array.isArray(samples) ? samples : [samples]
    });
  }

  resetSloBaseline(sloId, reason = 'Post-remediation reset') {
    return this._request('POST', `/api/v1/slos/${encodeURIComponent(sloId)}/reset-baseline`, { reason });
  }

  scheduleMaintenance(payload) {
    return this._request('POST', '/api/v1/maintenance', payload);
  }

  listAlerts(status = null) {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    return this._request('GET', `/api/v1/alerts${qs}`);
  }

  acknowledgeAlert(alertId, note = '') {
    return this._request('POST', `/api/v1/alerts/${encodeURIComponent(alertId)}/acknowledge`, { note });
  }

  resolveAlert(alertId, note = '') {
    return this._request('POST', `/api/v1/alerts/${encodeURIComponent(alertId)}/resolve`, { note });
  }

  evaluateReleaseGate({ serviceSlug, deploySha = '', environment = 'production', changeType = 'feature', enforce = false }) {
    return this._request('POST', '/api/v1/gate/evaluate', {
      serviceSlug,
      deploySha,
      environment,
      changeType,
      enforce
    });
  }

  requestWaiver(payload) {
    return this._request('POST', '/api/v1/waivers', payload);
  }

  approveWaiver(waiverId, { comment = '', approvedBy = null } = {}) {
    const body = { comment };
    if (approvedBy) body.approvedBy = approvedBy;
    return this._request('POST', `/api/v1/waivers/${encodeURIComponent(waiverId)}/approve`, body);
  }

  listSlaContracts() {
    return this._request('GET', '/api/v1/sla-contracts');
  }

  createSlaContract(payload) {
    return this._request('POST', '/api/v1/sla-contracts', payload);
  }

  issueSlaCertificate(contractId, periodLabel = null) {
    return this._request('POST', `/api/v1/sla-contracts/${encodeURIComponent(contractId)}/certificate`, {
      periodLabel
    });
  }

  issuePostureCertificate() {
    return this._request('POST', '/api/v1/certificates/posture', {});
  }

  createPortal({ contractId, pin = '', ttlHours = 720 }) {
    return this._request('POST', '/api/v1/portals', { contractId, pin, ttlHours });
  }

  revokePortal(portalId) {
    return this._request('POST', `/api/v1/portals/${encodeURIComponent(portalId)}/revoke`, {});
  }

  storeVaultDocument(payload) {
    return this._request('POST', '/api/v1/vault/documents', payload);
  }

  retrieveVaultDocument(docId) {
    return this._request('GET', `/api/v1/vault/documents/${encodeURIComponent(docId)}`);
  }

  rotateVaultKey() {
    return this._request('POST', '/api/v1/vault/rotate-key', {});
  }

  registerWebhook(payload) {
    return this._request('POST', '/api/v1/webhooks', payload);
  }

  rotateWebhookSecret(webhookId, graceHours = 24) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { graceHours });
  }

  testWebhook(webhookId) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/test`, {});
  }

  createApiKey(payload) {
    return this._request('POST', '/api/v1/api-keys', payload);
  }

  runRadarSweep({ force = false } = {}) {
    return this._request('POST', '/api/v1/radar/sweep', { force });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/v1/audit/verify');
  }
}

function verifyCertificateOffline(token, jwksOrPublicKey, expectedType = null) {
  return verifyEd25519Certificate(token, jwksOrPublicKey, expectedType);
}

function sloForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSec = 300 } = {}) {
  const secrets = [secret, previousSecret].filter(Boolean);
  return function verifySLOForgeWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : Buffer.isBuffer(req.rawBody)
          ? req.rawBody.toString('utf8')
          : typeof req.body === 'string'
            ? req.body
            : JSON.stringify(req.body || {});
    const header = req.headers && (req.headers['x-sloforge-signature'] || req.headers['X-SLOForge-Signature']);
    const check = verifyWebhookSignature(rawBody, header, secrets, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      if (typeof res.json === 'function') {
        res.json({ error: check.error, code: check.code });
      } else {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: check.error, code: check.code }));
      }
      return;
    }
    req.sloForgeWebhook = {
      verified: true,
      timestamp: check.timestamp,
      event: req.headers['x-sloforge-event'] || null,
      deliveryId: req.headers['x-sloforge-delivery'] || null
    };
    if (typeof next === 'function') next();
  };
}

function requireHealthyErrorBudget(client, { serviceSlug, changeType = 'feature', failClosed = true, blockStatus = 423 } = {}) {
  return async function sloForgeErrorBudgetGate(req, res, next) {
    try {
      const targetService =
        typeof serviceSlug === 'function' ? serviceSlug(req) : serviceSlug || (req.params && req.params.serviceSlug);
      const deploySha = (req.headers && req.headers['x-deploy-sha']) || (req.body && req.body.deploySha) || '';
      const resData = await client.evaluateReleaseGate({
        serviceSlug: targetService,
        deploySha,
        changeType: (req.body && req.body.changeType) || changeType,
        enforce: false
      });
      req.sloForgeGate = resData.gate;
      if (resData.gate.blocked) {
        res.statusCode = blockStatus;
        res.setHeader('X-SLOForge-Gate', 'BLOCKED');
        const payload = {
          error: `Service "${targetService}" blocked by SLOForge error-budget freeze`,
          code: 'ERROR_BUDGET_FREEZE_ACTIVE',
          gate: resData.gate
        };
        if (typeof res.json === 'function') res.json(payload);
        else {
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify(payload));
        }
        return;
      }
      res.setHeader('X-SLOForge-Gate', resData.gate.verdict);
      if (typeof next === 'function') next();
    } catch (err) {
      if (!failClosed && typeof next === 'function') {
        next();
        return;
      }
      res.statusCode = 503;
      const payload = { error: err.message || 'SLOForge gate unreachable', code: 'SLOFORGE_GATE_UNAVAILABLE' };
      if (typeof res.json === 'function') res.json(payload);
      else {
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(payload));
      }
    }
  };
}

module.exports = {
  SLOForgeClient,
  verifyCertificateOffline,
  sloForgeWebhookMiddleware,
  requireHealthyErrorBudget
};
