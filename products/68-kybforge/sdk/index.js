'use strict';

const http = require('node:http');
const https = require('node:https');
const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class KYBForgeClient {
  constructor({ baseUrl, apiKey, timeoutMs = 5000 } = {}) {
    if (!baseUrl) throw new Error('KYBForgeClient requires baseUrl.');
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.apiKey = apiKey || '';
    this.timeoutMs = timeoutMs;
  }

  request(method, routePath, body, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
      const parsed = new URL(`${this.baseUrl}${routePath}`);
      const transport = parsed.protocol === 'https:' ? https : http;
      const bodyText = body !== undefined ? JSON.stringify(body) : null;
      const headers = {
        Accept: 'application/json',
        ...extraHeaders,
      };
      if (this.apiKey) headers['X-API-Key'] = this.apiKey;
      if (bodyText !== null) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = Buffer.byteLength(bodyText, 'utf8');
      }

      const req = transport.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: `${parsed.pathname}${parsed.search}`,
          method,
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let parsedBody = raw;
            try {
              parsedBody = raw ? JSON.parse(raw) : {};
            } catch {
              // preserve non-JSON payloads
            }
            resolve({ status: res.statusCode, headers: res.headers, body: parsedBody });
          });
        }
      );
      req.on('timeout', () => req.destroy(new Error('KYBForge request timeout')));
      req.on('error', reject);
      if (bodyText !== null) req.write(bodyText);
      req.end();
    });
  }

  async getHealth() {
    return (await this.request('GET', '/health')).body;
  }

  async getJwks() {
    return (await this.request('GET', '/.well-known/jwks.json')).body;
  }

  async getOverview() {
    return (await this.request('GET', '/api/overview')).body;
  }

  async validateRegistryId(type, value) {
    return (await this.request('POST', '/api/registry/validate', { type, value })).body;
  }

  async listApplications(query = '') {
    return (await this.request('GET', `/api/applications${query}`)).body;
  }

  async createApplication(input) {
    return this.request('POST', '/api/applications', input);
  }

  async assessApplication(applicationId) {
    return (await this.request('POST', `/api/applications/${encodeURIComponent(applicationId)}/assess`, {})).body;
  }

  async approveApplication(applicationId, input = {}) {
    return this.request('POST', `/api/applications/${encodeURIComponent(applicationId)}/approve`, input);
  }

  async rejectApplication(applicationId, input) {
    return this.request('POST', `/api/applications/${encodeURIComponent(applicationId)}/reject`, input);
  }

  async evaluateUbo(entityNodeId, thresholdBps = 2500) {
    return (
      await this.request(
        'GET',
        `/api/ubo/evaluate/${encodeURIComponent(entityNodeId)}?thresholdBps=${encodeURIComponent(thresholdBps)}`
      )
    ).body;
  }

  async evaluateGate(opts = {}) {
    return this.request('POST', '/api/gate/evaluate', opts);
  }

  async runRadarSweep() {
    return (await this.request('POST', '/api/radar/sweep', {})).body;
  }

  async registerWebhook(input) {
    return this.request('POST', '/api/webhooks', input);
  }

  async rotateWebhookSecret(webhookId) {
    return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, {});
  }

  async createApiKey(input) {
    return this.request('POST', '/api/api-keys', input);
  }

  async getCertificate(certId) {
    return (await this.request('GET', `/api/certificates/${encodeURIComponent(certId)}`)).body;
  }
}

function verifyCertificateOffline(cert, jwks) {
  return verifyCertificateWithJwks(cert, jwks);
}

function requireKybCleared({ client, getApplicationId }) {
  return async function kybGateMiddleware(req, res, next) {
    try {
      const applicationId = typeof getApplicationId === 'function' ? getApplicationId(req) : undefined;
      const result = await client.evaluateGate(applicationId ? { applicationId } : {});
      if (result.body && result.body.decision === 'ALLOW') {
        req.kybForgeGate = result.body;
        return next();
      }
      res.statusCode = 451;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          code: 'UNAVAILABLE_FOR_LEGAL_REASONS',
          error: 'Merchant onboarding or payout blocked by KYBForge BSA/AML compliance gate.',
          gate: result.body,
        })
      );
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ code: 'KYBFORGE_UNAVAILABLE', error: err.message }));
    }
  };
}

function kybForgeWebhookMiddleware({ secret, toleranceSec = 300 }) {
  return function verifyKybForgeWebhook(req, res, next) {
    const sigHeader = req.headers['x-kybforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sigHeader, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ code: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.kybForgeWebhook = check;
    next();
  };
}

module.exports = {
  KYBForgeClient,
  verifyCertificateOffline,
  requireKybCleared,
  kybForgeWebhookMiddleware,
};
