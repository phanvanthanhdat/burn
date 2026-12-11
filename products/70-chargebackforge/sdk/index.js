'use strict';

const http = require('node:http');
const https = require('node:https');
const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class ChargebackForgeClient {
  constructor({ baseUrl, apiKey, timeoutMs = 5000 } = {}) {
    if (!baseUrl) throw new Error('ChargebackForgeClient requires baseUrl.');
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
      req.on('timeout', () => req.destroy(new Error('ChargebackForge request timeout')));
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

  async listMids() {
    return (await this.request('GET', '/api/mids')).body;
  }

  async getMidVamp(merchantId) {
    return (await this.request('GET', `/api/mids/${encodeURIComponent(merchantId)}/vamp`)).body;
  }

  async recordHistoricalTransaction(input) {
    return this.request('POST', '/api/transactions/history', input);
  }

  async evaluateCe3(input) {
    return (await this.request('POST', '/api/ce3/evaluate', input)).body;
  }

  async ingestDispute(input) {
    return this.request('POST', '/api/disputes', input);
  }

  async attachEvidence(disputeId, input) {
    return this.request('POST', `/api/disputes/${encodeURIComponent(disputeId)}/evidence`, input);
  }

  async submitRepresentment(disputeId, opts = {}) {
    return this.request('POST', `/api/disputes/${encodeURIComponent(disputeId)}/submit`, opts);
  }

  async processPreDisputeAlert(input) {
    return this.request('POST', '/api/pre-dispute-alerts', input);
  }

  async evaluateGate(opts = {}) {
    return this.request('POST', '/api/gate/evaluate', opts);
  }

  async runRadarSweep(opts = {}) {
    return (await this.request('POST', '/api/radar/sweep', opts)).body;
  }

  async getCertificate(certId) {
    return (await this.request('GET', `/api/certificates/${encodeURIComponent(certId)}`)).body;
  }

  async registerWebhook(input) {
    return this.request('POST', '/api/webhooks', input);
  }
}

function verifyCertificateOffline(cert, jwks) {
  return verifyCertificateWithJwks(cert, jwks);
}

function requireHealthyMidGate({ client, getMerchantId } = {}) {
  return async function healthyMidGateMiddleware(req, res, next) {
    try {
      const merchantId = typeof getMerchantId === 'function' ? getMerchantId(req) : undefined;
      const result = await client.evaluateGate(merchantId ? { merchantId } : {});
      if (result.body && result.body.decision === 'ALLOW') {
        req.chargebackForgeGate = result.body;
        return next();
      }
      res.statusCode = 451;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          code: 'UNAVAILABLE_FOR_LEGAL_REASONS',
          error: 'Checkout or payout blocked by ChargebackForge VAMP / Dispute Risk Gate.',
          gate: result.body,
        })
      );
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ code: 'CHARGEBACKFORGE_UNAVAILABLE', error: err.message }));
    }
  };
}

function chargebackForgeWebhookMiddleware({ secret, toleranceSec = 300 }) {
  return function verifyChargebackForgeWebhook(req, res, next) {
    const sigHeader = req.headers['x-chargebackforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sigHeader, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ code: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.chargebackForgeWebhook = check;
    next();
  };
}

module.exports = {
  ChargebackForgeClient,
  verifyCertificateOffline,
  requireHealthyMidGate,
  chargebackForgeWebhookMiddleware,
};
