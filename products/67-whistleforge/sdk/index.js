'use strict';

const http = require('node:http');
const https = require('node:https');
const { verifyCertificateWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class WhistleForgeClient {
  constructor({ baseUrl, apiKey, timeoutMs = 5000 } = {}) {
    if (!baseUrl) throw new Error('WhistleForgeClient requires baseUrl.');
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
              // keep raw text
            }
            resolve({ status: res.statusCode, headers: res.headers, body: parsedBody });
          });
        }
      );
      req.on('timeout', () => req.destroy(new Error('WhistleForge request timeout')));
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

  async getChannelInfo() {
    return (await this.request('GET', '/api/public/channel-info')).body;
  }

  async submitAnonymousReport(report) {
    return this.request('POST', '/api/public/intake', report);
  }

  async openReporterMailbox(caseCode, accessKey) {
    return this.request('POST', '/api/public/mailbox/open', { caseCode, accessKey });
  }

  async getOverview() {
    return (await this.request('GET', '/api/overview')).body;
  }

  async listCases() {
    return (await this.request('GET', '/api/cases')).body;
  }

  async runStatutorySweep() {
    return (await this.request('POST', '/api/radar/sweep', {})).body;
  }

  async evaluateComplianceGate(opts = {}) {
    return this.request('POST', '/api/gate/evaluate', opts);
  }

  async getCertificate(certId) {
    return (await this.request('GET', `/api/certificates/${encodeURIComponent(certId)}`)).body;
  }
}

function verifyCertificateOffline(cert, jwks) {
  return verifyCertificateWithJwks(cert, jwks);
}

function requireHotlineComplianceGate({ client, jurisdiction }) {
  return async function whistleForgeComplianceMiddleware(req, res, next) {
    try {
      const result = await client.evaluateComplianceGate(jurisdiction ? { jurisdiction } : {});
      if (result.body && result.body.decision === 'ALLOW') {
        req.whistleForgeGate = result.body;
        return next();
      }
      res.statusCode = 451;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          code: 'UNAVAILABLE_FOR_LEGAL_REASONS',
          error: 'Action blocked by WhistleForge EU Directive 2019/1937 & SOX §301 compliance gate.',
          gate: result.body,
        })
      );
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ code: 'WHISTLEFORGE_UNAVAILABLE', error: err.message }));
    }
  };
}

function whistleForgeWebhookMiddleware({ secret, toleranceSec = 300 }) {
  return function verifyWhistleForgeWebhook(req, res, next) {
    const sigHeader = req.headers['x-whistleforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sigHeader, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ code: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.whistleForgeWebhook = check;
    next();
  };
}

module.exports = {
  WhistleForgeClient,
  verifyCertificateOffline,
  requireHotlineComplianceGate,
  whistleForgeWebhookMiddleware,
};
