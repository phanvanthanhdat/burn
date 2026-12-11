'use strict';

const http = require('node:http');
const https = require('node:https');
const { verifyEd25519TokenWithJwks } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class CBAMForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://localhost:3088').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
  }

  request(method, route, body = null) {
    return new Promise((resolve, reject) => {
      const parsed = new URL(`${this.baseUrl}${route}`);
      const mod = parsed.protocol === 'https:' ? https : http;
      const payload = body !== null ? JSON.stringify(body) : null;
      const headers = {};
      if (this.apiKey) headers['X-API-Key'] = this.apiKey;
      if (payload !== null) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = Buffer.byteLength(payload);
      }
      const req = mod.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: `${parsed.pathname}${parsed.search}`,
          method,
          headers,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let data = raw;
            try {
              data = JSON.parse(raw);
            } catch {
              // plain text / csv / xml
            }
            if (res.statusCode >= 200 && res.statusCode < 300) {
              resolve(data);
            } else {
              const err = new Error(data?.error || `HTTP ${res.statusCode}`);
              err.statusCode = res.statusCode;
              err.code = data?.code || 'HTTP_ERROR';
              err.response = data;
              reject(err);
            }
          });
        }
      );
      req.on('error', reject);
      if (payload !== null) req.write(payload);
      req.end();
    });
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  calculateSee(input) {
    return this.request('POST', '/api/calc/see', input);
  }

  calculateCarbonDeduction(input) {
    return this.request('POST', '/api/calc/carbon-deduction', input);
  }

  evaluateHolding80Pct(input) {
    return this.request('POST', '/api/calc/holding-80pct', input);
  }

  lintSubmission(input) {
    return this.request('POST', '/api/lint/submission', input);
  }

  getCustomsGate(params = {}) {
    const qs = new URLSearchParams();
    if (params.eori) qs.set('eori', params.eori);
    if (params.importerId) qs.set('importerId', params.importerId);
    if (params.reportingYear) qs.set('reportingYear', String(params.reportingYear));
    return this.request('GET', `/api/gate/customs?${qs.toString()}`);
  }

  recordShipment(input) {
    return this.request('POST', '/api/shipments', input);
  }

  purchaseCertificates(input) {
    return this.request('POST', '/api/certificates/purchase', input);
  }
}

function verifyInstallationCertificate(token, jwks) {
  return verifyEd25519TokenWithJwks(token, 'CBIN1', jwks);
}

function verifyDeclarationCertificate(token, jwks) {
  return verifyEd25519TokenWithJwks(token, 'CBDC1', jwks);
}

function verifyHoldingCertificate(token, jwks) {
  return verifyEd25519TokenWithJwks(token, 'CBCH1', jwks);
}

function verifyWaiverCertificate(token, jwks) {
  return verifyEd25519TokenWithJwks(token, 'CBWA1', jwks);
}

function verifyRadarCertificate(token, jwks) {
  return verifyEd25519TokenWithJwks(token, 'CBPS1', jwks);
}

function requireCbamCustomsCleared(options = {}) {
  const client = options.client || new CBAMForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  return async function cbamCustomsMiddleware(req, res, next) {
    try {
      const eori = options.resolveEori ? options.resolveEori(req) : req.headers['x-importer-eori'] || req.query?.eori;
      const gate = await client.getCustomsGate({ eori });
      req.cbamGate = gate;
      if (gate.decision !== 'PASS') {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            error: 'Customs release blocked by EU/UK CBAM compliance gate (HTTP 451)',
            code: 'CBAM_CUSTOMS_GATE_BLOCKED',
            gate,
          })
        );
        return;
      }
      if (typeof next === 'function') next();
    } catch (err) {
      res.statusCode = err.statusCode || 502;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: err.message, code: err.code || 'CBAM_GATE_ERROR' }));
    }
  };
}

function cbamForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret];
  return function verifyInboundCbamWebhook(req, res, next) {
    const ts = req.headers['x-cbamforge-timestamp'];
    const sig = req.headers['x-cbamforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    if (!verifyWebhookSignature(secrets, ts, rawBody, sig)) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Invalid CBAMForge webhook HMAC-SHA256 signature', code: 'INVALID_WEBHOOK_SIGNATURE' }));
      return;
    }
    if (typeof next === 'function') next();
  };
}

module.exports = {
  CBAMForgeClient,
  verifyInstallationCertificate,
  verifyDeclarationCertificate,
  verifyHoldingCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  requireCbamCustomsCleared,
  cbamForgeWebhookMiddleware,
};
