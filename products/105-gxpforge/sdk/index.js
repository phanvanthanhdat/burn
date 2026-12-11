'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');

const { verifyCertificateOffline } = require('../src/security');
const {
  validateFeiNumber,
  validateDunsNumber,
  validateEudraSiteId,
  scanForUnblindedSubjectPhi,
  classifyGampAndCsa,
  computeRegulatoryExposureCents,
} = require('../src/gxp-engine');

function httpRequestJson(baseUrl, method, pathStr, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const fullUrl = new URL(pathStr, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
    const transport = fullUrl.protocol === 'https:' ? https : http;
    const payload = body !== null && body !== undefined ? JSON.stringify(body) : null;
    const reqHeaders = {
      Accept: 'application/json',
      ...headers,
    };
    if (payload !== null) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = transport.request(
      {
        hostname: fullUrl.hostname,
        port: fullUrl.port || (fullUrl.protocol === 'https:' ? 443 : 80),
        path: fullUrl.pathname + fullUrl.search,
        method,
        headers: reqHeaders,
        timeout: 10000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = raw ? JSON.parse(raw) : null;
          } catch {
            json = null;
          }
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(json !== null ? json : { raw });
          } else {
            const err = new Error((json && json.error) || `HTTP ${res.statusCode}`);
            err.status = res.statusCode;
            err.code = (json && json.code) || 'HTTP_ERROR';
            err.body = json || raw;
            reject(err);
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('GxPForge SDK request timed out'));
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

class GxPForgeClient {
  constructor(options = {}) {
    this.baseUrl = options.baseUrl || 'http://127.0.0.1:3105';
    this.apiKey = options.apiKey || '';
  }

  _headers(extra = {}) {
    return {
      ...(this.apiKey ? { 'X-API-Key': this.apiKey } : {}),
      ...extra,
    };
  }

  health() {
    return httpRequestJson(this.baseUrl, 'GET', '/health');
  }

  getJwks() {
    return httpRequestJson(this.baseUrl, 'GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return httpRequestJson(this.baseUrl, 'GET', '/api/overview', this._headers());
  }

  listSystems() {
    return httpRequestJson(this.baseUrl, 'GET', '/api/systems', this._headers());
  }

  createSystem(payload) {
    return httpRequestJson(this.baseUrl, 'POST', '/api/systems', this._headers(), payload);
  }

  getGxPGate(systemId) {
    return httpRequestJson(this.baseUrl, 'GET', `/api/systems/${encodeURIComponent(systemId)}/gate`, this._headers());
  }

  getVsrDossier(systemId) {
    return httpRequestJson(this.baseUrl, 'GET', `/api/systems/${encodeURIComponent(systemId)}/vsr-dossier`, this._headers());
  }

  certifyVsr(systemId, payload) {
    return httpRequestJson(this.baseUrl, 'POST', `/api/systems/${encodeURIComponent(systemId)}/certify-vsr`, this._headers(), payload);
  }

  createProtocol(payload) {
    return httpRequestJson(this.baseUrl, 'POST', '/api/protocols', this._headers(), payload);
  }

  approveProtocol(protocolId, payload) {
    return httpRequestJson(this.baseUrl, 'POST', `/api/protocols/${encodeURIComponent(protocolId)}/approve`, this._headers(), payload);
  }

  createCapa(payload) {
    return httpRequestJson(this.baseUrl, 'POST', '/api/capas', this._headers(), payload);
  }

  closeCapa(capaId, payload) {
    return httpRequestJson(this.baseUrl, 'POST', `/api/capas/${encodeURIComponent(capaId)}/close`, this._headers(), payload);
  }

  runPostureRadar(force = false) {
    return httpRequestJson(this.baseUrl, 'POST', '/api/radar/run', this._headers(), { force });
  }
}

function verifyVsrCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXVS1', jwks);
}
function verifyProtocolCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXPR1', jwks);
}
function verifyCapaCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXCP1', jwks);
}
function verifyChangeCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXCC1', jwks);
}
function verifyPeriodicReviewCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXRV1', jwks);
}
function verifySupplierAuditCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXSA1', jwks);
}
function verifyWaiverCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXWA1', jwks);
}
function verifyPostureCertificate(cert, jwks) {
  return verifyCertificateOffline(cert, 'GXPS1', jwks);
}

function verifyWebhookSignature(rawBody, signatureHeader, secrets, maxAgeSeconds = 300) {
  const secretList = Array.isArray(secrets) ? secrets : [secrets];
  const parts = {};
  for (const seg of String(signatureHeader || '').split(',')) {
    const [k, v] = seg.split('=');
    if (k && v) parts[k.trim()] = v.trim();
  }
  const ts = Number(parts.t);
  if (!ts || Number.isNaN(ts)) return { valid: false, error: 'MISSING_TIMESTAMP' };
  const age = Math.abs(Math.floor(Date.now() / 1000) - ts);
  if (maxAgeSeconds > 0 && age > maxAgeSeconds) {
    return { valid: false, error: 'TIMESTAMP_OUT_OF_WINDOW' };
  }
  const candidates = [parts.v1, parts.v1_prev].filter(Boolean);
  if (candidates.length === 0) return { valid: false, error: 'MISSING_SIGNATURE' };

  for (const sec of secretList) {
    if (!sec) continue;
    const expected = crypto.createHmac('sha256', sec).update(`${parts.t}.${rawBody}`).digest();
    for (const hex of candidates) {
      try {
        const actual = Buffer.from(hex, 'hex');
        if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
          return { valid: true, timestamp: ts };
        }
      } catch {
        // ignore invalid hex
      }
    }
  }
  return { valid: false, error: 'INVALID_HMAC_SIGNATURE' };
}

function requireGxPValidated(options = {}) {
  const client = new GxPForgeClient({
    baseUrl: options.baseUrl || 'http://127.0.0.1:3105',
    apiKey: options.apiKey || '',
  });
  const systemId = options.systemId;
  return async function gxpGateMiddleware(req, res, next) {
    try {
      const targetId = typeof systemId === 'function' ? systemId(req) : systemId;
      const gate = await client.getGxPGate(targetId);
      if (gate.frozen) {
        return res.status(423).json({
          error: 'FDA/EMA Inspection Freeze active; GxP release blocked',
          code: 'INSPECTION_FREEZE_ACTIVE',
          gate,
        });
      }
      if (gate.decision !== 'PASS') {
        return res.status(451).json({
          error: 'GxP 21 CFR Part 11 / EU GMP Annex 11 Validation Gate BLOCKED',
          code: 'GXP_VALIDATION_GATE_BLOCKED',
          gate,
        });
      }
      req.gxpGate = gate;
      return next();
    } catch (err) {
      return res.status(503).json({
        error: `GxPForge gate check failed: ${err.message}`,
        code: 'GXP_GATE_UNAVAILABLE',
      });
    }
  };
}

function gxpForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || (options.secret ? [options.secret] : []);
  const maxAgeSeconds = options.maxAgeSeconds !== undefined ? options.maxAgeSeconds : 300;
  return function verifyGxPWebhook(req, res, next) {
    const rawBody =
      typeof req.rawBody === 'string'
        ? req.rawBody
        : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body || {});
    const sigHeader = req.headers['x-gxpforge-signature'] || req.headers['X-GxPForge-Signature'] || '';
    const check = verifyWebhookSignature(rawBody, sigHeader, secrets, maxAgeSeconds);
    if (!check.valid) {
      return res.status(401).json({ error: `Webhook signature invalid: ${check.error}`, code: check.error });
    }
    req.gxpWebhookVerified = check;
    return next();
  };
}

module.exports = {
  GxPForgeClient,
  verifyCertificateOffline,
  verifyVsrCertificate,
  verifyProtocolCertificate,
  verifyCapaCertificate,
  verifyChangeCertificate,
  verifyPeriodicReviewCertificate,
  verifySupplierAuditCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireGxPValidated,
  gxpForgeWebhookMiddleware,
  validateFeiNumber,
  validateDunsNumber,
  validateEudraSiteId,
  scanForUnblindedSubjectPhi,
  classifyGampAndCsa,
  computeRegulatoryExposureCents,
};
