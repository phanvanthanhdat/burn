'use strict';

const http = require('node:http');
const https = require('node:https');
const {
  verifySignedCertificate,
  verifyWebhookSignature,
} = require('../src/security');

class MineSecForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3123').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = Number(options.timeoutMs || 5000);
  }

  request(method, routePath, body, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
      const urlObj = new URL(`${this.baseUrl}${routePath}`);
      const mod = urlObj.protocol === 'https:' ? https : http;
      const payload = body !== undefined ? JSON.stringify(body) : null;
      const headers = {
        Accept: 'application/json',
        ...extraHeaders,
      };
      if (this.apiKey) headers['X-API-Key'] = this.apiKey;
      if (payload !== null) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = Buffer.byteLength(payload, 'utf8');
      }
      const req = mod.request(
        {
          hostname: urlObj.hostname,
          port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
          path: `${urlObj.pathname}${urlObj.search}`,
          method: method.toUpperCase(),
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let json = null;
            try {
              json = JSON.parse(raw);
            } catch {
              json = null;
            }
            resolve({ status: res.statusCode, headers: res.headers, raw, json });
          });
        }
      );
      req.on('timeout', () => req.destroy(new Error('MINESECFORGE_SDK_TIMEOUT')));
      req.on('error', reject);
      if (payload !== null) req.write(payload);
      req.end();
    });
  }

  health() {
    return this.request('GET', '/health');
  }
  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }
  getOverview() {
    return this.request('GET', '/api/overview');
  }
  listSites() {
    return this.request('GET', '/api/sites');
  }
  getSiteGate(siteId) {
    return this.request('GET', `/api/sites/${encodeURIComponent(siteId)}/gate`);
  }
  runRadar() {
    return this.request('POST', '/api/radar/run', {});
  }
  getSiteDossier(siteId, format = 'json') {
    return this.request('GET', `/api/sites/${encodeURIComponent(siteId)}/dossier?format=${encodeURIComponent(format)}`);
  }
  validateMsha(id) {
    return this.request('GET', `/api/validators/msha?id=${encodeURIComponent(id)}`);
  }
  validateTsf(id) {
    return this.request('GET', `/api/validators/tsf?id=${encodeURIComponent(id)}`);
  }
  validateGistm(cls) {
    return this.request('GET', `/api/validators/gistm?class=${encodeURIComponent(cls)}`);
  }
  validateAhs(id) {
    return this.request('GET', `/api/validators/ahs?id=${encodeURIComponent(id)}`);
  }
}

// 8 Offline Ed25519 Certificate Verifiers
function verifySiteReadinessCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSST1');
}
function verifyFleetAirGapCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSFL1');
}
function verifyTelemetryIntegrityCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSTL1');
}
function verifyEorAuditCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSAU1');
}
function verifyIncidentClosureCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSIN1');
}
function verifyContractorClearanceCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSVN1');
}
function verifyWaiverCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSWA1');
}
function verifyDossierReceiptCert(token, jwks) {
  return verifySignedCertificate(token, jwks, 'MSPR1');
}

// Express / Connect Gate Middleware: HTTP 200 pass, HTTP 451 blocked by GISTM/MSHA/OT gate, HTTP 423 frozen
function requireMineSiteCleared(client, siteIdResolver) {
  return async function mineSiteClearedMiddleware(req, res, next) {
    try {
      const siteId = typeof siteIdResolver === 'function' ? siteIdResolver(req) : siteIdResolver;
      if (!siteId) {
        return res.status(400).json({ error: 'Missing mine siteId', code: 'MISSING_SITE_ID' });
      }
      const gateRes = await client.getSiteGate(siteId);
      if (gateRes.status !== 200 || !gateRes.json) {
        return res.status(503).json({ error: 'MineSecForge readiness gate unavailable', code: 'GATE_UNAVAILABLE' });
      }
      const gate = gateRes.json;
      req.mineSecGate = gate;
      if (gate.gateStatus === 'FROZEN') {
        return res.status(423).json({
          error: 'Mine site / autonomous fleet dispatch locked under executive safety freeze',
          code: 'MINE_SITE_FROZEN',
          gate,
        });
      }
      if (gate.gateStatus !== 'PASS') {
        return res.status(451).json({
          error: 'Mine site / TSF blocked by GISTM, MSHA 30 CFR, or IEC 62443 autonomous override compliance gate',
          code: 'MINESEC_COMPLIANCE_BLOCKED',
          gate,
        });
      }
      return next();
    } catch (err) {
      return res.status(503).json({ error: err.message, code: 'GATE_ERROR' });
    }
  };
}

// Express / Connect Webhook Signature Verifier Middleware: HTTP 401 on invalid HMAC
function mineSecForgeWebhookMiddleware(secrets, options = {}) {
  const toleranceSec = Number(options.toleranceSec || 300);
  return function verifyMineSecWebhook(req, res, next) {
    const header =
      (req.headers && (req.headers['x-minesecforge-signature'] || req.headers['X-MineSecForge-Signature'])) || '';
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(header, rawBody, secrets, toleranceSec);
    if (!check.valid) {
      return res.status(401).json({
        error: `Invalid MineSecForge webhook signature: ${check.reason}`,
        code: 'INVALID_WEBHOOK_SIGNATURE',
      });
    }
    req.mineSecWebhook = check;
    return next();
  };
}

module.exports = {
  MineSecForgeClient,
  verifySiteReadinessCert,
  verifyFleetAirGapCert,
  verifyTelemetryIntegrityCert,
  verifyEorAuditCert,
  verifyIncidentClosureCert,
  verifyContractorClearanceCert,
  verifyWaiverCert,
  verifyDossierReceiptCert,
  requireMineSiteCleared,
  mineSecForgeWebhookMiddleware,
};
