'use strict';

const crypto = require('node:crypto');

function verifyCertificateWithJwks(token, jwks, expectedPrefix = null) {
  if (typeof token !== 'string') return { valid: false, reason: 'INVALID_TOKEN_FORMAT' };
  const parts = token.trim().split('.');
  if (parts.length !== 4) return { valid: false, reason: 'INVALID_TOKEN_SEGMENTS' };
  const [prefix, h64, p64, s64] = parts;
  if (expectedPrefix && prefix !== expectedPrefix) {
    return { valid: false, reason: 'PREFIX_MISMATCH', expectedPrefix, actualPrefix: prefix };
  }
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(h64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(p64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'MALFORMED_JSON' };
  }
  const key = (jwks?.keys || []).find((k) => k.kid === header.kid);
  if (!key) return { valid: false, reason: 'UNKNOWN_KID', kid: header.kid };
  try {
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: key.x },
      format: 'jwk',
    });
    const ok = crypto.verify(
      null,
      Buffer.from(`${prefix}.${h64}.${p64}`, 'utf8'),
      pubKey,
      Buffer.from(s64, 'base64url')
    );
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE', kid: header.kid };
    return { valid: true, prefix, kid: header.kid, header, payload };
  } catch {
    return { valid: false, reason: 'VERIFICATION_ERROR', kid: header.kid };
  }
}

function verifyRecallLaunchCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFLC1');
}

function verifyAgencyFilingCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFDA1');
}

function verifyRecallClosureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFCL1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFWA1');
}

function verifyPostureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFPS1');
}

class RecallForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3083', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async request(method, pathname, body = null) {
    const headers = {};
    if (this.apiKey) headers['x-api-key'] = this.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${pathname}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.code || 'HTTP_ERROR';
      err.details = data.details;
      throw err;
    }
    return data;
  }

  getHealth() {
    return this.request('GET', '/api/health');
  }

  getJwks() {
    return this.request('GET', '/.well-known/jwks.json');
  }

  getOverview() {
    return this.request('GET', '/api/overview');
  }

  evaluateHhe(input) {
    return this.request('POST', '/api/hhe/evaluate', input);
  }

  lintStrategy(plan) {
    return this.request('POST', '/api/strategy/lint', plan);
  }

  createRecall(input) {
    return this.request('POST', '/api/recalls', input);
  }

  launchRecall(recallId, input = {}) {
    return this.request('POST', `/api/recalls/${encodeURIComponent(recallId)}/launch`, input);
  }

  closeRecall(recallId, input = {}) {
    return this.request('POST', `/api/recalls/${encodeURIComponent(recallId)}/close`, input);
  }

  getStopShipGate({ sku, lotNumber, region } = {}) {
    const params = new URLSearchParams();
    if (sku) params.set('sku', sku);
    if (lotNumber) params.set('lotNumber', lotNumber);
    if (region) params.set('region', region);
    const qs = params.toString();
    return this.request('GET', `/api/gate/stop-ship${qs ? `?${qs}` : ''}`);
  }
}

function requireLotClearToShip({ baseUrl, apiKey, skuParam = 'sku', lotParam = 'lotNumber' } = {}) {
  const client = new RecallForgeClient({ baseUrl, apiKey });
  return async function recallForgeStopShipMiddleware(req, res, next) {
    try {
      const sku = req.body?.[skuParam] || req.query?.[skuParam] || req.params?.[skuParam] || null;
      const lotNumber = req.body?.[lotParam] || req.query?.[lotParam] || req.params?.[lotParam] || null;
      const gate = await client.getStopShipGate({ sku, lotNumber });
      if (gate.gateStatus !== 'PASS') {
        res.status(451).json({
          error: 'Shipment blocked by RecallForge Regulatory Stop-Ship Gate',
          code: 'RECALL_STOP_SHIP_BLOCKED',
          gate,
        });
        return;
      }
      req.recallForgeGate = gate;
      next();
    } catch (err) {
      next(err);
    }
  };
}

function recallForgeWebhookMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 } = {}) {
  return function verifyRecallForgeWebhook(req, res, next) {
    const timestamp = String(req.headers['x-recallforge-timestamp'] || '').trim();
    const sigHeader = String(req.headers['x-recallforge-signature'] || '').trim();
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    if (!timestamp || !sigHeader) {
      res.status(401).json({ error: 'Missing RecallForge webhook signature headers', code: 'MISSING_SIGNATURE' });
      return;
    }
    const tsNum = Number(timestamp);
    const nowSec = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > toleranceSeconds) {
      res.status(401).json({ error: 'Webhook timestamp outside replay tolerance', code: 'WEBHOOK_TIMESTAMP_STALE' });
      return;
    }
    const provided = sigHeader
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.startsWith('v1='))
      .map((s) => s.slice(3));

    const secrets = [secret, previousSecret].filter(Boolean);
    let matched = false;
    for (const sec of secrets) {
      const expected = crypto.createHmac('sha256', sec).update(`${timestamp}.${rawBody}`).digest('hex');
      const expBuf = Buffer.from(expected, 'hex');
      for (const sig of provided) {
        if (sig.length !== expected.length) continue;
        try {
          if (crypto.timingSafeEqual(expBuf, Buffer.from(sig, 'hex'))) {
            matched = true;
            break;
          }
        } catch {
          // ignore malformed hex
        }
      }
      if (matched) break;
    }

    if (!matched) {
      res.status(401).json({ error: 'Invalid RecallForge webhook signature', code: 'INVALID_WEBHOOK_SIGNATURE' });
      return;
    }
    next();
  };
}

module.exports = {
  RecallForgeClient,
  verifyCertificateWithJwks,
  verifyRecallLaunchCertificate,
  verifyAgencyFilingCertificate,
  verifyRecallClosureCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireLotClearToShip,
  recallForgeWebhookMiddleware,
};
