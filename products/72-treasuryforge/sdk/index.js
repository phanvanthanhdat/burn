'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks, timingSafeEqualHex } = require('../src/security');

class TreasuryForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://localhost:3072').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async _request(method, route, body) {
    const headers = { Accept: 'application/json' };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${route}`, init);
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(parsed.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = parsed.code || 'HTTP_ERROR';
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/treasuryforge-keys.json');
  }

  getOverview(entityId) {
    const q = entityId ? `?entityId=${encodeURIComponent(entityId)}` : '';
    return this._request('GET', `/api/overview${q}`);
  }

  listAccounts(entityId) {
    const q = entityId ? `?entityId=${encodeURIComponent(entityId)}` : '';
    return this._request('GET', `/api/accounts${q}`);
  }

  createAccount(input) {
    return this._request('POST', '/api/accounts', input);
  }

  postTransaction(input) {
    return this._request('POST', '/api/transactions', input);
  }

  getConcentration(entityId) {
    const q = entityId ? `?entityId=${encodeURIComponent(entityId)}` : '';
    return this._request('GET', `/api/concentration${q}`);
  }

  proposeSweep(input) {
    return this._request('POST', '/api/sweeps', input);
  }

  approveSweep(sweepId) {
    return this._request('POST', `/api/sweeps/${encodeURIComponent(sweepId)}/approve`);
  }

  getForecast(entityId, scenario = 'BASE') {
    const params = new URLSearchParams();
    if (entityId) params.set('entityId', entityId);
    if (scenario) params.set('scenario', scenario);
    return this._request('GET', `/api/forecast?${params.toString()}`);
  }

  addForecastItem(input) {
    return this._request('POST', '/api/forecast/items', input);
  }

  getCovenants(entityId) {
    const q = entityId ? `?entityId=${encodeURIComponent(entityId)}` : '';
    return this._request('GET', `/api/covenants${q}`);
  }

  submitCovenantCert(input) {
    return this._request('POST', '/api/covenants/certifications', input);
  }

  certifyCovenantCert(certId) {
    return this._request('POST', `/api/covenants/certifications/${encodeURIComponent(certId)}/certify`);
  }

  evaluateTreasuryGate(input) {
    return this._request('POST', '/api/gate/treasury', input);
  }

  proposeWaiver(input) {
    return this._request('POST', '/api/waivers', input);
  }

  approveWaiver(waiverId) {
    return this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`);
  }

  runRadarSweep(input = {}) {
    return this._request('POST', '/api/radar/sweep', input);
  }

  registerWebhook(input) {
    return this._request('POST', '/api/webhooks', input);
  }

  rotateWebhookSecret(webhookId) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`);
  }

  testWebhook(input = {}) {
    return this._request('POST', '/api/webhooks/test', input);
  }

  createApiKey(input) {
    return this._request('POST', '/api/security/api-keys', input);
  }
}

function verifyCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks);
}

function verifyWebhookSignature(rawBody, signatureHeader, secrets, toleranceSeconds = 300) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const parts = Object.fromEntries(
    signatureHeader.split(',').map((kv) => {
      const idx = kv.indexOf('=');
      return idx === -1 ? [kv, ''] : [kv.slice(0, idx).trim(), kv.slice(idx + 1).trim()];
    })
  );
  const ts = Number(parts.t);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const secretList = Array.isArray(secrets) ? secrets : [secrets];
  const candidateSigs = [parts.v1, parts.v1_prev].filter(Boolean);
  for (const sec of secretList) {
    if (!sec) continue;
    const expected = crypto.createHmac('sha256', sec).update(`${ts}.${rawBody}`).digest('hex');
    for (const sig of candidateSigs) {
      if (timingSafeEqualHex(expected, sig)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function requireTreasuryPaymentGate(client, resolveTarget) {
  return async function treasuryForgeGateMiddleware(req, res, next) {
    try {
      const target = typeof resolveTarget === 'function' ? resolveTarget(req) : resolveTarget;
      const decision = await client.evaluateTreasuryGate(target);
      req.treasuryForgeGate = decision;
      if (!decision.allowed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            error: 'Treasury covenant payment release gate blocked',
            code: 'TREASURYFORGE_COVENANT_GATE_BLOCKED',
            decision,
          })
        );
        return;
      }
      if (typeof next === 'function') next();
    } catch (err) {
      if (typeof next === 'function') next(err);
    }
  };
}

function treasuryForgeWebhookMiddleware(secrets, toleranceSeconds = 300) {
  return function verifyTreasuryForgeWebhook(req, res, next) {
    const sig = req.headers['x-treasuryforge-signature'] || '';
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, secrets, toleranceSeconds);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Invalid TreasuryForge webhook signature', code: check.reason }));
      return;
    }
    req.treasuryForgeWebhook = check;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  TreasuryForgeClient,
  verifyCertificate,
  verifyWebhookSignature,
  requireTreasuryPaymentGate,
  treasuryForgeWebhookMiddleware,
};
