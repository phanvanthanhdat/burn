'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks, timingSafeEqualHex } = require('../src/security');

class LeaseForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://localhost:3071').replace(/\/+$/, '');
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
    return this._request('GET', '/.well-known/leaseforge-keys.json');
  }

  getOverview(asOfPeriodYm = '2026-12') {
    return this._request('GET', `/api/overview?asOfPeriodYm=${encodeURIComponent(asOfPeriodYm)}`);
  }

  classifyLease(input) {
    return this._request('POST', '/api/classify', input);
  }

  listLeases(entityId) {
    const q = entityId ? `?entityId=${encodeURIComponent(entityId)}` : '';
    return this._request('GET', `/api/leases${q}`);
  }

  createLease(input) {
    return this._request('POST', '/api/leases', input);
  }

  proposeModification(leaseId, input) {
    return this._request('POST', `/api/leases/${encodeURIComponent(leaseId)}/modifications`, input);
  }

  approveModification(leaseId, modId) {
    return this._request(
      'POST',
      `/api/leases/${encodeURIComponent(leaseId)}/modifications/${encodeURIComponent(modId)}/approve`
    );
  }

  getJournalEntries(entityId, periodYm) {
    return this._request(
      'GET',
      `/api/journal-entries?entityId=${encodeURIComponent(entityId)}&periodYm=${encodeURIComponent(periodYm)}`
    );
  }

  submitPeriodClose(entityId, periodYm, notes = '') {
    return this._request('POST', '/api/period-closes', { entityId, periodYm, notes });
  }

  lockPeriodClose(closeId) {
    return this._request('POST', `/api/period-closes/${encodeURIComponent(closeId)}/lock`);
  }

  getFootnotes(entityId, asOfPeriodYm = '2026-12') {
    return this._request(
      'GET',
      `/api/footnotes?entityId=${encodeURIComponent(entityId)}&asOfPeriodYm=${encodeURIComponent(asOfPeriodYm)}`
    );
  }

  evaluateCloseGate(entityId, periodYm) {
    return this._request('POST', '/api/gate/close', { entityId, periodYm });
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

function requirePeriodCloseGate(client, resolveTarget) {
  return async function leaseForgeCloseGateMiddleware(req, res, next) {
    try {
      const target = typeof resolveTarget === 'function' ? resolveTarget(req) : resolveTarget;
      const decision = await client.evaluateCloseGate(target.entityId, target.periodYm);
      req.leaseForgeGate = decision;
      if (!decision.allowed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            error: 'Period close compliance gate blocked',
            code: 'LEASEFORGE_CLOSE_GATE_BLOCKED',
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

function leaseForgeWebhookMiddleware(secrets, toleranceSeconds = 300) {
  return function verifyLeaseForgeWebhook(req, res, next) {
    const sigHeader = req.headers['x-leaseforge-signature'];
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sigHeader, secrets, toleranceSeconds);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Invalid LeaseForge webhook signature', reason: check.reason }));
      return;
    }
    req.leaseForgeWebhookVerified = check;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  LeaseForgeClient,
  verifyCertificate,
  verifyWebhookSignature,
  requirePeriodCloseGate,
  leaseForgeWebhookMiddleware,
};
