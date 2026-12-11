'use strict';

const crypto = require('node:crypto');

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secret, toleranceSec = 300) {
  if (!signatureHeader || !timestampHeader || !secret) {
    return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  }
  const tsNum = Number(timestampHeader);
  if (!Number.isFinite(tsNum)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > toleranceSec) return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };

  const expected = crypto.createHmac('sha256', secret).update(`${timestampHeader}.${rawBody}`).digest('hex');
  const expectedBuf = Buffer.from(expected, 'utf8');
  const candidates = String(signatureHeader)
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.startsWith('v1='))
    .map((p) => p.slice(3));

  for (const cand of candidates) {
    const candBuf = Buffer.from(cand, 'utf8');
    if (candBuf.length === expectedBuf.length && crypto.timingSafeEqual(candBuf, expectedBuf)) {
      return { valid: true };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class AffiliateForgeClient {
  constructor({ baseUrl, apiKey, timeoutMs = 8000 } = {}) {
    if (!baseUrl) throw new Error('AffiliateForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.timeoutMs = timeoutMs;
  }

  async _request(method, path, body = null, extraHeaders = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers = {
        'Content-Type': 'application/json',
        ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
        ...extraHeaders
      };
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      const text = await res.text();
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        data = { ok: res.ok, text };
      }
      if (!res.ok) {
        const err = new Error(data.error || `HTTP ${res.status}`);
        err.statusCode = res.status;
        err.code = data.code;
        err.body = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/api/health');
  }

  getAnalytics(programId = null) {
    const q = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    return this._request('GET', `/api/analytics${q}`);
  }

  listPrograms() {
    return this._request('GET', '/api/programs');
  }

  createProgram(payload) {
    return this._request('POST', '/api/programs', payload);
  }

  listPartners(programId = null) {
    const q = programId ? `?programId=${encodeURIComponent(programId)}` : '';
    return this._request('GET', `/api/partners${q}`);
  }

  createPartner(payload) {
    return this._request('POST', '/api/partners', payload);
  }

  issuePortalLink(partnerId, ttlDays = 30) {
    return this._request('POST', `/api/partners/${encodeURIComponent(partnerId)}/portal-link`, { ttlDays });
  }

  trackClick(payload) {
    return this._request('POST', '/api/track/click', payload);
  }

  attributeLead(payload) {
    return this._request('POST', '/api/track/lead', payload);
  }

  recordConversion(payload) {
    return this._request('POST', '/api/conversions', payload);
  }

  recordRefund(payload) {
    return this._request('POST', '/api/refunds', payload);
  }

  matureCommissions(payload = {}) {
    return this._request('POST', '/api/commissions/mature', payload);
  }

  listFraudAlerts(status = null) {
    const q = status ? `?status=${encodeURIComponent(status)}` : '';
    return this._request('GET', `/api/fraud-alerts${q}`);
  }

  resolveFraudAlert(alertId, action, note = '') {
    return this._request('POST', `/api/fraud-alerts/${encodeURIComponent(alertId)}/resolve`, { action, note });
  }

  verifyLedger() {
    return this._request('GET', '/api/ledger/verify');
  }

  verifyAudit() {
    return this._request('GET', '/api/audit/verify');
  }

  previewPayouts(programId, currency = null) {
    const q = new URLSearchParams({ programId });
    if (currency) q.set('currency', currency);
    return this._request('GET', `/api/payouts/preview?${q.toString()}`);
  }

  createPayoutBatch(payload) {
    return this._request('POST', '/api/payouts', payload);
  }

  settlePayoutBatch(batchId, externalReference = null) {
    return this._request('POST', `/api/payouts/${encodeURIComponent(batchId)}/settle`, { externalReference });
  }
}

function webhookVerifierMiddleware(secret, toleranceSec = 300) {
  return function verifyAffiliateForgeWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers['x-affiliateforge-signature'];
    const ts = req.headers['x-affiliateforge-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secret, toleranceSec);
    if (!result.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ok: false, code: result.reason, error: 'Invalid AffiliateForge webhook signature' }));
      return;
    }
    req.affiliateForgeVerified = true;
    if (typeof next === 'function') next();
  };
}

function affiliateAttributionMiddleware(cookieName = 'af_ref') {
  return function parseAffiliateCookie(req, _res, next) {
    const cookieHeader = String(req.headers.cookie || '');
    const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${cookieName}=([^;]+)`));
    req.affiliateReferralToken = match ? decodeURIComponent(match[1]) : null;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  AffiliateForgeClient,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  affiliateAttributionMiddleware
};
