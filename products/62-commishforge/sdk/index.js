'use strict';

const crypto = require('node:crypto');

const CERT_PREFIXES = new Set(['CMST1', 'CMPL1', 'CMPA1', 'CMWA1', 'CMPS1']);

function verifyCertificateOffline(token, jwks) {
  try {
    if (typeof token !== 'string') return { valid: false, reason: 'TOKEN_NOT_STRING' };
    const parts = token.split('.');
    if (parts.length !== 4) return { valid: false, reason: 'MALFORMED_TOKEN' };
    const [prefix, headerB64, payloadB64, sigB64] = parts;
    if (!CERT_PREFIXES.has(prefix)) return { valid: false, reason: 'UNKNOWN_PREFIX' };
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const keys = Array.isArray(jwks && jwks.keys) ? jwks.keys : [];
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return { valid: false, reason: 'UNKNOWN_KID' };
    const pubKey = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk'
    });
    const signingInput = `${prefix}.${headerB64}.${payloadB64}`;
    const valid = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, Buffer.from(sigB64, 'base64url'));
    return valid ? { valid: true, prefix, header, payload } : { valid: false, reason: 'INVALID_SIGNATURE' };
  } catch (err) {
    return { valid: false, reason: 'VERIFY_ERROR', detail: err.message };
  }
}

function verifyWebhookSignature(rawBody, timestamp, sigHeader, secret, maxAgeSeconds = 300) {
  if (!timestamp || !sigHeader || !secret) return { valid: false, reason: 'MISSING_PARAMS' };
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const age = Math.abs(Math.floor(Date.now() / 1000) - ts);
  if (maxAgeSeconds > 0 && age > maxAgeSeconds) return { valid: false, reason: 'TIMESTAMP_EXPIRED' };
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${bodyStr}`).digest('hex');
  const expectedBuf = Buffer.from(expected, 'utf8');
  const candidates = String(sigHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));
  for (const cand of candidates) {
    const candBuf = Buffer.from(cand, 'utf8');
    if (candBuf.length === expectedBuf.length && crypto.timingSafeEqual(candBuf, expectedBuf)) {
      return { valid: true };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class CommishForgeClient {
  constructor({ baseUrl, apiKey }) {
    if (!baseUrl) throw new Error('baseUrl is required');
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.apiKey = apiKey || '';
  }

  async _request(method, endpoint, body, { rawBuffer = false, allowNonOk = false } = {}) {
    const headers = {};
    if (this.apiKey) headers['Authorization'] = `Bearer ${this.apiKey}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    if (rawBuffer) {
      const buf = Buffer.from(await res.arrayBuffer());
      if (!res.ok && !allowNonOk) {
        throw Object.assign(new Error(`HTTP ${res.status}`), { statusCode: res.status });
      }
      return { status: res.status, buffer: buf, text: buf.toString('utf8') };
    }
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : Buffer.from(await res.arrayBuffer()).toString('utf8');
    if (!res.ok && !allowNonOk) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = data && data.code;
      err.body = data;
      throw err;
    }
    return { status: res.status, data };
  }

  async health() { return (await this._request('GET', '/health')).data; }
  async getJwks() { return (await this._request('GET', '/.well-known/jwks.json')).data; }
  async getOverview(period) {
    const q = period ? `?period=${encodeURIComponent(period)}` : '';
    return (await this._request('GET', `/api/overview${q}`)).data;
  }
  async lintPlan(plan) { return (await this._request('POST', '/api/plans/lint', plan)).data; }
  async createPlan(plan) { return (await this._request('POST', '/api/plans', plan)).data; }
  async acknowledgePlan(payload) { return (await this._request('POST', '/api/plans/acknowledge', payload)).data; }
  async createRep(rep) { return (await this._request('POST', '/api/reps', rep)).data; }
  async listReps(period) {
    const q = period ? `?period=${encodeURIComponent(period)}` : '';
    return (await this._request('GET', `/api/reps${q}`)).data;
  }
  async ingestDeal(deal) { return (await this._request('POST', '/api/deals', deal)).data; }
  async simulateDeal(payload) { return (await this._request('POST', '/api/deals/simulate', payload)).data; }
  async recordClawback(payload) { return (await this._request('POST', '/api/clawbacks', payload)).data; }
  async generatePayrollRun(payload) { return (await this._request('POST', '/api/payroll/runs', payload)).data; }
  async approvePayrollRun(runId) { return (await this._request('POST', `/api/payroll/runs/${encodeURIComponent(runId)}/approve`, {})).data; }
  async getAsc606Schedules() { return (await this._request('GET', '/api/asc606/schedules')).data; }
  async postAmortization(period) { return (await this._request('POST', '/api/asc606/amortize', { period })).data; }
  async fileDispute(payload) { return (await this._request('POST', '/api/disputes', payload)).data; }
  async resolveDispute(disputeId, payload) { return (await this._request('POST', `/api/disputes/${encodeURIComponent(disputeId)}/resolve`, payload)).data; }
  async requestWaiver(payload) { return (await this._request('POST', '/api/waivers', payload)).data; }
  async decideWaiver(waiverId, decision) { return (await this._request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/decide`, { decision })).data; }
  async setFreeze(payload) { return (await this._request('POST', '/api/governance/freeze', payload)).data; }
  async evaluatePayrollGate(payload) { return await this._request('POST', '/api/gate/evaluate', payload || {}, { allowNonOk: true }); }
  async runRadarSweep(payload) { return (await this._request('POST', '/api/radar/sweep', payload || {})).data; }
  async registerWebhook(payload) { return (await this._request('POST', '/api/webhooks', payload)).data; }
  async rotateWebhookSecret(webhookId) { return (await this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, {})).data; }
  async testWebhook(event) { return (await this._request('POST', '/api/webhooks/test', { event })).data; }
  async replayDelivery(deliveryId) { return (await this._request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, {})).data; }
  async exportPayrollCsv(period) {
    const q = period ? `?period=${encodeURIComponent(period)}` : '';
    return await this._request('GET', `/api/exports/payroll.csv${q}`, undefined, { rawBuffer: true });
  }
  async exportAsc606Csv(period) {
    const q = period ? `?period=${encodeURIComponent(period)}` : '';
    return await this._request('GET', `/api/exports/asc606.csv${q}`, undefined, { rawBuffer: true });
  }
  async createApiKey(payload) { return (await this._request('POST', '/api/keys', payload)).data; }
}

function requirePayrollCleared({ baseUrl, apiKey, period, requireLockedRun = false }) {
  const client = new CommishForgeClient({ baseUrl, apiKey });
  return async function commishForgeGateMiddleware(req, res, next) {
    try {
      const targetPeriod = (typeof period === 'function' ? period(req) : period) || (req.query && req.query.period);
      const { data } = await client.evaluatePayrollGate({ period: targetPeriod, requireLockedRun });
      if (!data || !data.passed) {
        return res.status(451).json({
          error: 'Payroll release blocked by CommishForge compliance gate',
          code: 'PAYROLL_GATE_BLOCKED',
          gate: data
        });
      }
      req.commishForgeGate = data;
      return next();
    } catch (err) {
      return res.status(502).json({
        error: 'CommishForge gate unreachable',
        code: 'GATE_UNREACHABLE',
        detail: err.message
      });
    }
  };
}

function commishForgeWebhookMiddleware({ secret, maxAgeSeconds = 300 }) {
  return function verifyCommishForgeWebhook(req, res, next) {
    const timestamp = req.headers['x-commishforge-timestamp'];
    const signature = req.headers['x-commishforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const result = verifyWebhookSignature(rawBody, timestamp, signature, secret, maxAgeSeconds);
    if (!result.valid) {
      return res.status(401).json({ error: 'Invalid CommishForge webhook signature', code: result.reason });
    }
    req.commishForgeVerified = true;
    return next();
  };
}

module.exports = {
  CommishForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requirePayrollCleared,
  commishForgeWebhookMiddleware
};
