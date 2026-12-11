'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks, timingSafeEqualHex } = require('../src/security');

class RebateForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3078').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
  }

  async _request(method, endpoint, body = null, rawText = false) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null && body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== null && body !== undefined ? JSON.stringify(body) : undefined,
    });
    const rawBuf = Buffer.from(await res.arrayBuffer());
    const text = rawBuf.toString('utf8');
    if (rawText) {
      if (!res.ok) {
        const err = new Error(`RebateForge HTTP ${res.status}: ${text}`);
        err.status = res.status;
        throw err;
      }
      return { text, rawBytes: rawBuf, status: res.status };
    }
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok && res.status !== 451 && res.status !== 423) {
      const err = new Error(`${data.error || res.status}: ${data.message || 'Request failed'}`);
      err.status = res.status;
      err.code = data.error;
      err.body = data;
      throw err;
    }
    return { status: res.status, data };
  }

  async health() {
    const { data } = await this._request('GET', '/api/health');
    return data;
  }

  async getJwks() {
    const { data } = await this._request('GET', '/.well-known/jwks.json');
    return data;
  }

  async getOverview(period = '2026-Q4') {
    const { data } = await this._request('GET', `/api/overview?period=${encodeURIComponent(period)}`);
    return data;
  }

  async listPartners() {
    const { data } = await this._request('GET', '/api/partners');
    return data.partners;
  }

  async registerPartner(input) {
    const { data } = await this._request('POST', '/api/partners', input);
    return data.partner;
  }

  async lintAgreement(input) {
    const { data } = await this._request('POST', '/api/agreements/lint', input);
    return data;
  }

  async simulateTier(input) {
    const { data } = await this._request('POST', '/api/agreements/simulate', input);
    return data.simulation;
  }

  async createAgreement(input) {
    const { data } = await this._request('POST', '/api/agreements', input);
    return data.agreement;
  }

  async signAgreement(agreementId, notes = '') {
    const { data } = await this._request('POST', `/api/agreements/${encodeURIComponent(agreementId)}/sign`, { notes });
    return data;
  }

  async ingestTransaction(input) {
    const { data } = await this._request('POST', '/api/transactions', input);
    return data;
  }

  async getAccruals(period = '2026-Q4', partnerId = null) {
    const qs = partnerId
      ? `?period=${encodeURIComponent(period)}&partnerId=${encodeURIComponent(partnerId)}`
      : `?period=${encodeURIComponent(period)}`;
    const { data } = await this._request('GET', `/api/accruals${qs}`);
    return data;
  }

  async postAccrualJournal(partnerId, period = '2026-Q4', memo = '') {
    const { data } = await this._request('POST', '/api/accruals/post-je', { partnerId, period, memo });
    return data;
  }

  async lockPeriodAccrual(partnerId, period = '2026-Q4') {
    const { data } = await this._request('POST', '/api/accruals/lock', { partnerId, period });
    return data;
  }

  async submitMdfClaim(input) {
    const { data } = await this._request('POST', '/api/mdf/claims', input);
    return data.claim;
  }

  async reviewMdfClaim(claimId, decision, notes = '') {
    const { data } = await this._request('POST', `/api/mdf/claims/${encodeURIComponent(claimId)}/review`, {
      decision,
      notes,
    });
    return data.claim;
  }

  async submitSpaClaim(input) {
    const { data } = await this._request('POST', '/api/spa/claims', input);
    return data.claim;
  }

  async generateSettlement(partnerId, period = '2026-Q4', settlementMethod = 'CREDIT_MEMO') {
    const { data } = await this._request('POST', '/api/settlements', { partnerId, period, settlementMethod });
    return data.settlement;
  }

  async certifySettlement(settlementId, notes = '') {
    const { data } = await this._request('POST', `/api/settlements/${encodeURIComponent(settlementId)}/certify`, {
      notes,
    });
    return data;
  }

  async evaluatePayoutGate(partnerId, period = '2026-Q4') {
    const { status, data } = await this._request(
      'GET',
      `/api/gate/payout?partnerId=${encodeURIComponent(partnerId)}&period=${encodeURIComponent(period)}`
    );
    return { status, ...data };
  }

  async exportAgreementsCsv() {
    return this._request('GET', '/api/exports/agreements.csv', null, true);
  }

  async exportAccrualsCsv(period = '2026-Q4') {
    return this._request('GET', `/api/exports/accruals.csv?period=${encodeURIComponent(period)}`, null, true);
  }

  async exportSettlementsCsv() {
    return this._request('GET', '/api/exports/settlements.csv', null, true);
  }

  async registerWebhook(input) {
    const { data } = await this._request('POST', '/api/webhooks', input);
    return data.webhook;
  }

  async rotateWebhookSecret(webhookId) {
    const { data } = await this._request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, {});
    return data;
  }
}

function verifyAgreementCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFAG1');
}

function verifyAccrualCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFAC1');
}

function verifySettlementCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFST1');
}

function verifyWaiverCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFWA1');
}

function verifyPostureCert(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'RFPS1');
}

function verifyWebhookSignature(rawBody, signatureHeader, secrets, toleranceSec = 300) {
  if (typeof signatureHeader !== 'string' || !signatureHeader.includes('v1=')) {
    return { valid: false, reason: 'MISSING_SIGNATURE' };
  }
  const parts = {};
  for (const seg of signatureHeader.split(',')) {
    const [k, v] = seg.split('=');
    if (k && v) parts[k.trim()] = v.trim();
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const secretList = Array.isArray(secrets) ? secrets : [secrets];
  const candidateSigs = [parts.v1, parts.v1_prev].filter(Boolean);
  for (const secret of secretList) {
    if (!secret) continue;
    const expected = crypto.createHmac('sha256', secret).update(`${parts.t}.${rawBody}`).digest('hex');
    for (const got of candidateSigs) {
      if (timingSafeEqualHex(expected, got)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function requireRebatePayoutCleared(options = {}) {
  const client = options.client || new RebateForgeClient(options);
  const partnerResolver = options.getPartnerId || ((req) => (req.params && req.params.partnerId) || (req.body && req.body.partnerId));
  const periodResolver = options.getPeriod || ((req) => (req.query && req.query.period) || (req.body && req.body.period) || '2026-Q4');

  return async function rebatePayoutGateMiddleware(req, res, next) {
    try {
      const partnerId = partnerResolver(req);
      const period = periodResolver(req);
      if (!partnerId) {
        return res.status(400).json({ error: 'MISSING_PARTNER_ID', message: 'partnerId required for payout gate' });
      }
      const gate = await client.evaluatePayoutGate(partnerId, period);
      req.rebatePayoutGate = gate;
      if (!gate.allowed) {
        return res.status(gate.httpStatus || 451).json({
          error: 'REBATE_PAYOUT_GATE_BLOCKED',
          message: 'RebateForge payout gate blocked ERP disbursement',
          gate,
        });
      }
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

function rebateForgeWebhookMiddleware(options = {}) {
  const secrets = options.secrets || [options.secret];
  const toleranceSec = options.toleranceSec || 300;
  return function verifyRebateWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sigHeader = req.headers && (req.headers['x-rebateforge-signature'] || req.headers['X-RebateForge-Signature']);
    const check = verifyWebhookSignature(rawBody, sigHeader, secrets, toleranceSec);
    if (!check.valid) {
      return res.status(401).json({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
    }
    req.rebateForgeWebhook = check;
    return next();
  };
}

module.exports = {
  RebateForgeClient,
  verifyAgreementCert,
  verifyAccrualCert,
  verifySettlementCert,
  verifyWaiverCert,
  verifyPostureCert,
  verifyWebhookSignature,
  requireRebatePayoutCleared,
  rebateForgeWebhookMiddleware,
};
