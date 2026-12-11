'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined && k !== '__proto__' && k !== 'constructor' && k !== 'prototype')
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str)).digest('hex');
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyCertificateOffline(cert, jwks) {
  if (!cert || typeof cert !== 'object' || !cert.signature || !cert.kid || !cert.certType) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE' };
  }
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : (Array.isArray(jwks) ? jwks : []);
  const matched = keys.find((k) => k.kid === cert.kid);
  if (!matched) {
    return { valid: false, reason: 'UNKNOWN_SIGNING_KID' };
  }

  const body = {
    certType: cert.certType,
    kid: cert.kid,
    alg: cert.alg || 'EdDSA',
    issuedAt: cert.issuedAt,
    payload: cert.payload,
  };
  const canonical = canonicalJson(body);
  if (cert.payloadSha256 && !safeEqual(sha256Hex(canonical), cert.payloadSha256)) {
    return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH' };
  }

  try {
    const pubKey = crypto.createPublicKey({ key: matched, format: 'jwk' });
    const ok = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      pubKey,
      Buffer.from(cert.signature, 'base64url'),
    );
    return ok ? { valid: true, kid: cert.kid, certType: cert.certType } : { valid: false, reason: 'INVALID_SIGNATURE' };
  } catch (err) {
    return { valid: false, reason: `VERIFY_ERROR:${err.message}` };
  }
}

function verifyWebhookSignature(rawBody, signatureHeader, secretOrSecrets, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const parts = {};
  for (const seg of signatureHeader.split(',')) {
    const [k, v] = seg.split('=');
    if (k && v) parts[k.trim()] = v.trim();
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const candidateSigs = [parts.v1, parts.v0].filter(Boolean);
  if (candidateSigs.length === 0) {
    return { valid: false, reason: 'MISSING_V1_SIGNATURE' };
  }
  const secrets = Array.isArray(secretOrSecrets) ? secretOrSecrets : [secretOrSecrets];
  const signedPayload = `${ts}.${typeof rawBody === 'string' ? rawBody : rawBody.toString('utf8')}`;

  for (const secret of secrets.filter(Boolean)) {
    const expected = crypto.createHmac('sha256', String(secret)).update(signedPayload).digest('hex');
    for (const sig of candidateSigs) {
      if (safeEqual(expected, sig)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class ApprovalForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4058', apiKey = '', timeoutMs = 10000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  request(method, endpoint, body = undefined, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${endpoint}`);
      const client = target.protocol === 'https:' ? https : http;
      const headers = { ...extraHeaders };
      if (this.apiKey && !headers['x-api-key'] && !headers.authorization) {
        headers['x-api-key'] = this.apiKey;
      }

      let rawBody = null;
      if (body !== undefined) {
        rawBody = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
        if (!headers['content-type'] && !headers['Content-Type']) {
          headers['content-type'] = 'application/json; charset=utf-8';
        }
        headers['content-length'] = Buffer.byteLength(rawBody);
      }

      const req = client.request(
        {
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method: method.toUpperCase(),
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const buffer = Buffer.concat(chunks);
            const text = buffer.toString('utf8');
            let json = null;
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
            resolve({
              status: res.statusCode,
              headers: res.headers,
              buffer,
              text,
              json,
            });
          });
        },
      );
      req.on('timeout', () => {
        req.destroy(new Error('Request timeout'));
      });
      req.on('error', reject);
      if (rawBody !== null) req.write(rawBody);
      req.end();
    });
  }

  getHealth() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview() { return this.request('GET', '/api/overview'); }
  listPolicies() { return this.request('GET', '/api/policies'); }
  lintPolicy(policy) { return this.request('POST', '/api/policies/lint', policy); }
  createPolicy(policy) { return this.request('POST', '/api/policies', policy); }
  listBudgets() { return this.request('GET', '/api/budgets'); }
  createBudget(budget) { return this.request('POST', '/api/budgets', budget); }
  createRequisition(payload) { return this.request('POST', '/api/requisitions', payload); }
  decideRequisition(reqId, payload) { return this.request('POST', `/api/requisitions/${encodeURIComponent(reqId)}/decide`, payload); }
  listPurchaseOrders() { return this.request('GET', '/api/purchase-orders'); }
  recordReceipt(payload) { return this.request('POST', '/api/receipts', payload); }
  submitInvoice(payload) { return this.request('POST', '/api/invoices', payload); }
  listMatches() { return this.request('GET', '/api/matches'); }
  resolveVariance(matchId, payload) { return this.request('POST', `/api/matches/${encodeURIComponent(matchId)}/resolve`, payload); }
  evaluatePaymentGate(payload) { return this.request('POST', '/api/gate/evaluate', payload); }
  requestWaiver(payload) { return this.request('POST', '/api/waivers', payload); }
  decideWaiver(waiverId, payload) { return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/decide`, payload); }
  runRadarSweep() { return this.request('POST', '/api/radar/sweep', {}); }
  registerWebhook(payload) { return this.request('POST', '/api/webhooks', payload); }
  rotateWebhookSecret(id) { return this.request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, {}); }
  replayWebhookDelivery(id) { return this.request('POST', `/api/webhooks/deliveries/${encodeURIComponent(id)}/replay`, {}); }
}

function requireApprovedPayment({ client, strictZeroVariance = false, extractTarget = null } = {}) {
  if (!client) throw new Error('requireApprovedPayment requires an ApprovalForgeClient instance');
  return async function approvalForgePaymentGateMiddleware(req, res, next) {
    try {
      const target = typeof extractTarget === 'function'
        ? extractTarget(req)
        : {
            poNumber: req.body?.poNumber || req.headers['x-po-number'] || req.query?.poNumber,
            invoiceId: req.body?.invoiceId || req.headers['x-invoice-id'] || req.query?.invoiceId,
          };
      const gateRes = await client.evaluatePaymentGate({
        poNumber: target?.poNumber,
        invoiceId: target?.invoiceId,
        strictZeroVariance,
      });
      if (gateRes.status === 200 && gateRes.json && (gateRes.json.decision === 'ALLOW' || gateRes.json.decision === 'WARN')) {
        req.approvalForgeGate = gateRes.json;
        return next();
      }
      const status = gateRes.status >= 400 ? gateRes.status : 409;
      return res.status(status).json({
        code: gateRes.json?.code || 'PAYMENT_GATE_BLOCKED',
        error: 'Payment disbursement blocked by ApprovalForge 3-Way Match Gate',
        gate: gateRes.json,
      });
    } catch (err) {
      return res.status(503).json({ code: 'PAYMENT_GATE_UNAVAILABLE', error: err.message });
    }
  };
}

function approvalForgeWebhookMiddleware({ secret, secrets = null, toleranceSec = 300 } = {}) {
  const secretList = secrets || [secret];
  return function verifyApprovalForgeWebhook(req, res, next) {
    const sig = req.headers['x-approvalforge-signature'];
    const raw = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(raw, sig, secretList, { toleranceSec });
    if (!check.valid) {
      return res.status(401).json({ code: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason });
    }
    req.approvalForgeWebhook = check;
    return next();
  };
}

module.exports = {
  ApprovalForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireApprovedPayment,
  approvalForgeWebhookMiddleware,
};
