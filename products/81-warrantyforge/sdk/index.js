'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks, timingSafeEqualHex } = require('../src/security');

class WarrantyForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://localhost:3081').replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
  }

  async request(method, pathname, body = undefined, extraHeaders = {}) {
    const headers = {
      ...(this.apiKey ? { 'X-API-Key': this.apiKey } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...extraHeaders,
    };
    const res = await fetch(`${this.baseUrl}${pathname}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data && data.code;
      err.details = data && data.details;
      throw err;
    }
    return data;
  }

  health() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview(period = '2026-Q3') { return this.request('GET', `/api/overview?period=${encodeURIComponent(period)}`); }
  getGate(period = '2026-Q3') { return this.request('GET', `/api/gate?period=${encodeURIComponent(period)}`); }

  listCustomers() { return this.request('GET', '/api/customers'); }
  createCustomer(input) { return this.request('POST', '/api/customers', input); }

  listPolicies() { return this.request('GET', '/api/policies'); }
  createPolicy(input) { return this.request('POST', '/api/policies', input); }
  lintPolicy(input) { return this.request('POST', '/api/policies/lint', input); }
  publishPolicy(policyId) { return this.request('POST', `/api/policies/${encodeURIComponent(policyId)}/publish`, {}); }

  listSerials() { return this.request('GET', '/api/serials'); }
  registerSerial(input) { return this.request('POST', '/api/serials', input); }
  checkEntitlement(serialNumber, params = {}) {
    const qs = new URLSearchParams();
    if (params.claimDate) qs.set('claimDate', params.claimDate);
    if (params.claimCountry) qs.set('claimCountry', params.claimCountry);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request('GET', `/api/serials/${encodeURIComponent(serialNumber)}/entitlement${suffix}`);
  }
  transferSerial(serialNumber, newCustomerId) {
    return this.request('POST', `/api/serials/${encodeURIComponent(serialNumber)}/transfer`, { newCustomerId });
  }
  updateSerialStatus(serialNumber, status, reason = '') {
    return this.request('POST', `/api/serials/${encodeURIComponent(serialNumber)}/status`, { status, reason });
  }
  listLots() { return this.request('GET', '/api/lots'); }

  listClaims() { return this.request('GET', '/api/claims'); }
  submitClaim(input) { return this.request('POST', '/api/claims', input); }
  inspectClaim(claimId, input) { return this.request('POST', `/api/claims/${encodeURIComponent(claimId)}/inspect`, input); }
  clearFraudHold(claimId, notes = '') { return this.request('POST', `/api/claims/${encodeURIComponent(claimId)}/clear-fraud`, { notes }); }
  certifyClaim(claimId, input = {}) { return this.request('POST', `/api/claims/${encodeURIComponent(claimId)}/certify`, input); }

  listRecoveries() { return this.request('GET', '/api/recoveries'); }
  createRecovery(input) { return this.request('POST', '/api/recoveries', input); }
  certifyRecovery(recoveryId) { return this.request('POST', `/api/recoveries/${encodeURIComponent(recoveryId)}/certify`, {}); }

  getReserves(period = '2026-Q3') { return this.request('GET', `/api/reserves?period=${encodeURIComponent(period)}`); }
  prepareReserve(input) { return this.request('POST', '/api/reserves/prepare', input); }
  certifyReserve(periodKey, input = {}) { return this.request('POST', `/api/reserves/${encodeURIComponent(periodKey)}/certify`, input); }

  listWaivers() { return this.request('GET', '/api/waivers'); }
  requestWaiver(input) { return this.request('POST', '/api/waivers', input); }
  approveWaiver(waiverId) { return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, {}); }
  revokeWaiver(waiverId, reason = '') { return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/revoke`, { reason }); }

  setGlobalFreeze(active, reason = '') { return this.request('POST', '/api/governance/freeze', { active, reason }); }
  runRadar(input = {}) { return this.request('POST', '/api/radar/run', input); }

  listVaultDocuments() { return this.request('GET', '/api/vault/documents'); }
  storeVaultDocument(input) { return this.request('POST', '/api/vault/documents', input); }
  decryptVaultDocument(docId) { return this.request('GET', `/api/vault/documents/${encodeURIComponent(docId)}/decrypt`); }
  setVaultLegalHold(docId, legalHold, reason = '') {
    return this.request('POST', `/api/vault/documents/${encodeURIComponent(docId)}/legal-hold`, { legalHold, reason });
  }
  shredVaultDocument(docId) { return this.request('POST', `/api/vault/documents/${encodeURIComponent(docId)}/shred`, {}); }
  rotateVaultKek() { return this.request('POST', '/api/vault/rotate-kek', {}); }

  rotateSigningKeys() { return this.request('POST', '/api/security/rotate-keys', {}); }
  verifyCertificate(token, expectedPrefix = null) { return this.request('POST', '/api/certificates/verify', { token, expectedPrefix }); }
  getAudit() { return this.request('GET', '/api/audit'); }

  listWebhooks() { return this.request('GET', '/api/webhooks'); }
  createWebhook(input) { return this.request('POST', '/api/webhooks', input); }
  rotateWebhookSecret(webhookId) { return this.request('POST', `/api/webhooks/${encodeURIComponent(webhookId)}/rotate`, {}); }
  replayWebhookDelivery(deliveryId) { return this.request('POST', `/api/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, {}); }
}

function verifyClaimCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'WFCL1');
}

function verifyReserveCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'WFRS1');
}

function verifyVendorRecoveryCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'WFVR1');
}

function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'WFWA1');
}

function verifyPostureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'WFPS1');
}

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secrets, toleranceSeconds = 300) {
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const list = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  const sigParts = String(signatureHeader || '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  for (const sec of list) {
    const expected = crypto.createHmac('sha256', sec).update(`${timestampHeader}.${rawBody}`).digest('hex');
    for (const candidate of sigParts) {
      if (timingSafeEqualHex(expected, candidate)) {
        return { valid: true };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function requireWarrantyReserveGate(options = {}) {
  const client = new WarrantyForgeClient({
    baseUrl: options.baseUrl,
    apiKey: options.apiKey,
  });
  const periodKey = options.periodKey || '2026-Q3';
  return async function warrantyReserveGateMiddleware(req, res, next) {
    try {
      const gate = await client.getGate(periodKey);
      if (!gate.passed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(
          JSON.stringify({
            error: 'WarrantyForge ASC 460 / Quality Gate blocked operation',
            code: 'WARRANTY_GATE_BLOCKED',
            periodKey,
            blockers: gate.blockers,
          })
        );
        return;
      }
      req.warrantyGate = gate;
      next();
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: err.message, code: 'WARRANTY_GATE_UNAVAILABLE' }));
    }
  };
}

function warrantyForgeWebhookMiddleware(options = {}) {
  const secrets = [options.secret, options.previousSecret].filter(Boolean);
  const toleranceSeconds = Number(options.toleranceSeconds ?? 300);
  return function verifyWarrantyWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers['x-warrantyforge-signature'];
    const ts = req.headers['x-warrantyforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, toleranceSeconds);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Invalid WarrantyForge webhook signature', code: check.reason }));
      return;
    }
    req.warrantyWebhookVerified = true;
    next();
  };
}

module.exports = {
  WarrantyForgeClient,
  verifyClaimCertificate,
  verifyReserveCertificate,
  verifyVendorRecoveryCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireWarrantyReserveGate,
  warrantyForgeWebhookMiddleware,
};
