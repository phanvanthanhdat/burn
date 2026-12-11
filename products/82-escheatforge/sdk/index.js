'use strict';

const crypto = require('node:crypto');
const { verifyCertificateWithJwks } = require('../src/security');

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

class EscheatForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://localhost:3082').replace(/\/$/, '');
    this.apiKey = options.apiKey || 'ef_admin_key';
  }

  async request(method, apiPath, body = null) {
    const headers = { 'X-API-Key': this.apiKey };
    let payload;
    if (body !== null && body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${apiPath}`, { method, headers, body: payload });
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
      err.code = parsed.code || 'API_ERROR';
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  getHealth() { return this.request('GET', '/api/health'); }
  getJwks() { return this.request('GET', '/.well-known/jwks.json'); }
  getOverview(cycle = '2026-FALL') { return this.request('GET', `/api/overview?cycle=${encodeURIComponent(cycle)}`); }
  getGate(cycle = '2026-FALL') { return this.request('GET', `/api/gate?cycle=${encodeURIComponent(cycle)}`); }

  listRules() { return this.request('GET', '/api/rules'); }
  lintRule(rule) { return this.request('POST', '/api/rules/lint', rule); }
  createRule(rule) { return this.request('POST', '/api/rules', rule); }
  publishRule(ruleId) { return this.request('POST', `/api/rules/${encodeURIComponent(ruleId)}/publish`, {}); }
  resolveJurisdiction(input) { return this.request('POST', '/api/jurisdiction/resolve', input); }

  listItems(stateCode = null) {
    const q = stateCode ? `?state=${encodeURIComponent(stateCode)}` : '';
    return this.request('GET', `/api/items${q}`);
  }
  registerItem(input) { return this.request('POST', '/api/items', input); }
  reactivateItem(itemId, input = {}) { return this.request('POST', `/api/items/${encodeURIComponent(itemId)}/reactivate`, input); }
  claimItem(itemId, input = {}) { return this.request('POST', `/api/items/${encodeURIComponent(itemId)}/claim`, input); }

  listDueDiligence() { return this.request('GET', '/api/due-diligence'); }
  dispatchDueDiligence(itemId, input = {}) { return this.request('POST', `/api/items/${encodeURIComponent(itemId)}/due-diligence`, input); }
  markDueDiligenceRpo(noticeId, reason) { return this.request('POST', `/api/due-diligence/${encodeURIComponent(noticeId)}/rpo`, { reason }); }
  certifyDueDiligence(noticeId, input = {}) { return this.request('POST', `/api/due-diligence/${encodeURIComponent(noticeId)}/certify`, input); }

  listFilings() { return this.request('GET', '/api/filings'); }
  prepareFiling(input) { return this.request('POST', '/api/filings/prepare', input); }
  certifyFiling(filingId, input = {}) { return this.request('POST', `/api/filings/${encodeURIComponent(filingId)}/certify`, input); }

  listWaivers() { return this.request('GET', '/api/waivers'); }
  requestWaiver(input) { return this.request('POST', '/api/waivers', input); }
  approveWaiver(waiverId) { return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/approve`, {}); }
  revokeWaiver(waiverId, reason) { return this.request('POST', `/api/waivers/${encodeURIComponent(waiverId)}/revoke`, { reason }); }
  setGlobalFreeze(active, reason) { return this.request('POST', '/api/governance/freeze', { active, reason }); }
  runRadar(input = {}) { return this.request('POST', '/api/radar/run', input); }

  listVault() { return this.request('GET', '/api/vault'); }
  storeVaultDocument(input) { return this.request('POST', '/api/vault', input); }
  decryptVaultDocument(docId) { return this.request('POST', `/api/vault/${encodeURIComponent(docId)}/decrypt`, {}); }
  rotateVaultKek() { return this.request('POST', '/api/vault/rotate-kek', {}); }
  setVaultLegalHold(docId, active, reason) { return this.request('POST', `/api/vault/${encodeURIComponent(docId)}/legal-hold`, { active, reason }); }
  shredVaultDocument(docId) { return this.request('POST', `/api/vault/${encodeURIComponent(docId)}/shred`, {}); }

  rotateSigningKeys() { return this.request('POST', '/api/keys/rotate', {}); }
  listWebhooks() { return this.request('GET', '/api/webhooks'); }
  createWebhook(input) { return this.request('POST', '/api/webhooks', input); }
  rotateWebhookSecret(id) { return this.request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate`, {}); }
  replayWebhookDelivery(id) { return this.request('POST', `/api/webhooks/deliveries/${encodeURIComponent(id)}/replay`, {}); }
  getAudit() { return this.request('GET', '/api/audit'); }
}

function verifyDueDiligenceCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EFDD1');
}
function verifyRemittanceCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EFRT1');
}
function verifyWaiverCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EFWA1');
}
function verifyPostureCertificate(token, jwks) {
  return verifyCertificateWithJwks(token, jwks, 'EFPS1');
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
      if (timingSafeEqualHex(expected, candidate)) return { valid: true };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function requireEscheatComplianceGate(options = {}) {
  const client = new EscheatForgeClient({ baseUrl: options.baseUrl, apiKey: options.apiKey });
  const cycleKey = options.cycleKey || '2026-FALL';
  return async function escheatGateMiddleware(req, res, next) {
    try {
      const gate = await client.getGate(cycleKey);
      if (!gate.passed) {
        res.statusCode = 451;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({
          error: 'EscheatForge RUUPA Compliance Gate blocked operation',
          code: 'ESCHEAT_GATE_BLOCKED',
          cycleKey,
          blockers: gate.blockers,
        }));
        return;
      }
      req.escheatGate = gate;
      next();
    } catch (err) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: err.message, code: 'ESCHEAT_GATE_UNAVAILABLE' }));
    }
  };
}

function escheatForgeWebhookMiddleware(options = {}) {
  const secrets = [options.secret, options.previousSecret].filter(Boolean);
  const toleranceSeconds = Number(options.toleranceSeconds ?? 300);
  return function verifyEscheatWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers['x-escheatforge-signature'];
    const ts = req.headers['x-escheatforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, toleranceSeconds);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Invalid EscheatForge webhook signature', code: check.reason }));
      return;
    }
    req.escheatWebhookVerified = true;
    next();
  };
}

module.exports = {
  EscheatForgeClient,
  verifyDueDiligenceCertificate,
  verifyRemittanceCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireEscheatComplianceGate,
  escheatForgeWebhookMiddleware,
};
