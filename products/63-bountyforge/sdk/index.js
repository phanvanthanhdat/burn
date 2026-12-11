'use strict';

const crypto = require('node:crypto');

const CERT_PREFIXES = new Set(['BFVD1', 'BFPT1', 'BFSH1', 'BFWA1', 'BFPS1']);

function verifyCertificateToken(token, jwks) {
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
    const ok = crypto.verify(null, Buffer.from(signingInput, 'utf8'), pubKey, Buffer.from(sigB64, 'base64url'));
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    return { valid: true, prefix, header, payload };
  } catch (err) {
    return { valid: false, reason: 'VERIFY_EXCEPTION', detail: err.message };
  }
}

function verifyWebhookSignature({ rawBody, timestamp, signatureHeader, secret, toleranceSeconds = 300 }) {
  if (!rawBody || !timestamp || !signatureHeader || !secret) {
    return { valid: false, reason: 'MISSING_FIELDS' };
  }
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
  }
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody)}`)
    .digest('hex');

  const candidates = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  const expBuf = Buffer.from(expected, 'utf8');
  for (const cand of candidates) {
    const candBuf = Buffer.from(cand, 'utf8');
    if (candBuf.length === expBuf.length && crypto.timingSafeEqual(candBuf, expBuf)) {
      return { valid: true };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class BountyForgeClient {
  constructor({ baseUrl, apiKey, timeoutMs = 8000 } = {}) {
    if (!baseUrl) throw new Error('BountyForgeClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.timeoutMs = timeoutMs;
  }

  async _request(method, route, { body, headers = {}, rawText = false } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const reqHeaders = Object.assign({}, headers);
    if (this.apiKey) reqHeaders.Authorization = `Bearer ${this.apiKey}`;
    if (body !== undefined) reqHeaders['Content-Type'] = 'application/json';
    try {
      const res = await fetch(`${this.baseUrl}${route}`, {
        method,
        headers: reqHeaders,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      const buf = Buffer.from(await res.arrayBuffer());
      const text = buf.toString('utf8');
      if (rawText) {
        if (!res.ok) {
          throw Object.assign(new Error(`HTTP ${res.status}: ${text}`), { statusCode: res.status });
        }
        return text;
      }
      let data = {};
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text };
      }
      if (!res.ok) {
        throw Object.assign(new Error(data.error || `HTTP ${res.status}`), {
          statusCode: res.status,
          code: data.code || 'HTTP_ERROR',
          data
        });
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getSecurityTxt(program) {
    const q = program ? `?program=${encodeURIComponent(program)}` : '';
    return this._request('GET', `/.well-known/security.txt${q}`, { rawText: true });
  }
  getOverview() { return this._request('GET', '/api/v1/overview'); }
  calculateCvss(vector) { return this._request('POST', '/api/v1/cvss/calculate', { body: { vector } }); }
  evaluateScope(programId, targetAsset) { return this._request('POST', '/api/v1/scope/evaluate', { body: { programId, targetAsset } }); }

  listPrograms() { return this._request('GET', '/api/v1/programs'); }
  createProgram(payload, idempotencyKey) {
    return this._request('POST', '/api/v1/programs', {
      body: payload,
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}
    });
  }
  lintProgram(payload) { return this._request('POST', '/api/v1/programs/lint', { body: payload }); }

  listResearchers() { return this._request('GET', '/api/v1/researchers'); }
  registerResearcher(payload) { return this._request('POST', '/api/v1/researchers', { body: payload }); }
  verifyResearcherTax(researcherId, payload) {
    return this._request('POST', `/api/v1/researchers/${encodeURIComponent(researcherId)}/verify-tax`, { body: payload });
  }

  listReports() { return this._request('GET', '/api/v1/reports'); }
  submitReport(payload, idempotencyKey) {
    return this._request('POST', '/api/v1/reports', {
      body: payload,
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}
    });
  }
  triageReport(reportId, payload) {
    return this._request('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/triage`, { body: payload });
  }
  markDuplicate(reportId, primaryReportId) {
    return this._request('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/duplicate`, { body: { primaryReportId } });
  }
  resolveReport(reportId, payload) {
    return this._request('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/resolve`, { body: payload });
  }
  publishDisclosure(reportId, payload) {
    return this._request('POST', `/api/v1/reports/${encodeURIComponent(reportId)}/disclose`, { body: payload });
  }

  listBudgets() { return this._request('GET', '/api/v1/budgets'); }
  createBudgetPool(payload) { return this._request('POST', '/api/v1/budgets', { body: payload }); }
  listPayouts() { return this._request('GET', '/api/v1/payouts'); }
  proposePayout(payload) { return this._request('POST', '/api/v1/payouts', { body: payload }); }
  approvePayout(payoutId) { return this._request('POST', `/api/v1/payouts/${encodeURIComponent(payoutId)}/approve`, { body: {} }); }

  requestWaiver(payload) { return this._request('POST', '/api/v1/waivers', { body: payload }); }
  approveWaiver(waiverId) { return this._request('POST', `/api/v1/waivers/${encodeURIComponent(waiverId)}/approve`, { body: {} }); }

  evaluateVdpGate({ programId = null, certify = false } = {}) {
    const params = new URLSearchParams();
    if (programId) params.set('programId', programId);
    if (certify) params.set('certify', 'true');
    const q = params.toString() ? `?${params.toString()}` : '';
    return this._request('GET', `/api/v1/governance/vdp-gate${q}`);
  }
  setGlobalFreeze(enabled, reason) {
    return this._request('POST', '/api/v1/governance/freeze', { body: { enabled, reason } });
  }
  rotateSigningKey() { return this._request('POST', '/api/v1/governance/rotate-signing-key', { body: {} }); }
  createApiKey(payload) { return this._request('POST', '/api/v1/api-keys', { body: payload }); }

  storeVaultDocument(payload) { return this._request('POST', '/api/v1/vault', { body: payload }); }
  decryptVaultDocument(docId, reason) {
    return this._request('POST', `/api/v1/vault/${encodeURIComponent(docId)}/decrypt`, { body: { reason } });
  }
  rotateVaultKek() { return this._request('POST', '/api/v1/vault/rotate-kek', { body: {} }); }

  createPortal(payload) { return this._request('POST', '/api/v1/portals', { body: payload }); }
  revokePortal(portalId) { return this._request('POST', `/api/v1/portals/${encodeURIComponent(portalId)}/revoke`, { body: {} }); }

  runRadarSweep() { return this._request('POST', '/api/v1/radar/sweep', { body: {} }); }
  registerWebhook(payload) { return this._request('POST', '/api/v1/webhooks', { body: payload }); }
  rotateWebhookSecret(webhookId) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, { body: {} });
  }
  testWebhook(event, payload) { return this._request('POST', '/api/v1/webhooks/test', { body: { event, payload } }); }
  replayWebhookDelivery(deliveryId) {
    return this._request('POST', `/api/v1/webhooks/deliveries/${encodeURIComponent(deliveryId)}/replay`, { body: {} });
  }

  exportReportsCsv() { return this._request('GET', '/api/v1/exports/reports.csv', { rawText: true }); }
  exportPayoutsCsv() { return this._request('GET', '/api/v1/exports/payouts.csv', { rawText: true }); }
  exportAuditCsv() { return this._request('GET', '/api/v1/exports/audit.csv', { rawText: true }); }
  exportExecutivePackHtml() { return this._request('GET', '/api/v1/exports/executive-pack.html', { rawText: true }); }
}

function requireVdpComplianceGate(client, { programId = null } = {}) {
  return async function vdpComplianceGateMiddleware(req, res, next) {
    try {
      const gate = await client.evaluateVdpGate({ programId });
      req.bountyForgeGate = gate;
      if (!gate.passed) {
        return res.status(451).json({
          error: 'VDP compliance gate blocked release/request',
          code: 'VDP_COMPLIANCE_GATE_BLOCKED',
          blockers: gate.blockers
        });
      }
      return next();
    } catch (err) {
      return res.status(503).json({
        error: `BountyForge VDP gate unreachable: ${err.message}`,
        code: 'VDP_GATE_UNAVAILABLE'
      });
    }
  };
}

function bountyForgeWebhookMiddleware({ secret, toleranceSeconds = 300 } = {}) {
  return function verifyBountyForgeWebhook(req, res, next) {
    const rawBody = req.rawBody || (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature({
      rawBody,
      timestamp: req.headers['x-bountyforge-timestamp'],
      signatureHeader: req.headers['x-bountyforge-signature'],
      secret,
      toleranceSeconds
    });
    if (!check.valid) {
      return res.status(401).json({
        error: `Invalid BountyForge webhook signature: ${check.reason}`,
        code: 'INVALID_WEBHOOK_SIGNATURE'
      });
    }
    req.bountyForgeWebhook = {
      event: req.headers['x-bountyforge-event'],
      deliveryId: req.headers['x-bountyforge-delivery']
    };
    return next();
  };
}

module.exports = {
  BountyForgeClient,
  verifyCertificateToken,
  verifyWebhookSignature,
  requireVdpComplianceGate,
  bountyForgeWebhookMiddleware
};
