'use strict';

const { verifyEd25519Certificate } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');

class PolicyForgeClient {
  constructor(options = {}) {
    if (!options.baseUrl) throw new Error('PolicyForgeClient requires baseUrl');
    this.baseUrl = String(options.baseUrl).replace(/\/+$/, '');
    this.apiKey = options.apiKey || '';
    this.actorEmail = options.actorEmail || null;
  }

  async _request(method, route, body = null, rawText = false) {
    const headers = {};
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (this.actorEmail) headers['X-Actor-Email'] = this.actorEmail;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${route}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    if (rawText) {
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${text}`);
      return text;
    }
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    if (!res.ok) {
      const err = new Error(parsed.message || parsed.error || `HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = parsed.error;
      err.details = parsed.details;
      throw err;
    }
    return parsed;
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/jwks.json'); }
  getPublicSummary() { return this._request('GET', '/api/public/summary'); }
  getOverview() { return this._request('GET', '/api/overview'); }
  listPolicies() { return this._request('GET', '/api/policies'); }
  getPolicy(id) { return this._request('GET', `/api/policies/${encodeURIComponent(id)}`); }
  createPolicy(payload) { return this._request('POST', '/api/policies', payload); }
  publishPolicy(id, payload) { return this._request('POST', `/api/policies/${encodeURIComponent(id)}/publish`, payload); }
  retirePolicy(id) { return this._request('POST', `/api/policies/${encodeURIComponent(id)}/retire`, {}); }
  getPolicyDiff(id, from, to) {
    const qs = new URLSearchParams();
    if (from) qs.set('from', from);
    if (to) qs.set('to', to);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/policies/${encodeURIComponent(id)}/diff${suffix}`);
  }
  getReviewRadar() { return this._request('GET', '/api/policies/radar'); }
  listEmployees() { return this._request('GET', '/api/employees'); }
  upsertEmployee(payload) { return this._request('POST', '/api/employees', payload); }
  listCampaigns() { return this._request('GET', '/api/campaigns'); }
  createCampaign(payload) { return this._request('POST', '/api/campaigns', payload); }
  closeCampaign(id) { return this._request('POST', `/api/campaigns/${encodeURIComponent(id)}/close`, {}); }
  listAssignments(filters = {}) {
    const qs = new URLSearchParams(filters);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/assignments${suffix}`);
  }
  acknowledgeAssignment(id, payload) { return this._request('POST', `/api/assignments/${encodeURIComponent(id)}/acknowledge`, payload); }
  remindAssignment(id) { return this._request('POST', `/api/assignments/${encodeURIComponent(id)}/remind`, {}); }
  listReceipts(filters = {}) {
    const qs = new URLSearchParams(filters);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this._request('GET', `/api/receipts${suffix}`);
  }
  issuePortalLink(payload) { return this._request('POST', '/api/portal-links', payload); }
  revokePortalLink(jti) { return this._request('POST', '/api/portal-links/revoke', { jti }); }
  listWaivers() { return this._request('GET', '/api/waivers'); }
  requestWaiver(payload) { return this._request('POST', '/api/waivers', payload); }
  decideWaiver(id, payload) { return this._request('POST', `/api/waivers/${encodeURIComponent(id)}/decide`, payload); }
  revokeWaiver(id, reason) { return this._request('POST', `/api/waivers/${encodeURIComponent(id)}/revoke`, { reason }); }
  listAnnexes() { return this._request('GET', '/api/annexes'); }
  uploadAnnex(payload) { return this._request('POST', '/api/annexes', payload); }
  decryptAnnex(id) { return this._request('POST', `/api/annexes/${encodeURIComponent(id)}/decrypt`, {}); }
  rotateSigningKey() { return this._request('POST', '/api/keys/signing/rotate', {}); }
  rotateVaultKey() { return this._request('POST', '/api/keys/vault/rotate', {}); }
  runSweep(payload = {}) { return this._request('POST', '/api/sweep', payload); }
  getAudit() { return this._request('GET', '/api/audit'); }
  exportAcknowledgementsCsv() { return this._request('GET', '/api/exports/acknowledgements.csv', null, true); }
  exportEvidencePackHtml() { return this._request('GET', '/api/exports/evidence-pack.html', null, true); }
  exportForensicBundle() { return this._request('GET', '/api/exports/forensic.json'); }
  getMetrics() { return this._request('GET', '/metrics', null, true); }
}

function verifyPolicyReceiptOffline(certificate, jwks) {
  return verifyEd25519Certificate(certificate, jwks, 'PFPA1');
}

function verifyWaiverCertificateOffline(certificate, jwks) {
  return verifyEd25519Certificate(certificate, jwks, 'PFEX1');
}

function verifyCampaignCertificateOffline(certificate, jwks) {
  return verifyEd25519Certificate(certificate, jwks, 'PFCP1');
}

/**
 * Express/Connect middleware enforcing that the caller holds a valid, offline-verified
 * Ed25519 PFPA1 Policy Acknowledgement Receipt for the required policy slug/version
 * (e.g. gating access to internal AI tools or production consoles).
 */
function requirePolicyAcknowledged(options = {}) {
  const {
    policySlug,
    minVersion = null,
    jwks,
    headerName = 'x-policyforge-receipt'
  } = options;
  if (!policySlug) throw new Error('requirePolicyAcknowledged requires policySlug');
  if (!jwks) throw new Error('requirePolicyAcknowledged requires jwks');

  return function policyAcknowledgedGuard(req, res, next) {
    const token = req.headers && req.headers[headerName.toLowerCase()];
    if (!token) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        error: 'POLICY_ACKNOWLEDGEMENT_REQUIRED',
        policySlug
      }));
      return;
    }
    const result = verifyPolicyReceiptOffline(String(token), jwks);
    if (!result.valid) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        error: 'INVALID_POLICY_RECEIPT',
        reason: result.error
      }));
      return;
    }
    if (result.payload.policySlug !== policySlug) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        error: 'POLICY_SLUG_MISMATCH',
        expected: policySlug,
        actual: result.payload.policySlug
      }));
      return;
    }
    if (minVersion && result.payload.policyVersion !== minVersion) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        error: 'POLICY_VERSION_OUTDATED',
        expected: minVersion,
        actual: result.payload.policyVersion
      }));
      return;
    }
    req.policyReceipt = result.payload;
    next();
  };
}

function policyForgeWebhookMiddleware(options = {}) {
  const { secret, toleranceSec = 300 } = options;
  if (!secret) throw new Error('policyForgeWebhookMiddleware requires secret');
  return function webhookVerifyMiddleware(req, res, next) {
    const rawBody = req.rawBody !== undefined
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(rawBody, req.headers || {}, secret, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'INVALID_WEBHOOK_SIGNATURE', reason: check.reason }));
      return;
    }
    req.policyForgeWebhook = check;
    next();
  };
}

module.exports = {
  PolicyForgeClient,
  verifyPolicyReceiptOffline,
  verifyWaiverCertificateOffline,
  verifyCampaignCertificateOffline,
  verifyWebhookSignature,
  requirePolicyAcknowledged,
  policyForgeWebhookMiddleware
};
