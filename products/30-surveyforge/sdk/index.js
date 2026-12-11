'use strict';

const crypto = require('node:crypto');

class SurveyForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3030', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async _request(method, pathname, body = null, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const init = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${this.baseUrl}${pathname}`, init);
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
    if (!res.ok) {
      const err = new Error((parsed && parsed.error) || `SurveyForge HTTP ${res.status}`);
      err.statusCode = res.status;
      err.code = parsed && parsed.code;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() { return this._request('GET', '/health'); }
  getJwks() { return this._request('GET', '/.well-known/surveyforge-keys.json'); }
  getWorkspace() { return this._request('GET', '/api/workspace'); }
  updateWorkspace(patch) { return this._request('PATCH', '/api/workspace', patch); }

  listSurveys() { return this._request('GET', '/api/surveys'); }
  createSurvey(input) { return this._request('POST', '/api/surveys', input); }
  getSurvey(id) { return this._request('GET', `/api/surveys/${encodeURIComponent(id)}`); }
  updateSurvey(id, patch) { return this._request('PATCH', `/api/surveys/${encodeURIComponent(id)}`, patch); }
  cloneSurvey(id, overrides = {}) { return this._request('POST', `/api/surveys/${encodeURIComponent(id)}/clone`, overrides); }
  issueInviteLink(id, payload = {}) { return this._request('POST', `/api/surveys/${encodeURIComponent(id)}/invite-link`, payload); }

  checkEligibility(payload) { return this._request('POST', '/api/public/eligibility', payload); }
  dismissSurvey(payload) { return this._request('POST', '/api/public/dismiss', payload); }
  submitResponse(payload) { return this._request('POST', '/api/public/responses', payload); }
  acceptSaveOffer(responseId) { return this._request('POST', `/api/public/responses/${encodeURIComponent(responseId)}/accept-offer`, {}); }
  optOut(payload) { return this._request('POST', '/api/public/opt-out', payload); }

  listResponses(query = {}) {
    const qs = new URLSearchParams(query).toString();
    return this._request('GET', `/api/responses${qs ? `?${qs}` : ''}`);
  }
  shredResponsePii(responseId) { return this._request('POST', `/api/responses/${encodeURIComponent(responseId)}/shred-pii`, {}); }
  simulateTargeting(payload) { return this._request('POST', '/api/targeting/simulate', payload); }

  listFollowUps() { return this._request('GET', '/api/followups'); }
  updateFollowUp(caseId, patch) { return this._request('PATCH', `/api/followups/${encodeURIComponent(caseId)}`, patch); }
  runSlaSweep(payload = {}) { return this._request('POST', '/api/followups/sweep', payload); }

  getAnalytics(query = {}) {
    const qs = new URLSearchParams(query).toString();
    return this._request('GET', `/api/analytics${qs ? `?${qs}` : ''}`);
  }
  issueAttestation(payload = {}) { return this._request('POST', '/api/attestations', payload); }
  createPortal(payload = {}) { return this._request('POST', '/api/portals', payload); }
  revokePortal(jti) { return this._request('POST', `/api/portals/${encodeURIComponent(jti)}/revoke`, {}); }
  verifyAudit() { return this._request('GET', '/api/audit/verify'); }
  getForensicBundle() { return this._request('GET', '/api/forensic-bundle'); }
}

function verifyAttestationCertificateOffline(token, jwks) {
  if (!token || typeof token !== 'string') {
    return { valid: false, code: 'CERT_MISSING', error: 'Missing certificate token' };
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'CERT_MALFORMED', error: 'Malformed certificate token' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'CERT_DECODE_ERROR', error: 'Unable to decode certificate' };
  }
  if (header.alg !== 'EdDSA' || header.typ !== 'SFAC1') {
    return { valid: false, code: 'CERT_TYPE_INVALID', error: 'Unsupported certificate header' };
  }
  const keys = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    return { valid: false, code: 'CERT_KEY_NOT_FOUND', error: `Key ${header.kid} not present in JWKS` };
  }
  try {
    const pubKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const ok = crypto.verify(
      null,
      Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
      pubKey,
      Buffer.from(sigB64, 'base64url')
    );
    if (!ok) return { valid: false, code: 'CERT_SIGNATURE_INVALID', error: 'Ed25519 signature invalid' };
    return { valid: true, kid: header.kid, header, claims };
  } catch (err) {
    return { valid: false, code: 'CERT_VERIFY_ERROR', error: err.message };
  }
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, maxSkewSeconds = 300) {
  if (!signatureHeader || !secret) return { valid: false, error: 'Missing signature header or secret' };
  const parts = Object.fromEntries(
    String(signatureHeader).split(',').map((seg) => seg.trim().split('='))
  );
  const ts = Number(parts.t);
  if (!ts || Math.abs(Math.floor(Date.now() / 1000) - ts) > maxSkewSeconds) {
    return { valid: false, error: 'Webhook timestamp outside allowed skew window' };
  }
  const expected = crypto
    .createHmac('sha256', String(secret))
    .update(`${ts}.${rawBody}`)
    .digest('hex');

  const candidates = [parts.v1, parts.v1_prev].filter(Boolean);
  for (const sig of candidates) {
    const a = Buffer.from(sig, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, error: 'Webhook HMAC signature mismatch' };
}

function webhookVerifierMiddleware(secret, options = {}) {
  const maxSkewSeconds = options.maxSkewSeconds ?? 300;
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers['x-surveyforge-signature'];
    const result = verifyWebhookSignature(rawBody, sig, secret, maxSkewSeconds);
    if (!result.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: result.error, code: 'WEBHOOK_SIGNATURE_INVALID' }));
      return;
    }
    req.surveyForgeWebhook = {
      verified: true,
      event: req.headers['x-surveyforge-event'],
      deliveryId: req.headers['x-surveyforge-delivery-id'],
      timestamp: result.timestamp
    };
    if (typeof next === 'function') next();
  };
}

function surveyWidgetMiddleware({ baseUrl = 'http://127.0.0.1:3030', surveySlug = '' } = {}) {
  const cleanBase = String(baseUrl).replace(/\/+$/, '');
  return (req, res, next) => {
    const slugAttr = surveySlug ? ` data-survey-slug="${surveySlug}"` : '';
    const snippet = `<script src="${cleanBase}/widget.js" data-surveyforge-base="${cleanBase}"${slugAttr} async></script>`;
    res.locals = res.locals || {};
    res.locals.surveyForgeWidgetSnippet = snippet;
    if (typeof next === 'function') next();
  };
}

module.exports = {
  SurveyForgeClient,
  verifyAttestationCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  surveyWidgetMiddleware
};
