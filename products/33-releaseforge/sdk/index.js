'use strict';

const crypto = require('node:crypto');

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyReleaseCertificateOffline(certString, jwks, expectedTyp = 'RFGR1') {
  if (!certString || typeof certString !== 'string') {
    return { valid: false, error: 'Missing certificate string' };
  }
  const parts = certString.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'Malformed certificate' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'Invalid base64url JSON' };
  }
  if (!header || header.alg !== 'EdDSA') {
    return { valid: false, error: 'Unsupported algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, error: `Unexpected certificate type: ${header.typ}` };
  }
  const keys = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
  const key = keys.find((k) => k.kid === header.kid);
  if (!key) {
    return { valid: false, error: `Signing key not found: ${header.kid}` };
  }
  let publicKeyObj;
  try {
    publicKeyObj = key.publicPem
      ? crypto.createPublicKey(key.publicPem)
      : crypto.createPublicKey({ key: { kty: key.kty || 'OKP', crv: key.crv || 'Ed25519', x: key.x }, format: 'jwk' });
  } catch (err) {
    return { valid: false, error: err.message };
  }
  const ok = crypto.verify(null, Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'), publicKeyObj, Buffer.from(sigB64, 'base64url'));
  if (!ok) return { valid: false, error: 'Invalid Ed25519 signature' };
  return { valid: true, header, payload, kid: header.kid, typ: header.typ };
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, options = {}) {
  const toleranceSec = Number(options.toleranceSec ?? 300);
  if (!signatureHeader || !secret) {
    return { valid: false, error: 'Missing signature header or secret' };
  }
  const parts = {};
  for (const segment of String(signatureHeader).split(',')) {
    const idx = segment.indexOf('=');
    if (idx > 0) parts[segment.slice(0, idx).trim()] = segment.slice(idx + 1).trim();
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts)) return { valid: false, error: 'Missing timestamp' };
  const nowSec = Number(options.nowSec ?? Math.floor(Date.now() / 1000));
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, error: 'Webhook timestamp outside replay tolerance' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  const expected = crypto.createHmac('sha256', String(secret)).update(`${ts}.${bodyStr}`).digest('hex');
  if (parts.v1 && timingSafeEqualStr(parts.v1, expected)) {
    return { valid: true, matched: 'v1', timestamp: ts };
  }
  if (parts.v1_prev && timingSafeEqualStr(parts.v1_prev, expected)) {
    return { valid: true, matched: 'v1_prev', timestamp: ts };
  }
  return { valid: false, error: 'Signature mismatch' };
}

function webhookVerifierMiddleware(secret, options = {}) {
  return (req, res, next) => {
    const sig = req.headers['x-releaseforge-signature'];
    const raw = req.rawBody !== undefined ? req.rawBody : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const check = verifyWebhookSignature(raw, sig, secret, options);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ code: 'INVALID_WEBHOOK_SIGNATURE', error: check.error }));
      return;
    }
    req.releaseForgeWebhook = check;
    next();
  };
}

function releaseWidgetMiddleware(baseUrl, slug = '') {
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  const src = slug ? `${cleanBase}/widget/${encodeURIComponent(slug)}.js` : `${cleanBase}/widget.js`;
  const tag = `<script src="${src}" async></script>`;
  return (req, res, next) => {
    res.locals = res.locals || {};
    res.locals.releaseForgeWidgetTag = tag;
    next();
  };
}

class ReleaseForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:3333', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async request(method, path, body = null) {
    const headers = {};
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { data = text; }
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data && data.code;
      err.body = data;
      throw err;
    }
    return data;
  }

  health() { return this.request('GET', '/health'); }
  getJwks() { return this.request('GET', '/.well-known/releaseforge-keys.json'); }
  getWorkspace() { return this.request('GET', '/api/workspace'); }
  listServices() { return this.request('GET', '/api/services'); }
  createService(payload) { return this.request('POST', '/api/services', payload); }
  listReleases(query = '') { return this.request('GET', `/api/releases${query ? `?${query}` : ''}`); }
  getRelease(id) { return this.request('GET', `/api/releases/${encodeURIComponent(id)}`); }
  createRelease(payload) { return this.request('POST', '/api/releases', payload); }
  updateChecklistItem(releaseId, itemId, payload) {
    return this.request('PATCH', `/api/releases/${encodeURIComponent(releaseId)}/checklist/${encodeURIComponent(itemId)}`, payload);
  }
  uploadEvidence(releaseId, payload) {
    return this.request('POST', `/api/releases/${encodeURIComponent(releaseId)}/evidence`, payload);
  }
  decideCab(releaseId, payload) {
    return this.request('POST', `/api/releases/${encodeURIComponent(releaseId)}/cab/decide`, payload);
  }
  inviteCab(releaseId, payload) {
    return this.request('POST', `/api/releases/${encodeURIComponent(releaseId)}/cab/invite`, payload);
  }
  evaluateGate(releaseId, options = {}) {
    return this.request('POST', '/api/gate/evaluate', { releaseId, ...options });
  }
  deployRelease(releaseId, payload = {}) {
    return this.request('POST', `/api/releases/${encodeURIComponent(releaseId)}/deploy`, payload);
  }
  rollbackRelease(releaseId, payload = {}) {
    return this.request('POST', `/api/releases/${encodeURIComponent(releaseId)}/rollback`, payload);
  }
  verifyRollback(releaseId, payload = {}) {
    return this.request('POST', `/api/releases/${encodeURIComponent(releaseId)}/rollback/verify`, payload);
  }
  listFreezes(query = '') { return this.request('GET', `/api/freezes${query ? `?${query}` : ''}`); }
  createFreeze(payload) { return this.request('POST', '/api/freezes', payload); }
  grantOverride(payload) { return this.request('POST', '/api/freezes/override', payload); }
  getDoraMetrics(days = 30, env = 'production') {
    return this.request('GET', `/api/dora?days=${encodeURIComponent(days)}&environment=${encodeURIComponent(env)}`);
  }
  runSweep(payload = {}) { return this.request('POST', '/api/radar/tick', payload); }
  verifyAuditChain() { return this.request('GET', '/api/audit/verify'); }
}

async function ciGateAssert({ baseUrl, apiKey, releaseId, ciRunId = null, at = null }) {
  const client = new ReleaseForgeClient({ baseUrl, apiKey });
  const evaluation = await client.evaluateGate(releaseId, { ciRunId, at });
  if (!evaluation.allowed) {
    const err = new Error(`ReleaseForge Gate BLOCKED: ${evaluation.blockers.map((b) => b.code).join(', ')}`);
    err.code = 'RELEASE_GATE_BLOCKED';
    err.evaluation = evaluation;
    throw err;
  }
  return evaluation;
}

module.exports = {
  ReleaseForgeClient,
  verifyReleaseCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  releaseWidgetMiddleware,
  ciGateAssert
};
