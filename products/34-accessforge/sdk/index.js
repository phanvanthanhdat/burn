'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyEd25519Offline(certString, jwks, expectedTyp = null) {
  if (!certString || typeof certString !== 'string') {
    return { valid: false, code: 'CERT_MISSING', error: 'Missing certificate string' };
  }
  const parts = certString.split('.');
  if (parts.length !== 3) {
    return { valid: false, code: 'CERT_MALFORMED', error: 'Malformed certificate' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, code: 'CERT_INVALID_JSON', error: 'Invalid base64url JSON' };
  }
  if (!header || header.alg !== 'EdDSA') {
    return { valid: false, code: 'CERT_UNSUPPORTED_ALG', error: 'Unsupported algorithm' };
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    return { valid: false, code: 'CERT_TYPE_MISMATCH', error: `Expected ${expectedTyp}, received ${header.typ}` };
  }
  const keys = Array.isArray(jwks) ? jwks : (jwks && Array.isArray(jwks.keys) ? jwks.keys : []);
  const matched = keys.find((k) => k.kid === header.kid);
  if (!matched) {
    return { valid: false, code: 'UNKNOWN_KID', error: `Unknown key id: ${header.kid}` };
  }
  let publicKey;
  try {
    if (matched.publicPem) {
      publicKey = crypto.createPublicKey(matched.publicPem);
    } else {
      publicKey = crypto.createPublicKey({
        key: { kty: matched.kty || 'OKP', crv: matched.crv || 'Ed25519', x: matched.x },
        format: 'jwk'
      });
    }
  } catch (err) {
    return { valid: false, code: 'INVALID_KEY', error: err.message };
  }
  const ok = crypto.verify(
    null,
    Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
    publicKey,
    Buffer.from(sigB64, 'base64url')
  );
  if (!ok) {
    return { valid: false, code: 'INVALID_SIGNATURE', error: 'Ed25519 signature verification failed' };
  }
  return { valid: true, header, payload, kid: header.kid, typ: header.typ };
}

function verifyUarCertificateOffline(certString, jwks) {
  return verifyEd25519Offline(certString, jwks, 'AFUR1');
}

function verifyJitGrantOffline(certString, jwks, options = {}) {
  const res = verifyEd25519Offline(certString, jwks, 'AFJG1');
  if (!res.valid) return res;
  const nowSec = options.nowSec || Math.floor(Date.now() / 1000);
  if (res.payload.exp && nowSec > res.payload.exp) {
    return { valid: false, code: 'JIT_CERT_EXPIRED', error: 'JIT elevation certificate has expired' };
  }
  if (options.expectedAppId && res.payload.appId !== options.expectedAppId) {
    return {
      valid: false,
      code: 'JIT_APP_MISMATCH',
      error: `Grant is scoped to ${res.payload.appId}, not ${options.expectedAppId}`
    };
  }
  if (options.expectedRole && res.payload.role !== options.expectedRole) {
    return {
      valid: false,
      code: 'JIT_ROLE_MISMATCH',
      error: `Grant role "${res.payload.role}" does not match required "${options.expectedRole}"`
    };
  }
  return res;
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, options = {}) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, error: 'Missing X-AccessForge-Signature header' };
  }
  const parts = {};
  for (const token of signatureHeader.split(',')) {
    const idx = token.indexOf('=');
    if (idx > 0) {
      parts[token.slice(0, idx).trim()] = token.slice(idx + 1).trim();
    }
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts)) {
    return { valid: false, error: 'Missing timestamp in signature header' };
  }
  const toleranceSec = Number(options.toleranceSec ?? 300);
  const nowSec = options.nowSec || Math.floor(Date.now() / 1000);
  if (toleranceSec > 0 && Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, error: 'Webhook signature timestamp outside replay tolerance' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  const expected = crypto.createHmac('sha256', String(secret)).update(`${ts}.${bodyStr}`).digest('hex');
  if (parts.v1 && timingSafeEqualStr(parts.v1, expected)) {
    return { valid: true, matchedSlot: 'v1', timestampSec: ts };
  }
  if (parts.v1_prev && timingSafeEqualStr(parts.v1_prev, expected)) {
    return { valid: true, matchedSlot: 'v1_prev', timestampSec: ts };
  }
  if (options.previousSecret) {
    const expectedPrev = crypto
      .createHmac('sha256', String(options.previousSecret))
      .update(`${ts}.${bodyStr}`)
      .digest('hex');
    if (
      (parts.v1 && timingSafeEqualStr(parts.v1, expectedPrev)) ||
      (parts.v1_prev && timingSafeEqualStr(parts.v1_prev, expectedPrev))
    ) {
      return { valid: true, matchedSlot: 'previous_secret', timestampSec: ts };
    }
  }
  return { valid: false, error: 'Invalid HMAC-SHA256 webhook signature' };
}

function requireActiveJitGrant(options = {}) {
  const headerName = String(options.headerName || 'x-accessforge-jit-cert').toLowerCase();
  return async function jitGuardMiddleware(req, res, next) {
    const cert = req.headers && req.headers[headerName];
    if (!cert) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ code: 'JIT_GRANT_REQUIRED', error: `Missing ${headerName} certificate` }));
      return;
    }
    const jwks = typeof options.getJwks === 'function' ? await options.getJwks() : options.jwks;
    const verified = verifyJitGrantOffline(String(cert), jwks, {
      expectedAppId: options.expectedAppId,
      expectedRole: options.expectedRole,
      nowSec: options.nowSec
    });
    if (!verified.valid) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ code: verified.code || 'JIT_GRANT_INVALID', error: verified.error }));
      return;
    }
    req.jitGrant = verified.payload;
    if (typeof next === 'function') next();
  };
}

function accessForgeWebhookMiddleware(options = {}) {
  return function webhookVerifyMiddleware(req, res, next) {
    const sig = req.headers && req.headers['x-accessforge-signature'];
    const rawBody = req.rawBody !== undefined ? req.rawBody : JSON.stringify(req.body || {});
    const check = verifyWebhookSignature(rawBody, sig, options.secret, {
      previousSecret: options.previousSecret,
      toleranceSec: options.toleranceSec
    });
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ code: 'WEBHOOK_SIGNATURE_INVALID', error: check.error }));
      return;
    }
    req.accessForgeWebhook = check;
    if (typeof next === 'function') next();
  };
}

class AccessForgeClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:3434').replace(/\/$/, '');
    this.apiKey = options.apiKey || '';
    this.timeoutMs = Number(options.timeoutMs) || 8000;
  }

  request(method, routePath, body = null, expectText = false) {
    return new Promise((resolve, reject) => {
      const target = new URL(`${this.baseUrl}${routePath}`);
      const mod = target.protocol === 'https:' ? https : http;
      const bodyStr = body !== null && body !== undefined ? JSON.stringify(body) : null;
      const headers = {};
      if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
      if (bodyStr !== null) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = Buffer.byteLength(bodyStr);
      }

      const req = mod.request(
        {
          hostname: target.hostname,
          port: target.port || (target.protocol === 'https:' ? 443 : 80),
          path: `${target.pathname}${target.search}`,
          method,
          headers,
          timeout: this.timeoutMs
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            if (expectText) {
              if (res.statusCode >= 400) {
                const err = new Error(`HTTP ${res.statusCode}: ${raw.slice(0, 200)}`);
                err.statusCode = res.statusCode;
                return reject(err);
              }
              return resolve(raw);
            }
            let parsed;
            try {
              parsed = raw ? JSON.parse(raw) : {};
            } catch {
              parsed = { raw };
            }
            if (res.statusCode >= 400) {
              const err = new Error(parsed.error || `HTTP ${res.statusCode}`);
              err.statusCode = res.statusCode;
              err.code = parsed.code;
              err.body = parsed;
              return reject(err);
            }
            resolve(parsed);
          });
        }
      );
      req.on('timeout', () => {
        req.destroy();
        reject(new Error('AccessForgeClient request timed out'));
      });
      req.on('error', reject);
      if (bodyStr !== null) req.write(bodyStr);
      req.end();
    });
  }

  health() {
    return this.request('GET', '/health');
  }
  getJwks() {
    return this.request('GET', '/api/jwks.json');
  }
  getPublicPosture() {
    return this.request('GET', '/api/public/posture');
  }
  getOverview() {
    return this.request('GET', '/api/overview');
  }
  listCampaigns() {
    return this.request('GET', '/api/campaigns');
  }
  createCampaign(payload) {
    return this.request('POST', '/api/campaigns', payload);
  }
  decideReviewItem(campaignId, itemId, payload) {
    return this.request('POST', `/api/campaigns/${encodeURIComponent(campaignId)}/items/${encodeURIComponent(itemId)}/decide`, payload);
  }
  certifyCampaign(campaignId, payload = {}) {
    return this.request('POST', `/api/campaigns/${encodeURIComponent(campaignId)}/certify`, payload);
  }
  issueManagerPortalLink(campaignId, payload) {
    return this.request('POST', `/api/campaigns/${encodeURIComponent(campaignId)}/portal-links`, payload);
  }
  requestJit(payload) {
    return this.request('POST', '/api/jit', payload);
  }
  decideJit(grantId, payload) {
    return this.request('POST', `/api/jit/${encodeURIComponent(grantId)}/decide`, payload);
  }
  revokeJit(grantId, payload = {}) {
    return this.request('POST', `/api/jit/${encodeURIComponent(grantId)}/revoke`, payload);
  }
  reapJit(payload = {}) {
    return this.request('POST', '/api/jit/reap', payload);
  }
  runSweep(payload = {}) {
    return this.request('POST', '/api/sweep', payload);
  }
  listEntitlements(filter = 'all') {
    return this.request('GET', `/api/entitlements?filter=${encodeURIComponent(filter)}`);
  }
  listSodViolations() {
    return this.request('GET', '/api/sod/violations');
  }
  executeRevocation(ticketId, payload = {}) {
    return this.request('POST', `/api/revocations/${encodeURIComponent(ticketId)}/execute`, payload);
  }
  uploadEvidence(payload) {
    return this.request('POST', '/api/evidence', payload);
  }
  decryptEvidence(artifactId) {
    return this.request('GET', `/api/evidence/${encodeURIComponent(artifactId)}/decrypt`);
  }
  rotateSigningKey() {
    return this.request('POST', '/api/crypto/rotate-signing-key', {});
  }
  rotateVaultKey() {
    return this.request('POST', '/api/crypto/rotate-vault-key', {});
  }
  verifyAuditChain() {
    return this.request('GET', '/api/audit/verify');
  }
  getForensicBundle() {
    return this.request('GET', '/api/exports/forensic-bundle.json');
  }
  getSoc2EvidencePackHtml() {
    return this.request('GET', '/api/exports/soc2-evidence-pack.html', null, true);
  }
}

module.exports = {
  AccessForgeClient,
  verifyUarCertificateOffline,
  verifyJitGrantOffline,
  verifyWebhookSignature,
  requireActiveJitGrant,
  accessForgeWebhookMiddleware
};
