import crypto from 'node:crypto';

// =========================================================================
// Self-Contained Cryptographic Utilities (Zero External Dependencies)
// Matches src/security.js and src/envelope-engine.js byte-for-byte
// =========================================================================

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function resolveKeyCandidate(keyId, jwksOrKeyRecords) {
  if (!jwksOrKeyRecords) return null;
  if (typeof jwksOrKeyRecords === 'string') {
    return jwksOrKeyRecords;
  }
  if (Array.isArray(jwksOrKeyRecords)) {
    return jwksOrKeyRecords.find((k) => k && (k.kid || k.keyId) === keyId) || null;
  }
  if (typeof jwksOrKeyRecords === 'object') {
    if (Array.isArray(jwksOrKeyRecords.keys)) {
      return jwksOrKeyRecords.keys.find((k) => k && (k.kid || k.keyId) === keyId) || null;
    }
    const singleId = jwksOrKeyRecords.kid || jwksOrKeyRecords.keyId;
    if (!singleId || singleId === keyId) {
      return jwksOrKeyRecords;
    }
  }
  return null;
}

function toEd25519PublicKey(keyCandidate) {
  if (typeof keyCandidate === 'string') {
    return crypto.createPublicKey(keyCandidate);
  }
  if (keyCandidate && typeof keyCandidate === 'object') {
    if (keyCandidate.publicKeyPem) {
      return crypto.createPublicKey(keyCandidate.publicKeyPem);
    }
    if (keyCandidate.kty === 'OKP') {
      return crypto.createPublicKey({ key: keyCandidate, format: 'jwk' });
    }
    if (keyCandidate.publicJwk && keyCandidate.publicJwk.kty === 'OKP') {
      return crypto.createPublicKey({ key: keyCandidate.publicJwk, format: 'jwk' });
    }
  }
  return null;
}

/**
 * Verifies a SignVault Completion Certificate 100% offline using native Node.js Ed25519.
 * Accepts:
 *  - `certificate`: `{ payload, seal }` (or `{ certificate: { payload, seal } }`)
 *  - `jwksOrKeyRecords`: JWKS `{ keys: [...] }`, array of JWK/key records, a single PEM string, or a single JWK/key record
 */
export function verifyCertificateOffline(certificate, jwksOrKeyRecords) {
  const cert =
    certificate && certificate.payload && certificate.seal
      ? certificate
      : (certificate && certificate.certificate && certificate.certificate.payload && certificate.certificate.seal
          ? certificate.certificate
          : null);

  if (!cert || !cert.payload || !cert.seal) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE' };
  }

  const { payload, seal } = cert;
  const canonical = canonicalJson(payload);
  const recomputedPayloadHash = sha256Hex(canonical);

  if (!seal.payloadSha256 || !timingSafeEqualStr(recomputedPayloadHash, seal.payloadSha256)) {
    return {
      valid: false,
      reason: 'PAYLOAD_HASH_MISMATCH',
      expected: seal.payloadSha256 || null,
      actual: recomputedPayloadHash
    };
  }

  const keyCandidate = resolveKeyCandidate(seal.keyId, jwksOrKeyRecords);
  if (!keyCandidate) {
    return { valid: false, reason: 'SIGNING_KEY_NOT_FOUND', keyId: seal.keyId };
  }

  let publicKey = null;
  try {
    publicKey = toEd25519PublicKey(keyCandidate);
  } catch {
    return { valid: false, reason: 'ED25519_SIGNATURE_INVALID', keyId: seal.keyId };
  }

  if (!publicKey) {
    return { valid: false, reason: 'ED25519_SIGNATURE_INVALID', keyId: seal.keyId };
  }

  let verified = false;
  try {
    const sigBuf = Buffer.from(String(seal.signature || ''), 'base64url');
    if (sigBuf.length > 0) {
      verified = crypto.verify(null, Buffer.from(canonical, 'utf8'), publicKey, sigBuf);
    }
  } catch {
    verified = false;
  }

  if (!verified) {
    return { valid: false, reason: 'ED25519_SIGNATURE_INVALID', keyId: seal.keyId };
  }

  return {
    valid: true,
    certificateId: payload.certificateId,
    envelopeId: payload.envelopeId,
    documentSha256: payload.documentSha256,
    executedContentSha256: payload.executedContentSha256,
    keyId: seal.keyId,
    keyStatus: typeof keyCandidate === 'object' ? (keyCandidate.status || 'active') : 'active',
    fingerprint:
      typeof keyCandidate === 'object'
        ? (keyCandidate.fingerprint || seal.fingerprint || null)
        : (seal.fingerprint || null),
    signedAt: seal.signedAt
  };
}

/**
 * Verifies a SignVault webhook `X-SignVault-Signature` header (`t=<sec>,v1=<hex>[,v1_prev=<hex>]`)
 * using timing-safe HMAC-SHA256 comparison, dual-secret rotation support, and replay tolerance.
 */
export function verifyWebhookSignature(
  rawBody,
  signatureHeader,
  { secret, previousSecret = null, toleranceSeconds = 300, nowSec = Math.floor(Date.now() / 1000) } = {}
) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }

  const parsed = {};
  for (const part of signatureHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    parsed[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }

  const ts = Number(parsed.t);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }

  const bodyStr = Buffer.isBuffer(rawBody)
    ? rawBody.toString('utf8')
    : (typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody));
  const signedContent = `${ts}.${bodyStr}`;

  const candidateSigs = [parsed.v1, parsed.v1_prev].filter(Boolean);
  const candidateSecrets = [secret, previousSecret].filter(Boolean);

  for (const sec of candidateSecrets) {
    const expected = crypto.createHmac('sha256', String(sec)).update(signedContent).digest('hex');
    for (const sig of candidateSigs) {
      if (timingSafeEqualStr(sig, expected)) {
        return {
          valid: true,
          matchedSecret: sec === secret ? 'primary' : 'previous',
          timestamp: ts
        };
      }
    }
  }

  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

// =========================================================================
// Express / Connect Middleware Helpers
// =========================================================================

/**
 * Express/Connect middleware that verifies `X-SignVault-Signature` on incoming webhooks.
 * Reads `req.rawBody` when available, falling back to `JSON.stringify(req.body)`.
 */
export function webhookVerifierMiddleware({ secret, previousSecret = null, toleranceSeconds = 300 } = {}) {
  return function signvaultWebhookVerifier(req, res, next) {
    const headers = req.headers || {};
    const signatureHeader = headers['x-signvault-signature'];
    const rawBody =
      req.rawBody !== undefined
        ? req.rawBody
        : (typeof req.body === 'string' || Buffer.isBuffer(req.body)
            ? req.body
            : JSON.stringify(req.body ?? {}));

    const result = verifyWebhookSignature(rawBody, signatureHeader, {
      secret,
      previousSecret,
      toleranceSeconds
    });

    if (!result.valid) {
      return res.status(401).json({
        error: 'Invalid SignVault webhook signature',
        code: 'INVALID_WEBHOOK_SIGNATURE',
        reason: result.reason
      });
    }

    req.signvaultWebhook = {
      verified: true,
      event: headers['x-signvault-event'] || null,
      deliveryId: headers['x-signvault-delivery'] || null,
      ...result
    };
    return next();
  };
}

/**
 * Express/Connect middleware that enforces a completed (and optionally offline-Ed25519-verified)
 * SignVault contract envelope before allowing access to protected routes (e.g., provisioning, onboarding).
 */
export function requireExecutedEnvelopeMiddleware({ client, getEnvelopeId, verifyOffline = false } = {}) {
  const resolveEnvelopeId =
    typeof getEnvelopeId === 'function'
      ? getEnvelopeId
      : (req) =>
          (req.headers && req.headers['x-signvault-envelope-id']) ||
          (req.params && req.params.envelopeId) ||
          (req.query && req.query.envelopeId) ||
          null;

  return async function signvaultRequireExecutedEnvelope(req, res, next) {
    try {
      const envelopeId = resolveEnvelopeId(req);
      if (!envelopeId) {
        return res.status(403).json({
          error: 'Missing required SignVault envelope ID',
          code: 'ENVELOPE_ID_REQUIRED'
        });
      }

      const response = await client.getEnvelope(envelopeId);
      const envelope = response && response.envelope ? response.envelope : response;

      if (!envelope || envelope.status !== 'completed' || !envelope.certificate) {
        return res.status(403).json({
          error: 'Contract envelope is not executed',
          code: 'ENVELOPE_NOT_EXECUTED',
          status: envelope ? envelope.status : 'unknown'
        });
      }

      if (verifyOffline === true) {
        const check = await client.verifyCertificateOffline(envelope.certificate);
        if (!check.valid) {
          return res.status(403).json({
            error: 'Completion certificate failed Ed25519 verification',
            code: 'CERTIFICATE_INVALID',
            reason: check.reason
          });
        }
      }

      req.signvaultEnvelope = envelope;
      return next();
    } catch (err) {
      if (err && err.statusCode === 404) {
        return res.status(403).json({
          error: err.message || 'Contract envelope not found',
          code: err.code || 'ENVELOPE_NOT_FOUND'
        });
      }
      const status = err && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 502;
      return res.status(status).json({
        error: (err && err.message) || 'Failed to verify SignVault envelope',
        code: (err && err.code) || 'SIGNVAULT_ERROR'
      });
    }
  };
}

// =========================================================================
// Official Zero-Dependency SignVault HTTP Client
// =========================================================================

export class SignVaultClient {
  constructor({ baseUrl = 'http://127.0.0.1:3020', apiKey = '', timeoutMs = 10000 } = {}) {
    this.baseUrl = String(baseUrl || 'http://127.0.0.1:3020').replace(/\/+$/, '');
    this.apiKey = String(apiKey || '');
    this.timeoutMs = Number(timeoutMs) > 0 ? Number(timeoutMs) : 10000;
    this._jwksCache = null;
  }

  async _request(method, endpointPath, { body, query, responseType = 'json', headers = {} } = {}) {
    const url = new URL(`${this.baseUrl}${endpointPath}`);
    if (query && typeof query === 'object') {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') {
          url.searchParams.set(k, String(v));
        }
      }
    }

    const reqHeaders = {
      Accept: responseType === 'json' ? 'application/json' : '*/*',
      ...headers
    };
    if (this.apiKey) {
      reqHeaders.Authorization = `Bearer ${this.apiKey}`;
    }

    let serializedBody;
    if (body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      serializedBody = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let res;
    try {
      res = await fetch(url.toString(), {
        method,
        headers: reqHeaders,
        body: serializedBody,
        signal: controller.signal
      });
    } catch (err) {
      const wrapped = new Error(
        err && err.name === 'AbortError'
          ? `SignVault request timed out after ${this.timeoutMs}ms (${method} ${endpointPath})`
          : `SignVault network error (${method} ${endpointPath}): ${err ? err.message : 'unknown'}`
      );
      wrapped.statusCode = 0;
      wrapped.code = err && err.name === 'AbortError' ? 'REQUEST_TIMEOUT' : 'NETWORK_ERROR';
      wrapped.details = err;
      throw wrapped;
    } finally {
      clearTimeout(timer);
    }

    if (!res.ok) {
      let rawText = '';
      let parsed = null;
      try {
        rawText = await res.text();
        parsed = rawText ? JSON.parse(rawText) : null;
      } catch {
        parsed = null;
      }
      const message =
        (parsed && (parsed.error || parsed.message)) ||
        rawText ||
        `SignVault API request failed with status ${res.status}`;
      const err = new Error(message);
      err.statusCode = res.status;
      err.code = (parsed && parsed.code) || `HTTP_${res.status}`;
      err.details = parsed || rawText || null;
      throw err;
    }

    if (responseType === 'buffer') {
      return Buffer.from(await res.arrayBuffer());
    }
    if (responseType === 'text') {
      return res.text();
    }
    return res.json();
  }

  // ---- Health, Discovery & Overview ----

  health() {
    return this._request('GET', '/health');
  }

  getJwks() {
    return this._request('GET', '/.well-known/signvault-keys.json');
  }

  overview() {
    return this._request('GET', '/api/overview');
  }

  // ---- Templates ----

  listTemplates() {
    return this._request('GET', '/api/templates');
  }

  getTemplate(id) {
    return this._request('GET', `/api/templates/${encodeURIComponent(id)}`);
  }

  createTemplate(input) {
    return this._request('POST', '/api/templates', { body: input });
  }

  updateTemplate(id, patch) {
    return this._request('PUT', `/api/templates/${encodeURIComponent(id)}`, { body: patch });
  }

  previewTemplate(id, variables = {}) {
    return this._request('POST', `/api/templates/${encodeURIComponent(id)}/preview`, {
      body: { variables }
    });
  }

  // ---- Envelopes & Signer Routing ----

  listEnvelopes({ status, q } = {}) {
    return this._request('GET', '/api/envelopes', { query: { status, q } });
  }

  getEnvelope(id) {
    return this._request('GET', `/api/envelopes/${encodeURIComponent(id)}`);
  }

  createEnvelope(input) {
    return this._request('POST', '/api/envelopes', { body: input });
  }

  bulkSend(input) {
    return this._request('POST', '/api/envelopes/bulk', { body: input });
  }

  sendEnvelope(id) {
    return this._request('POST', `/api/envelopes/${encodeURIComponent(id)}/send`, { body: {} });
  }

  voidEnvelope(id, reason = '') {
    return this._request('POST', `/api/envelopes/${encodeURIComponent(id)}/void`, {
      body: { reason }
    });
  }

  remindEnvelope(id) {
    return this._request('POST', `/api/envelopes/${encodeURIComponent(id)}/remind`, { body: {} });
  }

  issuePortalLink(envelopeId, signerId, opts = {}) {
    return this._request(
      'POST',
      `/api/envelopes/${encodeURIComponent(envelopeId)}/signers/${encodeURIComponent(signerId)}/portal-link`,
      { body: opts }
    );
  }

  reassignSigner(envelopeId, signerId, { name, email } = {}) {
    return this._request(
      'POST',
      `/api/envelopes/${encodeURIComponent(envelopeId)}/signers/${encodeURIComponent(signerId)}/reassign`,
      { body: { name, email } }
    );
  }

  revokePortalJti(jti, reason = 'manual_revoke') {
    return this._request('POST', '/api/portal/revoke', { body: { jti, reason } });
  }

  // ---- Completion Certificates & Executed Contracts ----

  getCertificate(envelopeId) {
    return this._request('GET', `/api/envelopes/${encodeURIComponent(envelopeId)}/certificate`);
  }

  verifyEnvelopeCertificate(envelopeId) {
    return this._request('POST', `/api/envelopes/${encodeURIComponent(envelopeId)}/verify`, { body: {} });
  }

  verifyCertificateOnline(certificate) {
    return this._request('POST', '/api/certificates/verify', { body: { certificate } });
  }

  getExecutedContractHtml(envelopeId) {
    return this._request('GET', `/api/envelopes/${encodeURIComponent(envelopeId)}/executed.html`, {
      responseType: 'text'
    });
  }

  async verifyCertificateOffline(certificate, { jwks = null, forceRefreshJwks = false } = {}) {
    let resolvedJwks = jwks;
    if (!resolvedJwks) {
      if (!this._jwksCache || forceRefreshJwks) {
        this._jwksCache = await this.getJwks();
      }
      resolvedJwks = this._jwksCache;
    }

    let result = verifyCertificateOffline(certificate, resolvedJwks);
    if (!result.valid && result.reason === 'SIGNING_KEY_NOT_FOUND' && !jwks && !forceRefreshJwks) {
      this._jwksCache = await this.getJwks();
      result = verifyCertificateOffline(certificate, this._jwksCache);
    }
    return result;
  }

  // ---- Signing Keys (Ed25519) ----

  listKeys() {
    return this._request('GET', '/api/keys');
  }

  rotateSigningKey() {
    return this._request('POST', '/api/keys/rotate', { body: {} });
  }

  // ---- Scoped RBAC API Tokens ----

  listTokens() {
    return this._request('GET', '/api/tokens');
  }

  createToken(input) {
    return this._request('POST', '/api/tokens', { body: input });
  }

  revokeToken(tokenId) {
    return this._request('POST', `/api/tokens/${encodeURIComponent(tokenId)}/revoke`, { body: {} });
  }

  // ---- Webhooks ----

  listWebhooks() {
    return this._request('GET', '/api/webhooks');
  }

  createWebhook(input) {
    return this._request('POST', '/api/webhooks', { body: input });
  }

  rotateWebhookSecret(id) {
    return this._request('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate`, { body: {} });
  }

  deleteWebhook(id) {
    return this._request('DELETE', `/api/webhooks/${encodeURIComponent(id)}`);
  }

  listWebhookDeliveries() {
    return this._request('GET', '/api/webhooks/deliveries');
  }

  // ---- Legal Audit Chain & Maintenance ----

  getAuditLog({ envelopeId, limit } = {}) {
    return this._request('GET', '/api/audit', { query: { envelopeId, limit } });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }

  runMaintenanceSweep({ simulatedNow } = {}) {
    const payload = simulatedNow ? { simulatedNow } : {};
    return this._request('POST', '/api/maintenance/sweep', { body: payload });
  }

  // ---- Compliance Exports & Prometheus Metrics ----

  exportEnvelopesCsv() {
    return this._request('GET', '/api/exports/envelopes.csv', { responseType: 'buffer' });
  }

  exportAuditCsv() {
    return this._request('GET', '/api/exports/audit.csv', { responseType: 'buffer' });
  }

  exportComplianceHtml() {
    return this._request('GET', '/api/exports/compliance.html', { responseType: 'text' });
  }

  exportForensicBundle() {
    return this._request('GET', '/api/exports/forensic.json', { responseType: 'json' });
  }

  getMetrics() {
    return this._request('GET', '/metrics', { responseType: 'text' });
  }
}

export default SignVaultClient;
