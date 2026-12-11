'use strict';

const crypto = require('crypto');

function base64UrlDecodeToBuffer(str) {
  const normalized = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + '='.repeat(padLen), 'base64');
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function extractPublicKeys(jwksOrKey, kid) {
  if (!jwksOrKey) return [];
  if (typeof jwksOrKey === 'string') {
    return [{ kid: kid || null, key: crypto.createPublicKey(jwksOrKey) }];
  }
  if (jwksOrKey instanceof crypto.KeyObject) {
    return [{ kid: kid || null, key: jwksOrKey }];
  }

  let list = [];
  if (Array.isArray(jwksOrKey)) {
    list = jwksOrKey;
  } else if (Array.isArray(jwksOrKey.keys)) {
    list = jwksOrKey.keys;
  } else if (jwksOrKey.kty === 'OKP') {
    list = [jwksOrKey];
  } else if (typeof jwksOrKey.publicKeyPem === 'string') {
    return [{ kid: jwksOrKey.kid || null, key: crypto.createPublicKey(jwksOrKey.publicKeyPem) }];
  }

  const okpKeys = list.filter((k) => k && k.kty === 'OKP' && k.crv === 'Ed25519' && k.x);
  const filtered = kid ? okpKeys.filter((k) => !k.kid || k.kid === kid) : okpKeys;
  const candidates = filtered.length > 0 ? filtered : okpKeys;

  const resolved = [];
  for (const jwk of candidates) {
    try {
      const pubKey = crypto.createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
        format: 'jwk',
      });
      resolved.push({ kid: jwk.kid || null, key: pubKey });
    } catch {
      // Ignore malformed JWK entries.
    }
  }
  return resolved;
}

function verifyChaosCertificate(token, jwksOrKey, options = {}) {
  try {
    if (typeof token !== 'string' || !token.trim()) {
      return { valid: false, code: 'INVALID_TOKEN', error: 'Certificate token must be a non-empty string' };
    }

    const parts = token.trim().split('.');
    let prefixType = null;
    let headerB64;
    let payloadB64;
    let sigB64;

    if (parts.length === 4 && /^CF[A-Z]{2}\d$/.test(parts[0])) {
      [prefixType, headerB64, payloadB64, sigB64] = parts;
    } else if (parts.length === 3) {
      [headerB64, payloadB64, sigB64] = parts;
    } else {
      return { valid: false, code: 'MALFORMED_TOKEN', error: 'Malformed certificate token format' };
    }

    let header;
    let payload;
    try {
      header = JSON.parse(base64UrlDecodeToBuffer(headerB64).toString('utf8'));
      payload = JSON.parse(base64UrlDecodeToBuffer(payloadB64).toString('utf8'));
    } catch {
      return { valid: false, code: 'MALFORMED_JSON', error: 'Failed to decode certificate header or payload' };
    }

    if (!header || header.alg !== 'EdDSA') {
      return { valid: false, code: 'UNSUPPORTED_ALG', error: 'Certificate must use EdDSA (Ed25519)' };
    }

    const detectedType =
      prefixType ||
      (typeof header.typ === 'string' && /^CF[A-Z]{2}\d$/.test(header.typ) ? header.typ : null) ||
      payload.certType ||
      payload.type ||
      payload.typ ||
      null;

    const expectedType = typeof options === 'string' ? options : options && options.expectedType;
    if (expectedType && detectedType !== expectedType) {
      return {
        valid: false,
        code: 'CERT_TYPE_MISMATCH',
        error: `Expected certificate type '${expectedType}', got '${detectedType || 'unknown'}'`,
      };
    }

    const keys = extractPublicKeys(jwksOrKey, header.kid);
    if (keys.length === 0) {
      return { valid: false, code: 'SIGNING_KEY_NOT_FOUND', error: `No matching Ed25519 key found for kid '${header.kid || ''}'` };
    }

    const sigBuf = base64UrlDecodeToBuffer(sigB64);
    const signingInputs = prefixType
      ? [`${prefixType}.${headerB64}.${payloadB64}`, `${headerB64}.${payloadB64}`]
      : [`${headerB64}.${payloadB64}`];

    let matchedKid = null;
    for (const candidate of keys) {
      for (const input of signingInputs) {
        try {
          if (crypto.verify(null, Buffer.from(input, 'utf8'), candidate.key, sigBuf)) {
            matchedKid = candidate.kid || header.kid || null;
            break;
          }
        } catch {
          // Try next candidate.
        }
      }
      if (matchedKid !== null) break;
    }

    if (matchedKid === null) {
      return { valid: false, code: 'INVALID_SIGNATURE', error: 'Ed25519 signature verification failed' };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && payload.exp < nowSec) {
      return { valid: false, code: 'CERT_EXPIRED', error: 'Certificate has expired' };
    }
    if (typeof payload.expiresAt === 'string') {
      const expMs = Date.parse(payload.expiresAt);
      if (!Number.isNaN(expMs) && expMs < Date.now()) {
        return { valid: false, code: 'CERT_EXPIRED', error: 'Certificate has expired' };
      }
    }

    return {
      valid: true,
      kid: matchedKid,
      certType: detectedType,
      certId: payload.certId || payload.jti || null,
      header,
      payload,
      claims: payload,
    };
  } catch (err) {
    return {
      valid: false,
      code: 'VERIFICATION_ERROR',
      error: err && err.message ? err.message : 'Certificate verification failed',
    };
  }
}

function verifyGameDayCert(token, jwksOrKey) {
  return verifyChaosCertificate(token, jwksOrKey, { expectedType: 'CFGD1' });
}

function verifyAbortCert(token, jwksOrKey) {
  return verifyChaosCertificate(token, jwksOrKey, { expectedType: 'CFAB1' });
}

function verifyWaiverCert(token, jwksOrKey) {
  return verifyChaosCertificate(token, jwksOrKey, { expectedType: 'CFWA1' });
}

function verifyPostureCert(token, jwksOrKey) {
  return verifyChaosCertificate(token, jwksOrKey, { expectedType: 'CFPS1' });
}

class ChaosForgeClient {
  constructor(options = {}) {
    const baseUrl = String(options.baseUrl || options.url || 'http://127.0.0.1:4051').replace(/\/+$/, '');
    this.baseUrl = baseUrl;
    this.apiKey = options.apiKey || options.key || '';
    this.timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 15000;
  }

  async _request(method, pathname, options = {}) {
    const query = options.query;
    let url = `${this.baseUrl}${pathname}`;
    if (query && typeof query === 'object') {
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') {
          params.set(k, String(v));
        }
      }
      const qs = params.toString();
      if (qs) url += (url.includes('?') ? '&' : '?') + qs;
    }

    const headers = {
      Accept: options.responseType === 'text' ? 'text/plain, text/csv, text/html, application/yaml, */*' : 'application/json',
      ...(options.headers || {}),
    };

    if (this.apiKey && !options.noAuth) {
      headers['x-api-key'] = this.apiKey;
    }

    let body;
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(options.body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    let res;
    try {
      res = await fetch(url, {
        method,
        headers,
        body,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    // Preserve UTF-8 BOM (\uFEFF) verbatim on CSV and text payloads by decoding raw bytes.
    const rawText = Buffer.from(await res.arrayBuffer()).toString('utf8');
    const contentType = String(res.headers.get('content-type') || '').toLowerCase();

    let parsed = rawText;
    if (options.responseType !== 'text' && (contentType.includes('application/json') || rawText.trim().startsWith('{') || rawText.trim().startsWith('['))) {
      try {
        parsed = rawText ? JSON.parse(rawText) : {};
      } catch {
        parsed = rawText;
      }
    }

    if (!res.ok) {
      const errMsg =
        (parsed && typeof parsed === 'object' && (parsed.error || parsed.message)) ||
        `HTTP ${res.status} ${res.statusText}`;
      const err = new Error(errMsg);
      err.status = res.status;
      err.code = (parsed && typeof parsed === 'object' && parsed.code) || `HTTP_${res.status}`;
      err.body = parsed;
      throw err;
    }

    return parsed;
  }

  health() {
    return this._request('GET', '/health', { noAuth: true });
  }

  getJwks() {
    return this._request('GET', '/.well-known/jwks.json', { noAuth: true });
  }

  getOverview() {
    return this._request('GET', '/api/v1/overview');
  }

  runSweep(payload = {}) {
    return this._request('POST', '/api/v1/sweep', { body: payload });
  }

  certifyPosture(payload = {}) {
    return this._request('POST', '/api/v1/posture/certify', { body: payload });
  }

  toggleKillSwitch(payload = {}) {
    return this._request('POST', '/api/v1/kill-switch', { body: payload });
  }

  listServices() {
    return this._request('GET', '/api/v1/services');
  }

  registerService(payload) {
    return this._request('POST', '/api/v1/services', { body: payload });
  }

  getBlastRadius(slug) {
    return this._request('GET', `/api/v1/services/${encodeURIComponent(slug)}/blast-radius`);
  }

  listFreezeWindows() {
    return this._request('GET', '/api/v1/freeze-windows');
  }

  createFreezeWindow(payload) {
    return this._request('POST', '/api/v1/freeze-windows', { body: payload });
  }

  listScenarios() {
    return this._request('GET', '/api/v1/scenarios');
  }

  createScenario(payload) {
    return this._request('POST', '/api/v1/scenarios', { body: payload });
  }

  listGameDays(query = {}) {
    return this._request('GET', '/api/v1/gamedays', { query });
  }

  getGameDay(id) {
    return this._request('GET', `/api/v1/gamedays/${encodeURIComponent(id)}`);
  }

  createGameDay(payload) {
    return this._request('POST', '/api/v1/gamedays', { body: payload });
  }

  evaluatePreFlight(id, payload = {}) {
    return this._request('POST', `/api/v1/gamedays/${encodeURIComponent(id)}/preflight`, { body: payload });
  }

  startGameDay(id, payload = {}) {
    return this._request('POST', `/api/v1/gamedays/${encodeURIComponent(id)}/start`, { body: payload });
  }

  ingestTelemetry(id, sample) {
    return this._request('POST', `/api/v1/gamedays/${encodeURIComponent(id)}/telemetry`, { body: sample });
  }

  abortGameDay(id, payload = {}) {
    return this._request('POST', `/api/v1/gamedays/${encodeURIComponent(id)}/abort`, { body: payload });
  }

  completeGameDay(id, payload = {}) {
    return this._request('POST', `/api/v1/gamedays/${encodeURIComponent(id)}/complete`, { body: payload });
  }

  getRunbookYaml(id) {
    return this._request('GET', `/api/v1/gamedays/${encodeURIComponent(id)}/runbook.yaml`, {
      responseType: 'text',
    });
  }

  getGameDayReportHtml(id) {
    return this._request('GET', `/api/v1/gamedays/${encodeURIComponent(id)}/report.html`, {
      responseType: 'text',
    });
  }

  listActionItems(query = {}) {
    return this._request('GET', '/api/v1/action-items', { query });
  }

  createActionItem(payload) {
    return this._request('POST', '/api/v1/action-items', { body: payload });
  }

  resolveActionItem(id, payload = {}) {
    return this._request('POST', `/api/v1/action-items/${encodeURIComponent(id)}/resolve`, { body: payload });
  }

  listWaivers(query = {}) {
    return this._request('GET', '/api/v1/waivers', { query });
  }

  requestWaiver(payload) {
    return this._request('POST', '/api/v1/waivers', { body: payload });
  }

  decideWaiver(id, payload) {
    return this._request('POST', `/api/v1/waivers/${encodeURIComponent(id)}/decide`, { body: payload });
  }

  evaluateResilienceGate(payload) {
    return this._request('POST', '/api/v1/gates/resilience', { body: payload });
  }

  listVaultDocuments() {
    return this._request('GET', '/api/v1/vault/documents');
  }

  storeVaultDocument(payload) {
    return this._request('POST', '/api/v1/vault/documents', { body: payload });
  }

  decryptVaultDocument(id) {
    return this._request('POST', `/api/v1/vault/documents/${encodeURIComponent(id)}/decrypt`, { body: {} });
  }

  rotateVaultKey() {
    return this._request('POST', '/api/v1/vault/rotate-key', { body: {} });
  }

  listPortals() {
    return this._request('GET', '/api/v1/portals');
  }

  createPortal(payload) {
    return this._request('POST', '/api/v1/portals', { body: payload });
  }

  revokePortal(id, payload = {}) {
    return this._request('POST', `/api/v1/portals/${encodeURIComponent(id)}/revoke`, { body: payload });
  }

  listCertificates(query = {}) {
    return this._request('GET', '/api/v1/certificates', { query });
  }

  verifyCertificate(payload) {
    const body = typeof payload === 'string' ? { token: payload } : payload;
    return this._request('POST', '/api/v1/certificates/verify', { body });
  }

  rotateSigningKey(payload = {}) {
    return this._request('POST', '/api/v1/keys/rotate-signing', { body: payload });
  }

  listApiKeys() {
    return this._request('GET', '/api/v1/api-keys');
  }

  createApiKey(payload) {
    return this._request('POST', '/api/v1/api-keys', { body: payload });
  }

  listWebhooks() {
    return this._request('GET', '/api/v1/webhooks');
  }

  registerWebhook(payload) {
    return this._request('POST', '/api/v1/webhooks', { body: payload });
  }

  rotateWebhookSecret(id) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(id)}/rotate-secret`, { body: {} });
  }

  testWebhook(id, payload = {}) {
    return this._request('POST', `/api/v1/webhooks/${encodeURIComponent(id)}/test`, { body: payload });
  }

  exportCsv(kind) {
    const allowed = new Set(['gamedays', 'services', 'findings', 'audit']);
    const normalized = String(kind || '').trim().toLowerCase().replace(/\.csv$/, '');
    if (!allowed.has(normalized)) {
      return Promise.reject(new Error(`Unsupported CSV export kind '${kind}'. Expected one of: gamedays, services, findings, audit`));
    }
    return this._request('GET', `/api/v1/exports/${normalized}.csv`, { responseType: 'text' });
  }

  getResiliencePackHtml() {
    return this._request('GET', '/api/v1/exports/resilience-pack.html', { responseType: 'text' });
  }

  verifyAuditChain() {
    return this._request('GET', '/api/v1/audit/verify');
  }
}

function requireResilienceCompliance(client, options = {}) {
  const {
    serviceSlug,
    headerName = 'x-service-slug',
    maxAgeDays,
    requireZeroCriticalFindings = true,
  } = options;

  return async function chaosForgeComplianceMiddleware(req, res, next) {
    try {
      const headerKey = String(headerName || 'x-service-slug').toLowerCase();
      const targetService =
        serviceSlug ||
        (req.headers && req.headers[headerKey]) ||
        (req.params && req.params.serviceSlug) ||
        (req.query && req.query.serviceSlug);

      if (!targetService) {
        return res.status(451).json({
          error: 'Service blocked by DORA/SOC2 resilience compliance gate',
          code: 'RESILIENCE_COMPLIANCE_BLOCKED',
          evaluation: { decision: 'BLOCKED', reasons: ['Missing target serviceSlug'] },
        });
      }

      const payload = {
        serviceSlug: String(targetService),
        requireZeroCriticalFindings,
      };
      if (maxAgeDays !== undefined && maxAgeDays !== null) {
        payload.maxAgeDays = Number(maxAgeDays);
      }

      const result = await client.evaluateResilienceGate(payload);
      const passed =
        result &&
        (result.decision === 'PASS' ||
          result.verdict === 'PASS' ||
          result.status === 'PASS' ||
          result.passed === true);

      req.chaosCompliance = result;

      if (passed) {
        return next();
      }

      return res.status(451).json({
        error: 'Service blocked by DORA/SOC2 resilience compliance gate',
        code: 'RESILIENCE_COMPLIANCE_BLOCKED',
        evaluation: result,
      });
    } catch (err) {
      return res.status(451).json({
        error: 'Service blocked by DORA/SOC2 resilience compliance gate',
        code: 'RESILIENCE_COMPLIANCE_BLOCKED',
        evaluation: {
          decision: 'BLOCKED',
          reasons: [err && err.message ? err.message : 'Resilience gate evaluation error'],
        },
      });
    }
  };
}

function chaosForgeWebhookMiddleware(options = {}) {
  const { secret, previousSecret = null, maxAgeSeconds = 300 } = options;

  return function verifyChaosForgeWebhook(req, res, next) {
    const headers = req.headers || {};
    const timestamp = headers['x-chaosforge-timestamp'];
    const sigPrimary = headers['x-chaosforge-signature'];
    const sigPrev = headers['x-chaosforge-signature-prev'];
    const eventName = headers['x-chaosforge-event'] || 'unknown';
    const deliveryId = headers['x-chaosforge-delivery'] || null;

    if (!timestamp || (!sigPrimary && !sigPrev)) {
      return res.status(401).json({
        error: 'Missing ChaosForge webhook timestamp or signature headers',
        code: 'WEBHOOK_SIGNATURE_MISSING',
      });
    }

    const tsNum = Number(timestamp);
    if (!Number.isFinite(tsNum) || tsNum <= 0) {
      return res.status(401).json({
        error: 'Invalid ChaosForge webhook timestamp',
        code: 'WEBHOOK_TIMESTAMP_INVALID',
      });
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - tsNum) > Number(maxAgeSeconds)) {
      return res.status(401).json({
        error: 'ChaosForge webhook timestamp is outside allowed replay window',
        code: 'WEBHOOK_TIMESTAMP_STALE',
      });
    }

    let rawBody;
    if (typeof req.rawBody === 'string') {
      rawBody = req.rawBody;
    } else if (Buffer.isBuffer(req.rawBody)) {
      rawBody = req.rawBody.toString('utf8');
    } else if (typeof req.body === 'string') {
      rawBody = req.body;
    } else if (Buffer.isBuffer(req.body)) {
      rawBody = req.body.toString('utf8');
    } else if (req.body && typeof req.body === 'object') {
      rawBody = JSON.stringify(req.body);
    } else {
      rawBody = '';
    }

    const computeSig = (key) =>
      `sha256=${crypto.createHmac('sha256', String(key)).update(`${timestamp}.${rawBody}`, 'utf8').digest('hex')}`;

    const candidateHeaders = [sigPrimary, sigPrev].filter((s) => typeof s === 'string' && s.length > 0);
    let matchedKey = null;

    if (secret) {
      const expectedPrimary = computeSig(secret);
      if (candidateHeaders.some((h) => timingSafeEqualStr(h, expectedPrimary))) {
        matchedKey = 'primary';
      }
    }

    if (!matchedKey && previousSecret) {
      const expectedPrev = computeSig(previousSecret);
      if (candidateHeaders.some((h) => timingSafeEqualStr(h, expectedPrev))) {
        matchedKey = 'previous';
      }
    }

    if (!matchedKey) {
      return res.status(401).json({
        error: 'Invalid ChaosForge webhook HMAC signature',
        code: 'WEBHOOK_SIGNATURE_INVALID',
      });
    }

    req.chaosWebhook = {
      verified: true,
      event: eventName,
      deliveryId,
      timestamp: tsNum,
      matchedKey,
    };
    return next();
  };
}

module.exports = {
  ChaosForgeClient,
  verifyChaosCertificate,
  verifyGameDayCert,
  verifyAbortCert,
  verifyWaiverCert,
  verifyPostureCert,
  requireResilienceCompliance,
  chaosForgeWebhookMiddleware,
};
