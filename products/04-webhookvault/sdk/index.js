import {
  DEFAULT_TOLERANCE_SECONDS,
  generateSigningSecret,
  signWebhook,
  verifyWebhookSignature
} from '../src/signer.js';

export {
  generateSigningSecret,
  signWebhook,
  signWebhook as signWebhookPayload,
  verifyWebhookSignature
};

/**
 * Typed error raised by WebhookVaultClient and SDK helpers.
 */
export class WebhookVaultError extends Error {
  constructor(message, { statusCode = 500, code = 'WEBHOOKVAULT_ERROR', details = null } = {}) {
    super(message);
    this.name = 'WebhookVaultError';
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

function normalizeHeaders(headers) {
  if (!headers) return {};
  if (typeof headers.entries === 'function') {
    const out = {};
    for (const [k, v] of headers.entries()) {
      out[k] = v;
    }
    return out;
  }
  return headers;
}

function encodeSegment(value, fieldName = 'id') {
  if (value === undefined || value === null || String(value).trim() === '') {
    throw new WebhookVaultError(`${fieldName} is required`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR'
    });
  }
  return encodeURIComponent(String(value));
}

function buildQueryString(query) {
  if (!query || typeof query !== 'object') return '';
  const params = new URLSearchParams();
  for (const [key, val] of Object.entries(query)) {
    if (val === undefined || val === null || val === '') continue;
    params.set(key, String(val));
  }
  const serialized = params.toString();
  return serialized ? `?${serialized}` : '';
}

/**
 * Zero-dependency Node.js 18+ ESM client for the WebhookVault Gateway REST API.
 */
export class WebhookVaultClient {
  constructor({
    baseUrl = 'http://127.0.0.1:4040',
    apiKey = '',
    fetchImpl = globalThis.fetch,
    timeoutMs = 10000
  } = {}) {
    if (typeof baseUrl !== 'string' || baseUrl.trim().length === 0) {
      throw new WebhookVaultError('baseUrl must be a non-empty string', {
        statusCode: 400,
        code: 'INVALID_CONFIG'
      });
    }
    if (typeof fetchImpl !== 'function') {
      throw new WebhookVaultError('A valid fetch implementation is required (Node.js 18+ or custom fetchImpl)', {
        statusCode: 500,
        code: 'MISSING_FETCH'
      });
    }

    this.baseUrl = baseUrl.trim().replace(/\/+$/, '');
    this.apiKey = apiKey ? String(apiKey) : '';
    this.fetchImpl = fetchImpl;
    this.timeoutMs = Math.max(100, Number(timeoutMs) || 10000);
  }

  async _request(method, routePath, { query = null, body = undefined, headers = {}, responseType = 'json' } = {}) {
    const url = `${this.baseUrl}${routePath}${buildQueryString(query)}`;
    const reqHeaders = {
      Accept: responseType === 'text' ? 'text/plain' : 'application/json',
      ...headers
    };

    if (this.apiKey) {
      reqHeaders['X-API-Key'] = this.apiKey;
    }

    let serializedBody;
    if (body !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      serializedBody = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let response;
    try {
      response = await this.fetchImpl(url, {
        method,
        headers: reqHeaders,
        body: serializedBody,
        signal: controller.signal
      });
    } catch (err) {
      if (err && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
        throw new WebhookVaultError(`Request timed out after ${this.timeoutMs}ms (${method} ${routePath})`, {
          statusCode: 408,
          code: 'REQUEST_TIMEOUT',
          details: { method, url, timeoutMs: this.timeoutMs }
        });
      }
      throw new WebhookVaultError(`Network request failed (${method} ${routePath}): ${err?.message || 'Unknown error'}`, {
        statusCode: 0,
        code: 'NETWORK_ERROR',
        details: { method, url, cause: err?.message || String(err) }
      });
    } finally {
      clearTimeout(timer);
    }

    const rawText = await response.text();
    let parsedJson = null;
    if (rawText) {
      try {
        parsedJson = JSON.parse(rawText);
      } catch {
        parsedJson = null;
      }
    }

    if (!response.ok) {
      const errCode = parsedJson?.error || `HTTP_${response.status}`;
      const errMessage = parsedJson?.message || rawText || `Request failed with status ${response.status}`;
      throw new WebhookVaultError(errMessage, {
        statusCode: response.status,
        code: errCode,
        details: parsedJson ?? (rawText || null)
      });
    }

    if (responseType === 'text') {
      return rawText;
    }
    return parsedJson ?? {};
  }

  /* ============================
   * Health, Overview & Metrics
   * ============================ */
  health() {
    return this._request('GET', '/api/health');
  }

  getOverview() {
    return this._request('GET', '/api/overview');
  }

  getPrometheusMetrics() {
    return this._request('GET', '/metrics', { responseType: 'text' });
  }

  /* ============================
   * Applications
   * ============================ */
  listApps() {
    return this._request('GET', '/api/apps');
  }

  createApp({ name, environment, description } = {}) {
    return this._request('POST', '/api/apps', {
      body: { name, environment, description }
    });
  }

  /* ============================
   * Endpoints & Secret Rotation
   * ============================ */
  listEndpoints(query = {}) {
    return this._request('GET', '/api/endpoints', { query });
  }

  createEndpoint(config = {}) {
    return this._request('POST', '/api/endpoints', { body: config });
  }

  getEndpoint(id) {
    return this._request('GET', `/api/endpoints/${encodeSegment(id)}`);
  }

  updateEndpoint(id, patch = {}) {
    return this._request('PATCH', `/api/endpoints/${encodeSegment(id)}`, { body: patch });
  }

  deleteEndpoint(id) {
    return this._request('DELETE', `/api/endpoints/${encodeSegment(id)}`);
  }

  rotateSecret(id, { gracePeriodSeconds } = {}) {
    const body = gracePeriodSeconds !== undefined ? { gracePeriodSeconds } : {};
    return this._request('POST', `/api/endpoints/${encodeSegment(id)}/rotate-secret`, { body });
  }

  revealSecret(id) {
    return this._request('POST', `/api/endpoints/${encodeSegment(id)}/reveal-secret`);
  }

  resetCircuit(id) {
    return this._request('POST', `/api/endpoints/${encodeSegment(id)}/circuit/reset`);
  }

  sendTestPing(id) {
    return this._request('POST', `/api/endpoints/${encodeSegment(id)}/test`);
  }

  /* ============================
   * Events
   * ============================ */
  publishEvent({ appId, eventType, payload, idempotencyKey, syncDispatch } = {}) {
    const headers = {};
    const body = { appId, eventType, payload };
    if (idempotencyKey !== undefined && idempotencyKey !== null && String(idempotencyKey).trim() !== '') {
      const cleanKey = String(idempotencyKey).trim();
      headers['Idempotency-Key'] = cleanKey;
      body.idempotencyKey = cleanKey;
    }
    if (syncDispatch !== undefined) {
      body.syncDispatch = Boolean(syncDispatch);
    }
    return this._request('POST', '/api/events', { headers, body });
  }

  listEvents(query = {}) {
    return this._request('GET', '/api/events', { query });
  }

  getEvent(id) {
    return this._request('GET', `/api/events/${encodeSegment(id)}`);
  }

  /* ============================
   * Deliveries & Dead-Letter Queue
   * ============================ */
  listDeliveries(query = {}) {
    return this._request('GET', '/api/deliveries', { query });
  }

  getDelivery(id) {
    return this._request('GET', `/api/deliveries/${encodeSegment(id)}`);
  }

  replayDelivery(id, opts = {}) {
    return this._request('POST', `/api/deliveries/${encodeSegment(id)}/replay`, { body: opts });
  }

  listDlq(query = {}) {
    return this._request('GET', '/api/dlq', { query });
  }

  replayDlq(opts = {}) {
    return this._request('POST', '/api/dlq/replay', { body: opts });
  }

  /* ============================
   * Worker & Audit Integrity
   * ============================ */
  triggerWorkerTick() {
    return this._request('POST', '/api/worker/tick');
  }

  verifyAuditChain() {
    return this._request('GET', '/api/audit/verify');
  }
}

async function readNodeRequestBody(req, maxBytes = 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new WebhookVaultError('Webhook request body exceeds 1MB limit', {
        statusCode: 413,
        code: 'PAYLOAD_TOO_LARGE'
      });
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function sendUnauthorized(res, statusCode, payload) {
  if (typeof res.status === 'function' && typeof res.json === 'function') {
    res.status(statusCode).json(payload);
    return;
  }
  if (typeof res.writeHead === 'function') {
    res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(payload));
  }
}

/**
 * Receiver-side Standard Webhooks verifier & middleware factory with dual-secret key rotation support.
 */
export function createWebhookVerifier({
  secret,
  previousSecret = null,
  toleranceSeconds = DEFAULT_TOLERANCE_SECONDS
} = {}) {
  if (typeof secret !== 'string' || secret.trim().length === 0) {
    throw new WebhookVaultError('A non-empty signing secret is required for createWebhookVerifier', {
      statusCode: 400,
      code: 'MISSING_SECRET'
    });
  }

  function verify({ rawBody, payload, headers, nowSec = Math.floor(Date.now() / 1000) } = {}) {
    const inputBody = rawBody !== undefined ? rawBody : payload;
    const bodyStr = Buffer.isBuffer(inputBody)
      ? inputBody.toString('utf8')
      : (typeof inputBody === 'string' ? inputBody : JSON.stringify(inputBody ?? ''));
    const plainHeaders = normalizeHeaders(headers);

    const primaryResult = verifyWebhookSignature({
      payload: bodyStr,
      headers: plainHeaders,
      secret,
      toleranceSeconds,
      nowSec
    });

    if (primaryResult.valid) {
      return {
        ...primaryResult,
        matchedKey: 'primary',
        matchedPreviousSecret: false
      };
    }

    if (previousSecret && primaryResult.reason === 'SIGNATURE_MISMATCH') {
      const fallbackResult = verifyWebhookSignature({
        payload: bodyStr,
        headers: plainHeaders,
        secret: previousSecret,
        toleranceSeconds,
        nowSec
      });
      if (fallbackResult.valid) {
        return {
          ...fallbackResult,
          matchedKey: 'previous',
          matchedPreviousSecret: true
        };
      }
    }

    return {
      ...primaryResult,
      matchedKey: null,
      matchedPreviousSecret: false
    };
  }

  function finishVerification(req, res, next, rawBodyStr) {
    const verification = verify({ rawBody: rawBodyStr, headers: req.headers });
    req.webhookVerification = verification;

    if (!verification.valid) {
      sendUnauthorized(res, 401, {
        error: 'INVALID_WEBHOOK_SIGNATURE',
        reason: verification.reason,
        message: verification.details || 'Webhook signature verification failed'
      });
      return verification;
    }

    if (typeof next === 'function') {
      next();
    }
    return verification;
  }

  function middleware(req, res, next) {
    if (req.rawBody !== undefined) {
      const raw = Buffer.isBuffer(req.rawBody) ? req.rawBody.toString('utf8') : String(req.rawBody);
      return finishVerification(req, res, next, raw);
    }

    if (Buffer.isBuffer(req.body)) {
      const raw = req.body.toString('utf8');
      req.rawBody = raw;
      return finishVerification(req, res, next, raw);
    }

    if (typeof req.body === 'string') {
      req.rawBody = req.body;
      return finishVerification(req, res, next, req.body);
    }

    if (req.body !== undefined && req.body !== null && typeof req.body === 'object') {
      const raw = JSON.stringify(req.body);
      req.rawBody = raw;
      return finishVerification(req, res, next, raw);
    }

    if (typeof req[Symbol.asyncIterator] === 'function' && !req.readableEnded) {
      return readNodeRequestBody(req)
        .then((raw) => {
          req.rawBody = raw;
          return finishVerification(req, res, next, raw);
        })
        .catch((err) => {
          const status = err?.statusCode || 400;
          sendUnauthorized(res, status, {
            error: err?.code || 'BODY_READ_ERROR',
            message: err?.message || 'Unable to read webhook request body'
          });
          return { valid: false, reason: err?.code || 'BODY_READ_ERROR' };
        });
    }

    return finishVerification(req, res, next, '');
  }

  return { verify, middleware };
}
