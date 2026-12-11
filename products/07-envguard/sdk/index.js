import { verifyWebhookSignature as verifySig } from '../src/crypto-engine.js';

/**
 * Official Zero-Dependency Node.js 18+ SDK for EnvGuard.
 * Supports pulling encrypted secrets into memory (no .env files on disk),
 * injecting into process.env, cross-environment diffing, leak scanning,
 * ephemeral burn-after-read sharing, and webhook signature verification.
 */
export class EnvGuardClient {
  constructor({ baseUrl = 'http://127.0.0.1:4700', apiKey = '' } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || process.env.ENVGUARD_TOKEN || process.env.ENVGUARD_API_KEY || '';
  }

  async _request(method, endpoint, body = null, { auth = true } = {}) {
    const headers = { accept: 'application/json' };
    if (auth && this.apiKey) {
      headers.authorization = `Bearer ${this.apiKey}`;
    }
    if (body !== null) {
      headers['content-type'] = 'application/json';
    }
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let data;
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      const err = new Error(data.error || `EnvGuard HTTP ${res.status}`);
      err.status = res.status;
      err.code = data.code;
      err.body = data;
      throw err;
    }
    return data;
  }

  async health() {
    return this._request('GET', '/api/health', null, { auth: false });
  }

  async listProjects() {
    return this._request('GET', '/api/projects');
  }

  async pullEnv(projectIdOrSlug, env, { format = 'json', resolve = true } = {}) {
    const q = new URLSearchParams({ format, resolve: String(resolve) });
    return this._request('GET', `/api/projects/${encodeURIComponent(projectIdOrSlug)}/envs/${encodeURIComponent(env)}/export?${q}`);
  }

  /**
   * Pulls decrypted environment variables from EnvGuard and injects them directly
   * into a target env map (defaults to process.env) — zero .env files written to disk!
   */
  async injectProcessEnv(projectIdOrSlug, env, { target = process.env, override = false, resolve = true } = {}) {
    const pulled = await this.pullEnv(projectIdOrSlug, env, { format: 'json', resolve });
    const injected = [];
    for (const [k, v] of Object.entries(pulled.entries || {})) {
      if (override || target[k] === undefined) {
        target[k] = String(v);
        injected.push(k);
      }
    }
    return { projectSlug: pulled.projectSlug, env, count: injected.length, keys: injected };
  }

  async setSecret(projectIdOrSlug, env, key, value, options = {}) {
    return this._request(
      'PUT',
      `/api/projects/${encodeURIComponent(projectIdOrSlug)}/envs/${encodeURIComponent(env)}/secrets/${encodeURIComponent(key)}`,
      { value, ...options }
    );
  }

  async revealSecret(projectIdOrSlug, env, key) {
    return this._request(
      'POST',
      `/api/projects/${encodeURIComponent(projectIdOrSlug)}/envs/${encodeURIComponent(env)}/secrets/${encodeURIComponent(key)}/reveal`,
      {}
    );
  }

  async diffEnvironments(projectIdOrSlug, source, target, { mode = 'safe' } = {}) {
    const q = new URLSearchParams({ source, target, mode });
    return this._request('GET', `/api/projects/${encodeURIComponent(projectIdOrSlug)}/diff?${q}`);
  }

  async scanDotenv(content, { envName = '' } = {}) {
    return this._request('POST', '/api/scanner/scan', { content, envName });
  }

  async createEphemeralShare({ title, note, payload, passphrase, maxViews = 1, ttlMinutes = 60 }) {
    return this._request('POST', '/api/shares', { title, note, payload, passphrase, maxViews, ttlMinutes });
  }

  async claimEphemeralShare(shareId, { passphrase = '' } = {}) {
    return this._request('POST', `/api/public/shares/${encodeURIComponent(shareId)}/claim`, { passphrase }, { auth: false });
  }

  static verifyWebhookSignature(secret, timestampSec, rawBody, signatureHeader, toleranceSec = 300) {
    return verifySig(secret, timestampSec, rawBody, signatureHeader, toleranceSec);
  }
}

/**
 * Express/Connect middleware that verifies incoming EnvGuard security webhooks.
 */
export function expressEnvGuardWebhook(secret, { toleranceSec = 300 } = {}) {
  return function envGuardWebhookMiddleware(req, res, next) {
    const ts = req.headers['x-envguard-timestamp'];
    const sig = req.headers['x-envguard-signature'];
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));

    if (!verifySig(secret, ts, rawBody, sig, toleranceSec)) {
      res.statusCode = 401;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid EnvGuard webhook signature' }));
      return;
    }
    next();
  };
}
