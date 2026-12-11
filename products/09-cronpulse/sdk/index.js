import os from 'node:os';
import { verifyWebhookSignature, buildWebhookSignatureHeader } from '../src/webhook-dispatcher.js';
import { parseCron, getNextRuns, getNextRun, isValidTimezone } from '../src/cron-parser.js';

const VALID_PING_EVENTS = new Set(['start', 'complete', 'fail', 'log']);

function normalizeBaseUrl(baseUrl) {
  const raw = String(baseUrl || process.env.CRONPULSE_URL || 'http://127.0.0.1:4090').trim();
  return raw.replace(/\/+$/, '');
}

function serializeResult(value) {
  if (value === undefined || value === null) return '';
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export class CronPulseClient {
  constructor({
    baseUrl = process.env.CRONPULSE_URL || 'http://127.0.0.1:4090',
    apiKey = process.env.CRONPULSE_API_KEY || '',
    defaultHost = os.hostname(),
    timeoutMs = 8000
  } = {}) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.apiKey = String(apiKey || '');
    this.defaultHost = String(defaultHost || os.hostname());
    this.timeoutMs = Math.max(100, Number(timeoutMs) || 8000);
  }

  async _request(method, endpointPath, { body, headers = {}, auth = false, query = null } = {}) {
    const url = new URL(`${this.baseUrl}${endpointPath}`);
    if (query && typeof query === 'object') {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') {
          url.searchParams.set(k, String(v));
        }
      }
    }

    const reqHeaders = {
      accept: 'application/json',
      ...headers
    };

    if (auth && this.apiKey) {
      reqHeaders['x-api-key'] = this.apiKey;
    }

    let serializedBody;
    if (body !== undefined) {
      reqHeaders['content-type'] = 'application/json';
      serializedBody = JSON.stringify(body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const res = await fetch(url, {
        method,
        headers: reqHeaders,
        body: serializedBody,
        signal: controller.signal
      });

      const contentType = String(res.headers.get('content-type') || '').toLowerCase();
      const rawText = await res.text();
      let parsed = null;
      if (rawText) {
        if (contentType.includes('application/json') || rawText.trim().startsWith('{') || rawText.trim().startsWith('[')) {
          try {
            parsed = JSON.parse(rawText);
          } catch {
            parsed = rawText;
          }
        } else {
          parsed = rawText;
        }
      }

      if (!res.ok) {
        const msg = (parsed && typeof parsed === 'object' && parsed.error)
          ? parsed.error
          : `CronPulse HTTP ${res.status} ${res.statusText}`;
        const err = new Error(msg);
        err.status = res.status;
        err.payload = parsed;
        throw err;
      }

      return parsed;
    } catch (err) {
      if (err?.name === 'AbortError') {
        const timeoutErr = new Error(`CronPulse request timed out after ${this.timeoutMs}ms (${method} ${endpointPath})`);
        timeoutErr.code = 'ETIMEDOUT';
        throw timeoutErr;
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- Ping / Heartbeat API ----

  async ping(pingKey, { event = 'complete', exitCode, durationMs, output, host, runId, nowIso } = {}) {
    if (!pingKey || typeof pingKey !== 'string') {
      throw new Error('pingKey must be a non-empty string');
    }
    const normalizedEvent = String(event || 'complete').toLowerCase();
    if (!VALID_PING_EVENTS.has(normalizedEvent)) {
      throw new Error(`Invalid ping event "${event}". Expected one of: start, complete, fail, log`);
    }

    const encodedKey = encodeURIComponent(pingKey);
    const endpoint = normalizedEvent === 'complete'
      ? `/ping/${encodedKey}`
      : `/ping/${encodedKey}/${normalizedEvent}`;

    const resolvedHost = host !== undefined ? String(host) : this.defaultHost;
    const payload = { host: resolvedHost };
    if (exitCode !== undefined && exitCode !== null) payload.exitCode = Number(exitCode);
    if (durationMs !== undefined && durationMs !== null) payload.durationMs = Math.round(Number(durationMs));
    if (output !== undefined && output !== null) payload.output = String(output);
    if (runId !== undefined && runId !== null) payload.runId = String(runId);
    if (nowIso !== undefined && nowIso !== null) payload.nowIso = String(nowIso);

    return this._request('POST', endpoint, {
      body: payload,
      headers: resolvedHost ? { 'x-cronpulse-host': resolvedHost } : {}
    });
  }

  start(pingKey, opts = {}) {
    return this.ping(pingKey, { ...opts, event: 'start' });
  }

  complete(pingKey, opts = {}) {
    return this.ping(pingKey, { ...opts, event: 'complete' });
  }

  fail(pingKey, opts = {}) {
    return this.ping(pingKey, { ...opts, event: 'fail' });
  }

  log(pingKey, message, opts = {}) {
    return this.ping(pingKey, { ...opts, event: 'log', output: message });
  }

  async wrap(pingKey, fn, { host, captureResult = false, swallowPingErrors = true } = {}) {
    if (typeof fn !== 'function') {
      throw new Error('wrap(pingKey, fn) requires a function');
    }

    const safePing = async (promiseFactory) => {
      try {
        return await promiseFactory();
      } catch (pingErr) {
        if (swallowPingErrors) return null;
        throw pingErr;
      }
    };

    const startRes = await safePing(() => this.start(pingKey, { host }));
    const runId = startRes?.runId || undefined;
    const t0 = Date.now();

    const ctx = {
      runId: runId || null,
      log: (msg) => safePing(() => this.log(pingKey, String(msg ?? ''), { runId, host }))
    };

    try {
      const result = await fn(ctx);
      const durationMs = Date.now() - t0;
      const output = captureResult ? serializeResult(result) : undefined;
      await safePing(() => this.complete(pingKey, {
        runId,
        durationMs,
        exitCode: 0,
        output,
        host
      }));
      return result;
    } catch (err) {
      const durationMs = Date.now() - t0;
      const exitCode = err?.exitCode || 1;
      const output = err?.stack || err?.message || String(err);
      await safePing(() => this.fail(pingKey, {
        runId,
        durationMs,
        exitCode,
        output,
        host
      }));
      throw err;
    }
  }

  // ---- Management API (x-api-key) ----

  getOverview() {
    return this._request('GET', '/api/overview', { auth: true });
  }

  listMonitors(filters = {}) {
    return this._request('GET', '/api/monitors', {
      auth: true,
      query: {
        environment: filters.environment,
        status: filters.status,
        tag: filters.tag,
        q: filters.q
      }
    });
  }

  createMonitor(payload) {
    return this._request('POST', '/api/monitors', {
      auth: true,
      body: payload || {}
    });
  }

  getMonitor(id) {
    return this._request('GET', `/api/monitors/${encodeURIComponent(id)}`, { auth: true });
  }

  updateMonitor(id, patch) {
    return this._request('PATCH', `/api/monitors/${encodeURIComponent(id)}`, {
      auth: true,
      body: patch || {}
    });
  }

  deleteMonitor(id) {
    return this._request('DELETE', `/api/monitors/${encodeURIComponent(id)}`, { auth: true });
  }

  evaluateNow(nowIso) {
    return this._request('POST', '/api/evaluate', {
      auth: true,
      body: nowIso ? { nowIso } : {}
    });
  }

  listIncidents(filters = {}) {
    return this._request('GET', '/api/incidents', {
      auth: true,
      query: {
        status: filters.status,
        monitorId: filters.monitorId
      }
    });
  }

  previewCron(expression, timezone = 'UTC', count = 5) {
    return this._request('POST', '/api/cron/preview', {
      auth: true,
      body: { expression, timezone, count }
    });
  }
}

export function withCronPulse(
  {
    baseUrl,
    apiKey,
    pingKey,
    host,
    defaultHost,
    timeoutMs,
    captureResult = false,
    swallowPingErrors = true
  } = {},
  fn
) {
  const client = new CronPulseClient({
    baseUrl,
    apiKey,
    defaultHost: host ?? defaultHost,
    timeoutMs
  });
  return client.wrap(pingKey, fn, { host, captureResult, swallowPingErrors });
}

export {
  verifyWebhookSignature,
  buildWebhookSignatureHeader,
  parseCron,
  getNextRuns,
  getNextRun,
  isValidTimezone
};
