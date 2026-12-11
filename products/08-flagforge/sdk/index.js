import { EventEmitter } from 'node:events';
import { evaluateAllFlags, evaluateFlag } from '../src/evaluator.js';
import { verifyWebhookSignature } from '../src/webhook-dispatcher.js';

export { verifyWebhookSignature };

/**
 * Official Zero-Dependency FlagForge Node.js SDK
 *
 * Features:
 * - Local-First Sub-Millisecond Evaluation (runs exact MurmurHash3 + targeting AST locally)
 * - Real-Time SSE Streaming with instant kill-switch & flag mutation propagation + auto-reconnect
 * - ETag (304 Not Modified) Snapshot Polling Fallback
 * - Remote Evaluation fallback (`evaluateRemote`)
 * - Batched Exposure & Conversion Experimentation Tracking (`trackConversion`, `flushEvents`)
 * - Express / Node HTTP Middleware (`createFlagMiddleware`)
 */
export class FlagForgeClient extends EventEmitter {
  constructor(options = {}) {
    super();
    this.baseUrl = String(options.baseUrl || 'http://127.0.0.1:4080').replace(/\/+$/, '');
    this.sdkKey = String(options.sdkKey || options.apiKey || '');
    this.environment = String(options.environment || 'production');
    this.streaming = options.streaming !== false;
    this.pollIntervalMs = Number(options.pollIntervalMs || 0);
    this.flushIntervalMs = Number(options.flushIntervalMs || 0);
    this.autoTrackExposures = options.autoTrackExposures !== false;

    this.flagsMap = new Map();
    this.segmentsMap = new Map();
    this.globalKillSwitch = false;
    this.revision = 0;
    this.etag = null;
    this.ready = false;
    this.closed = false;

    this._pendingExposures = [];
    this._pendingConversions = [];
    this._sseAbort = null;
    this._pollTimer = null;
    this._flushTimer = null;
    this._reconnectTimer = null;
  }

  _headers(extra = {}) {
    const h = { 'content-type': 'application/json', ...extra };
    if (this.sdkKey) {
      h['x-sdk-key'] = this.sdkKey;
    }
    return h;
  }

  /**
   * Initializes local ruleset cache via snapshot and optionally starts live SSE stream.
   */
  async init() {
    this.closed = false;
    await this.refreshSnapshot();
    this.ready = true;
    this.emit('ready', { revision: this.revision, flagsCount: this.flagsMap.size });

    if (this.streaming) {
      this._connectSse();
    }
    if (this.pollIntervalMs > 0) {
      this._pollTimer = setInterval(() => {
        this.refreshSnapshot().catch((err) => this.emit('error', err));
      }, this.pollIntervalMs);
      if (typeof this._pollTimer.unref === 'function') this._pollTimer.unref();
    }
    if (this.flushIntervalMs > 0) {
      this._flushTimer = setInterval(() => {
        this.flushEvents().catch((err) => this.emit('error', err));
      }, this.flushIntervalMs);
      if (typeof this._flushTimer.unref === 'function') this._flushTimer.unref();
    }
    return this;
  }

  /**
   * Fetches environment snapshot with ETag 304 support.
   */
  async refreshSnapshot() {
    const headers = this._headers();
    if (this.etag) headers['if-none-match'] = this.etag;
    const url = `${this.baseUrl}/api/v1/sdk/snapshot?environment=${encodeURIComponent(this.environment)}`;
    const res = await fetch(url, { headers });
    if (res.status === 304) {
      return { updated: false, revision: this.revision };
    }
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(`FlagForge snapshot failed (${res.status}): ${body}`);
    }
    const nextEtag = res.headers.get('etag');
    if (nextEtag) this.etag = nextEtag;
    const snap = await res.json();
    this._applySnapshot(snap);
    return { updated: true, revision: this.revision, flagsCount: this.flagsMap.size };
  }

  _applySnapshot(snap) {
    if (!snap || typeof snap !== 'object') return;
    this.revision = Number(snap.revision) || this.revision;
    this.globalKillSwitch = Boolean(snap.globalKillSwitch);
    this.flagsMap.clear();
    for (const f of snap.flags || []) {
      this.flagsMap.set(f.key, f);
    }
    this.segmentsMap.clear();
    for (const s of snap.segments || []) {
      this.segmentsMap.set(s.key, s);
    }
    this.emit('snapshot', { revision: this.revision, flagsCount: this.flagsMap.size });
  }

  _handleSseEvent(eventName, data) {
    if (eventName === 'snapshot') {
      this._applySnapshot(data);
      return;
    }
    if (data?.revision) {
      this.revision = Number(data.revision);
    }
    if ((eventName === 'flag.updated' || eventName === 'flag.killed' || eventName === 'experiment.winner.promoted') && data?.flag) {
      this.flagsMap.set(data.flag.key, data.flag);
      this.emit('update', { event: eventName, flagKey: data.flag.key, revision: this.revision });
      return;
    }
    if (eventName === 'flag.deleted' && data?.flagKey) {
      this.flagsMap.delete(data.flagKey);
      this.emit('update', { event: eventName, flagKey: data.flagKey, revision: this.revision });
      return;
    }
    if (eventName === 'segment.updated' && data?.segment) {
      this.segmentsMap.set(data.segment.key, data.segment);
      this.emit('update', { event: eventName, segmentKey: data.segment.key, revision: this.revision });
      return;
    }
    if (eventName === 'segment.deleted' && data?.segmentKey) {
      this.segmentsMap.delete(data.segmentKey);
      this.emit('update', { event: eventName, segmentKey: data.segmentKey, revision: this.revision });
      return;
    }
    if (eventName === 'environment.killswitch') {
      this.globalKillSwitch = Boolean(data?.globalKillSwitch);
      this.emit('update', { event: eventName, globalKillSwitch: this.globalKillSwitch, revision: this.revision });
    }
  }

  _connectSse(retryDelayMs = 500) {
    if (this.closed) return;
    if (this._sseAbort) {
      try {
        this._sseAbort.abort();
      } catch {
        // ignore
      }
    }
    this._sseAbort = new AbortController();
    const url = `${this.baseUrl}/api/v1/sdk/stream?environment=${encodeURIComponent(this.environment)}&client=node-sdk`;

    fetch(url, {
      headers: { ...this._headers(), accept: 'text/event-stream' },
      signal: this._sseAbort.signal
    })
      .then(async (res) => {
        if (!res.ok || !res.body) {
          throw new Error(`SSE stream HTTP ${res.status}`);
        }
        this.emit('stream.connected', { environment: this.environment });
        const reader = res.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buffer = '';

        while (!this.closed) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split('\n\n');
          buffer = frames.pop() || '';

          for (const frame of frames) {
            let eventName = 'message';
            const dataLines = [];
            for (const line of frame.split('\n')) {
              if (!line || line.startsWith(':')) continue;
              if (line.startsWith('event:')) eventName = line.slice(6).trim();
              if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
            }
            if (dataLines.length > 0) {
              try {
                const parsed = JSON.parse(dataLines.join('\n'));
                this._handleSseEvent(eventName, parsed);
              } catch {
                // ignore malformed SSE frame
              }
            }
          }
        }
      })
      .catch((err) => {
        if (this.closed || err?.name === 'AbortError') return;
        this.emit('stream.error', err);
        const nextDelay = Math.min(10_000, retryDelayMs * 2);
        this._reconnectTimer = setTimeout(() => this._connectSse(nextDelay), retryDelayMs);
        if (typeof this._reconnectTimer.unref === 'function') this._reconnectTimer.unref();
      });
  }

  /**
   * Local sub-millisecond evaluation returning full explainable result object.
   */
  evaluate(flagKey, context = { key: 'anonymous' }, defaultValue = false) {
    const flag = this.flagsMap.get(flagKey);
    if (!flag) {
      return {
        flagKey,
        value: defaultValue,
        variationKey: null,
        flagVersion: 0,
        reason: { kind: 'DEFAULT_FALLBACK', errorKind: 'FLAG_NOT_FOUND' },
        evaluatedAt: new Date().toISOString()
      };
    }
    const result = evaluateFlag(flag, {
      environment: this.environment,
      context,
      flagsMap: this.flagsMap,
      segmentsMap: this.segmentsMap,
      globalKillSwitch: this.globalKillSwitch
    });

    if (this.autoTrackExposures && result.reason?.inExperiment && context?.key) {
      this.trackExposure(flagKey, context.key, result.variationKey);
    }
    return result;
  }

  /**
   * Local sub-millisecond evaluation returning only the resolved typed value.
   */
  variation(flagKey, context = { key: 'anonymous' }, defaultValue = false) {
    const res = this.evaluate(flagKey, context, defaultValue);
    return res.value !== undefined && res.value !== null ? res.value : defaultValue;
  }

  /**
   * Evaluates all flags in the local cache for a given context.
   */
  evaluateAll(context = { key: 'anonymous' }) {
    return evaluateAllFlags([...this.flagsMap.values()], {
      environment: this.environment,
      context,
      segmentsMap: this.segmentsMap,
      globalKillSwitch: this.globalKillSwitch
    });
  }

  /**
   * Remote server-side evaluation (useful for serverless/stateless calls without local cache).
   */
  async evaluateRemote(flagKey, context = { key: 'anonymous' }) {
    const res = await fetch(`${this.baseUrl}/api/v1/evaluate`, {
      method: 'POST',
      headers: this._headers(),
      body: JSON.stringify({
        flagKey,
        environment: this.environment,
        context
      })
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(`FlagForge remote evaluate failed (${res.status}): ${txt}`);
    }
    return res.json();
  }

  trackExposure(flagKey, contextKey, variationKey, experimentId = null) {
    this._pendingExposures.push({
      experimentId,
      flagKey,
      environment: this.environment,
      contextKey: String(contextKey),
      variationKey: String(variationKey),
      timestamp: new Date().toISOString()
    });
  }

  trackConversion(metricKey, contextKey, { value = 1, flagKey = '', variationKey = null, experimentId = null } = {}) {
    this._pendingConversions.push({
      experimentId,
      flagKey,
      environment: this.environment,
      contextKey: String(contextKey),
      variationKey,
      metricKey: String(metricKey),
      value: Number(value) || 0,
      timestamp: new Date().toISOString()
    });
  }

  async flushEvents() {
    if (this._pendingExposures.length === 0 && this._pendingConversions.length === 0) {
      return { exposuresRecorded: 0, conversionsRecorded: 0 };
    }
    const exposures = this._pendingExposures.splice(0, this._pendingExposures.length);
    const conversions = this._pendingConversions.splice(0, this._pendingConversions.length);
    const res = await fetch(`${this.baseUrl}/api/v1/events/batch`, {
      method: 'POST',
      headers: this._headers(),
      body: JSON.stringify({ environment: this.environment, exposures, conversions })
    });
    if (!res.ok) {
      // Put back on failure so events are not lost
      this._pendingExposures.unshift(...exposures);
      this._pendingConversions.unshift(...conversions);
      throw new Error(`FlagForge flushEvents failed (${res.status})`);
    }
    return res.json();
  }

  async close() {
    this.closed = true;
    if (this._pollTimer) clearInterval(this._pollTimer);
    if (this._flushTimer) clearInterval(this._flushTimer);
    if (this._reconnectTimer) clearTimeout(this._reconnectTimer);
    if (this._sseAbort) {
      try {
        this._sseAbort.abort();
      } catch {
        // ignore
      }
    }
    try {
      await this.flushEvents();
    } catch {
      // ignore flush failure on shutdown
    }
  }
}

/**
 * Zero-dependency Express / Node HTTP middleware that attaches `req.flags` helper to every request.
 */
export function createFlagMiddleware(client, contextResolver = null) {
  return function flagForgeMiddleware(req, res, next) {
    const ctx =
      typeof contextResolver === 'function'
        ? contextResolver(req)
        : {
            key: req.headers['x-user-id'] || req.user?.id || 'anonymous',
            attributes: {
              email: req.user?.email || req.headers['x-user-email'] || undefined,
              plan: req.user?.plan || req.headers['x-user-plan'] || undefined,
              ip: req.socket?.remoteAddress || undefined
            }
          };

    req.flagContext = ctx;
    req.flags = {
      variation: (flagKey, defaultValue = false) => client.variation(flagKey, ctx, defaultValue),
      evaluate: (flagKey, defaultValue = false) => client.evaluate(flagKey, ctx, defaultValue),
      all: () => client.evaluateAll(ctx),
      trackConversion: (metricKey, opts = {}) => client.trackConversion(metricKey, ctx.key, opts)
    };
    if (typeof next === 'function') next();
  };
}
