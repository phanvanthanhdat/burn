import { verifyWebhookSignature } from '../src/security.js';

export { verifyWebhookSignature };

export class IncidentDockClient {
  constructor(options = {}) {
    this.baseUrl = String(options.baseUrl || process.env.INCIDENTDOCK_URL || 'http://127.0.0.1:4015').replace(/\/+$/, '');
    this.apiKey = options.apiKey || process.env.INCIDENTDOCK_API_KEY || 'id_adm_demo_master_key_2026';
    this.timeoutMs = Number(options.timeoutMs) || 8000;
  }

  async request(method, path, body = undefined) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers = {
        Authorization: `Bearer ${this.apiKey}`,
        Accept: 'application/json'
      };
      const init = { method, headers, signal: controller.signal };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      const res = await fetch(`${this.baseUrl}${path}`, init);
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = text;
      }
      if (!res.ok) {
        const err = new Error(data?.error?.message || `IncidentDock API error (${res.status})`);
        err.statusCode = res.status;
        err.code = data?.error?.code || 'API_ERROR';
        err.body = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this.request('GET', '/health');
  }

  trigger(event) {
    return this.request('POST', '/api/ingest/events', { ...event, action: 'trigger' });
  }

  resolveByDedupKey(dedupKey, extra = {}) {
    return this.request('POST', '/api/ingest/events', { ...extra, dedupKey, action: 'resolve' });
  }

  ingestAlertmanager(payload, serviceId = null) {
    const qs = serviceId ? `?serviceId=${encodeURIComponent(serviceId)}` : '';
    return this.request('POST', `/api/ingest/alertmanager${qs}`, payload);
  }

  listIncidents(filters = {}) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
    }
    const qs = params.toString() ? `?${params.toString()}` : '';
    return this.request('GET', `/api/incidents${qs}`);
  }

  acknowledge(incidentId, extra = {}) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/acknowledge`, extra);
  }

  resolve(incidentId, note = '') {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/resolve`, { note });
  }

  escalate(incidentId) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/escalate`, {});
  }

  snooze(incidentId, minutes = 60) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/snooze`, { minutes });
  }

  createPortalLink(incidentId, opts = {}) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/portal-link`, opts);
  }

  generatePostmortem(incidentId, opts = {}) {
    return this.request('POST', `/api/incidents/${encodeURIComponent(incidentId)}/postmortem`, opts);
  }

  whoIsOnCall(atIso = null) {
    const qs = atIso ? `?at=${encodeURIComponent(atIso)}` : '';
    return this.request('GET', `/api/oncall/now${qs}`);
  }

  analytics() {
    return this.request('GET', '/api/analytics');
  }
}

export function withIncidentGuard(client, options = {}) {
  const { serviceId, title = 'Unhandled background task failure', severity = 'P2', dedupKey = null } = options;
  return async function guarded(fn) {
    try {
      return await fn();
    } catch (err) {
      try {
        await client.trigger({
          serviceId,
          title: `${title}: ${err?.message || String(err)}`,
          severity,
          dedupKey: dedupKey || `guard_${serviceId || 'default'}_${err?.name || 'Error'}`,
          source: 'sdk-guard',
          details: { stack: err?.stack ? String(err.stack).slice(0, 1200) : null }
        });
      } catch {
        // Never mask original exception if IncidentDock is unreachable
      }
      throw err;
    }
  };
}

export function incidentDockErrorMiddleware(client, options = {}) {
  const { serviceId, severity = 'P2', dedupPrefix = 'http_5xx' } = options;
  return function onError(err, req, res, next) {
    const route = req?.url || 'unknown';
    const method = req?.method || 'GET';
    const dedupKey = `${dedupPrefix}_${serviceId || 'app'}_${method}_${route.split('?')[0]}`;
    Promise.resolve(
      client.trigger({
        serviceId,
        title: `HTTP 500 on ${method} ${route}: ${err?.message || 'Unhandled error'}`,
        severity,
        dedupKey,
        source: 'express-middleware',
        labels: { method, path: route.split('?')[0] }
      })
    ).catch(() => {});
    if (typeof next === 'function') {
      return next(err);
    }
    return undefined;
  };
}

export function webhookVerifierMiddleware(secrets, toleranceSec = 300) {
  return function verify(req, res, next) {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const sig = req.headers?.['x-incidentdock-signature'];
    const ts = req.headers?.['x-incidentdock-timestamp'];
    const result = verifyWebhookSignature(rawBody, sig, ts, secrets, toleranceSec);
    if (!result.valid) {
      if (typeof res.status === 'function') {
        return res.status(401).json({ error: result.reason });
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: result.reason }));
      return undefined;
    }
    req.incidentDockVerified = result;
    return typeof next === 'function' ? next() : undefined;
  };
}
