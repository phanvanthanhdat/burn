import { verifyWebhookSignature } from '../src/security.js';

export { verifyWebhookSignature };

export class NotifyForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4016', apiKey, timeoutMs = 10000 } = {}) {
    if (!apiKey) throw new Error('NotifyForgeClient requires apiKey');
    this.baseUrl = String(baseUrl).replace(/\/$/, '');
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  async _request(method, endpoint, body = null) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers = {
        Authorization: `Bearer ${this.apiKey}`,
        Accept: 'application/json'
      };
      const init = { method, headers, signal: controller.signal };
      if (body !== null && method !== 'GET' && method !== 'HEAD') {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      const res = await fetch(`${this.baseUrl}${endpoint}`, init);
      const text = await res.text();
      let data;
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text };
      }
      if (!res.ok) {
        const err = new Error(data.error || `NotifyForge HTTP ${res.status}`);
        err.statusCode = res.status;
        err.data = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health');
  }

  trigger(options) {
    return this._request('POST', '/api/trigger', options);
  }

  cancel(cancellationKey) {
    return this._request('POST', '/api/cancel', { cancellationKey });
  }

  upsertSubscriber(subscriber) {
    return this._request('POST', '/api/subscribers', subscriber);
  }

  updatePreferences(subscriberId, preferences) {
    return this._request('PATCH', `/api/subscribers/${encodeURIComponent(subscriberId)}/preferences`, preferences);
  }

  createPortalLink(subscriberId, ttlSec = 86400 * 7) {
    return this._request('POST', `/api/subscribers/${encodeURIComponent(subscriberId)}/portal-link`, { ttlSec });
  }

  getInbox(subscriberId) {
    return this._request('GET', `/api/subscribers/${encodeURIComponent(subscriberId)}/inbox`);
  }

  markInboxRead(subscriberId, messageId) {
    return this._request('POST', `/api/subscribers/${encodeURIComponent(subscriberId)}/inbox/${encodeURIComponent(messageId)}/read`, {});
  }

  markAllInboxRead(subscriberId) {
    return this._request('POST', `/api/subscribers/${encodeURIComponent(subscriberId)}/inbox/read-all`, {});
  }

  previewTemplate(templateKey, { channel = 'email', locale = 'en', payload = {}, useDraft = false } = {}) {
    return this._request('POST', `/api/templates/${encodeURIComponent(templateKey)}/preview`, {
      channel,
      locale,
      payload,
      useDraft
    });
  }

  flushDigest(digestId) {
    return this._request('POST', `/api/digests/${encodeURIComponent(digestId)}/flush`, {});
  }

  replayDelivery(deliveryId) {
    return this._request('POST', `/api/deliveries/${encodeURIComponent(deliveryId)}/replay`, {});
  }

  bulkReplayDlq(filter = {}) {
    return this._request('POST', '/api/dlq/replay', filter);
  }

  getAnalytics() {
    return this._request('GET', '/api/analytics');
  }

  verifyAudit() {
    return this._request('GET', '/api/audit/verify');
  }
}

export function notifyForgeMiddleware(client, { defaultTenantId = 'default' } = {}) {
  return function notifyForgeExpressMiddleware(req, _res, next) {
    req.notify = (workflowKey, subscriberId, payload = {}, extra = {}) =>
      client.trigger({
        workflowKey,
        subscriberId,
        payload,
        tenantId: defaultTenantId,
        ...extra
      });
    next();
  };
}

export function webhookVerifierMiddleware({ secrets, toleranceSec = 300 } = {}) {
  return function verifyNotifyForgeWebhook(req, res, next) {
    const rawBody = typeof req.rawBody === 'string'
      ? req.rawBody
      : (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));
    const sig = req.headers['x-notifyforge-signature'];
    const ts = req.headers['x-notifyforge-timestamp'];
    const check = verifyWebhookSignature(rawBody, sig, ts, secrets, toleranceSec);
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid NotifyForge webhook signature', reason: check.reason }));
      return;
    }
    req.notifyForgeWebhook = check;
    next();
  };
}
