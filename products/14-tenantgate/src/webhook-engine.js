import http from 'node:http';
import https from 'node:https';
import { hmacSha256Hex, randomId, safeEqual, validateOutboundUrl } from './security.js';

export const WEBHOOK_EVENTS = [
  'sso.login.succeeded',
  'sso.login.failed',
  'sso.connection.updated',
  'scim.user.provisioned',
  'scim.user.updated',
  'scim.user.deprovisioned',
  'scim.group.synced',
  'policy.denied',
  'impersonation.requested',
  'impersonation.approved',
  'impersonation.revoked',
  'keys.rotated'
];

export function buildWebhookSignatureHeader(secret, timestampSec, bodyStr, previousSecret = null) {
  const sigCurrent = hmacSha256Hex(secret, `${timestampSec}.${bodyStr}`);
  const parts = [`t=${timestampSec}`, `v1=${sigCurrent}`];
  if (previousSecret) {
    const sigPrev = hmacSha256Hex(previousSecret, `${timestampSec}.${bodyStr}`);
    parts.push(`v1_prev=${sigPrev}`);
  }
  return parts.join(',');
}

export function verifyWebhookSignature(headerValue, bodyStr, secret, toleranceSec = 300, nowMs = Date.now()) {
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, reason: 'Missing signature header' };
  }
  const map = {};
  for (const segment of headerValue.split(',')) {
    const idx = segment.indexOf('=');
    if (idx > 0) {
      map[segment.slice(0, idx).trim()] = segment.slice(idx + 1).trim();
    }
  }
  const ts = Number.parseInt(map.t, 10);
  if (Number.isNaN(ts)) return { valid: false, reason: 'Invalid timestamp' };
  const nowSec = Math.floor(nowMs / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'Webhook timestamp outside replay tolerance window' };
  }
  const expected = hmacSha256Hex(secret, `${ts}.${bodyStr}`);
  const candidates = [map.v1, map.v1_prev].filter(Boolean);
  const matched = candidates.some((cand) => safeEqual(cand, expected));
  return matched ? { valid: true, timestamp: ts } : { valid: false, reason: 'HMAC-SHA256 signature mismatch' };
}

function postJson(urlStr, headers, bodyStr, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const parsed = new URL(urlStr);
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
      parsed,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(bodyStr),
          'User-Agent': 'TenantGate-Webhook/1.0',
          ...headers
        },
        timeout: timeoutMs
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            statusCode: res.statusCode,
            responseSnippet: Buffer.concat(chunks).toString('utf8').slice(0, 300)
          });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('Webhook request timeout'));
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message });
    });
    req.write(bodyStr);
    req.end();
  });
}

export async function dispatchWebhookEvent(store, eventType, payload, options = {}) {
  const state = store.state;
  const allowLocalhost = Boolean(options.allowLocalhost ?? store.allowLocalhostWebhooks);
  const endpoints = state.webhooks.filter((w) => {
    if (!w.enabled) return false;
    if (w.tenantId && payload?.tenantId && w.tenantId !== payload.tenantId) return false;
    if (Array.isArray(w.events) && w.events.length > 0 && !w.events.includes('*') && !w.events.includes(eventType)) {
      return false;
    }
    return true;
  });

  if (endpoints.length === 0) return [];

  const deliveries = [];
  for (const ep of endpoints) {
    const ssrf = validateOutboundUrl(ep.url, { allowLocalhost });
    const deliveryId = randomId('whd');
    const tsSec = Math.floor(Date.now() / 1000);
    const envelope = {
      id: deliveryId,
      event: eventType,
      timestamp: new Date(tsSec * 1000).toISOString(),
      data: payload
    };
    const bodyStr = JSON.stringify(envelope);

    if (!ssrf.valid) {
      const failed = {
        id: deliveryId,
        webhookId: ep.id,
        url: ep.url,
        event: eventType,
        status: 'blocked_ssrf',
        statusCode: 0,
        error: ssrf.reason,
        ts: new Date().toISOString()
      };
      state.webhookDeliveries.unshift(failed);
      deliveries.push(failed);
      continue;
    }

    const secret = store.revealSecret(ep.secretEncrypted) || ep.secretPlain || '';
    const prevSecret = ep.previousSecretEncrypted ? store.revealSecret(ep.previousSecretEncrypted) : null;
    const sigHeader = buildWebhookSignatureHeader(secret, tsSec, bodyStr, prevSecret);

    const started = Date.now();
    const res = await postJson(
      ep.url,
      {
        'X-TenantGate-Delivery': deliveryId,
        'X-TenantGate-Event': eventType,
        'X-TenantGate-Timestamp': String(tsSec),
        'X-TenantGate-Signature': sigHeader
      },
      bodyStr,
      options.timeoutMs ?? 3500
    );

    const record = {
      id: deliveryId,
      webhookId: ep.id,
      url: ep.url,
      event: eventType,
      status: res.ok ? 'delivered' : 'failed',
      statusCode: res.statusCode,
      durationMs: Date.now() - started,
      error: res.error || (res.ok ? null : `HTTP ${res.statusCode}`),
      ts: new Date().toISOString()
    };
    state.webhookDeliveries.unshift(record);
    deliveries.push(record);
  }

  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries.length = 500;
  }
  state.metrics.webhookDeliveriesTotal += deliveries.length;
  state.metrics.webhookFailuresTotal += deliveries.filter((d) => d.status !== 'delivered').length;
  store.scheduleSave();
  return deliveries;
}
