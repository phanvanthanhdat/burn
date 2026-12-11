import crypto from 'node:crypto';
import { hmacSha256Hex, timingSafeEqualStr, validateWebhookUrl } from './security.js';

/**
 * Signs a FlagForge webhook payload using HMAC-SHA256 over `${timestamp}.${rawBody}`.
 */
export function signWebhookPayload(secret, timestamp, rawBody) {
  const sig = hmacSha256Hex(secret, `${timestamp}.${rawBody}`);
  return `v1=${sig}`;
}

/**
 * Timing-safe verification helper for webhook consumers (exported in SDK as well).
 */
export function verifyWebhookSignature({ secret, signature, timestamp, rawBody, toleranceSec = 300 }) {
  if (!secret || !signature || !timestamp || rawBody === undefined) {
    return { valid: false, reason: 'Missing required verification parameters' };
  }
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum)) {
    return { valid: false, reason: 'Invalid timestamp header' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (toleranceSec > 0 && Math.abs(nowSec - tsNum) > toleranceSec) {
    return { valid: false, reason: 'Webhook timestamp outside replay tolerance window' };
  }
  const expected = signWebhookPayload(secret, String(timestamp), typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody));
  const ok = timingSafeEqualStr(expected, String(signature));
  return ok ? { valid: true } : { valid: false, reason: 'HMAC signature mismatch' };
}

/**
 * Dispatches an event to all matching enabled webhooks with SSRF checks and delivery logging.
 */
export async function dispatchWebhookEvent(store, eventName, payload, { allowPrivate = false, timeoutMs = 4000 } = {}) {
  const webhooks = store.listWebhooks().filter((w) => {
    if (!w.enabled) return false;
    if (Array.isArray(w.events) && w.events.length > 0 && !w.events.includes('*') && !w.events.includes(eventName)) {
      return false;
    }
    return true;
  });

  const deliveries = [];
  for (const hook of webhooks) {
    const check = validateWebhookUrl(hook.url, { allowPrivate });
    const deliveryId = `dlv_${crypto.randomBytes(8).toString('hex')}`;
    const timestamp = String(Math.floor(Date.now() / 1000));

    if (!check.ok) {
      const failed = {
        id: deliveryId,
        webhookId: hook.id,
        event: eventName,
        url: hook.url,
        ok: false,
        statusCode: 0,
        error: `SSRF Guard Blocked: ${check.reason}`,
        timestamp: new Date().toISOString()
      };
      store.recordWebhookDelivery(failed);
      deliveries.push(failed);
      continue;
    }

    const bodyObj = {
      id: deliveryId,
      event: eventName,
      sentAt: new Date().toISOString(),
      data: payload
    };
    const rawBody = JSON.stringify(bodyObj);
    const signature = signWebhookPayload(hook.secret, timestamp, rawBody);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const resp = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'FlagForge-Webhook/1.0',
          'x-flagforge-event': eventName,
          'x-flagforge-delivery-id': deliveryId,
          'x-flagforge-timestamp': timestamp,
          'x-flagforge-signature': signature
        },
        body: rawBody,
        signal: controller.signal
      });
      clearTimeout(timer);
      const record = {
        id: deliveryId,
        webhookId: hook.id,
        event: eventName,
        url: hook.url,
        ok: resp.ok,
        statusCode: resp.status,
        error: resp.ok ? null : `HTTP ${resp.status}`,
        timestamp: new Date().toISOString()
      };
      store.recordWebhookDelivery(record);
      deliveries.push(record);
    } catch (err) {
      clearTimeout(timer);
      const record = {
        id: deliveryId,
        webhookId: hook.id,
        event: eventName,
        url: hook.url,
        ok: false,
        statusCode: 0,
        error: err.name === 'AbortError' ? 'Delivery timed out' : err.message,
        timestamp: new Date().toISOString()
      };
      store.recordWebhookDelivery(record);
      deliveries.push(record);
    }
  }
  return deliveries;
}
