import { randomId, signWebhookPayload } from './crypto-engine.js';

/**
 * Dispatches HMAC-SHA256 signed security event webhooks asynchronously
 * and records every delivery attempt in the store.
 */
export async function dispatchSecurityEvent(store, eventType, data = {}, { timeoutMs = 4000 } = {}) {
  const targets = store.getActiveWebhooksForEvent(eventType);
  if (!targets.length) return [];

  const eventId = randomId('evt');
  const timestampSec = Math.floor(Date.now() / 1000);
  const bodyObj = {
    id: eventId,
    type: eventType,
    timestamp: new Date(timestampSec * 1000).toISOString(),
    data
  };
  const rawBody = JSON.stringify(bodyObj);

  const deliveries = [];
  for (const hook of targets) {
    const signature = signWebhookPayload(hook.secret, timestampSec, rawBody);
    const started = Date.now();
    let statusCode = 0;
    let ok = false;
    let error = null;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'EnvGuard-Webhook/1.0',
          'x-envguard-event': eventType,
          'x-envguard-delivery': eventId,
          'x-envguard-timestamp': String(timestampSec),
          'x-envguard-signature': signature
        },
        body: rawBody,
        signal: controller.signal
      });
      statusCode = res.status;
      ok = res.ok;
    } catch (err) {
      error = err.message || 'Network error';
    } finally {
      clearTimeout(timer);
    }

    const delivery = {
      id: randomId('dlv'),
      eventId,
      webhookId: hook.id,
      webhookName: hook.name,
      eventType,
      url: hook.url,
      statusCode,
      ok,
      latencyMs: Date.now() - started,
      error,
      createdAt: new Date().toISOString()
    };
    store.recordWebhookDelivery(delivery);
    deliveries.push(delivery);
  }

  return deliveries;
}
