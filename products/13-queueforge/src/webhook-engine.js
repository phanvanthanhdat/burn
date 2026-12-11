import { assertSafeUrl, randomId, signWebhookHeader } from './security.js';

export const WEBHOOK_EVENTS = [
  'job.dead',
  'job.stalled',
  'job.completed',
  'job.replayed',
  'workflow.completed',
  'workflow.failed',
  'queue.backlog_high',
  'schedule.triggered',
  'webhook.test'
];

export async function deliverSingleWebhook(endpoint, eventType, data, { allowPrivateWebhooks = false, timeoutMs = 4000 } = {}) {
  const deliveryId = randomId('whd');
  const startedAt = Date.now();
  const payloadObj = {
    id: deliveryId,
    event: eventType,
    ts: new Date(startedAt).toISOString(),
    data
  };
  const rawBody = JSON.stringify(payloadObj);
  const timestampSec = Math.floor(startedAt / 1000);
  const prevSecret =
    endpoint.previousSecret && (!endpoint.previousSecretExpiresAt || Date.parse(endpoint.previousSecretExpiresAt) > startedAt)
      ? endpoint.previousSecret
      : null;
  const sigHeader = signWebhookHeader(endpoint.secret, rawBody, timestampSec, prevSecret);

  const deliveryRecord = {
    id: deliveryId,
    webhookId: endpoint.id,
    url: endpoint.url,
    event: eventType,
    ts: payloadObj.ts,
    statusCode: 0,
    ok: false,
    durationMs: 0,
    error: null
  };

  try {
    assertSafeUrl(endpoint.url, { allowPrivate: allowPrivateWebhooks });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(endpoint.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'QueueForge-Webhook/1.0',
          'x-queueforge-event': eventType,
          'x-queueforge-delivery': deliveryId,
          'x-queueforge-signature': sigHeader
        },
        body: rawBody,
        signal: controller.signal
      });
      deliveryRecord.statusCode = response.status;
      deliveryRecord.ok = response.status >= 200 && response.status < 300;
      if (!deliveryRecord.ok) {
        const text = await response.text().catch(() => '');
        deliveryRecord.error = `HTTP ${response.status}: ${text.slice(0, 200)}`;
      }
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    deliveryRecord.error = err.name === 'AbortError' ? `Timeout after ${timeoutMs}ms` : err.message;
  } finally {
    deliveryRecord.durationMs = Date.now() - startedAt;
  }

  return deliveryRecord;
}

export async function dispatchWebhooks(store, eventType, data, { allowPrivateWebhooks = false } = {}) {
  const endpoints = (store.state.webhooks || []).filter(
    (wh) => wh.enabled && (wh.events.includes('*') || wh.events.includes(eventType))
  );
  if (endpoints.length === 0) return [];

  const results = [];
  for (const endpoint of endpoints) {
    const rec = await deliverSingleWebhook(endpoint, eventType, data, { allowPrivateWebhooks });
    store.state.webhookDeliveries.unshift(rec);
    if (store.state.webhookDeliveries.length > 500) {
      store.state.webhookDeliveries.length = 500;
    }
    endpoint.lastDeliveryAt = rec.ts;
    endpoint.lastStatus = rec.ok ? 'delivered' : 'failed';
    results.push(rec);
  }
  store.persist();
  return results;
}
