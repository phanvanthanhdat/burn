import { assertSafeUrl, randomId, signWebhookPayload } from './security.js';

export const WEBHOOK_EVENTS = [
  'injection.blocked',
  'pii.secret_blocked',
  'canary.leaked',
  'schema.failed',
  'route.failover',
  'budget.exceeded',
  'webhook.test'
];

export async function dispatchSecurityWebhooks({
  store,
  eventType,
  tenantId,
  payload,
  allowPrivate = false,
  timeoutMs = 5000
}) {
  const targets = store.state.webhooks.filter((w) => {
    if (w.enabled === false) return false;
    if (w.tenantId && tenantId && w.tenantId !== tenantId) return false;
    const events = Array.isArray(w.events) && w.events.length > 0 ? w.events : ['*'];
    return events.includes('*') || events.includes(eventType);
  });

  const deliveries = [];
  for (const hook of targets) {
    const result = await deliverSingleWebhook({
      hook,
      eventType,
      tenantId,
      payload,
      allowPrivate: allowPrivate || hook.allowPrivate === true,
      timeoutMs
    });
    store.recordWebhookDelivery(result);
    deliveries.push(result);
  }
  return deliveries;
}

export async function deliverSingleWebhook({
  hook,
  eventType,
  tenantId,
  payload,
  allowPrivate = false,
  timeoutMs = 5000
}) {
  const deliveryId = randomId('whd');
  const envelope = {
    id: deliveryId,
    event: eventType,
    tenantId: tenantId || hook.tenantId || null,
    timestamp: new Date().toISOString(),
    data: payload
  };
  const rawBody = JSON.stringify(envelope);
  const secrets = [hook.secret, hook.previousSecret].filter(Boolean);
  const signed = signWebhookPayload(rawBody, secrets);

  const started = Date.now();
  try {
    const safeUrl = assertSafeUrl(hook.url, { allowPrivate, label: `Webhook "${hook.name}"` });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(safeUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'PromptGuard-Webhook/1.0',
          'x-promptguard-event': eventType,
          'x-promptguard-delivery': deliveryId,
          'x-promptguard-signature': signed.header
        },
        body: rawBody,
        signal: controller.signal
      });
      const bodyPreview = (await res.text()).slice(0, 200);
      return {
        id: deliveryId,
        webhookId: hook.id,
        webhookName: hook.name,
        event: eventType,
        tenantId: envelope.tenantId,
        url: hook.url,
        status: res.ok ? 'DELIVERED' : 'FAILED',
        httpStatus: res.status,
        latencyMs: Math.max(1, Date.now() - started),
        signatureHeader: signed.header,
        responsePreview: bodyPreview,
        error: res.ok ? null : `HTTP ${res.status}`,
        ts: envelope.timestamp
      };
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    return {
      id: deliveryId,
      webhookId: hook.id,
      webhookName: hook.name,
      event: eventType,
      tenantId: envelope.tenantId,
      url: hook.url,
      status: 'FAILED',
      httpStatus: 0,
      latencyMs: Math.max(1, Date.now() - started),
      signatureHeader: signed.header,
      responsePreview: '',
      error: err.message,
      ts: envelope.timestamp
    };
  }
}
