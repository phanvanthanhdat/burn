import crypto from 'node:crypto';
import { assertSafeWebhookUrl, generateId } from './security.js';

export function redactWebhook(wh) {
  return {
    webhook_id: wh.webhook_id,
    name: wh.name,
    url: wh.url,
    events: wh.events,
    active: wh.active,
    created_at: wh.created_at,
    primary_secret_preview: wh.primary_secret ? `whsec_****${wh.primary_secret.slice(-4)}` : null,
    secondary_secret_active: Boolean(wh.secondary_secret),
    rotated_at: wh.rotated_at || null
  };
}

export function registerWebhook(store, input, options = {}) {
  const check = assertSafeWebhookUrl(input.url, options);
  if (!check.safe) {
    return { ok: false, status: 400, error: check.reason };
  }
  const webhook = {
    webhook_id: generateId('wh'),
    name: String(input.name || 'Subsea Alert Webhook'),
    url: check.url,
    events: Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'],
    active: input.active !== false,
    primary_secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
    secondary_secret: null,
    created_at: new Date().toISOString(),
    rotated_at: null
  };
  store.state.webhooks.push(webhook);
  store.appendAudit('WEBHOOK_REGISTERED', 'operator', { webhook_id: webhook.webhook_id, url: webhook.url });
  store.save();
  return { ok: true, webhook: redactWebhook(webhook), initial_primary_secret: webhook.primary_secret };
}

export function rotateWebhookSecret(store, webhookId) {
  const wh = store.state.webhooks.find((w) => w.webhook_id === webhookId);
  if (!wh) return { ok: false, status: 404, error: 'WEBHOOK_NOT_FOUND' };
  wh.secondary_secret = wh.primary_secret;
  wh.primary_secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  wh.rotated_at = new Date().toISOString();
  store.appendAudit('WEBHOOK_SECRET_ROTATED', 'operator', { webhook_id: webhookId });
  store.save();
  return { ok: true, webhook: redactWebhook(wh), new_primary_secret: wh.primary_secret };
}

export function computeDualHmacHeader(timestamp, bodyStr, primarySecret, secondarySecret = null) {
  const signingPayload = `${timestamp}.${bodyStr}`;
  const sigPrimary = crypto.createHmac('sha256', primarySecret).update(signingPayload).digest('hex');
  const parts = [`t=${timestamp}`, `v1=${sigPrimary}`];
  if (secondarySecret) {
    const sigSecondary = crypto.createHmac('sha256', secondarySecret).update(signingPayload).digest('hex');
    parts.push(`v1_prev=${sigSecondary}`);
  }
  return parts.join(',');
}

export async function dispatchWebhookEvent(store, eventName, payload, options = {}) {
  const matching = store.state.webhooks.filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const deliveries = [];
  for (const wh of matching) {
    const ssrf = assertSafeWebhookUrl(wh.url, options);
    const bodyStr = JSON.stringify({ event: eventName, delivered_at: new Date().toISOString(), payload });
    const timestamp = String(Math.floor(Date.now() / 1000));
    const sigHeader = computeDualHmacHeader(timestamp, bodyStr, wh.primary_secret, wh.secondary_secret);
    const delivery = {
      delivery_id: generateId('dlv'),
      webhook_id: wh.webhook_id,
      event: eventName,
      url: wh.url,
      timestamp,
      signature_header: sigHeader,
      status: 'PENDING',
      http_status: null,
      error: null
    };
    if (!ssrf.safe) {
      delivery.status = 'BLOCKED_SSRF';
      delivery.error = ssrf.reason;
    } else if (options.dryRun) {
      delivery.status = 'SIMULATED_SIGNED';
      delivery.http_status = 200;
    } else {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3000);
        const resp = await fetch(wh.url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-SubseaSecForge-Event': eventName,
            'X-SubseaSecForge-Timestamp': timestamp,
            'X-SubseaSecForge-Signature': sigHeader
          },
          body: bodyStr,
          signal: controller.signal
        });
        clearTimeout(timer);
        delivery.http_status = resp.status;
        delivery.status = resp.ok ? 'DELIVERED' : 'FAILED_HTTP';
      } catch (err) {
        delivery.status = 'FAILED_NETWORK';
        delivery.error = err.message;
      }
    }
    store.state.webhook_deliveries.push(delivery);
    deliveries.push(delivery);
  }
  if (deliveries.length > 0) store.save();
  return deliveries;
}
