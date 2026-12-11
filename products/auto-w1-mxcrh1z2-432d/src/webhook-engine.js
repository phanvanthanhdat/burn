import crypto from 'node:crypto';
import { generateId, validateWebhookUrl } from './security.js';

/**
 * HydroSecForge SSRF-Hardened Dual-Secret HMAC-SHA256 Webhook Engine
 * - Validates destination URLs against strict SSRF guard (blocks IPv4/IPv6 loopback,
 *   RFC1918, link-local/cloud metadata, IPv4-mapped IPv6, internal hostnames)
 * - Supports zero-downtime dual-secret rotation (primary + previous secret signed simultaneously)
 * - Always redacts webhook secrets in list/read API responses
 */

export function registerWebhook(state, { url, events = ['*'], label = 'Hydro Alert Sink', allowLoopbackForTest = false }) {
  const check = validateWebhookUrl(url, { allowLoopbackForTest });
  if (!check.valid) {
    return { ok: false, error: check.reason };
  }
  const secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: generateId('whk'),
    label: String(label),
    url: check.url,
    events: Array.isArray(events) && events.length ? events : ['*'],
    secret,
    previousSecret: null,
    active: true,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  state.webhooks.push(hook);
  return { ok: true, webhook: redactWebhook(hook), signingSecretOnce: secret };
}

export function rotateWebhookSecret(state, webhookId) {
  const hook = state.webhooks.find((w) => w.id === webhookId);
  if (!hook) return { ok: false, error: 'Webhook not found' };
  hook.previousSecret = hook.secret;
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.updatedAt = new Date().toISOString();
  return { ok: true, webhook: redactWebhook(hook), newSigningSecretOnce: hook.secret };
}

export function redactWebhook(hook) {
  return {
    id: hook.id,
    label: hook.label,
    url: hook.url,
    events: hook.events,
    active: hook.active,
    secretPreview: hook.secret ? `${hook.secret.slice(0, 10)}...REDACTED` : null,
    hasPreviousSecret: Boolean(hook.previousSecret),
    createdAt: hook.createdAt,
    updatedAt: hook.updatedAt,
  };
}

export function buildDualHmacHeader(timestampSec, rawBody, primarySecret, previousSecret = null) {
  const signingInput = `${timestampSec}.${rawBody}`;
  const sigPrimary = crypto.createHmac('sha256', primarySecret).update(signingInput).digest('hex');
  const parts = [`t=${timestampSec}`, `v1=${sigPrimary}`];
  if (previousSecret) {
    const sigPrev = crypto.createHmac('sha256', previousSecret).update(signingInput).digest('hex');
    parts.push(`v1_prev=${sigPrev}`);
  }
  return parts.join(',');
}

export async function dispatchWebhookEvent(state, eventType, payload, { dryRun = false, timeoutMs = 4000 } = {}) {
  const matching = state.webhooks.filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType)),
  );
  const results = [];
  for (const hook of matching) {
    const ts = Math.floor(Date.now() / 1000);
    const bodyObj = {
      id: generateId('evt'),
      eventType,
      timestamp: new Date(ts * 1000).toISOString(),
      data: payload,
    };
    const rawBody = JSON.stringify(bodyObj);
    const sigHeader = buildDualHmacHeader(ts, rawBody, hook.secret, hook.previousSecret);

    let deliveryStatus = 'SIMULATED_OK';
    let httpStatus = 200;
    let errorMessage = null;

    if (!dryRun) {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        const res = await fetch(hook.url, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-hydrosecforge-event': eventType,
            'x-hydrosecforge-signature': sigHeader,
          },
          body: rawBody,
          signal: controller.signal,
        });
        clearTimeout(timer);
        httpStatus = res.status;
        deliveryStatus = res.ok ? 'DELIVERED' : 'FAILED_HTTP';
      } catch (err) {
        httpStatus = 0;
        deliveryStatus = 'FAILED_NETWORK';
        errorMessage = err.message;
      }
    }

    const record = {
      id: generateId('dlv'),
      webhookId: hook.id,
      eventType,
      url: hook.url,
      status: deliveryStatus,
      httpStatus,
      signatureHeaderPreview: `${sigHeader.slice(0, 32)}...`,
      errorMessage,
      deliveredAt: new Date().toISOString(),
    };
    state.webhookDeliveries.push(record);
    if (state.webhookDeliveries.length > 500) {
      state.webhookDeliveries.splice(0, state.webhookDeliveries.length - 500);
    }
    results.push(record);
  }
  return results;
}
