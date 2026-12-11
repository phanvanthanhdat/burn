import crypto from 'node:crypto';
import { generateId, validateWebhookUrl } from './security.js';

/**
 * RigSecForge SSRF-Hardened Dual-Secret HMAC-SHA256 Webhook Engine
 * - Enforces strict IPv4/IPv6 SSRF blocking on registration & delivery.
 * - Supports zero-downtime dual-secret rotation (X-RigSecForge-Signature + X-RigSecForge-Signature-Prev).
 * - Redacts raw secrets on all GET/list endpoints.
 */

export function sanitizeWebhook(wh) {
  return {
    id: wh.id,
    name: wh.name,
    url: wh.url,
    events: wh.events,
    enabled: wh.enabled,
    secretConfigured: Boolean(wh.primarySecret),
    secondarySecretActive: Boolean(wh.secondarySecret),
    secretPreview: wh.primarySecret ? `${wh.primarySecret.slice(0, 6)}...redacted` : null,
    createdAt: wh.createdAt,
    rotatedAt: wh.rotatedAt || null,
    deliveryCount: wh.deliveryCount || 0,
    lastDeliveredAt: wh.lastDeliveredAt || null,
  };
}

export function registerWebhook(store, input) {
  const urlCheck = validateWebhookUrl(input.url);
  if (!urlCheck.valid) {
    return { ok: false, status: 400, error: urlCheck.error };
  }
  const primarySecret =
    typeof input.secret === 'string' && input.secret.length >= 16
      ? input.secret
      : `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const events =
    Array.isArray(input.events) && input.events.length > 0
      ? input.events.map((e) => String(e).trim())
      : ['*'];

  const webhook = {
    id: generateId('whk'),
    name: String(input.name || 'Offshore SOC / Alert Webhook').slice(0, 120),
    url: urlCheck.url,
    events,
    enabled: input.enabled !== false,
    primarySecret,
    secondarySecret: null,
    createdAt: new Date().toISOString(),
    rotatedAt: null,
    deliveryCount: 0,
    lastDeliveredAt: null,
  };
  store.webhooks.push(webhook);
  return {
    ok: true,
    webhook: sanitizeWebhook(webhook),
    initialSecretOneTime: primarySecret,
  };
}

export function rotateWebhookSecret(store, webhookId) {
  const wh = store.webhooks.find((w) => w.id === webhookId);
  if (!wh) return { ok: false, status: 404, error: 'Webhook not found' };
  wh.secondarySecret = wh.primarySecret;
  wh.primarySecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  wh.rotatedAt = new Date().toISOString();
  return {
    ok: true,
    webhook: sanitizeWebhook(wh),
    newPrimarySecretOneTime: wh.primarySecret,
  };
}

export function buildSignedWebhookHeaders(wh, payloadJson, timestampSec = Math.floor(Date.now() / 1000)) {
  const sigInput = `${timestampSec}.${payloadJson}`;
  const primarySig = crypto
    .createHmac('sha256', wh.primarySecret)
    .update(sigInput)
    .digest('hex');
  const headers = {
    'Content-Type': 'application/json',
    'X-RigSecForge-Timestamp': String(timestampSec),
    'X-RigSecForge-Signature': `t=${timestampSec},v1=${primarySig}`,
  };
  if (wh.secondarySecret) {
    const prevSig = crypto
      .createHmac('sha256', wh.secondarySecret)
      .update(sigInput)
      .digest('hex');
    headers['X-RigSecForge-Signature-Prev'] = `t=${timestampSec},v1=${prevSig}`;
  }
  return headers;
}

export function recordSimulatedWebhookDispatch(store, eventType, payload) {
  const matching = store.webhooks.filter(
    (w) => w.enabled && (w.events.includes('*') || w.events.includes(eventType))
  );
  const deliveries = [];
  for (const wh of matching) {
    const urlCheck = validateWebhookUrl(wh.url);
    const body = JSON.stringify({
      id: generateId('evt'),
      event: eventType,
      timestamp: new Date().toISOString(),
      data: payload,
    });
    const headers = buildSignedWebhookHeaders(wh, body);
    const delivery = {
      id: generateId('dlv'),
      webhookId: wh.id,
      event: eventType,
      url: wh.url,
      status: urlCheck.valid ? 'QUEUED_SIGNED' : 'SSRF_BLOCKED',
      signatureHeader: headers['X-RigSecForge-Signature'],
      hasPrevSignature: Boolean(headers['X-RigSecForge-Signature-Prev']),
      timestamp: new Date().toISOString(),
    };
    wh.deliveryCount = (wh.deliveryCount || 0) + 1;
    wh.lastDeliveredAt = delivery.timestamp;
    store.webhookDeliveries.push(delivery);
    deliveries.push(delivery);
  }
  if (store.webhookDeliveries.length > 200) {
    store.webhookDeliveries = store.webhookDeliveries.slice(-200);
  }
  return deliveries;
}
