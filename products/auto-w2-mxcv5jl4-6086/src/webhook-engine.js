import crypto from 'node:crypto';
import { assertSafeWebhookUrl } from './security.js';

/* ============================================================================
 * DroneSecForge SSRF-Hardened Dual-Secret HMAC-SHA256 Webhook Engine
 * - Strict SSRF blocking (IPv4/IPv6 [::1], ::ffff:127.0.0.1, private CIDRs, DNS)
 * - Dual-secret rotation (signs with primary & optional secondary secret)
 * - Strict secret redaction on all read/list responses
 * ============================================================================ */

export function generateWebhookSecret() {
  return `whsec_dsf_${crypto.randomBytes(24).toString('hex')}`;
}

export function signWebhookPayload(payloadString, secret, timestampSec) {
  return crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${payloadString}`, 'utf8')
    .digest('hex');
}

export function buildSignatureHeader(payloadString, webhook, timestampSec = Math.floor(Date.now() / 1000)) {
  const sigs = [`v1=${signWebhookPayload(payloadString, webhook.primarySecret, timestampSec)}`];
  if (webhook.secondarySecret) {
    sigs.push(`v1_prev=${signWebhookPayload(payloadString, webhook.secondarySecret, timestampSec)}`);
  }
  return `t=${timestampSec},${sigs.join(',')}`;
}

export async function registerWebhook(state, input) {
  const safeUrl = await assertSafeWebhookUrl(input.url, { resolveDns: false });
  const events = Array.isArray(input.events) && input.events.length > 0
    ? input.events.map((e) => String(e))
    : ['*'];
  const webhook = {
    id: `wh-${crypto.randomBytes(5).toString('hex')}`,
    name: String(input.name || 'UAS Security Webhook').slice(0, 120),
    url: safeUrl,
    events,
    enabled: input.enabled !== false,
    primarySecret: generateWebhookSecret(),
    secondarySecret: null,
    createdAt: new Date().toISOString(),
    rotatedAt: null,
    lastDeliveryAt: null,
    lastStatus: null,
  };
  state.webhooks.push(webhook);
  return webhook;
}

export function rotateWebhookSecret(webhook) {
  webhook.secondarySecret = webhook.primarySecret;
  webhook.primarySecret = generateWebhookSecret();
  webhook.rotatedAt = new Date().toISOString();
  return webhook;
}

export function redactWebhook(webhook) {
  return {
    id: webhook.id,
    name: webhook.name,
    url: webhook.url,
    events: webhook.events,
    enabled: webhook.enabled,
    hasPrimarySecret: Boolean(webhook.primarySecret),
    hasSecondarySecret: Boolean(webhook.secondarySecret),
    secretPreview: webhook.primarySecret ? `${webhook.primarySecret.slice(0, 12)}...REDACTED` : null,
    createdAt: webhook.createdAt,
    rotatedAt: webhook.rotatedAt,
    lastDeliveryAt: webhook.lastDeliveryAt,
    lastStatus: webhook.lastStatus,
  };
}

export async function dispatchWebhookEvent(state, eventType, data, { dryRun = true } = {}) {
  const deliveries = [];
  const ts = Math.floor(Date.now() / 1000);
  const envelope = {
    id: `evt-${crypto.randomBytes(6).toString('hex')}`,
    type: eventType,
    timestamp: new Date(ts * 1000).toISOString(),
    source: 'DroneSecForge/1.0.0',
    data,
  };
  const body = JSON.stringify(envelope);

  for (const wh of state.webhooks || []) {
    if (!wh.enabled) continue;
    if (!wh.events.includes('*') && !wh.events.includes(eventType)) continue;
    try {
      await assertSafeWebhookUrl(wh.url, { resolveDns: !dryRun });
    } catch (err) {
      deliveries.push({
        webhookId: wh.id,
        eventType,
        status: 'BLOCKED_SSRF',
        error: err.message,
        deliveredAt: new Date().toISOString(),
      });
      continue;
    }
    const signatureHeader = buildSignatureHeader(body, wh, ts);
    let status = 'SIGNED_QUEUED';
    let httpStatus = 202;
    if (!dryRun) {
      try {
        const res = await fetch(wh.url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-DroneSecForge-Event': eventType,
            'X-DroneSecForge-Signature': signatureHeader,
          },
          body,
          signal: AbortSignal.timeout(4000),
        });
        httpStatus = res.status;
        status = res.ok ? 'DELIVERED' : 'FAILED_HTTP';
      } catch {
        httpStatus = 0;
        status = 'NETWORK_ERROR';
      }
    }
    wh.lastDeliveryAt = new Date().toISOString();
    wh.lastStatus = status;
    const record = {
      id: `dlv-${crypto.randomBytes(5).toString('hex')}`,
      webhookId: wh.id,
      eventType,
      status,
      httpStatus,
      signatureHeaderPreview: `${signatureHeader.slice(0, 32)}...`,
      deliveredAt: wh.lastDeliveryAt,
    };
    deliveries.push(record);
    state.webhookDeliveries.unshift(record);
    if (state.webhookDeliveries.length > 200) state.webhookDeliveries.length = 200;
  }
  return deliveries;
}
