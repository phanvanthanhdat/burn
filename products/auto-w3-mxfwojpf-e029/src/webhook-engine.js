import crypto from 'node:crypto';
import { appendAuditEntry, canonicalJson, generateId, validateWebhookUrl } from './security.js';

/**
 * SSRF-Hardened, HMAC-SHA256 Signed Webhook Dispatcher with Secret Redaction.
 */

export function redactWebhook(hook) {
  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    events: [...hook.events],
    active: Boolean(hook.active),
    secretPreview: hook.secret ? `${hook.secret.slice(0, 6)}...${'*'.repeat(10)}` : null,
    createdAt: hook.createdAt,
    lastStatus: hook.lastStatus || null,
    lastDeliveredAt: hook.lastDeliveredAt || null,
    deliveryCount: hook.deliveryCount || 0,
  };
}

export function registerWebhook(storeData, input, actor = 'operator') {
  const urlCheck = validateWebhookUrl(input.url);
  if (!urlCheck.valid) {
    return { ok: false, statusCode: 400, error: urlCheck.error };
  }
  const events = Array.isArray(input.events) && input.events.length > 0
    ? input.events.map((e) => String(e).trim()).filter(Boolean)
    : ['gate.blocked', 'incident.created', 'waiver.issued', 'cbom.updated'];

  const secret = input.secret && String(input.secret).length >= 16
    ? String(input.secret)
    : `whsec_${crypto.randomBytes(24).toString('hex')}`;

  const hook = {
    id: generateId('wh'),
    name: String(input.name || 'PQC Alert Webhook').trim(),
    url: urlCheck.url,
    events,
    secret,
    active: input.active !== false,
    createdAt: new Date().toISOString(),
    lastStatus: null,
    lastDeliveredAt: null,
    deliveryCount: 0,
  };

  storeData.webhooks.push(hook);
  appendAuditEntry(storeData.auditChain, actor, 'WEBHOOK_REGISTER', 'webhook', hook.id, {
    url: hook.url,
    events: hook.events,
  });

  return {
    ok: true,
    webhook: redactWebhook(hook),
    signingSecretOnce: secret,
  };
}

export function signWebhookPayload(secret, timestampSec, bodyStr) {
  const mac = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${bodyStr}`)
    .digest('hex');
  return `t=${timestampSec},v1=${mac}`;
}

export function deleteWebhook(storeData, webhookId, actor = 'operator') {
  const idx = storeData.webhooks.findIndex((w) => w.id === webhookId);
  if (idx === -1) return { found: false };
  const [removed] = storeData.webhooks.splice(idx, 1);
  appendAuditEntry(storeData.auditChain, actor, 'WEBHOOK_DELETE', 'webhook', webhookId, {
    url: removed.url,
  });
  return { found: true, deletedId: webhookId };
}

/**
 * Queue/dispatch webhook deliveries asynchronously (non-blocking).
 * Re-validates SSRF guard prior to every outbound request.
 */
export async function dispatchWebhookEvent(storeData, eventType, payload, options = {}) {
  const matched = storeData.webhooks.filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const deliveries = [];

  for (const hook of matched) {
    const check = validateWebhookUrl(hook.url);
    if (!check.valid) {
      deliveries.push({
        webhookId: hook.id,
        eventType,
        status: 'BLOCKED_SSRF',
        error: check.error,
      });
      continue;
    }

    const deliveryId = generateId('whd');
    const timestampSec = Math.floor(Date.now() / 1000);
    const bodyObj = {
      id: deliveryId,
      event: eventType,
      timestamp: new Date().toISOString(),
      data: payload,
    };
    const bodyStr = canonicalJson(bodyObj);
    const signature = signWebhookPayload(hook.secret, timestampSec, bodyStr);

    if (options.dryRun || process.env.PQCFORGE_DISABLE_OUTBOUND_WEBHOOKS === '1') {
      const record = {
        id: deliveryId,
        webhookId: hook.id,
        eventType,
        status: 'SIMULATED_SIGNED',
        signature,
        timestamp: bodyObj.timestamp,
      };
      hook.lastStatus = record.status;
      hook.lastDeliveredAt = record.timestamp;
      hook.deliveryCount = (hook.deliveryCount || 0) + 1;
      storeData.webhookDeliveries.push(record);
      if (storeData.webhookDeliveries.length > 200) {
        storeData.webhookDeliveries.splice(0, storeData.webhookDeliveries.length - 200);
      }
      deliveries.push(record);
      continue;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || 3500);
    timer.unref?.();

    let status = 'FAILED';
    let httpStatus = null;
    let error = null;
    try {
      const resp = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'PQCForge-Webhook/1.0',
          'X-PQCForge-Event': eventType,
          'X-PQCForge-Delivery': deliveryId,
          'X-PQCForge-Signature': signature,
        },
        body: bodyStr,
        signal: controller.signal,
      });
      httpStatus = resp.status;
      status = resp.ok ? 'DELIVERED' : `HTTP_${resp.status}`;
    } catch (err) {
      error = err?.message || 'Network delivery error';
    } finally {
      clearTimeout(timer);
    }

    const record = {
      id: deliveryId,
      webhookId: hook.id,
      eventType,
      status,
      httpStatus,
      error,
      timestamp: bodyObj.timestamp,
    };
    hook.lastStatus = status;
    hook.lastDeliveredAt = record.timestamp;
    hook.deliveryCount = (hook.deliveryCount || 0) + 1;
    storeData.webhookDeliveries.push(record);
    if (storeData.webhookDeliveries.length > 200) {
      storeData.webhookDeliveries.splice(0, storeData.webhookDeliveries.length - 200);
    }
    deliveries.push(record);
  }

  return deliveries;
}
