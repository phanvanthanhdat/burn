'use strict';

const crypto = require('node:crypto');
const { genId, nowIso, validateOutboundUrl, appendAudit } = require('./security');

function signWebhookPayload(secret, timestamp, bodyStr) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${bodyStr}`).digest('hex');
}

function registerWebhook(state, input, actor, options = {}) {
  const check = validateOutboundUrl(input.url, options);
  if (!check.ok) {
    throw Object.assign(new Error(check.reason), { statusCode: 400, code: check.code });
  }
  const events = Array.isArray(input.events) && input.events.length > 0 ? input.events.map(String) : ['*'];
  const secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: genId('wh'),
    name: String(input.name || 'Commission Webhook').slice(0, 80),
    url: check.url,
    events,
    secret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: true,
    createdBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso()
  };
  state.webhooks.push(hook);
  appendAudit(state, {
    action: 'webhook.registered',
    actor,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { url: hook.url, events }
  });
  return hook;
}

function rotateWebhookSecret(state, webhookId, actor) {
  const hook = state.webhooks.find((w) => w.id === webhookId);
  if (!hook) throw Object.assign(new Error('Webhook not found'), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
  hook.previousSecret = hook.secret;
  hook.previousSecretExpiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  appendAudit(state, {
    action: 'webhook.secret_rotated',
    actor,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { graceWindowHours: 24 }
  });
  return {
    id: hook.id,
    secret: hook.secret,
    previousSecretExpiresAt: hook.previousSecretExpiresAt
  };
}

async function deliverSingle(state, hook, eventType, payload, options = {}) {
  const check = validateOutboundUrl(hook.url, options);
  const deliveryId = genId('del');
  const timestamp = String(Math.floor(Date.now() / 1000));
  const envelope = {
    id: deliveryId,
    event: eventType,
    timestamp,
    data: payload
  };
  const bodyStr = JSON.stringify(envelope);
  const sigPrimary = signWebhookPayload(hook.secret, timestamp, bodyStr);
  const sigParts = [`v1=${sigPrimary}`];
  if (hook.previousSecret && hook.previousSecretExpiresAt && Date.parse(hook.previousSecretExpiresAt) > Date.now()) {
    sigParts.push(`v1=${signWebhookPayload(hook.previousSecret, timestamp, bodyStr)}`);
  }

  const record = {
    id: deliveryId,
    webhookId: hook.id,
    url: hook.url,
    event: eventType,
    payload: envelope,
    timestamp,
    signatureHeader: sigParts.join(','),
    status: 'failed',
    httpStatus: 0,
    error: null,
    deliveredAt: nowIso()
  };

  if (!check.ok) {
    record.error = `${check.code}: ${check.reason}`;
    state.webhookDeliveries.push(record);
    return record;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || 4000);
    const res = await fetch(hook.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CommishForge-Event': eventType,
        'X-CommishForge-Delivery': deliveryId,
        'X-CommishForge-Timestamp': timestamp,
        'X-CommishForge-Signature': record.signatureHeader
      },
      body: bodyStr,
      signal: controller.signal
    });
    clearTimeout(timer);
    record.httpStatus = res.status;
    record.status = res.ok ? 'delivered' : 'failed';
    if (!res.ok) record.error = `HTTP ${res.status}`;
  } catch (err) {
    record.status = 'failed';
    record.error = err.message;
  }

  state.webhookDeliveries.push(record);
  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries.splice(0, state.webhookDeliveries.length - 500);
  }
  return record;
}

async function dispatchWebhookEvent(state, eventType, payload, options = {}) {
  const targets = state.webhooks.filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const results = [];
  for (const hook of targets) {
    results.push(await deliverSingle(state, hook, eventType, payload, options));
  }
  return results;
}

async function replayDelivery(state, deliveryId, actor, options = {}) {
  const prev = state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!prev) throw Object.assign(new Error('Delivery not found'), { statusCode: 404, code: 'DELIVERY_NOT_FOUND' });
  const hook = state.webhooks.find((w) => w.id === prev.webhookId);
  if (!hook) throw Object.assign(new Error('Webhook not found'), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
  const replayed = await deliverSingle(state, hook, prev.event, prev.payload.data, options);
  appendAudit(state, {
    action: 'webhook.delivery_replayed',
    actor,
    resourceType: 'webhook_delivery',
    resourceId: replayed.id,
    details: { originalDeliveryId: deliveryId, status: replayed.status, httpStatus: replayed.httpStatus }
  });
  return replayed;
}

module.exports = {
  signWebhookPayload,
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  replayDelivery
};
