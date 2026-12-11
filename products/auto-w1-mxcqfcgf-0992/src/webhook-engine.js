'use strict';

const crypto = require('node:crypto');
const { randomId, assertSafeWebhookUrl, appendAuditEvent } = require('./security');

function sanitizeWebhook(hook) {
  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    events: hook.events,
    active: hook.active !== false,
    secretPreview: hook.secret ? `${hook.secret.slice(0, 10)}…REDACTED` : 'REDACTED',
    hasPreviousSecretInGrace: Boolean(
      hook.previousSecret && hook.previousSecretExpiresAt && Date.parse(hook.previousSecretExpiresAt) > Date.now()
    ),
    previousSecretExpiresAt: hook.previousSecretExpiresAt || null,
    createdAt: hook.createdAt,
    updatedAt: hook.updatedAt || hook.createdAt,
  };
}

function createWebhook(state, { name, url, events = ['*'], allowLoopbackForTest = false }, actor) {
  const safeUrl = assertSafeWebhookUrl(url, { allowLoopbackForTest });
  const secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: randomId('whk'),
    name: String(name || 'Solar OT Alert Webhook').slice(0, 120),
    url: safeUrl,
    events: Array.isArray(events) && events.length > 0 ? events.map(String) : ['*'],
    secret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: true,
    allowLoopbackForTest: Boolean(allowLoopbackForTest),
    createdBy: (actor && actor.id) || 'system',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.unshift(hook);

  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'webhook.created',
    targetId: hook.id,
    details: { url: hook.url, events: hook.events },
  });

  // Return plaintext secret ONLY once on creation
  return {
    ...sanitizeWebhook(hook),
    signingSecretOnce: secret,
  };
}

function rotateWebhookSecret(state, webhookId, { graceMinutes = 60 } = {}, actor) {
  const hook = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error(`Webhook not found: ${webhookId}`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const clampedGrace = Math.min(Math.max(Number(graceMinutes) || 60, 1), 1440);
  hook.previousSecret = hook.secret;
  hook.previousSecretExpiresAt = new Date(Date.now() + clampedGrace * 60 * 1000).toISOString();
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.updatedAt = new Date().toISOString();

  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'webhook.secret_rotated',
    targetId: hook.id,
    details: { graceMinutes: clampedGrace, previousSecretExpiresAt: hook.previousSecretExpiresAt },
  });

  return {
    ...sanitizeWebhook(hook),
    newSigningSecretOnce: hook.secret,
  };
}

function buildSignatureHeader(hook, timestampSec, bodyStr) {
  const primary = crypto
    .createHmac('sha256', hook.secret)
    .update(`${timestampSec}.${bodyStr}`)
    .digest('hex');
  const sigs = [`v1=${primary}`];
  if (hook.previousSecret && hook.previousSecretExpiresAt && Date.parse(hook.previousSecretExpiresAt) > Date.now()) {
    const secondary = crypto
      .createHmac('sha256', hook.previousSecret)
      .update(`${timestampSec}.${bodyStr}`)
      .digest('hex');
    sigs.push(`v1_prev=${secondary}`);
  }
  return `t=${timestampSec},${sigs.join(',')}`;
}

async function deliverToHook(state, hook, eventType, payload) {
  const deliveryId = randomId('del');
  const timestampSec = Math.floor(Date.now() / 1000);
  const envelope = {
    id: deliveryId,
    event: eventType,
    timestamp: new Date(timestampSec * 1000).toISOString(),
    data: payload,
  };
  const bodyStr = JSON.stringify(envelope);
  const sigHeader = buildSignatureHeader(hook, timestampSec, bodyStr);

  const record = {
    id: deliveryId,
    webhookId: hook.id,
    url: hook.url,
    eventType,
    signatureHeader: sigHeader,
    payload: envelope,
    status: 'PENDING',
    httpStatus: null,
    error: null,
    deliveredAt: new Date().toISOString(),
  };

  try {
    // Re-check SSRF before dispatch
    assertSafeWebhookUrl(hook.url, { allowLoopbackForTest: Boolean(hook.allowLoopbackForTest) });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const resp = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-SolarSecForge-Event': eventType,
          'X-SolarSecForge-Delivery': deliveryId,
          'X-SolarSecForge-Signature': sigHeader,
        },
        body: bodyStr,
        signal: controller.signal,
      });
      record.httpStatus = resp.status;
      record.status = resp.ok ? 'DELIVERED' : 'FAILED';
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    record.status = 'FAILED';
    record.error = err && err.message ? err.message : 'Network error';
  }

  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.unshift(record);
  if (state.webhookDeliveries.length > 200) {
    state.webhookDeliveries = state.webhookDeliveries.slice(0, 200);
  }
  return record;
}

async function emitWebhookEvent(state, eventType, payload) {
  const matching = (state.webhooks || []).filter(
    (w) => w.active !== false && (w.events.includes('*') || w.events.includes(eventType))
  );
  const results = [];
  for (const hook of matching) {
    const rec = await deliverToHook(state, hook, eventType, payload);
    results.push(rec);
  }
  return results;
}

async function replayDelivery(state, deliveryId, actor) {
  const prev = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!prev) {
    const err = new Error(`Webhook delivery not found: ${deliveryId}`);
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const hook = (state.webhooks || []).find((w) => w.id === prev.webhookId);
  if (!hook) {
    const err = new Error(`Parent webhook not found: ${prev.webhookId}`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverToHook(state, hook, prev.eventType, prev.payload.data);
  appendAuditEvent(state, {
    actor: (actor && actor.id) || 'system',
    role: (actor && actor.role) || 'SYSTEM',
    action: 'webhook.replayed',
    targetId: replayed.id,
    details: { originalDeliveryId: deliveryId, status: replayed.status },
  });
  return replayed;
}

module.exports = {
  sanitizeWebhook,
  createWebhook,
  rotateWebhookSecret,
  buildSignatureHeader,
  emitWebhookEvent,
  replayDelivery,
};
