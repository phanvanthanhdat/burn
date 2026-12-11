'use strict';

const crypto = require('node:crypto');
const { randomId, validateWebhookUrl, resolveAndValidateWebhookUrl } = require('./security');

function computeHmacSignature(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', String(secret)).update(`${timestamp}.${rawBody}`).digest('hex');
}

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secrets, maxSkewSeconds = 300) {
  if (!signatureHeader || !timestampHeader) return { valid: false, reason: 'MISSING_HEADERS' };
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > maxSkewSeconds) return { valid: false, reason: 'TIMESTAMP_SKEW' };

  const sigs = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  const candidateSecrets = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  for (const sec of candidateSecrets) {
    const expected = Buffer.from(computeHmacSignature(sec, ts, rawBody), 'hex');
    for (const sigHex of sigs) {
      if (!/^[0-9a-f]+$/i.test(sigHex)) continue;
      const actual = Buffer.from(sigHex, 'hex');
      if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
        return { valid: true, matchedTimestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function createWebhook(state, input, options = {}) {
  const url = validateWebhookUrl(input.url, options);
  const events = Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'];
  const hook = {
    id: randomId('wh'),
    name: String(input.name || 'BESSForge NFPA 855 / UL 9540A / IEEE 1547 Webhook').trim(),
    url,
    events,
    secret: input.secret || `whsec_${crypto.randomBytes(18).toString('hex')}`,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: true,
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.push(hook);
  return hook;
}

function rotateWebhookSecret(state, webhookId, graceSeconds = 86400) {
  const hook = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error(`Webhook "${webhookId}" not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const grace = Number(graceSeconds);
  if (!Number.isFinite(grace) || grace < 0 || grace > 30 * 86400) {
    const err = new Error('graceSeconds must be a finite number between 0 and 2592000 (30 days)');
    err.status = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  hook.previousSecret = hook.secret;
  hook.previousSecretExpiresAt = new Date(Date.now() + grace * 1000).toISOString();
  hook.secret = `whsec_${crypto.randomBytes(18).toString('hex')}`;
  hook.rotatedAt = new Date().toISOString();
  return hook;
}

function updateWebhook(state, webhookId, patch = {}, options = {}) {
  const hook = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error(`Webhook "${webhookId}" not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  if (patch.name !== undefined) {
    const trimmed = String(patch.name).trim();
    if (!trimmed) {
      const err = new Error('Webhook name cannot be empty');
      err.status = 400;
      err.code = 'VALIDATION_ERROR';
      throw err;
    }
    hook.name = trimmed;
  }
  if (patch.url !== undefined) {
    hook.url = validateWebhookUrl(patch.url, options);
  }
  if (patch.events !== undefined) {
    if (!Array.isArray(patch.events) || patch.events.length === 0) {
      const err = new Error('events must be a non-empty array of event names');
      err.status = 400;
      err.code = 'VALIDATION_ERROR';
      throw err;
    }
    hook.events = patch.events.map((e) => String(e));
  }
  if (patch.active !== undefined) {
    hook.active = Boolean(patch.active);
  }
  hook.updatedAt = new Date().toISOString();
  return hook;
}

function deleteWebhook(state, webhookId) {
  const list = state.webhooks || [];
  const idx = list.findIndex((w) => w.id === webhookId);
  if (idx === -1) {
    const err = new Error(`Webhook "${webhookId}" not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const [removed] = list.splice(idx, 1);
  return removed;
}

async function deliverToHook(state, hook, eventName, payload, options = {}) {
  const bodyObj = {
    id: randomId('evt'),
    event: eventName,
    createdAt: new Date().toISOString(),
    data: payload,
  };
  const rawBody = JSON.stringify(bodyObj);
  const ts = Math.floor(Date.now() / 1000);
  const sigs = [`v1=${computeHmacSignature(hook.secret, ts, rawBody)}`];
  if (
    hook.previousSecret &&
    hook.previousSecretExpiresAt &&
    new Date(hook.previousSecretExpiresAt).getTime() > Date.now()
  ) {
    sigs.push(`v1=${computeHmacSignature(hook.previousSecret, ts, rawBody)}`);
  }

  const delivery = {
    id: randomId('del'),
    webhookId: hook.id,
    event: eventName,
    url: hook.url,
    payload: bodyObj,
    timestamp: ts,
    signatureHeader: sigs.join(','),
    status: 'PENDING',
    httpStatus: null,
    error: null,
    deliveredAt: new Date().toISOString(),
  };

  try {
    await resolveAndValidateWebhookUrl(hook.url, options);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const res = await fetch(hook.url, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          'X-BESSForge-Event': eventName,
          'X-BESSForge-Timestamp': String(ts),
          'X-BESSForge-Signature': delivery.signatureHeader,
          'X-BESSForge-Delivery': delivery.id,
        },
        body: rawBody,
        signal: controller.signal,
      });
      delivery.httpStatus = res.status;
      delivery.status = res.ok ? 'DELIVERED' : 'FAILED';
      if (!res.ok) delivery.error = `HTTP ${res.status}`;
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    delivery.status = 'FAILED';
    delivery.error = err.message;
  }

  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.unshift(delivery);
  state.webhookDeliveries = state.webhookDeliveries.slice(0, 200);
  return delivery;
}

async function emitWebhookEvent(state, eventName, payload, options = {}) {
  const hooks = (state.webhooks || []).filter(
    (h) => h.active && (h.events.includes('*') || h.events.includes(eventName))
  );
  const deliveries = [];
  for (const hook of hooks) {
    const del = await deliverToHook(state, hook, eventName, payload, options);
    deliveries.push(del);
  }
  return deliveries;
}

async function replayDelivery(state, deliveryId, options = {}) {
  const orig = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error(`Webhook delivery "${deliveryId}" not found`);
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const hook = (state.webhooks || []).find((h) => h.id === orig.webhookId);
  if (!hook) {
    const err = new Error(`Webhook "${orig.webhookId}" not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  return deliverToHook(state, hook, orig.event, orig.payload ? orig.payload.data : {}, options);
}

module.exports = {
  computeHmacSignature,
  verifyWebhookSignature,
  createWebhook,
  rotateWebhookSecret,
  updateWebhook,
  deleteWebhook,
  emitWebhookEvent,
  replayDelivery,
};
