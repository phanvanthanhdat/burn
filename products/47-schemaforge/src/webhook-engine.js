'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  timingSafeEqualStr,
  validateOutboundUrl,
  sanitizeObject
} = require('./security');

function computeHmacSignature(secret, timestamp, rawBody) {
  return crypto
    .createHmac('sha256', String(secret))
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
}

function buildSignatureHeader(rawBody, activeSecret, previousSecret = null, timestampSec = null) {
  const ts = timestampSec ?? Math.floor(Date.now() / 1000);
  const v1 = computeHmacSignature(activeSecret, ts, rawBody);
  const parts = [`t=${ts}`, `v1=${v1}`];
  if (previousSecret) {
    const v0 = computeHmacSignature(previousSecret, ts, rawBody);
    parts.push(`v0=${v0}`);
  }
  return parts.join(',');
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, toleranceSeconds = 300) {
  if (!signatureHeader || !secret) {
    return { valid: false, code: 'SIGNATURE_MISSING', error: 'Missing signature header or secret' };
  }
  const fields = {};
  for (const part of String(signatureHeader).split(',')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      fields[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  const ts = Number(fields.t);
  if (!Number.isFinite(ts) || ts <= 0) {
    return { valid: false, code: 'TIMESTAMP_INVALID', error: 'Missing or invalid timestamp' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSeconds) {
    return { valid: false, code: 'TIMESTAMP_EXPIRED', error: 'Webhook timestamp outside replay tolerance window' };
  }
  const expected = computeHmacSignature(secret, ts, rawBody);
  const candidates = [fields.v1, fields.v0].filter(Boolean);
  for (const candidate of candidates) {
    if (timingSafeEqualStr(candidate, expected)) {
      return { valid: true, timestamp: ts, matchedScheme: candidate === fields.v1 ? 'v1' : 'v0' };
    }
  }
  return { valid: false, code: 'SIGNATURE_MISMATCH', error: 'HMAC-SHA256 webhook signature mismatch' };
}

function registerWebhook(store, input, { allowLocalTestWebhooks = false, actorEmail = 'system' } = {}) {
  const clean = sanitizeObject(input || {});
  const urlCheck = validateOutboundUrl(clean.url, { allowLocalTestWebhooks });
  if (!urlCheck.valid) {
    const err = new Error(urlCheck.error);
    err.status = 400;
    err.code = urlCheck.code;
    throw err;
  }

  const secret = clean.secret ? String(clean.secret) : `sfwh_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: randomId('wh'),
    name: String(clean.name || 'SchemaForge Governance Webhook'),
    url: urlCheck.url,
    events: Array.isArray(clean.events) && clean.events.length ? clean.events.map(String) : ['*'],
    secret,
    previousSecret: null,
    active: clean.active !== false,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.webhooks.push(hook);
  store.appendAudit({
    action: 'webhook.registered',
    actor: actorEmail,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { name: hook.name, url: hook.url, events: hook.events }
  });
  store.save();

  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    events: hook.events,
    active: hook.active,
    secret,
    createdAt: hook.createdAt
  };
}

function rotateWebhookSecret(store, webhookId, actorEmail = 'system') {
  const hook = store.state.webhooks.find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error('Webhook not found');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  hook.previousSecret = hook.secret;
  hook.secret = `sfwh_${crypto.randomBytes(24).toString('hex')}`;
  hook.rotatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'webhook.secret.rotated',
    actor: actorEmail,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { dualSecretGraceActive: true }
  });
  store.save();

  return {
    id: hook.id,
    secret: hook.secret,
    hasPreviousSecret: Boolean(hook.previousSecret),
    rotatedAt: hook.rotatedAt
  };
}

async function dispatchWebhookEvent(store, eventType, payload, { allowLocalTestWebhooks = false, targetWebhookId = null } = {}) {
  const hooks = store.state.webhooks.filter((w) => {
    if (!w.active) return false;
    if (targetWebhookId && w.id !== targetWebhookId) return false;
    return w.events.includes('*') || w.events.includes(eventType);
  });

  const deliveries = [];
  for (const hook of hooks) {
    const deliveryId = randomId('del');
    const urlCheck = validateOutboundUrl(hook.url, { allowLocalTestWebhooks });
    if (!urlCheck.valid) {
      const blockedRecord = {
        id: deliveryId,
        webhookId: hook.id,
        eventType,
        url: hook.url,
        status: 'BLOCKED_SSRF',
        httpStatus: 0,
        error: urlCheck.error,
        deliveredAt: new Date().toISOString()
      };
      store.state.webhookDeliveries.push(blockedRecord);
      deliveries.push(blockedRecord);
      continue;
    }

    const envelope = {
      id: deliveryId,
      event: eventType,
      workspaceId: store.state.workspace.id,
      timestamp: new Date().toISOString(),
      data: payload
    };
    const rawBody = JSON.stringify(envelope);
    const signature = buildSignatureHeader(rawBody, hook.secret, hook.previousSecret);

    let httpStatus = 0;
    let status = 'FAILED';
    let errorMsg = null;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'SchemaForge-Webhook/1.0',
          'X-SchemaForge-Event': eventType,
          'X-SchemaForge-Delivery': deliveryId,
          'X-SchemaForge-Signature': signature
        },
        body: rawBody,
        signal: controller.signal
      });
      httpStatus = res.status;
      status = res.ok ? 'DELIVERED' : 'HTTP_ERROR';
      if (!res.ok) errorMsg = `Remote returned HTTP ${res.status}`;
    } catch (err) {
      errorMsg = err.message || 'Network delivery error';
    } finally {
      clearTimeout(timer);
    }

    const record = {
      id: deliveryId,
      webhookId: hook.id,
      eventType,
      url: hook.url,
      status,
      httpStatus,
      error: errorMsg,
      deliveredAt: new Date().toISOString()
    };
    store.state.webhookDeliveries.push(record);
    if (store.state.webhookDeliveries.length > 200) {
      store.state.webhookDeliveries = store.state.webhookDeliveries.slice(-200);
    }
    deliveries.push(record);
  }

  if (deliveries.length > 0) store.save();
  return deliveries;
}

module.exports = {
  computeHmacSignature,
  buildSignatureHeader,
  verifyWebhookSignature,
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent
};
