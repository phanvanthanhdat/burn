'use strict';

const crypto = require('node:crypto');
const { randomId, validateOutboundUrl, appendAudit } = require('./security');

const ROTATION_GRACE_MS = 24 * 60 * 60 * 1000;

function createWebhookEndpoint(state, actor, input, options = {}) {
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  const check = validateOutboundUrl(input.url, { allowLocalhost: Boolean(options.allowLocalhost) });
  if (!check.allowed) {
    const err = new Error(`Outbound webhook URL blocked: ${check.reason}`);
    err.status = 400;
    err.code = check.code;
    throw err;
  }

  const endpoint = {
    id: randomId('wh'),
    name: String(input.name || 'ConflictForge Webhook').trim(),
    url: check.url,
    events: Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'],
    active: input.active !== false,
    secret: `cf_whsec_${crypto.randomBytes(24).toString('hex')}`,
    previousSecret: null,
    previousSecretExpiresAt: null,
    createdAt: new Date().toISOString(),
  };

  state.webhooks.push(endpoint);
  appendAudit(state, {
    action: 'webhook.created',
    actor,
    targetId: endpoint.id,
    details: { name: endpoint.name, url: endpoint.url, events: endpoint.events },
  });
  return endpoint;
}

function rotateWebhookSecret(state, actor, webhookId) {
  const wh = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!wh) {
    const err = new Error('Webhook endpoint not found');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  wh.previousSecret = wh.secret;
  wh.previousSecretExpiresAt = new Date(Date.now() + ROTATION_GRACE_MS).toISOString();
  wh.secret = `cf_whsec_${crypto.randomBytes(24).toString('hex')}`;
  wh.rotatedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'webhook.secret_rotated',
    actor,
    targetId: wh.id,
    details: { graceUntil: wh.previousSecretExpiresAt },
  });
  return wh;
}

function computeSignatureHeader(rawBody, timestamp, endpoint) {
  const sigs = [];
  const primary = crypto.createHmac('sha256', endpoint.secret).update(`${timestamp}.${rawBody}`).digest('hex');
  sigs.push(`v1=${primary}`);
  if (
    endpoint.previousSecret &&
    endpoint.previousSecretExpiresAt &&
    Date.parse(endpoint.previousSecretExpiresAt) > Date.now()
  ) {
    const prev = crypto.createHmac('sha256', endpoint.previousSecret).update(`${timestamp}.${rawBody}`).digest('hex');
    sigs.push(`v1=${prev}`);
  }
  return sigs.join(',');
}

async function deliverToEndpoint(state, endpoint, eventName, payload, options = {}) {
  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  const check = validateOutboundUrl(endpoint.url, { allowLocalhost: Boolean(options.allowLocalhost) });
  const deliveryId = randomId('whd');
  const timestamp = String(Math.floor(Date.now() / 1000));
  const envelope = {
    id: deliveryId,
    event: eventName,
    createdAt: new Date().toISOString(),
    data: payload,
  };
  const rawBody = JSON.stringify(envelope);
  const sigHeader = computeSignatureHeader(rawBody, timestamp, endpoint);

  if (!check.allowed) {
    const failed = {
      id: deliveryId,
      webhookId: endpoint.id,
      url: endpoint.url,
      event: eventName,
      status: 'BLOCKED_SSRF',
      httpStatus: 0,
      error: check.code,
      payload: envelope,
      createdAt: envelope.createdAt,
    };
    state.webhookDeliveries.push(failed);
    return failed;
  }

  let status = 'DELIVERED';
  let httpStatus = 0;
  let error = null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const res = await fetch(check.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-ConflictForge-Event': eventName,
        'X-ConflictForge-Delivery': deliveryId,
        'X-ConflictForge-Timestamp': timestamp,
        'X-ConflictForge-Signature': sigHeader,
      },
      body: rawBody,
      signal: controller.signal,
    });
    clearTimeout(timer);
    httpStatus = res.status;
    if (!res.ok) {
      status = 'FAILED';
      error = `HTTP_${res.status}`;
    }
  } catch (err) {
    status = 'FAILED';
    error = err.message || 'NETWORK_ERROR';
  }

  const delivery = {
    id: deliveryId,
    webhookId: endpoint.id,
    url: check.url,
    event: eventName,
    status,
    httpStatus,
    error,
    timestamp,
    signature: sigHeader,
    payload: envelope,
    createdAt: envelope.createdAt,
  };
  state.webhookDeliveries.push(delivery);
  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries = state.webhookDeliveries.slice(-500);
  }
  return delivery;
}

async function dispatchEvent(state, eventName, payload, options = {}) {
  const endpoints = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const deliveries = [];
  for (const ep of endpoints) {
    const d = await deliverToEndpoint(state, ep, eventName, payload, options);
    deliveries.push(d);
  }
  return deliveries;
}

async function replayDelivery(state, actor, deliveryId, options = {}) {
  const prev = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!prev) {
    const err = new Error('Webhook delivery not found');
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const ep = (state.webhooks || []).find((w) => w.id === prev.webhookId);
  if (!ep) {
    const err = new Error('Webhook endpoint no longer exists');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverToEndpoint(state, ep, prev.event, prev.payload?.data || {}, options);
  appendAudit(state, {
    action: 'webhook.delivery_replayed',
    actor,
    targetId: replayed.id,
    details: { originalDeliveryId: deliveryId, status: replayed.status, httpStatus: replayed.httpStatus },
  });
  return replayed;
}

module.exports = {
  createWebhookEndpoint,
  rotateWebhookSecret,
  computeSignatureHeader,
  dispatchEvent,
  replayDelivery,
};
