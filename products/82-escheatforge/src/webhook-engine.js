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
    name: String(input.name || 'EscheatForge Webhook').trim(),
    url: check.url,
    events: Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'],
    active: input.active !== false,
    secret: `ef_whsec_${crypto.randomBytes(24).toString('hex')}`,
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
  wh.secret = `ef_whsec_${crypto.randomBytes(24).toString('hex')}`;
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
    state.webhookDeliveries.unshift(failed);
    return failed;
  }

  let httpStatus = 0;
  let status = 'DELIVERED';
  let errorMsg = null;
  try {
    const res = await fetch(endpoint.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-EscheatForge-Event': eventName,
        'X-EscheatForge-Delivery': deliveryId,
        'X-EscheatForge-Timestamp': timestamp,
        'X-EscheatForge-Signature': sigHeader,
      },
      body: rawBody,
      signal: AbortSignal.timeout(4000),
    });
    httpStatus = res.status;
    if (!res.ok) {
      status = 'FAILED';
      errorMsg = `HTTP ${res.status}`;
    }
  } catch (e) {
    status = 'FAILED';
    errorMsg = e.message;
  }

  const record = {
    id: deliveryId,
    webhookId: endpoint.id,
    url: endpoint.url,
    event: eventName,
    status,
    httpStatus,
    error: errorMsg,
    signatureHeader: sigHeader,
    timestamp,
    payload: envelope,
    createdAt: envelope.createdAt,
  };
  state.webhookDeliveries.unshift(record);
  if (state.webhookDeliveries.length > 200) state.webhookDeliveries.length = 200;
  return record;
}

async function dispatchEvent(state, eventName, payload, options = {}) {
  const targets = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const results = [];
  for (const ep of targets) {
    const rec = await deliverToEndpoint(state, ep, eventName, payload, options);
    results.push(rec);
  }
  return results;
}

async function replayDelivery(state, actor, deliveryId, options = {}) {
  const original = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!original) {
    const err = new Error('Webhook delivery not found');
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const ep = (state.webhooks || []).find((w) => w.id === original.webhookId);
  if (!ep) {
    const err = new Error('Webhook endpoint no longer exists');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverToEndpoint(state, ep, original.event, original.payload?.data || {}, options);
  replayed.replayedFrom = original.id;
  appendAudit(state, {
    action: 'webhook.delivery_replayed',
    actor,
    targetId: replayed.id,
    details: { originalDeliveryId: original.id, webhookId: ep.id, status: replayed.status },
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
