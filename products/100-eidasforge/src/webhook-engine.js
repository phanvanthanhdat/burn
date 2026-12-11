'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { generateId, validateOutboundUrl, appendAudit } = require('./security');

function signPayload(secret, timestamp, bodyStr) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${bodyStr}`).digest('hex');
}

function createWebhookEndpoint(state, input, actor, options = {}) {
  const check = validateOutboundUrl(input.url, { allowLoopback: Boolean(options.allowLoopback) });
  if (!check.valid) {
    const err = new Error(check.error);
    err.status = 400;
    err.code = check.code;
    throw err;
  }
  const secret = input.secret ? String(input.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const endpoint = {
    id: generateId('wh'),
    name: String(input.name || 'EU eIDAS 2.0 EUDI Wallet & QTSP Webhook').trim(),
    url: check.url,
    events: Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'],
    secret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.push(endpoint);
  appendAudit(state, 'WEBHOOK_REGISTERED', actor, { webhookId: endpoint.id, url: endpoint.url });
  return endpoint;
}

function rotateWebhookSecret(state, webhookId, actor, graceSeconds = 3600) {
  const endpoint = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!endpoint) {
    const err = new Error(`Webhook ${webhookId} not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  endpoint.previousSecret = endpoint.secret;
  endpoint.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  endpoint.previousSecretExpiresAt = new Date(Date.now() + Number(graceSeconds || 3600) * 1000).toISOString();
  appendAudit(state, 'WEBHOOK_SECRET_ROTATED', actor, {
    webhookId: endpoint.id,
    graceUntil: endpoint.previousSecretExpiresAt,
  });
  return {
    id: endpoint.id,
    secret: endpoint.secret,
    previousSecretExpiresAt: endpoint.previousSecretExpiresAt,
  };
}

function deliverHttp(urlStr, headers, bodyStr) {
  return new Promise((resolve) => {
    try {
      const parsed = new URL(urlStr);
      const transport = parsed.protocol === 'https:' ? https : http;
      const req = transport.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: parsed.pathname + parsed.search,
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(bodyStr),
            ...headers,
          },
          timeout: 4000,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            resolve({
              ok: res.statusCode >= 200 && res.statusCode < 300,
              statusCode: res.statusCode,
              responseBody: Buffer.concat(chunks).toString('utf8').slice(0, 500),
            });
          });
        }
      );
      req.on('timeout', () => {
        req.destroy();
        resolve({ ok: false, statusCode: 0, error: 'TIMEOUT' });
      });
      req.on('error', (err) => {
        resolve({ ok: false, statusCode: 0, error: err.message });
      });
      req.write(bodyStr);
      req.end();
    } catch (err) {
      resolve({ ok: false, statusCode: 0, error: err.message });
    }
  });
}

async function sendToEndpoint(state, endpoint, eventName, payload, options = {}) {
  const check = validateOutboundUrl(endpoint.url, { allowLoopback: Boolean(options.allowLoopback) });
  if (!check.valid) {
    return {
      id: generateId('del'),
      webhookId: endpoint.id,
      event: eventName,
      url: endpoint.url,
      ok: false,
      statusCode: 0,
      error: check.code,
      payload,
      deliveredAt: new Date().toISOString(),
    };
  }
  const timestamp = String(Math.floor(Date.now() / 1000));
  const bodyStr = JSON.stringify({ event: eventName, timestamp, data: payload });
  const sigCurrent = signPayload(endpoint.secret, timestamp, bodyStr);
  const sigHeaderParts = [`t=${timestamp}`, `v1=${sigCurrent}`];
  if (
    endpoint.previousSecret &&
    endpoint.previousSecretExpiresAt &&
    Date.now() < Date.parse(endpoint.previousSecretExpiresAt)
  ) {
    const sigPrev = signPayload(endpoint.previousSecret, timestamp, bodyStr);
    sigHeaderParts.push(`v1_prev=${sigPrev}`);
  }
  const headers = {
    'X-eIDASForge-Event': eventName,
    'X-eIDASForge-Timestamp': timestamp,
    'X-eIDASForge-Signature': sigHeaderParts.join(','),
  };
  const result = await deliverHttp(endpoint.url, headers, bodyStr);
  const delivery = {
    id: generateId('del'),
    webhookId: endpoint.id,
    event: eventName,
    url: endpoint.url,
    ok: result.ok,
    statusCode: result.statusCode,
    error: result.error || null,
    responseBody: result.responseBody || '',
    payload,
    deliveredAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.push(delivery);
  if (state.webhookDeliveries.length > 200) {
    state.webhookDeliveries = state.webhookDeliveries.slice(-200);
  }
  return delivery;
}

async function dispatchEvent(state, eventName, payload, options = {}) {
  const endpoints = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const deliveries = [];
  for (const ep of endpoints) {
    const del = await sendToEndpoint(state, ep, eventName, payload, options);
    deliveries.push(del);
  }
  return deliveries;
}

async function replayDelivery(state, deliveryId, actor, options = {}) {
  const original = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!original) {
    const err = new Error(`Webhook delivery ${deliveryId} not found`);
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const endpoint = (state.webhooks || []).find((w) => w.id === original.webhookId);
  if (!endpoint) {
    const err = new Error(`Webhook endpoint ${original.webhookId} not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await sendToEndpoint(state, endpoint, original.event, original.payload, options);
  appendAudit(state, 'WEBHOOK_DELIVERY_REPLAYED', actor, {
    originalDeliveryId: deliveryId,
    replayedDeliveryId: replayed.id,
    ok: replayed.ok,
  });
  return replayed;
}

module.exports = {
  signPayload,
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
};
