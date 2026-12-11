'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, validateOutboundUrl, appendAudit } = require('./security');

function computeWebhookSignature(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

function createWebhookEndpoint(state, actor, input, options = {}) {
  const url = validateOutboundUrl(input.url, { allowLocalhost: options.allowLocalhost });
  const events = Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'];
  const ep = {
    id: randomId('wh'),
    name: String(input.name || 'Compliance Webhook').trim(),
    url,
    events,
    secret: input.secret || `pfwh_${crypto.randomBytes(20).toString('hex')}`,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: input.active !== false,
    createdBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.push(ep);
  appendAudit(state, actor, 'webhook.created', ep.id, { url: ep.url, events: ep.events });
  return ep;
}

function rotateWebhookSecret(state, actor, webhookId) {
  const ep = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!ep) {
    const err = new Error('Webhook endpoint not found');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  ep.previousSecret = ep.secret;
  ep.previousSecretExpiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  ep.secret = `pfwh_${crypto.randomBytes(20).toString('hex')}`;
  appendAudit(state, actor, 'webhook.secret_rotated', ep.id, { previousSecretExpiresAt: ep.previousSecretExpiresAt });
  return ep;
}

function postSignedJson(urlStr, headers, bodyStr, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const parsed = new URL(urlStr);
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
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
        timeout: timeoutMs,
      },
      (res) => {
        let chunks = '';
        res.on('data', (d) => { chunks += d; });
        res.on('end', () => resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, statusCode: res.statusCode, body: chunks.slice(0, 500) }));
      }
    );
    req.on('error', (err) => resolve({ ok: false, statusCode: 0, error: err.message }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, statusCode: 0, error: 'TIMEOUT' });
    });
    req.write(bodyStr);
    req.end();
  });
}

async function deliverSingleWebhook(state, ep, eventName, payload, options = {}) {
  const deliveryId = randomId('whd');
  const timestamp = String(Math.floor(Date.now() / 1000));
  const envelope = {
    id: deliveryId,
    event: eventName,
    product: 'PayrollForge',
    timestamp,
    data: payload,
  };
  const bodyStr = JSON.stringify(envelope);
  const sigPrimary = computeWebhookSignature(ep.secret, timestamp, bodyStr);
  const sigs = [`v1=${sigPrimary}`];
  if (ep.previousSecret && ep.previousSecretExpiresAt && Date.parse(ep.previousSecretExpiresAt) > Date.now()) {
    sigs.push(`v1=${computeWebhookSignature(ep.previousSecret, timestamp, bodyStr)}`);
  }

  let result;
  try {
    validateOutboundUrl(ep.url, { allowLocalhost: options.allowLocalhost });
    result = await postSignedJson(
      ep.url,
      {
        'X-PayrollForge-Event': eventName,
        'X-PayrollForge-Delivery': deliveryId,
        'X-PayrollForge-Timestamp': timestamp,
        'X-PayrollForge-Signature': sigs.join(','),
      },
      bodyStr
    );
  } catch (err) {
    result = { ok: false, statusCode: 0, error: err.code || err.message };
  }

  const logEntry = {
    id: deliveryId,
    webhookId: ep.id,
    url: ep.url,
    event: eventName,
    payload,
    timestamp,
    signatureHeader: sigs.join(','),
    status: result.ok ? 'DELIVERED' : 'FAILED',
    httpStatus: result.statusCode || 0,
    error: result.error || null,
    attemptedAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.unshift(logEntry);
  if (state.webhookDeliveries.length > 200) state.webhookDeliveries.length = 200;
  return logEntry;
}

async function dispatchEvent(state, eventName, payload, options = {}) {
  const endpoints = (state.webhooks || []).filter(
    (ep) => ep.active && (ep.events.includes('*') || ep.events.includes(eventName))
  );
  const results = [];
  for (const ep of endpoints) {
    results.push(await deliverSingleWebhook(state, ep, eventName, payload, options));
  }
  return results;
}

async function replayDelivery(state, actor, deliveryId, options = {}) {
  const orig = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error('Webhook delivery not found');
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const ep = (state.webhooks || []).find((w) => w.id === orig.webhookId);
  if (!ep) {
    const err = new Error('Webhook endpoint no longer exists');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverSingleWebhook(state, ep, orig.event, orig.payload, options);
  appendAudit(state, actor, 'webhook.replayed', replayed.id, { originalDeliveryId: deliveryId, webhookId: ep.id, status: replayed.status });
  return replayed;
}

module.exports = {
  computeWebhookSignature,
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
};
