'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, validateOutboundUrl, appendAudit, actorLabel } = require('./security');

function computeWebhookSignature(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

function createWebhookEndpoint(state, actor, input, options = {}) {
  const check = validateOutboundUrl(input.url, { allowLocalhost: options.allowLocalhost });
  if (!check.allowed) {
    const err = new Error(check.reason || 'Outbound webhook URL blocked by SSRF policy');
    err.status = 400;
    err.code = check.code;
    throw err;
  }
  const events = Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'];
  const ep = {
    id: randomId('wh'),
    name: String(input.name || 'Warranty Event Webhook').trim(),
    url: check.url,
    events,
    secret: input.secret || `wfwh_${crypto.randomBytes(20).toString('hex')}`,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: input.active !== false,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.push(ep);
  appendAudit(state, {
    action: 'webhook.created',
    actor,
    targetId: ep.id,
    details: { url: ep.url, events: ep.events },
  });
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
  ep.secret = `wfwh_${crypto.randomBytes(20).toString('hex')}`;
  appendAudit(state, {
    action: 'webhook.secret_rotated',
    actor,
    targetId: ep.id,
    details: { previousSecretExpiresAt: ep.previousSecretExpiresAt },
  });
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
        res.on('end', () => resolve({
          ok: res.statusCode >= 200 && res.statusCode < 300,
          statusCode: res.statusCode,
          body: chunks.slice(0, 500),
        }));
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
    product: 'WarrantyForge',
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
  const check = validateOutboundUrl(ep.url, { allowLocalhost: options.allowLocalhost });
  if (!check.allowed) {
    result = { ok: false, statusCode: 0, error: check.code };
  } else {
    result = await postSignedJson(
      check.url,
      {
        'X-WarrantyForge-Event': eventName,
        'X-WarrantyForge-Delivery': deliveryId,
        'X-WarrantyForge-Timestamp': timestamp,
        'X-WarrantyForge-Signature': sigs.join(','),
      },
      bodyStr
    );
  }

  const logEntry = {
    id: deliveryId,
    webhookId: ep.id,
    url: ep.url,
    event: eventName,
    payload,
    status: result.ok ? 'DELIVERED' : 'FAILED',
    statusCode: result.statusCode || 0,
    error: result.error || null,
    attempts: 1,
    deliveredAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.unshift(logEntry);
  if (state.webhookDeliveries.length > 200) {
    state.webhookDeliveries = state.webhookDeliveries.slice(0, 200);
  }
  return logEntry;
}

async function dispatchEvent(state, eventName, payload, options = {}) {
  const endpoints = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const results = [];
  for (const ep of endpoints) {
    const entry = await deliverSingleWebhook(state, ep, eventName, payload, options);
    results.push(entry);
  }
  return results;
}

async function replayDelivery(state, actor, deliveryId, options = {}) {
  const existing = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!existing) {
    const err = new Error('Webhook delivery not found');
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const ep = (state.webhooks || []).find((w) => w.id === existing.webhookId);
  if (!ep) {
    const err = new Error('Webhook endpoint not found');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverSingleWebhook(state, ep, existing.event, existing.payload, options);
  replayed.replayedFrom = existing.id;
  replayed.attempts = (existing.attempts || 1) + 1;
  appendAudit(state, {
    action: 'webhook.replayed',
    actor,
    targetId: replayed.id,
    details: { originalDeliveryId: existing.id, event: existing.event, status: replayed.status },
  });
  return replayed;
}

module.exports = {
  computeWebhookSignature,
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
};
