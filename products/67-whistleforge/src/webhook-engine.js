'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, actorLabel, validateOutboundUrl, stableStringify, appendAudit } = require('./security');

function registerWebhook(state, input, actor, options = {}) {
  const check = validateOutboundUrl(input.url, options);
  if (!check.ok) {
    const err = new Error(check.error);
    err.status = 400;
    err.code = check.code;
    throw err;
  }
  const events = Array.isArray(input.events) && input.events.length > 0 ? input.events.map(String) : ['*'];
  const webhook = {
    id: randomId('whk', 6),
    name: String(input.name || 'Ethics & Compliance Webhook').trim(),
    url: check.url,
    events,
    secret: `wfwh_${crypto.randomBytes(24).toString('hex')}`,
    previousSecret: null,
    active: input.active !== false,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  state.webhooks.push(webhook);
  appendAudit(state, {
    actor,
    action: 'WEBHOOK_REGISTERED',
    resourceType: 'webhook',
    resourceId: webhook.id,
    details: { name: webhook.name, url: webhook.url, events },
  });
  return webhook;
}

function rotateWebhookSecret(state, webhookId, actor) {
  const webhook = state.webhooks.find((w) => w.id === webhookId);
  if (!webhook) {
    const err = new Error(`Webhook not found: ${webhookId}`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  webhook.previousSecret = webhook.secret;
  webhook.secret = `wfwh_${crypto.randomBytes(24).toString('hex')}`;
  webhook.rotatedAt = new Date().toISOString();
  appendAudit(state, {
    actor,
    action: 'WEBHOOK_SECRET_ROTATED',
    resourceType: 'webhook',
    resourceId: webhook.id,
    details: { rotatedAt: webhook.rotatedAt },
  });
  return webhook;
}

function signWebhookPayload(bodyText, timestamp, secret, previousSecret) {
  const sigCurrent = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${bodyText}`)
    .digest('hex');
  const parts = [`t=${timestamp}`, `v1=${sigCurrent}`];
  if (previousSecret) {
    const sigPrev = crypto
      .createHmac('sha256', previousSecret)
      .update(`${timestamp}.${bodyText}`)
      .digest('hex');
    parts.push(`v1_prev=${sigPrev}`);
  }
  return parts.join(',');
}

function verifyWebhookSignature(bodyText, headerValue, secret, toleranceSec = 300) {
  if (!headerValue || typeof headerValue !== 'string') return { valid: false, reason: 'MISSING_SIGNATURE' };
  const map = {};
  for (const part of headerValue.split(',')) {
    const idx = part.indexOf('=');
    if (idx > 0) map[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  const ts = Number(map.t);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) return { valid: false, reason: 'TIMESTAMP_OUT_OF_WINDOW' };
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${ts}.${bodyText}`)
    .digest('hex');
  const candidates = [map.v1, map.v1_prev].filter(Boolean);
  for (const cand of candidates) {
    const a = Buffer.from(cand, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function postJson(urlStr, bodyText, headers, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const parsed = new URL(urlStr);
    const transport = parsed.protocol === 'https:' ? https : http;
    const req = transport.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(bodyText, 'utf8'),
          ...headers,
        },
        timeout: timeoutMs,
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
      req.destroy(new Error('TIMEOUT'));
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message });
    });
    req.write(bodyText);
    req.end();
  });
}

async function deliverToWebhook(state, webhook, eventType, payload, options = {}) {
  const check = validateOutboundUrl(webhook.url, options);
  const deliveryId = randomId('del', 6);
  const timestamp = Math.floor(Date.now() / 1000);
  const envelope = {
    deliveryId,
    event: eventType,
    timestamp,
    data: payload,
  };
  const bodyText = stableStringify(envelope);
  if (!check.ok) {
    const failed = {
      id: deliveryId,
      webhookId: webhook.id,
      event: eventType,
      url: webhook.url,
      status: 'blocked_ssrf',
      statusCode: 0,
      error: check.code,
      payload: envelope,
      attemptedAt: new Date().toISOString(),
    };
    state.webhookDeliveries.push(failed);
    return failed;
  }

  const sigHeader = signWebhookPayload(bodyText, timestamp, webhook.secret, webhook.previousSecret);
  const result = await postJson(webhook.url, bodyText, {
    'X-WhistleForge-Event': eventType,
    'X-WhistleForge-Delivery': deliveryId,
    'X-WhistleForge-Signature': sigHeader,
  });

  const record = {
    id: deliveryId,
    webhookId: webhook.id,
    event: eventType,
    url: webhook.url,
    status: result.ok ? 'delivered' : 'failed',
    statusCode: result.statusCode || 0,
    error: result.error || null,
    responseBody: result.responseBody || '',
    payload: envelope,
    attemptedAt: new Date().toISOString(),
  };
  state.webhookDeliveries.push(record);
  if (state.webhookDeliveries.length > 200) {
    state.webhookDeliveries = state.webhookDeliveries.slice(-200);
  }
  return record;
}

async function emitWebhookEvent(state, eventType, payload, options = {}) {
  const activeHooks = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const results = [];
  for (const hook of activeHooks) {
    const rec = await deliverToWebhook(state, hook, eventType, payload, options);
    results.push(rec);
  }
  return results;
}

async function replayDelivery(state, deliveryId, actor, options = {}) {
  const prev = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!prev) {
    const err = new Error(`Webhook delivery not found: ${deliveryId}`);
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const hook = state.webhooks.find((w) => w.id === prev.webhookId);
  if (!hook) {
    const err = new Error(`Webhook not found: ${prev.webhookId}`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverToWebhook(state, hook, prev.event, prev.payload.data, options);
  appendAudit(state, {
    actor,
    action: 'WEBHOOK_DELIVERY_REPLAYED',
    resourceType: 'webhook_delivery',
    resourceId: replayed.id,
    details: { originalDeliveryId: prev.id, status: replayed.status, statusCode: replayed.statusCode },
  });
  return replayed;
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  signWebhookPayload,
  verifyWebhookSignature,
  deliverToWebhook,
  emitWebhookEvent,
  replayDelivery,
};
