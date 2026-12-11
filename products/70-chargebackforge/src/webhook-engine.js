'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, actorLabel, validateOutboundUrl, appendAudit } = require('./security');

function signWebhookPayload(rawBody, secret, prevSecret, timestampSec) {
  const ts = timestampSec || Math.floor(Date.now() / 1000);
  const sigInput = `${ts}.${rawBody}`;
  const v1 = crypto.createHmac('sha256', secret).update(sigInput).digest('hex');
  let header = `t=${ts},v1=${v1}`;
  if (prevSecret) {
    const v1Prev = crypto.createHmac('sha256', prevSecret).update(sigInput).digest('hex');
    header += `,v1_prev=${v1Prev}`;
  }
  return { timestampSec: ts, header };
}

function verifyWebhookSignature(rawBody, sigHeader, secret, toleranceSec = 300) {
  if (!sigHeader || typeof sigHeader !== 'string') {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADER' };
  }
  const parts = {};
  for (const seg of sigHeader.split(',')) {
    const idx = seg.indexOf('=');
    if (idx === -1) continue;
    parts[seg.slice(0, idx).trim()] = seg.slice(idx + 1).trim();
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const sigInput = `${ts}.${rawBody}`;
  const expected = crypto.createHmac('sha256', secret).update(sigInput).digest('hex');
  const candidates = [parts.v1, parts.v1_prev].filter(Boolean);
  for (const cand of candidates) {
    const a = Buffer.from(cand, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return { valid: true, timestampSec: ts };
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function registerWebhook(state, { url, events = ['*'], description = '', allowLoopback = false }, actor) {
  const check = validateOutboundUrl(url, { allowLoopback });
  if (!check.ok) {
    const err = new Error(check.reason);
    err.status = 400;
    err.code = check.code;
    throw err;
  }
  const webhook = {
    id: randomId('whk', 6),
    url: check.url,
    events: Array.isArray(events) && events.length > 0 ? events.map(String) : ['*'],
    description: String(description || ''),
    secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
    previousSecret: null,
    active: true,
    allowLoopback: Boolean(allowLoopback),
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  state.webhooks.push(webhook);
  appendAudit(state, {
    actor,
    action: 'WEBHOOK_REGISTERED',
    resourceType: 'webhook',
    resourceId: webhook.id,
    details: { url: webhook.url, events: webhook.events },
  });
  return webhook;
}

function rotateWebhookSecret(state, webhookId, actor) {
  const wh = state.webhooks.find((w) => w.id === webhookId);
  if (!wh) {
    const err = new Error(`Webhook not found: ${webhookId}`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  wh.previousSecret = wh.secret;
  wh.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  wh.rotatedAt = new Date().toISOString();
  appendAudit(state, {
    actor,
    action: 'WEBHOOK_SECRET_ROTATED',
    resourceType: 'webhook',
    resourceId: wh.id,
    details: { rotatedAt: wh.rotatedAt },
  });
  return { id: wh.id, secret: wh.secret, hasPreviousSecret: Boolean(wh.previousSecret), rotatedAt: wh.rotatedAt };
}

function postJson(urlStr, rawBody, headers, timeoutMs = 4000) {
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
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(rawBody, 'utf8'),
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
            responseSnippet: Buffer.concat(chunks).toString('utf8').slice(0, 200),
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
    req.write(rawBody);
    req.end();
  });
}

async function deliverWebhook(state, wh, eventType, payload) {
  const check = validateOutboundUrl(wh.url, { allowLoopback: wh.allowLoopback });
  if (!check.ok) {
    return { ok: false, error: check.code };
  }
  const deliveryId = randomId('whd', 6);
  const envelope = {
    id: deliveryId,
    event: eventType,
    occurredAt: new Date().toISOString(),
    data: payload,
  };
  const rawBody = JSON.stringify(envelope);
  const sig = signWebhookPayload(rawBody, wh.secret, wh.previousSecret);
  const result = await postJson(wh.url, rawBody, {
    'X-ChargebackForge-Event': eventType,
    'X-ChargebackForge-Delivery': deliveryId,
    'X-ChargebackForge-Signature': sig.header,
  });

  const record = {
    id: deliveryId,
    webhookId: wh.id,
    url: wh.url,
    event: eventType,
    payload,
    status: result.ok ? 'DELIVERED' : 'FAILED',
    statusCode: result.statusCode,
    error: result.error || null,
    deliveredAt: new Date().toISOString(),
  };
  state.webhookDeliveries.push(record);
  if (state.webhookDeliveries.length > 200) {
    state.webhookDeliveries = state.webhookDeliveries.slice(-200);
  }
  return record;
}

async function dispatchEvent(state, eventType, payload) {
  const matching = state.webhooks.filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const results = [];
  for (const wh of matching) {
    const rec = await deliverWebhook(state, wh, eventType, payload);
    results.push(rec);
  }
  return results;
}

async function replayDelivery(state, deliveryId, actor) {
  const orig = state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error(`Webhook delivery not found: ${deliveryId}`);
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const wh = state.webhooks.find((w) => w.id === orig.webhookId);
  if (!wh) {
    const err = new Error(`Webhook endpoint no longer exists: ${orig.webhookId}`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverWebhook(state, wh, orig.event, orig.payload);
  appendAudit(state, {
    actor,
    action: 'WEBHOOK_DELIVERY_REPLAYED',
    resourceType: 'webhook_delivery',
    resourceId: replayed.id,
    details: { originalDeliveryId: orig.id, status: replayed.status },
  });
  return replayed;
}

module.exports = {
  signWebhookPayload,
  verifyWebhookSignature,
  registerWebhook,
  rotateWebhookSecret,
  deliverWebhook,
  dispatchEvent,
  replayDelivery,
};
