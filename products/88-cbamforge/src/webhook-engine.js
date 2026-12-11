'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, validateOutboundUrl, canonicalJson } = require('./security');

function signWebhookPayload(secret, timestamp, bodyString) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${bodyString}`).digest('hex');
}

function verifyWebhookSignature(secrets, timestamp, bodyString, signatureHeader) {
  const list = Array.isArray(secrets) ? secrets : [secrets];
  const sigs = String(signatureHeader || '')
    .split(',')
    .map((s) => s.trim().replace(/^v1=/, ''))
    .filter(Boolean);
  for (const secret of list.filter(Boolean)) {
    const expected = Buffer.from(signWebhookPayload(secret, timestamp, bodyString), 'hex');
    for (const candidate of sigs) {
      if (candidate.length !== expected.length * 2) continue;
      const actual = Buffer.from(candidate, 'hex');
      if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
        return true;
      }
    }
  }
  return false;
}

function registerWebhook(state, input, options = {}) {
  const check = validateOutboundUrl(input.url, { allowLoopback: options.allowLoopback });
  if (!check.allowed) {
    const err = new Error(`Webhook URL rejected: ${check.code}`);
    err.code = check.code;
    err.statusCode = 400;
    throw err;
  }
  const events = Array.isArray(input.events) && input.events.length > 0 ? input.events.map(String) : ['*'];
  const webhook = {
    id: randomId('wh'),
    url: input.url,
    events,
    secret: input.secret || `cbwh_${crypto.randomBytes(16).toString('hex')}`,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: true,
    createdAt: new Date().toISOString(),
  };
  state.webhooks.push(webhook);
  return webhook;
}

function rotateWebhookSecret(state, webhookId) {
  const wh = state.webhooks.find((w) => w.id === webhookId);
  if (!wh) {
    const err = new Error('Webhook not found');
    err.code = 'WEBHOOK_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  wh.previousSecret = wh.secret;
  wh.previousSecretExpiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
  wh.secret = `cbwh_${crypto.randomBytes(16).toString('hex')}`;
  wh.rotatedAt = new Date().toISOString();
  return wh;
}

function postJson(urlStr, headers, bodyString) {
  return new Promise((resolve) => {
    const parsed = new URL(urlStr);
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(bodyString),
          ...headers,
        },
        timeout: 4000,
      },
      (res) => {
        let chunks = '';
        res.on('data', (d) => {
          chunks += d.toString('utf8');
        });
        res.on('end', () => {
          resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, statusCode: res.statusCode, body: chunks.slice(0, 500) });
        });
      }
    );
    req.on('error', (err) => resolve({ ok: false, statusCode: 0, error: err.message }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, statusCode: 0, error: 'TIMEOUT' });
    });
    req.write(bodyString);
    req.end();
  });
}

async function deliverWebhookRecord(state, wh, eventName, payload, options = {}) {
  const check = validateOutboundUrl(wh.url, { allowLoopback: options.allowLoopback });
  const delivery = {
    id: randomId('whd'),
    webhookId: wh.id,
    event: eventName,
    url: wh.url,
    payload,
    timestamp: String(Math.floor(Date.now() / 1000)),
    createdAt: new Date().toISOString(),
    status: 'FAILED',
    statusCode: 0,
  };
  if (!check.allowed) {
    delivery.error = check.code;
    state.webhookDeliveries.push(delivery);
    return delivery;
  }
  const bodyString = canonicalJson({ event: eventName, timestamp: delivery.timestamp, data: payload });
  const sigs = [`v1=${signWebhookPayload(wh.secret, delivery.timestamp, bodyString)}`];
  if (wh.previousSecret && wh.previousSecretExpiresAt && Date.parse(wh.previousSecretExpiresAt) > Date.now()) {
    sigs.push(`v1=${signWebhookPayload(wh.previousSecret, delivery.timestamp, bodyString)}`);
  }
  const res = await postJson(
    wh.url,
    {
      'X-CBAMForge-Event': eventName,
      'X-CBAMForge-Timestamp': delivery.timestamp,
      'X-CBAMForge-Signature': sigs.join(','),
    },
    bodyString
  );
  delivery.status = res.ok ? 'DELIVERED' : 'FAILED';
  delivery.statusCode = res.statusCode;
  if (res.error) delivery.error = res.error;
  state.webhookDeliveries.push(delivery);
  if (state.webhookDeliveries.length > 250) {
    state.webhookDeliveries = state.webhookDeliveries.slice(-250);
  }
  return delivery;
}

async function emitWebhookEvent(state, eventName, payload, options = {}) {
  const targets = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const deliveries = [];
  for (const wh of targets) {
    deliveries.push(await deliverWebhookRecord(state, wh, eventName, payload, options));
  }
  return deliveries;
}

async function replayDelivery(state, deliveryId, options = {}) {
  const orig = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error('Webhook delivery not found');
    err.code = 'DELIVERY_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const wh = (state.webhooks || []).find((w) => w.id === orig.webhookId);
  if (!wh) {
    const err = new Error('Webhook endpoint not found');
    err.code = 'WEBHOOK_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  return deliverWebhookRecord(state, wh, orig.event, orig.payload, options);
}

module.exports = {
  signWebhookPayload,
  verifyWebhookSignature,
  registerWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
};
