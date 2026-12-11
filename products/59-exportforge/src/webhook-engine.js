'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const {
  randomId,
  validateOutboundUrl,
  signWebhookPayload,
  actorLabel,
} = require('./security');

function registerWebhook(store, {
  name,
  url,
  events = ['*'],
  format = 'json',
  allowLocalhost = false,
  actor = 'system',
}) {
  const check = validateOutboundUrl(url, { allowLocalhost });
  if (!check.valid) {
    const err = new Error(check.reason || 'Webhook URL blocked by SSRF guard');
    err.statusCode = 400;
    err.code = check.code || 'SSRF_BLOCKED';
    throw err;
  }
  const secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: randomId('wh', 6),
    name: String(name || 'Export Webhook').trim(),
    url: check.url,
    events: Array.isArray(events) && events.length > 0 ? events.map(String) : ['*'],
    format: ['json', 'slack', 'discord'].includes(String(format)) ? String(format) : 'json',
    active: true,
    secret,
    previousSecret: null,
    rotatedAt: null,
    allowLocalhost: Boolean(allowLocalhost),
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  store.state.webhooks.push(hook);
  store.appendAudit({
    action: 'webhook.registered',
    actor,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { url: hook.url, events: hook.events, format: hook.format },
  });
  store.save();
  return hook;
}

function rotateWebhookSecret(store, webhookId, actor = 'system') {
  const hook = store.state.webhooks.find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  hook.previousSecret = hook.secret;
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.rotatedAt = new Date().toISOString();
  store.appendAudit({
    action: 'webhook.secret_rotated',
    actor,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { rotatedAt: hook.rotatedAt },
  });
  store.save();
  return {
    id: hook.id,
    secret: hook.secret,
    previousSecret: hook.previousSecret,
    rotatedAt: hook.rotatedAt,
  };
}

function buildPayloadBody(hook, event, data) {
  if (hook.format === 'slack') {
    return JSON.stringify({
      text: `[ExportForge] ${event}: ${JSON.stringify(data).slice(0, 300)}`,
      event,
      data,
    });
  }
  if (hook.format === 'discord') {
    return JSON.stringify({
      content: `**[ExportForge]** \`${event}\` — ${JSON.stringify(data).slice(0, 300)}`,
      event,
      data,
    });
  }
  return JSON.stringify({
    id: randomId('evt', 6),
    event,
    timestamp: new Date().toISOString(),
    data,
  });
}

function postRawHttp(urlStr, headers, bodyStr, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const parsed = new URL(urlStr);
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(bodyStr, 'utf8'),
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
            responseBody: Buffer.concat(chunks).toString('utf8').slice(0, 400),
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
  });
}

async function deliverSingleWebhook(store, hook, event, data, { isReplay = false, replayedFromId = null } = {}) {
  const check = validateOutboundUrl(hook.url, { allowLocalhost: hook.allowLocalhost });
  const delivery = {
    id: randomId('del', 6),
    webhookId: hook.id,
    url: hook.url,
    event,
    isReplay,
    replayedFromId,
    timestamp: new Date().toISOString(),
    status: 'pending',
    statusCode: 0,
    error: null,
    payload: data,
  };

  if (!check.valid) {
    delivery.status = 'blocked';
    delivery.error = check.code;
    store.state.webhookDeliveries.push(delivery);
    store.save();
    return delivery;
  }

  const rawBody = buildPayloadBody(hook, event, data);
  const tsSec = Math.floor(Date.now() / 1000);
  const sigHeader = signWebhookPayload(rawBody, tsSec, hook.secret, hook.previousSecret);
  const result = await postRawHttp(hook.url, {
    'X-ExportForge-Event': event,
    'X-ExportForge-Delivery': delivery.id,
    'X-ExportForge-Signature': sigHeader,
  }, rawBody);

  delivery.status = result.ok ? 'delivered' : 'failed';
  delivery.statusCode = result.statusCode || 0;
  delivery.error = result.error || null;
  store.state.webhookDeliveries.push(delivery);
  if (store.state.webhookDeliveries.length > 500) {
    store.state.webhookDeliveries = store.state.webhookDeliveries.slice(-500);
  }
  store.save();
  return delivery;
}

async function emitWebhookEvent(store, event, data) {
  const hooks = store.state.webhooks.filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(event))
  );
  const results = [];
  for (const hook of hooks) {
    results.push(await deliverSingleWebhook(store, hook, event, data));
  }
  return results;
}

async function replayDelivery(store, deliveryId, actor = 'system') {
  const orig = store.state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error('Webhook delivery not found');
    err.statusCode = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const hook = store.state.webhooks.find((w) => w.id === orig.webhookId);
  if (!hook) {
    const err = new Error('Webhook endpoint no longer exists');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverSingleWebhook(store, hook, orig.event, orig.payload, {
    isReplay: true,
    replayedFromId: orig.id,
  });
  store.appendAudit({
    action: 'webhook.delivery_replayed',
    actor,
    resourceType: 'webhook_delivery',
    resourceId: replayed.id,
    details: { replayedFromId: orig.id, status: replayed.status },
  });
  store.save();
  return replayed;
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  deliverSingleWebhook,
  replayDelivery,
};
