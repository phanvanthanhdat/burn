'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const {
  randomId,
  sanitizeObject,
  validateOutboundUrl,
  signWebhookPayload,
} = require('./security');

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.label || actor.id || 'system');
}

function registerWebhook(store, rawInput, actor = 'system', opts = {}) {
  const input = sanitizeObject(rawInput || {});
  const urlCheck = validateOutboundUrl(input.url, { allowLocalhost: Boolean(opts.allowLocalhost) });
  if (!urlCheck.ok) {
    return { ok: false, status: 400, code: urlCheck.code, error: urlCheck.reason };
  }
  const events = Array.isArray(input.events) && input.events.length > 0
    ? input.events.map(String)
    : ['*'];
  const secret = input.secret ? String(input.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: randomId('whk', 8),
    name: String(input.name || 'ImportForge Webhook').slice(0, 120),
    url: urlCheck.normalizedUrl,
    events,
    format: ['json', 'slack', 'discord'].includes(input.format) ? input.format : 'json',
    active: input.active !== false,
    secret,
    previousSecret: null,
    secretRotatedAt: null,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  store.state.webhooks.push(hook);
  store.appendAudit({
    action: 'webhook.registered',
    actor,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { url: hook.url, events: hook.events },
  });
  return { ok: true, webhook: hook };
}

function rotateWebhookSecret(store, webhookId, actor = 'system') {
  const hook = store.state.webhooks.find((w) => w.id === webhookId);
  if (!hook) {
    return { ok: false, status: 404, code: 'WEBHOOK_NOT_FOUND', error: `Webhook "${webhookId}" not found` };
  }
  hook.previousSecret = hook.secret;
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.secretRotatedAt = new Date().toISOString();
  store.appendAudit({
    action: 'webhook.secret_rotated',
    actor,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { rotatedAt: hook.secretRotatedAt },
  });
  return { ok: true, webhook: hook };
}

function formatWebhookBody(hook, eventType, payload) {
  if (hook.format === 'slack') {
    return JSON.stringify({
      text: `[ImportForge] ${eventType}: ${payload.blueprintKey || ''} (${payload.commitId || payload.sessionId || ''})`,
      event: eventType,
      data: payload,
    });
  }
  if (hook.format === 'discord') {
    return JSON.stringify({
      content: `[ImportForge] **${eventType}** — ${payload.blueprintKey || 'workspace'}`,
      event: eventType,
      data: payload,
    });
  }
  return JSON.stringify({
    id: randomId('evt', 8),
    event: eventType,
    timestamp: new Date().toISOString(),
    data: payload,
  });
}

function sendHttpRequest(urlStr, bodyStr, headers, timeoutMs = 4000) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      return resolve({ ok: false, statusCode: 0, error: err.message });
    }
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request({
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
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const respText = Buffer.concat(chunks).toString('utf8').slice(0, 500);
        resolve({
          ok: res.statusCode >= 200 && res.statusCode < 300,
          statusCode: res.statusCode,
          responsePreview: respText,
        });
      });
    });
    req.on('timeout', () => {
      req.destroy(new Error('TIMEOUT'));
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message });
    });
    req.write(bodyStr);
    req.end();
  });
}

async function deliverSingleWebhook(store, hook, eventType, payload, opts = {}) {
  const urlCheck = validateOutboundUrl(hook.url, { allowLocalhost: Boolean(opts.allowLocalhost) });
  const deliveryId = randomId('dlv', 8);
  const bodyStr = formatWebhookBody(hook, eventType, payload);
  const ts = Math.floor(Date.now() / 1000);
  const sigHeader = signWebhookPayload(hook.secret, ts, bodyStr, hook.previousSecret);

  if (!urlCheck.ok) {
    const failed = {
      id: deliveryId,
      webhookId: hook.id,
      eventType,
      url: hook.url,
      status: 'blocked_ssrf',
      statusCode: 0,
      error: urlCheck.reason,
      bodyStr,
      deliveredAt: new Date().toISOString(),
    };
    store.state.webhookDeliveries.push(failed);
    store.save();
    return failed;
  }

  const res = await sendHttpRequest(hook.url, bodyStr, {
    'X-ImportForge-Event': eventType,
    'X-ImportForge-Delivery': deliveryId,
    'X-ImportForge-Signature': sigHeader,
  });

  const record = {
    id: deliveryId,
    webhookId: hook.id,
    eventType,
    url: hook.url,
    status: res.ok ? 'delivered' : 'failed',
    statusCode: res.statusCode,
    error: res.error || null,
    responsePreview: res.responsePreview || null,
    bodyStr,
    deliveredAt: new Date().toISOString(),
  };
  store.state.webhookDeliveries.push(record);
  if (store.state.webhookDeliveries.length > 500) {
    store.state.webhookDeliveries = store.state.webhookDeliveries.slice(-500);
  }
  store.save();
  return record;
}

async function dispatchWebhookEvent(store, eventType, payload, opts = {}) {
  const matching = (store.state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const results = [];
  for (const hook of matching) {
    const rec = await deliverSingleWebhook(store, hook, eventType, payload, opts);
    results.push(rec);
  }
  return results;
}

async function replayDelivery(store, deliveryId, actor = 'system', opts = {}) {
  const prev = store.state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!prev) {
    return { ok: false, status: 404, code: 'DELIVERY_NOT_FOUND', error: `Delivery "${deliveryId}" not found` };
  }
  const hook = store.state.webhooks.find((w) => w.id === prev.webhookId);
  if (!hook) {
    return { ok: false, status: 404, code: 'WEBHOOK_NOT_FOUND', error: `Webhook "${prev.webhookId}" not found` };
  }
  let parsedData = {};
  try {
    const parsed = JSON.parse(prev.bodyStr || '{}');
    parsedData = parsed.data || parsed;
  } catch {
    parsedData = {};
  }
  const delivery = await deliverSingleWebhook(store, hook, prev.eventType, parsedData, opts);
  store.appendAudit({
    action: 'webhook.replayed',
    actor,
    resourceType: 'webhook_delivery',
    resourceId: delivery.id,
    details: { originalDeliveryId: deliveryId, status: delivery.status },
  });
  return { ok: true, delivery };
}

function summarizeWebhook(hook) {
  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    events: hook.events,
    format: hook.format,
    active: hook.active,
    secretHint: hook.secret ? `${hook.secret.slice(0, 10)}...${hook.secret.slice(-4)}` : null,
    hasPreviousSecret: Boolean(hook.previousSecret),
    secretRotatedAt: hook.secretRotatedAt,
    createdAt: hook.createdAt,
    createdBy: hook.createdBy,
  };
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  replayDelivery,
  summarizeWebhook,
};
