'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const {
  randomId,
  sanitizeObject,
  validateOutboundUrl,
  actorLabel,
} = require('./security');

function signWebhookPayload(rawBody, activeSecret, previousSecret = null, timestampSec = Math.floor(Date.now() / 1000)) {
  const sigInput = `${timestampSec}.${rawBody}`;
  const v1 = crypto.createHmac('sha256', String(activeSecret)).update(sigInput).digest('hex');
  let header = `t=${timestampSec},v1=${v1}`;
  if (previousSecret) {
    const v0 = crypto.createHmac('sha256', String(previousSecret)).update(sigInput).digest('hex');
    header += `,v0=${v0}`;
  }
  return header;
}

function registerWebhook(store, rawInput, actor = 'system', { allowLocalhost = false } = {}) {
  const input = sanitizeObject(rawInput || {});
  const urlCheck = validateOutboundUrl(input.url, { allowLocalhost });
  if (!urlCheck.ok) {
    return { ok: false, status: 400, code: urlCheck.code, error: urlCheck.error };
  }

  const events = Array.isArray(input.events) && input.events.length > 0
    ? input.events.map((e) => String(e).trim())
    : ['*'];

  const now = new Date().toISOString();
  const webhook = {
    id: randomId('whk', 6),
    label: String(input.label || 'Procurement Webhook').trim(),
    url: urlCheck.url,
    events,
    activeSecret: `afwh_${crypto.randomBytes(24).toString('hex')}`,
    previousSecret: null,
    previousSecretExpiresAt: null,
    enabled: input.enabled !== false,
    allowLocalhost: Boolean(allowLocalhost),
    createdAt: now,
    updatedAt: now,
    createdBy: actorLabel(actor),
  };

  store.state.webhooks.push(webhook);
  store.appendAudit({
    action: 'webhook.registered',
    actor,
    resourceType: 'webhook',
    resourceId: webhook.id,
    details: { label: webhook.label, events },
  });

  return { ok: true, webhook, secret: webhook.activeSecret };
}

function rotateWebhookSecret(store, webhookId, actor = 'system', { graceHours = 24 } = {}) {
  const wh = store.state.webhooks.find((w) => w.id === webhookId);
  if (!wh) {
    return { ok: false, status: 404, code: 'WEBHOOK_NOT_FOUND', error: `Webhook "${webhookId}" not found` };
  }
  wh.previousSecret = wh.activeSecret;
  wh.previousSecretExpiresAt = new Date(Date.now() + graceHours * 3600 * 1000).toISOString();
  wh.activeSecret = `afwh_${crypto.randomBytes(24).toString('hex')}`;
  wh.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'webhook.secret_rotated',
    actor,
    resourceType: 'webhook',
    resourceId: wh.id,
    details: { graceHours },
  });

  return { ok: true, webhook: summarizeWebhook(wh), activeSecret: wh.activeSecret, previousSecretExpiresAt: wh.previousSecretExpiresAt };
}

function sendHttpPost(targetUrl, bodyStr, headers, timeoutMs = 4000) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch (err) {
      resolve({ ok: false, statusCode: 0, error: err.message });
      return;
    }
    const client = parsed.protocol === 'https:' ? https : http;
    const req = client.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(bodyStr, 'utf8'),
          ...headers,
        },
        timeout: timeoutMs,
      },
      (res) => {
        let chunks = '';
        res.on('data', (d) => {
          if (chunks.length < 2048) chunks += d.toString('utf8');
        });
        res.on('end', () => {
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            statusCode: res.statusCode,
            responsePreview: chunks.slice(0, 300),
          });
        });
      },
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

async function deliverToWebhook(store, wh, eventName, payload, { isReplay = false, allowLocalhost = false } = {}) {
  const urlCheck = validateOutboundUrl(wh.url, { allowLocalhost: allowLocalhost || wh.allowLocalhost });
  if (!urlCheck.ok) {
    return { ok: false, status: 400, code: urlCheck.code, error: urlCheck.error };
  }

  const deliveryId = randomId('dlv', 6);
  const envelope = {
    id: deliveryId,
    event: eventName,
    timestamp: new Date().toISOString(),
    replay: isReplay,
    data: payload,
  };
  const rawBody = JSON.stringify(envelope);
  const hasActivePrev = wh.previousSecret && (!wh.previousSecretExpiresAt || new Date(wh.previousSecretExpiresAt).getTime() > Date.now());
  const sigHeader = signWebhookPayload(rawBody, wh.activeSecret, hasActivePrev ? wh.previousSecret : null);

  const result = await sendHttpPost(wh.url, rawBody, {
    'X-ApprovalForge-Event': eventName,
    'X-ApprovalForge-Delivery': deliveryId,
    'X-ApprovalForge-Signature': sigHeader,
  });

  const record = {
    id: deliveryId,
    webhookId: wh.id,
    event: eventName,
    url: wh.url,
    payload,
    status: result.ok ? 'delivered' : 'failed',
    statusCode: result.statusCode || 0,
    error: result.error || null,
    isReplay,
    deliveredAt: new Date().toISOString(),
  };

  store.state.webhookDeliveries.push(record);
  if (store.state.webhookDeliveries.length > 200) {
    store.state.webhookDeliveries.shift();
  }
  return record;
}

async function dispatchWebhookEvent(store, eventName, payload, { allowLocalhost = false } = {}) {
  const matching = (store.state.webhooks || []).filter(
    (w) => w.enabled && (w.events.includes('*') || w.events.includes(eventName)),
  );
  const deliveries = [];
  for (const wh of matching) {
    // eslint-disable-next-line no-await-in-loop
    const rec = await deliverToWebhook(store, wh, eventName, payload, { allowLocalhost });
    deliveries.push(rec);
  }
  return deliveries;
}

async function replayDelivery(store, deliveryId, actor = 'system', { allowLocalhost = false } = {}) {
  const existing = store.state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!existing) {
    return { ok: false, status: 404, code: 'DELIVERY_NOT_FOUND', error: `Delivery "${deliveryId}" not found` };
  }
  const wh = store.state.webhooks.find((w) => w.id === existing.webhookId);
  if (!wh) {
    return { ok: false, status: 404, code: 'WEBHOOK_NOT_FOUND', error: `Webhook "${existing.webhookId}" not found` };
  }
  const delivery = await deliverToWebhook(store, wh, existing.event, existing.payload, { isReplay: true, allowLocalhost });
  store.appendAudit({
    action: 'webhook.replayed',
    actor,
    resourceType: 'webhook_delivery',
    resourceId: delivery.id,
    details: { originalDeliveryId: deliveryId, status: delivery.status },
  });
  return { ok: true, delivery };
}

function summarizeWebhook(wh) {
  return {
    id: wh.id,
    label: wh.label,
    url: wh.url,
    events: wh.events,
    enabled: wh.enabled,
    hasPreviousSecret: Boolean(wh.previousSecret),
    previousSecretExpiresAt: wh.previousSecretExpiresAt,
    createdAt: wh.createdAt,
    updatedAt: wh.updatedAt,
    createdBy: wh.createdBy,
  };
}

module.exports = {
  signWebhookPayload,
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  replayDelivery,
  summarizeWebhook,
};
