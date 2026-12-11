'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { validateOutboundUrl, appendAudit, actorLabel } = require('./security');

function registerWebhook(state, input, actor = 'system', options = {}) {
  const check = validateOutboundUrl(input.url, options);
  if (!check.allowed) {
    const err = new Error(check.reason);
    err.status = 400;
    err.code = check.code;
    throw err;
  }
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  const wh = {
    id: `whk_${crypto.randomBytes(5).toString('hex')}`,
    url: check.url,
    events: Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'],
    importerId: input.importerId || null,
    active: true,
    secret: `whsec_${crypto.randomBytes(24).toString('hex')}`,
    previousSecret: null,
    rotatedAt: null,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.webhooks.push(wh);
  appendAudit(state, {
    action: 'webhook.registered',
    actor,
    importerId: wh.importerId,
    targetId: wh.id,
    details: { url: wh.url, events: wh.events },
  });
  return wh;
}

function rotateWebhookSecret(state, webhookId, actor = 'system') {
  const wh = (state.webhooks || []).find((w) => w.id === webhookId);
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
    action: 'webhook.secret_rotated',
    actor,
    importerId: wh.importerId,
    targetId: wh.id,
    details: { rotatedAt: wh.rotatedAt },
  });
  return {
    id: wh.id,
    secret: wh.secret,
    hasPreviousSecret: Boolean(wh.previousSecret),
    rotatedAt: wh.rotatedAt,
  };
}

function signWebhookPayload(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

function buildSignatureHeader(wh, timestamp, rawBody) {
  const sigs = [`v1=${signWebhookPayload(wh.secret, timestamp, rawBody)}`];
  if (wh.previousSecret) {
    sigs.push(`v1_prev=${signWebhookPayload(wh.previousSecret, timestamp, rawBody)}`);
  }
  return `t=${timestamp},${sigs.join(',')}`;
}

function sendHttpPost(urlStr, headers, body) {
  return new Promise((resolve) => {
    const parsed = new URL(urlStr);
    const client = parsed.protocol === 'https:' ? https : http;
    const req = client.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(body, 'utf8'),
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
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message });
    });
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, statusCode: 0, error: 'TIMEOUT' });
    });
    req.write(body);
    req.end();
  });
}

async function dispatchEvent(state, eventType, payload, options = {}) {
  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  const targets = (state.webhooks || []).filter((w) => {
    if (!w.active) return false;
    if (w.importerId && payload && payload.importerId && w.importerId !== payload.importerId) return false;
    return w.events.includes('*') || w.events.includes(eventType);
  });

  const results = [];
  for (const wh of targets) {
    const check = validateOutboundUrl(wh.url, options);
    const deliveryId = `dlv_${crypto.randomBytes(5).toString('hex')}`;
    const ts = String(Math.floor(Date.now() / 1000));
    const envelope = {
      id: deliveryId,
      event: eventType,
      ts,
      data: payload,
    };
    const rawBody = JSON.stringify(envelope);
    const sigHeader = buildSignatureHeader(wh, ts, rawBody);

    let outcome;
    if (!check.allowed) {
      outcome = { ok: false, statusCode: 0, error: check.code };
    } else {
      outcome = await sendHttpPost(
        wh.url,
        {
          'X-TariffForge-Event': eventType,
          'X-TariffForge-Delivery': deliveryId,
          'X-TariffForge-Signature': sigHeader,
        },
        rawBody
      );
    }

    const record = {
      id: deliveryId,
      webhookId: wh.id,
      url: wh.url,
      eventType,
      payload,
      status: outcome.ok ? 'DELIVERED' : 'FAILED',
      statusCode: outcome.statusCode,
      error: outcome.error || null,
      attempts: 1,
      ts: new Date().toISOString(),
    };
    state.webhookDeliveries.push(record);
    results.push(record);
  }
  if (state.webhookDeliveries.length > 200) {
    state.webhookDeliveries = state.webhookDeliveries.slice(-200);
  }
  return results;
}

async function replayDelivery(state, deliveryId, actor = 'system', options = {}) {
  const delivery = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!delivery) {
    const err = new Error(`Webhook delivery not found: ${deliveryId}`);
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const wh = (state.webhooks || []).find((w) => w.id === delivery.webhookId);
  if (!wh) {
    const err = new Error('Parent webhook not found');
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const check = validateOutboundUrl(wh.url, options);
  const ts = String(Math.floor(Date.now() / 1000));
  const rawBody = JSON.stringify({
    id: delivery.id,
    event: delivery.eventType,
    ts,
    replay: true,
    data: delivery.payload,
  });
  const sigHeader = buildSignatureHeader(wh, ts, rawBody);
  const outcome = check.allowed
    ? await sendHttpPost(
        wh.url,
        {
          'X-TariffForge-Event': delivery.eventType,
          'X-TariffForge-Delivery': delivery.id,
          'X-TariffForge-Signature': sigHeader,
          'X-TariffForge-Replay': 'true',
        },
        rawBody
      )
    : { ok: false, statusCode: 0, error: check.code };

  delivery.attempts += 1;
  delivery.status = outcome.ok ? 'DELIVERED' : 'FAILED';
  delivery.statusCode = outcome.statusCode;
  delivery.error = outcome.error || null;
  delivery.replayedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'webhook.delivery_replayed',
    actor,
    targetId: delivery.id,
    details: { status: delivery.status, statusCode: delivery.statusCode },
  });
  return delivery;
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  signWebhookPayload,
  dispatchEvent,
  replayDelivery,
};
