'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, validateOutboundUrl, timingSafeEqualStr } = require('./security');

function signWebhookBody(rawBody, secret, timestampSec) {
  return crypto.createHmac('sha256', secret).update(`${timestampSec}.${rawBody}`).digest('hex');
}

function verifyWebhookSignature(rawBody, headerValue, secrets, toleranceSec = 300) {
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, code: 'SIGNATURE_MISSING', error: 'Missing X-SLOForge-Signature header' };
  }
  const parts = {};
  for (const seg of headerValue.split(',')) {
    const [k, v] = seg.split('=');
    if (k && v) parts[k.trim()] = v.trim();
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts) || !parts.v1) {
    return { valid: false, code: 'SIGNATURE_MALFORMED', error: 'Malformed signature header' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, code: 'SIGNATURE_TIMESTAMP_EXPIRED', error: 'Webhook timestamp outside tolerance window' };
  }
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  const candidateSigs = [parts.v1, parts.v1_prev].filter(Boolean);
  for (const sec of secretList) {
    const expected = signWebhookBody(rawBody, sec, ts);
    if (candidateSigs.some((cand) => timingSafeEqualStr(cand, expected))) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, code: 'SIGNATURE_INVALID', error: 'HMAC signature mismatch' };
}

function registerWebhook(
  store,
  { url, events = ['*'], format = 'json', description = '', allowLocalTestWebhooks = false, actor = 'system' }
) {
  const check = validateOutboundUrl(url, { allowLocalTestWebhooks });
  if (!check.valid) {
    const err = new Error(check.error);
    err.statusCode = 400;
    err.code = check.code;
    throw err;
  }
  const secret = `sfwhsec_${crypto.randomBytes(24).toString('hex')}`;
  const webhook = {
    id: randomId('whk'),
    url: check.url,
    format: ['json', 'slack', 'discord', 'pagerduty'].includes(format) ? format : 'json',
    events: Array.isArray(events) && events.length > 0 ? events.map((e) => String(e)) : ['*'],
    description: String(description || '').slice(0, 160),
    active: true,
    secret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    createdBy: actor,
    createdAt: new Date().toISOString()
  };
  store.state.webhooks.push(webhook);
  store.appendAudit({
    action: 'webhook.registered',
    actor,
    resourceType: 'webhook',
    resourceId: webhook.id,
    details: { url: webhook.url, format: webhook.format, events: webhook.events }
  });
  store.save();
  return webhook;
}

function rotateWebhookSecret(store, webhookId, { graceHours = 24, actor = 'system' } = {}) {
  const webhook = store.state.webhooks.find((w) => w.id === webhookId);
  if (!webhook) {
    const err = new Error(`Webhook "${webhookId}" not found`);
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  webhook.previousSecret = webhook.secret;
  webhook.previousSecretExpiresAt = new Date(
    Date.now() + Math.max(1, Number(graceHours) || 24) * 3_600_000
  ).toISOString();
  webhook.secret = `sfwhsec_${crypto.randomBytes(24).toString('hex')}`;
  webhook.rotatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'webhook.secret_rotated',
    actor,
    resourceType: 'webhook',
    resourceId: webhook.id,
    details: { previousSecretExpiresAt: webhook.previousSecretExpiresAt }
  });
  store.save();
  return webhook;
}

function formatWebhookPayload(webhook, eventName, data) {
  const envelope = {
    id: randomId('evt'),
    event: eventName,
    timestamp: new Date().toISOString(),
    data
  };
  if (webhook.format === 'slack') {
    return JSON.stringify({
      text: `[SLOForge] ${eventName}`,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: `SLOForge: ${eventName}` } },
        {
          type: 'section',
          text: { type: 'mrkdwn', text: `\`\`\`${JSON.stringify(data, null, 2).slice(0, 2200)}\`\`\`` }
        }
      ]
    });
  }
  if (webhook.format === 'discord') {
    return JSON.stringify({
      content: `**[SLOForge]** \`${eventName}\``,
      embeds: [
        {
          title: eventName,
          description: `\`\`\`json\n${JSON.stringify(data, null, 2).slice(0, 1800)}\n\`\`\``,
          timestamp: envelope.timestamp
        }
      ]
    });
  }
  if (webhook.format === 'pagerduty') {
    return JSON.stringify({
      event_action: eventName.includes('resolved') ? 'resolve' : 'trigger',
      dedup_key: data.alertId || data.sloId || data.serviceSlug || envelope.id,
      payload: {
        summary: `[SLOForge] ${eventName}`,
        severity: data.severity ? String(data.severity).toLowerCase() : 'critical',
        source: 'sloforge',
        custom_details: data
      }
    });
  }
  return JSON.stringify(envelope);
}

function sendHttpPost(targetUrl, bodyStr, headers, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const parsed = new URL(targetUrl);
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(bodyStr),
          'User-Agent': 'SLOForge-Webhook/1.0',
          ...headers
        },
        timeout: timeoutMs
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const responseBody = Buffer.concat(chunks).toString('utf8').slice(0, 500);
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            statusCode: res.statusCode,
            responseBody
          });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, statusCode: 0, error: 'REQUEST_TIMEOUT' });
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message });
    });
    req.write(bodyStr);
    req.end();
  });
}

async function deliverToWebhook(store, webhook, eventName, data, { allowLocalTestWebhooks = false } = {}) {
  const check = validateOutboundUrl(webhook.url, { allowLocalTestWebhooks });
  if (!check.valid) {
    const delivery = {
      id: randomId('dlv'),
      webhookId: webhook.id,
      event: eventName,
      url: webhook.url,
      status: 'blocked_ssrf',
      statusCode: 0,
      error: check.code,
      payload: data,
      deliveredAt: new Date().toISOString()
    };
    store.state.webhookDeliveries.push(delivery);
    store.save();
    return delivery;
  }

  const rawBody = formatWebhookPayload(webhook, eventName, data);
  const ts = Math.floor(Date.now() / 1000);
  const v1 = signWebhookBody(rawBody, webhook.secret, ts);
  let sigHeader = `t=${ts},v1=${v1}`;
  if (
    webhook.previousSecret &&
    webhook.previousSecretExpiresAt &&
    Date.parse(webhook.previousSecretExpiresAt) > Date.now()
  ) {
    const v1Prev = signWebhookBody(rawBody, webhook.previousSecret, ts);
    sigHeader += `,v1_prev=${v1Prev}`;
  }

  const deliveryId = randomId('dlv');
  const res = await sendHttpPost(check.url, rawBody, {
    'X-SLOForge-Event': eventName,
    'X-SLOForge-Delivery': deliveryId,
    'X-SLOForge-Signature': sigHeader
  });

  const delivery = {
    id: deliveryId,
    webhookId: webhook.id,
    event: eventName,
    url: webhook.url,
    status: res.ok ? 'delivered' : 'failed',
    statusCode: res.statusCode,
    error: res.error || null,
    responseBody: res.responseBody || null,
    payload: data,
    deliveredAt: new Date().toISOString()
  };

  store.state.webhookDeliveries.push(delivery);
  if (store.state.webhookDeliveries.length > 250) {
    store.state.webhookDeliveries = store.state.webhookDeliveries.slice(-250);
  }
  store.save();
  return delivery;
}

async function dispatchWebhookEvent(store, eventName, data, options = {}) {
  const targets = store.state.webhooks.filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const results = [];
  for (const wh of targets) {
    const dlv = await deliverToWebhook(store, wh, eventName, data, options);
    results.push(dlv);
  }
  return results;
}

async function replayWebhookDelivery(store, deliveryId, options = {}) {
  const original = store.state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!original) {
    const err = new Error(`Webhook delivery "${deliveryId}" not found`);
    err.statusCode = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const webhook = store.state.webhooks.find((w) => w.id === original.webhookId);
  if (!webhook) {
    const err = new Error(`Webhook "${original.webhookId}" no longer exists`);
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  return deliverToWebhook(store, webhook, original.event, original.payload, options);
}

module.exports = {
  signWebhookBody,
  verifyWebhookSignature,
  registerWebhook,
  rotateWebhookSecret,
  deliverToWebhook,
  dispatchWebhookEvent,
  replayWebhookDelivery
};
