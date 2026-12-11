'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, assertSafeWebhookUrl } = require('./security');

function signWebhookPayload(rawBody, secret, timestampSec) {
  return crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${rawBody}`)
    .digest('hex');
}

function formatWebhookBody(eventName, data, format = 'json') {
  if (format === 'slack') {
    return JSON.stringify({
      text: `[VendorForge] ${eventName}`,
      blocks: [
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*VendorForge Event:* \`${eventName}\`\n\`\`\`${JSON.stringify(data, null, 2).slice(0, 1500)}\`\`\``
          }
        }
      ]
    });
  }
  if (format === 'discord') {
    return JSON.stringify({
      content: `**[VendorForge]** \`${eventName}\``,
      embeds: [
        {
          title: eventName,
          description: `\`\`\`json\n${JSON.stringify(data, null, 2).slice(0, 1500)}\n\`\`\``,
          color: 15844367
        }
      ]
    });
  }
  return JSON.stringify({
    event: eventName,
    ts: new Date().toISOString(),
    data
  });
}

function sendHttpPost(targetUrl, bodyStr, headers, timeoutMs = 4000) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch (err) {
      return resolve({ ok: false, statusCode: 0, error: err.message });
    }
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(bodyStr),
          'User-Agent': 'VendorForge-Webhook/1.0',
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
      resolve({ ok: false, statusCode: 0, error: 'Webhook delivery timed out' });
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message });
    });
    req.write(bodyStr);
    req.end();
  });
}

async function deliverSingleWebhook(state, webhook, eventName, data, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback ?? state.workspace?.allowLoopbackWebhooks);
  const deliveryId = randomId('whd');
  const timestampSec = Math.floor(Date.now() / 1000);
  const bodyStr = formatWebhookBody(eventName, data, webhook.format || 'json');

  let safeUrl;
  try {
    safeUrl = assertSafeWebhookUrl(webhook.url, { allowLoopback });
  } catch (err) {
    const blockedRecord = {
      id: deliveryId,
      webhookId: webhook.id,
      event: eventName,
      url: webhook.url,
      status: 'blocked_ssrf',
      statusCode: 0,
      error: err.message,
      payload: data,
      deliveredAt: new Date().toISOString()
    };
    state.webhookDeliveries.push(blockedRecord);
    return blockedRecord;
  }

  const sigParts = [`t=${timestampSec}`, `v1=${signWebhookPayload(bodyStr, webhook.secret, timestampSec)}`];
  const nowMs = Date.now();
  if (webhook.previousSecret && webhook.previousSecretExpiresAt && Date.parse(webhook.previousSecretExpiresAt) > nowMs) {
    sigParts.push(`v1_prev=${signWebhookPayload(bodyStr, webhook.previousSecret, timestampSec)}`);
  }

  const headers = {
    'X-VendorForge-Event': eventName,
    'X-VendorForge-Delivery': deliveryId,
    'X-VendorForge-Signature': sigParts.join(',')
  };

  const result = await sendHttpPost(safeUrl, bodyStr, headers, options.timeoutMs || 4000);
  const record = {
    id: deliveryId,
    webhookId: webhook.id,
    event: eventName,
    url: safeUrl,
    format: webhook.format || 'json',
    status: result.ok ? 'delivered' : 'failed',
    statusCode: result.statusCode || 0,
    error: result.error || null,
    responseBody: result.responseBody || '',
    payload: data,
    deliveredAt: new Date().toISOString()
  };
  state.webhookDeliveries.push(record);
  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries.splice(0, state.webhookDeliveries.length - 500);
  }
  return record;
}

async function dispatchWebhookEvent(state, eventName, data, options = {}) {
  const webhooks = (state.webhooks || []).filter((w) => {
    if (!w.enabled) return false;
    if (!Array.isArray(w.events) || w.events.length === 0) return true;
    return w.events.includes('*') || w.events.includes(eventName);
  });
  const deliveries = [];
  for (const wh of webhooks) {
    const rec = await deliverSingleWebhook(state, wh, eventName, data, options);
    deliveries.push(rec);
  }
  return deliveries;
}

function rotateWebhookSecret(webhook, graceHours = 24) {
  const prev = webhook.secret;
  webhook.previousSecret = prev;
  webhook.previousSecretExpiresAt = new Date(Date.now() + graceHours * 3600 * 1000).toISOString();
  webhook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  webhook.rotatedAt = new Date().toISOString();
  return webhook;
}

module.exports = {
  signWebhookPayload,
  formatWebhookBody,
  deliverSingleWebhook,
  dispatchWebhookEvent,
  rotateWebhookSecret
};
