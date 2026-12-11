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
      text: `[SurveyForge] ${eventName}`,
      blocks: [
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*SurveyForge Event:* \`${eventName}\`\n\`\`\`${JSON.stringify(data, null, 2).slice(0, 1500)}\`\`\``
          }
        }
      ]
    });
  }
  if (format === 'discord') {
    return JSON.stringify({
      content: `**[SurveyForge]** \`${eventName}\``,
      embeds: [
        {
          title: eventName,
          description: `\`\`\`json\n${JSON.stringify(data, null, 2).slice(0, 1500)}\n\`\`\``,
          color: 6513407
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
          'User-Agent': 'SurveyForge-Webhook/1.0',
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

  const sigPrimary = signWebhookPayload(bodyStr, webhook.secret, timestampSec);
  const sigParts = [`t=${timestampSec}`, `v1=${sigPrimary}`];
  if (webhook.previousSecret && webhook.previousSecretExpiresAt && Date.now() < Date.parse(webhook.previousSecretExpiresAt)) {
    const sigPrev = signWebhookPayload(bodyStr, webhook.previousSecret, timestampSec);
    sigParts.push(`v1_prev=${sigPrev}`);
  }

  const headers = {
    'X-SurveyForge-Event': eventName,
    'X-SurveyForge-Delivery-Id': deliveryId,
    'X-SurveyForge-Timestamp': String(timestampSec),
    'X-SurveyForge-Signature': sigParts.join(',')
  };

  const result = await sendHttpPost(safeUrl, bodyStr, headers);
  const record = {
    id: deliveryId,
    webhookId: webhook.id,
    event: eventName,
    url: safeUrl,
    status: result.ok ? 'delivered' : 'failed',
    statusCode: result.statusCode || 0,
    error: result.error || null,
    responseBody: result.responseBody || null,
    payload: data,
    deliveredAt: new Date().toISOString()
  };
  state.webhookDeliveries.push(record);
  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries.splice(0, state.webhookDeliveries.length - 500);
  }
  return record;
}

async function dispatchWebhooks(state, eventName, data, options = {}) {
  const hooks = (state.webhooks || []).filter((w) => {
    if (!w.active) return false;
    const events = Array.isArray(w.events) ? w.events : ['*'];
    return events.includes('*') || events.includes(eventName);
  });
  const results = [];
  for (const hook of hooks) {
    // eslint-disable-next-line no-await-in-loop
    const rec = await deliverSingleWebhook(state, hook, eventName, data, options);
    results.push(rec);
  }
  return results;
}

function rotateWebhookSecret(state, webhookId, graceHours = 24) {
  const hook = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  hook.previousSecret = hook.secret;
  hook.previousSecretExpiresAt = new Date(Date.now() + Math.max(1, Number(graceHours)) * 3600000).toISOString();
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.updatedAt = new Date().toISOString();
  return hook;
}

module.exports = {
  signWebhookPayload,
  deliverSingleWebhook,
  dispatchWebhooks,
  rotateWebhookSecret
};
