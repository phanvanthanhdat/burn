'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const {
  randomId,
  validateOutboundUrl,
  signWebhookPayload,
} = require('./security');
const { normalizeActor } = require('./store');

function formatWebhookBody(format, eventName, data, workspaceName) {
  const iso = new Date().toISOString();
  if (format === 'slack') {
    return JSON.stringify({
      text: `[QuotaForge | ${workspaceName}] *${eventName}*`,
      blocks: [
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*QuotaForge Entitlement Event:* \`${eventName}\`\n\`\`\`${JSON.stringify(data).slice(0, 1500)}\`\`\``,
          },
        },
      ],
    });
  }
  if (format === 'discord') {
    return JSON.stringify({
      content: `**[QuotaForge | ${workspaceName}]** \`${eventName}\` (${iso})`,
      embeds: [
        {
          title: eventName,
          description: JSON.stringify(data).slice(0, 1800),
          color: 3066993,
        },
      ],
    });
  }
  return JSON.stringify({
    event: eventName,
    timestamp: iso,
    workspace: workspaceName,
    data,
  });
}

function sendHttpRequest(targetUrl, bodyStr, headers, timeoutMs = 4000) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch (err) {
      return resolve({ ok: false, statusCode: 0, error: err.message });
    }
    const transport = parsed.protocol === 'https:' ? https : http;
    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(bodyStr, 'utf8'),
          'User-Agent': 'QuotaForge-Webhook/1.0',
          ...headers,
        },
        timeout: timeoutMs,
      },
      (res) => {
        let respBody = '';
        res.on('data', (chunk) => {
          if (respBody.length < 4096) respBody += chunk.toString('utf8');
        });
        res.on('end', () => {
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            statusCode: res.statusCode,
            responseBody: respBody,
          });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('WEBHOOK_TIMEOUT'));
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message });
    });
    req.write(bodyStr);
    req.end();
  });
}

function registerWebhook(store, input, actor = 'system', opts = {}) {
  const urlCheck = validateOutboundUrl(input.url, { allowLocalhost: Boolean(opts.allowLocalhost) });
  if (!urlCheck.ok) {
    const err = new Error(urlCheck.reason);
    err.statusCode = 400;
    err.code = urlCheck.code;
    throw err;
  }
  const format = ['json', 'slack', 'discord'].includes(input.format) ? input.format : 'json';
  const events = Array.isArray(input.events) && input.events.length > 0
    ? input.events.map((e) => String(e).trim())
    : ['*'];
  const secret = `qfwh_${crypto.randomBytes(24).toString('hex')}`;
  const nowIso = new Date().toISOString();

  const webhook = {
    id: randomId('wh_', 8),
    name: String(input.name || 'Entitlements Webhook').trim(),
    url: urlCheck.url,
    format,
    events,
    secret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: true,
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  store.state.webhooks.push(webhook);
  store.appendAudit('webhook.registered', actor, {
    webhookId: webhook.id,
    url: webhook.url,
    events: webhook.events,
  });
  store.save();
  return webhook;
}

function rotateWebhookSecret(store, webhookId, actor = 'system', graceHours = 24) {
  const wh = store.state.webhooks.find((w) => w.id === webhookId);
  if (!wh) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const now = Date.now();
  wh.previousSecret = wh.secret;
  wh.previousSecretExpiresAt = new Date(now + graceHours * 3600 * 1000).toISOString();
  wh.secret = `qfwh_${crypto.randomBytes(24).toString('hex')}`;
  wh.updatedAt = new Date(now).toISOString();
  store.appendAudit('webhook.secret_rotated', actor, {
    webhookId: wh.id,
    graceHours,
  });
  store.save();
  return {
    id: wh.id,
    secret: wh.secret,
    previousSecretExpiresAt: wh.previousSecretExpiresAt,
  };
}

async function deliverToWebhook(store, webhook, eventName, data, opts = {}) {
  const urlCheck = validateOutboundUrl(webhook.url, { allowLocalhost: Boolean(opts.allowLocalhost) });
  const nowIso = new Date().toISOString();
  const deliveryId = randomId('whd_', 8);
  if (!urlCheck.ok) {
    const record = {
      id: deliveryId,
      webhookId: webhook.id,
      event: eventName,
      url: webhook.url,
      status: 'blocked_ssrf',
      statusCode: 0,
      error: urlCheck.reason,
      payload: data,
      deliveredAt: nowIso,
    };
    store.state.webhookDeliveries.push(record);
    store.save();
    return record;
  }

  const bodyStr = formatWebhookBody(webhook.format, eventName, data, store.state.workspace.name);
  const hasValidPrev = webhook.previousSecret &&
    (!webhook.previousSecretExpiresAt || Date.parse(webhook.previousSecretExpiresAt) > Date.now());
  const signed = signWebhookPayload(bodyStr, webhook.secret, hasValidPrev ? webhook.previousSecret : null);

  const result = await sendHttpRequest(webhook.url, bodyStr, {
    'X-QuotaForge-Event': eventName,
    'X-QuotaForge-Delivery': deliveryId,
    'X-QuotaForge-Timestamp': signed.timestamp,
    'X-QuotaForge-Signature': signed.signatureHeader,
  });

  const record = {
    id: deliveryId,
    webhookId: webhook.id,
    event: eventName,
    url: webhook.url,
    status: result.ok ? 'delivered' : 'failed',
    statusCode: result.statusCode || 0,
    error: result.ok ? null : (result.error || `HTTP_${result.statusCode}`),
    payload: data,
    deliveredAt: nowIso,
  };
  store.state.webhookDeliveries.push(record);
  if (store.state.webhookDeliveries.length > 400) {
    store.state.webhookDeliveries = store.state.webhookDeliveries.slice(-400);
  }
  store.save();
  return record;
}

async function dispatchEvent(store, sseHub, eventName, data, opts = {}) {
  if (sseHub) {
    sseHub.broadcast(eventName, data);
  }
  const matching = store.state.webhooks.filter(
    (wh) => wh.active && (wh.events.includes('*') || wh.events.includes(eventName))
  );
  const deliveries = [];
  for (const wh of matching) {
    const d = await deliverToWebhook(store, wh, eventName, data, opts);
    deliveries.push(d);
  }
  return deliveries;
}

async function replayDelivery(store, deliveryId, actor = 'system', opts = {}) {
  const orig = store.state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error('Delivery record not found');
    err.statusCode = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const wh = store.state.webhooks.find((w) => w.id === orig.webhookId);
  if (!wh) {
    const err = new Error('Webhook no longer exists');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverToWebhook(store, wh, orig.event, orig.payload, opts);
  store.appendAudit('webhook.delivery_replayed', actor, {
    originalDeliveryId: deliveryId,
    newDeliveryId: replayed.id,
    status: replayed.status,
  });
  store.save();
  return replayed;
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  dispatchEvent,
  deliverToWebhook,
  replayDelivery,
};
