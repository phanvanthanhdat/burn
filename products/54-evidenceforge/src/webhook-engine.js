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
      text: `[EvidenceForge | ${workspaceName}] *${eventName}*`,
      blocks: [
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*EvidenceForge Compliance Event:* \`${eventName}\`\n\`\`\`${JSON.stringify(data).slice(0, 1500)}\`\`\``,
          },
        },
      ],
    });
  }
  if (format === 'discord') {
    return JSON.stringify({
      content: `**[EvidenceForge | ${workspaceName}]** \`${eventName}\` (${iso})`,
      embeds: [
        {
          title: eventName,
          description: JSON.stringify(data).slice(0, 1800),
          color: 3447003,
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
          'User-Agent': 'EvidenceForge-Webhook/1.0',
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
  const secret = `efwh_${crypto.randomBytes(24).toString('hex')}`;
  const nowIso = new Date().toISOString();

  const webhook = {
    id: randomId('wh_', 8),
    name: String(input.name || 'Compliance Webhook').trim(),
    url: urlCheck.url,
    format,
    events,
    secret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: input.active !== false,
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  store.state.webhooks.push(webhook);
  store.appendAudit('webhook.registered', actor, {
    webhookId: webhook.id,
    url: webhook.url,
    format: webhook.format,
    events: webhook.events,
  });
  store.save();
  return webhook;
}

function rotateWebhookSecret(store, webhookId, { graceHours = 24, actor = 'system' } = {}) {
  const wh = store.state.webhooks.find((w) => w.id === webhookId);
  if (!wh) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const nowMs = Date.now();
  wh.previousSecret = wh.secret;
  wh.previousSecretExpiresAt = new Date(nowMs + Math.max(1, Number(graceHours) || 24) * 3600 * 1000).toISOString();
  wh.secret = `efwh_${crypto.randomBytes(24).toString('hex')}`;
  wh.updatedAt = new Date(nowMs).toISOString();

  store.appendAudit('webhook.secret_rotated', actor, {
    webhookId: wh.id,
    previousSecretExpiresAt: wh.previousSecretExpiresAt,
  });
  store.save();
  return wh;
}

function webhookMatchesEvent(wh, eventName) {
  if (!wh.active) return false;
  if (!Array.isArray(wh.events) || wh.events.includes('*')) return true;
  return wh.events.some((pattern) => {
    if (pattern === eventName) return true;
    if (pattern.endsWith('.*')) {
      return eventName.startsWith(pattern.slice(0, -1));
    }
    return false;
  });
}

function activeSecretsForWebhook(wh, nowMs = Date.now()) {
  const list = [wh.secret];
  if (wh.previousSecret && wh.previousSecretExpiresAt && Date.parse(wh.previousSecretExpiresAt) > nowMs) {
    list.push(wh.previousSecret);
  }
  return list;
}

async function deliverToWebhook(store, wh, eventName, data, opts = {}) {
  const urlCheck = validateOutboundUrl(wh.url, { allowLocalhost: Boolean(opts.allowLocalhost) });
  const deliveryId = randomId('whd_', 8);
  const attemptedAt = new Date().toISOString();

  if (!urlCheck.ok) {
    const blocked = {
      id: deliveryId,
      webhookId: wh.id,
      event: eventName,
      url: wh.url,
      status: 'blocked_ssrf',
      statusCode: 0,
      error: urlCheck.reason,
      payload: data,
      attemptedAt,
    };
    store.state.webhookDeliveries.unshift(blocked);
    store.save();
    return blocked;
  }

  const bodyStr = formatWebhookBody(wh.format, eventName, data, store.state.workspace.name);
  const sig = signWebhookPayload(bodyStr, activeSecretsForWebhook(wh));
  const result = await sendHttpRequest(wh.url, bodyStr, {
    'X-EvidenceForge-Event': eventName,
    'X-EvidenceForge-Delivery': deliveryId,
    'X-EvidenceForge-Timestamp': sig.timestamp,
    'X-EvidenceForge-Signature': sig.header,
  });

  const record = {
    id: deliveryId,
    webhookId: wh.id,
    event: eventName,
    url: wh.url,
    status: result.ok ? 'delivered' : 'failed',
    statusCode: result.statusCode || 0,
    error: result.error || null,
    payload: data,
    signatureHeader: sig.header,
    attemptedAt,
  };
  store.state.webhookDeliveries.unshift(record);
  if (store.state.webhookDeliveries.length > 200) {
    store.state.webhookDeliveries = store.state.webhookDeliveries.slice(0, 200);
  }
  store.save();
  return record;
}

async function dispatchEventWebhooks(store, eventName, data, opts = {}) {
  const targets = store.state.webhooks.filter((w) => webhookMatchesEvent(w, eventName));
  const results = [];
  for (const wh of targets) {
    const rec = await deliverToWebhook(store, wh, eventName, data, opts);
    results.push(rec);
  }
  return results;
}

async function replayDelivery(store, deliveryId, opts = {}) {
  const orig = store.state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error('Webhook delivery not found');
    err.statusCode = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const wh = store.state.webhooks.find((w) => w.id === orig.webhookId);
  if (!wh) {
    const err = new Error('Webhook endpoint no longer exists');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  return deliverToWebhook(store, wh, orig.event, orig.payload, opts);
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  deliverToWebhook,
  dispatchEventWebhooks,
  replayDelivery,
};
