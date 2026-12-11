'use strict';

const http = require('node:http');
const https = require('node:https');
const {
  randomId,
  validateWebhookUrl,
  signWebhookPayload,
} = require('./security');

function registerWebhook(state, { url, events, secret, previousSecret, description, actor }, options = {}) {
  const validatedUrl = validateWebhookUrl(url, options);
  const rec = {
    id: randomId('wh'),
    url: validatedUrl,
    events: Array.isArray(events) && events.length > 0 ? events.map(String) : ['*'],
    secret: String(secret || randomId('whsec')),
    previousSecret: previousSecret ? String(previousSecret) : null,
    description: String(description || 'MineSecForge Event Sink'),
    enabled: true,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.push(rec);
  return sanitizeWebhook(rec);
}

function sanitizeWebhook(wh) {
  return {
    id: wh.id,
    url: wh.url,
    events: wh.events,
    description: wh.description,
    enabled: wh.enabled,
    hasPreviousSecret: Boolean(wh.previousSecret),
    createdBy: wh.createdBy,
    createdAt: wh.createdAt,
  };
}

function postJsonWithTimeout(targetUrl, bodyString, headers, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const parsed = new URL(targetUrl);
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(bodyString, 'utf8'),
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
            responseBody: Buffer.concat(chunks).toString('utf8').slice(0, 500),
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
    req.write(bodyString);
    req.end();
  });
}

async function dispatchWebhookEvent(state, eventName, payload, options = {}) {
  const hooks = (state.webhooks || []).filter(
    (wh) => wh.enabled && (wh.events.includes('*') || wh.events.includes(eventName))
  );
  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  const results = [];

  for (const wh of hooks) {
    try {
      validateWebhookUrl(wh.url, options);
    } catch (err) {
      const dlqEntry = {
        id: randomId('whd'),
        webhookId: wh.id,
        event: eventName,
        status: 'DLQ',
        statusCode: 0,
        error: err.message,
        attemptedAt: new Date().toISOString(),
      };
      state.webhookDeliveries.push(dlqEntry);
      results.push(dlqEntry);
      continue;
    }

    const envelope = {
      id: randomId('evt'),
      event: eventName,
      ts: new Date().toISOString(),
      product: 'MineSecForge',
      data: payload,
    };
    const bodyString = JSON.stringify(envelope);
    const tsSec = Math.floor(Date.now() / 1000);
    const sigHeader = signWebhookPayload(wh.secret, tsSec, bodyString);
    const prevSigHeader = wh.previousSecret
      ? signWebhookPayload(wh.previousSecret, tsSec, bodyString)
      : undefined;

    const headers = {
      'X-MineSecForge-Event': eventName,
      'X-MineSecForge-Signature': sigHeader,
      'X-MineSecForge-Delivery': envelope.id,
    };
    if (prevSigHeader) {
      headers['X-MineSecForge-Signature-Previous'] = prevSigHeader;
    }

    let attempt = 0;
    let deliveryRes = null;
    while (attempt < 2) {
      attempt++;
      deliveryRes = await postJsonWithTimeout(wh.url, bodyString, headers, options.timeoutMs || 2500);
      if (deliveryRes.ok) break;
    }

    const record = {
      id: envelope.id,
      webhookId: wh.id,
      url: wh.url,
      event: eventName,
      attempts: attempt,
      status: deliveryRes.ok ? 'DELIVERED' : 'DLQ',
      statusCode: deliveryRes.statusCode || 0,
      error: deliveryRes.error || null,
      attemptedAt: new Date().toISOString(),
    };
    state.webhookDeliveries.push(record);
    if (state.webhookDeliveries.length > 200) {
      state.webhookDeliveries = state.webhookDeliveries.slice(-200);
    }
    results.push(record);
  }
  return results;
}

module.exports = {
  registerWebhook,
  sanitizeWebhook,
  dispatchWebhookEvent,
};
