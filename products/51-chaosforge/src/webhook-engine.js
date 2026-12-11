'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { randomId, validateOutboundUrl } = require('./security');

function makeError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  err.error = message;
  return err;
}

function ensureWebhookState(store) {
  if (!store || !store.state) {
    throw makeError(500, 'STORE_UNAVAILABLE', 'ChaosStore instance is required');
  }
  if (!Array.isArray(store.state.webhooks)) {
    store.state.webhooks = [];
  }
  if (!Array.isArray(store.state.webhookDeliveries)) {
    store.state.webhookDeliveries = [];
  }
}

function assertOutboundUrlValid(url, opts = {}) {
  const validation = validateOutboundUrl(url, {
    allowLocalTestWebhooks: Boolean(opts && opts.allowLocalTestWebhooks),
  });
  const isAllowed = Boolean(validation && (validation.ok === true || validation.valid === true));
  if (!isAllowed) {
    throw makeError(
      400,
      (validation && validation.code) || 'SSRF_BLOCKED',
      (validation && (validation.error || validation.reason || validation.message)) ||
        'Webhook URL failed SSRF outbound validation'
    );
  }
  return validation;
}

function signWebhookPayload(rawBody, secret, timestamp) {
  const ts = String(timestamp || Math.floor(Date.now() / 1000));
  const bodyStr = typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody ?? {});
  const digest = crypto
    .createHmac('sha256', String(secret || ''))
    .update(`${ts}.${bodyStr}`, 'utf8')
    .digest('hex');
  return `sha256=${digest}`;
}

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.email || actor.name || actor.id || 'system');
}

function registerWebhook(store, payload = {}, actor = 'system', opts = {}) {
  ensureWebhookState(store);

  const url = String(payload.url || '').trim();
  if (!url) {
    throw makeError(400, 'VALIDATION_ERROR', 'Webhook url is required');
  }

  assertOutboundUrlValid(url, opts);

  const name = String(payload.name || '').trim() || `Webhook ${store.state.webhooks.length + 1}`;
  const events =
    Array.isArray(payload.events) && payload.events.length > 0
      ? payload.events.map((e) => String(e).trim()).filter(Boolean)
      : ['*'];
  const secret =
    typeof payload.secret === 'string' && payload.secret.trim().length >= 12
      ? payload.secret.trim()
      : `cfwhsec_${crypto.randomBytes(24).toString('hex')}`;

  const hook = {
    id: randomId('cfwh'),
    name,
    url,
    events,
    secret,
    previousSecret: null,
    active: payload.active !== false,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    rotatedAt: null,
    lastDeliveryAt: null,
    lastStatus: null,
  };

  store.state.webhooks.push(hook);
  if (typeof store.appendAudit === 'function') {
    store.appendAudit('webhook.registered', actor, {
      webhookId: hook.id,
      name: hook.name,
      url: hook.url,
      events: hook.events,
    });
  }
  if (typeof store.save === 'function') {
    store.save();
  }

  return hook;
}

function rotateWebhookSecret(store, webhookId, actor = 'system') {
  ensureWebhookState(store);
  const hook = store.state.webhooks.find((w) => w.id === webhookId);
  if (!hook) {
    throw makeError(404, 'WEBHOOK_NOT_FOUND', `Webhook '${webhookId}' not found`);
  }

  hook.previousSecret = hook.secret;
  hook.secret = `cfwhsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.rotatedAt = new Date().toISOString();

  if (typeof store.appendAudit === 'function') {
    store.appendAudit('webhook.secret.rotated', actor, {
      webhookId: hook.id,
      rotatedAt: hook.rotatedAt,
    });
  }
  if (typeof store.save === 'function') {
    store.save();
  }

  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    secret: hook.secret,
    previousSecret: hook.previousSecret,
    rotatedAt: hook.rotatedAt,
  };
}

function deliverToHook(store, hook, eventName, payload = {}, opts = {}) {
  ensureWebhookState(store);

  const deliveryId = randomId('cfdlv');
  const sentAt = new Date().toISOString();
  const timestamp = String(Math.floor(Date.now() / 1000));

  const validation = validateOutboundUrl(hook.url, {
    allowLocalTestWebhooks: Boolean(opts && opts.allowLocalTestWebhooks),
  });
  const isAllowed = Boolean(validation && (validation.ok === true || validation.valid === true));
  if (!isAllowed) {
    const blockedRecord = {
      id: deliveryId,
      webhookId: hook.id,
      url: hook.url,
      event: eventName,
      status: 'blocked',
      httpStatus: null,
      error: (validation && (validation.error || validation.code)) || 'SSRF_BLOCKED',
      sentAt,
      durationMs: 0,
    };
    store.state.webhookDeliveries.push(blockedRecord);
    if (store.state.webhookDeliveries.length > 500) {
      store.state.webhookDeliveries = store.state.webhookDeliveries.slice(-500);
    }
    if (typeof store.save === 'function') store.save();
    return Promise.resolve(blockedRecord);
  }

  const envelope = {
    id: deliveryId,
    event: eventName,
    timestamp: sentAt,
    data: payload,
  };
  const rawBody = JSON.stringify(envelope);
  const signature = signWebhookPayload(rawBody, hook.secret, timestamp);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(rawBody),
    'User-Agent': 'ChaosForge-Webhook/1.0',
    'X-ChaosForge-Delivery': deliveryId,
    'X-ChaosForge-Timestamp': timestamp,
    'X-ChaosForge-Event': eventName,
    'X-ChaosForge-Signature': signature,
  };

  if (hook.previousSecret) {
    headers['X-ChaosForge-Signature-Prev'] = signWebhookPayload(
      rawBody,
      hook.previousSecret,
      timestamp
    );
  }

  const startedMs = Date.now();
  const parsedUrl = new URL(hook.url);
  const transport = parsedUrl.protocol === 'https:' ? https : http;
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 4000;

  return new Promise((resolve) => {
    let settled = false;
    const finish = (record) => {
      if (settled) return;
      settled = true;
      hook.lastDeliveryAt = sentAt;
      hook.lastStatus = record.status;
      store.state.webhookDeliveries.push(record);
      if (store.state.webhookDeliveries.length > 500) {
        store.state.webhookDeliveries = store.state.webhookDeliveries.slice(-500);
      }
      if (typeof store.save === 'function') {
        store.save();
      }
      resolve(record);
    };

    const req = transport.request(
      {
        protocol: parsedUrl.protocol,
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method: 'POST',
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => {
          if (chunks.length < 8) chunks.push(chunk);
        });
        res.on('end', () => {
          const responseSnippet = Buffer.concat(chunks).toString('utf8').slice(0, 512);
          const ok = res.statusCode >= 200 && res.statusCode < 300;
          finish({
            id: deliveryId,
            webhookId: hook.id,
            url: hook.url,
            event: eventName,
            status: ok ? 'delivered' : 'failed',
            httpStatus: res.statusCode,
            responseSnippet,
            dualSigned: Boolean(hook.previousSecret),
            sentAt,
            durationMs: Date.now() - startedMs,
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Webhook delivery timed out after ${timeoutMs}ms`));
    });

    req.on('error', (err) => {
      finish({
        id: deliveryId,
        webhookId: hook.id,
        url: hook.url,
        event: eventName,
        status: 'error',
        httpStatus: null,
        error: err && err.message ? err.message : 'Network error',
        dualSigned: Boolean(hook.previousSecret),
        sentAt,
        durationMs: Date.now() - startedMs,
      });
    });

    req.write(rawBody);
    req.end();
  });
}

async function emitWebhookEvent(store, eventName, payload = {}, opts = {}) {
  ensureWebhookState(store);
  const matched = store.state.webhooks.filter(
    (hook) =>
      hook &&
      hook.active !== false &&
      Array.isArray(hook.events) &&
      (hook.events.includes('*') || hook.events.includes(eventName))
  );
  if (matched.length === 0) return [];
  const results = await Promise.all(
    matched.map((hook) => deliverToHook(store, hook, eventName, payload, opts))
  );
  return results;
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  signWebhookPayload,
  deliverToHook,
  emitWebhookEvent,
};
