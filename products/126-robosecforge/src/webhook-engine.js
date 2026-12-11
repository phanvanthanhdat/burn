'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { randomId, validateWebhookUrl, resolveAndValidateWebhookTarget } = require('./security');

function sanitizeWebhookMeta(hook) {
  if (!hook) return null;
  const secretStr = String(hook.secret || '');
  const suffix = secretStr.length >= 4 ? secretStr.slice(-4) : '****';
  return {
    id: hook.id,
    name: hook.name,
    url: hook.url,
    events: Array.isArray(hook.events) ? [...hook.events] : ['*'],
    secretPreview: `whsec_...${suffix}`,
    hasSecret: Boolean(hook.secret),
    hasPreviousSecret: Boolean(hook.previousSecret),
    previousSecretExpiresAt: hook.previousSecretExpiresAt || null,
    active: Boolean(hook.active),
    createdAt: hook.createdAt,
    rotatedAt: hook.rotatedAt || null,
  };
}

function sendPinnedWebhookRequest(target, headers, rawBody, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(target.url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    const reqOpts = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
      path: `${parsed.pathname}${parsed.search}`,
      method: 'POST',
      headers: {
        ...headers,
        Host: parsed.host,
        'Content-Length': Buffer.byteLength(rawBody, 'utf8'),
      },
      // Pin socket connection strictly to the already-validated IP/family (eliminates DNS rebinding TOCTOU)
      lookup: (_hostname, lookupOpts, cb) => {
        if (typeof lookupOpts === 'function') {
          return lookupOpts(null, target.address, target.family);
        }
        if (lookupOpts && lookupOpts.all) {
          return cb(null, [{ address: target.address, family: target.family }]);
        }
        return cb(null, target.address, target.family);
      },
      timeout: timeoutMs,
    };
    if (isHttps) {
      reqOpts.servername = target.hostname;
    }

    const req = transport.request(reqOpts, (res) => {
      const status = res.statusCode || 0;
      // Drain and discard response body to prevent socket pool leaks
      res.resume();
      res.on('end', () => resolve({ status, ok: status >= 200 && status < 300 }));
      res.on('error', () => resolve({ status, ok: status >= 200 && status < 300 }));
    });
    req.on('timeout', () => {
      req.destroy(new Error(`Webhook delivery timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    req.end(rawBody);
  });
}

function computeHmacSignature(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', String(secret)).update(`${timestamp}.${rawBody}`).digest('hex');
}

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secrets, maxSkewSeconds = 300) {
  if (!signatureHeader || !timestampHeader) return { valid: false, reason: 'MISSING_HEADERS' };
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return { valid: false, reason: 'INVALID_TIMESTAMP' };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > maxSkewSeconds) return { valid: false, reason: 'TIMESTAMP_SKEW' };

  const sigs = String(signatureHeader)
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('v1='))
    .map((s) => s.slice(3));

  const candidateSecrets = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  for (const sec of candidateSecrets) {
    const expected = Buffer.from(computeHmacSignature(sec, ts, rawBody), 'hex');
    for (const sigHex of sigs) {
      if (!/^[0-9a-f]+$/i.test(sigHex)) continue;
      const actual = Buffer.from(sigHex, 'hex');
      if (actual.length === expected.length && crypto.timingSafeEqual(actual, expected)) {
        return { valid: true, matchedTimestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function createWebhook(state, input, options = {}) {
  const url = validateWebhookUrl(input.url, options);
  const events = Array.isArray(input.events) && input.events.length > 0 ? input.events : ['*'];
  const hook = {
    id: randomId('wh'),
    name: String(input.name || 'RoboSecForge EU 2023/1230 & ISO 10218 Safety-PLC Webhook').trim(),
    url,
    events,
    secret: input.secret || `whsec_${crypto.randomBytes(18).toString('hex')}`,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: true,
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.push(hook);
  return hook;
}

function rotateWebhookSecret(state, webhookId, graceSeconds = 86400) {
  const hook = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error(`Webhook "${webhookId}" not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  hook.previousSecret = hook.secret;
  hook.previousSecretExpiresAt = new Date(Date.now() + graceSeconds * 1000).toISOString();
  hook.secret = `whsec_${crypto.randomBytes(18).toString('hex')}`;
  hook.rotatedAt = new Date().toISOString();
  return hook;
}

async function deliverToHook(state, hook, eventName, payload, options = {}) {
  const bodyObj = {
    id: randomId('evt'),
    event: eventName,
    createdAt: new Date().toISOString(),
    data: payload,
  };
  const rawBody = JSON.stringify(bodyObj);
  const ts = Math.floor(Date.now() / 1000);
  const sigs = [`v1=${computeHmacSignature(hook.secret, ts, rawBody)}`];
  if (
    hook.previousSecret &&
    hook.previousSecretExpiresAt &&
    new Date(hook.previousSecretExpiresAt).getTime() > Date.now()
  ) {
    sigs.push(`v1=${computeHmacSignature(hook.previousSecret, ts, rawBody)}`);
  }

  const delivery = {
    id: randomId('del'),
    webhookId: hook.id,
    event: eventName,
    url: hook.url,
    payload: bodyObj,
    timestamp: ts,
    signatureHeader: sigs.join(','),
    status: 'PENDING',
    httpStatus: null,
    error: null,
    deliveredAt: new Date().toISOString(),
  };

  try {
    const target = await resolveAndValidateWebhookTarget(hook.url, options);
    const res = await sendPinnedWebhookRequest(
      target,
      {
        'Content-Type': 'application/json',
        'X-RoboSecForge-Event': eventName,
        'X-RoboSecForge-Timestamp': String(ts),
        'X-RoboSecForge-Signature': delivery.signatureHeader,
        'X-RoboSecForge-Delivery': delivery.id,
      },
      rawBody,
      options.timeoutMs || 3000
    );
    delivery.httpStatus = res.status;
    if (res.status >= 300 && res.status < 400) {
      delivery.status = 'FAILED';
      delivery.error = `SSRF_REDIRECT_BLOCKED: HTTP ${res.status} redirects are forbidden for webhook delivery`;
    } else {
      delivery.status = res.ok ? 'DELIVERED' : 'FAILED';
      if (!res.ok) delivery.error = `HTTP ${res.status}`;
    }
  } catch (err) {
    delivery.status = 'FAILED';
    delivery.error = err.message;
  }

  if (typeof options.recordDelivery === 'function') {
    options.recordDelivery(delivery);
  } else if (state) {
    if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
    state.webhookDeliveries.unshift(delivery);
    state.webhookDeliveries = state.webhookDeliveries.slice(0, 200);
  }
  return delivery;
}

async function emitWebhookEvent(state, eventName, payload, options = {}) {
  const hooks = (state.webhooks || []).filter(
    (h) => h.active && (h.events.includes('*') || h.events.includes(eventName))
  );
  const deliveries = [];
  for (const hook of hooks) {
    const del = await deliverToHook(state, hook, eventName, payload, options);
    deliveries.push(del);
  }
  return deliveries;
}

async function replayDelivery(state, deliveryId, options = {}) {
  const orig = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error(`Webhook delivery "${deliveryId}" not found`);
    err.status = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const hook = (state.webhooks || []).find((h) => h.id === orig.webhookId);
  if (!hook) {
    const err = new Error(`Webhook "${orig.webhookId}" not found`);
    err.status = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  return deliverToHook(state, hook, orig.event, orig.payload ? orig.payload.data : {}, options);
}

module.exports = {
  computeHmacSignature,
  verifyWebhookSignature,
  sanitizeWebhookMeta,
  createWebhook,
  rotateWebhookSecret,
  deliverToHook,
  emitWebhookEvent,
  replayDelivery,
};
