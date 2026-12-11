'use strict';

const crypto = require('node:crypto');
const { randomId, validateOutboundUrl } = require('./security');

function buildSignatureHeader(rawBody, primarySecret, previousSecret = null, timestampSec = Math.floor(Date.now() / 1000)) {
  const signingPayload = `${timestampSec}.${rawBody}`;
  const v1 = crypto.createHmac('sha256', primarySecret).update(signingPayload).digest('hex');
  const parts = [`t=${timestampSec}`, `v1=${v1}`];
  if (previousSecret) {
    const v1Prev = crypto.createHmac('sha256', previousSecret).update(signingPayload).digest('hex');
    parts.push(`v1_prev=${v1Prev}`);
  }
  return parts.join(',');
}

function registerWebhook(store, input, actor = 'system', options = {}) {
  const urlCheck = validateOutboundUrl(input.url, {
    allowLocalTestWebhooks: Boolean(options.allowLocalTestWebhooks)
  });
  if (!urlCheck.valid) {
    return { error: urlCheck.error, code: urlCheck.code, status: 400 };
  }
  const events = Array.isArray(input.events) && input.events.length > 0
    ? input.events.map((e) => String(e).trim()).filter(Boolean)
    : ['*'];
  const primarySecret = String(input.secret || `dpwh_${crypto.randomBytes(20).toString('hex')}`);
  const now = new Date().toISOString();

  const webhook = {
    id: randomId('whk'),
    name: String(input.name || 'Privacy Webhook').slice(0, 100),
    url: urlCheck.url,
    events,
    primarySecret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    active: input.active !== false,
    createdBy: actor,
    createdAt: now,
    updatedAt: now
  };

  store.state.webhooks.push(webhook);
  store.appendAudit({
    action: 'webhook.registered',
    actor,
    resourceType: 'webhook',
    resourceId: webhook.id,
    details: { name: webhook.name, url: webhook.url, events: webhook.events }
  });
  store.save();
  return { webhook };
}

function rotateWebhookSecret(store, webhookId, actor = 'system', overlapHours = 24) {
  const hook = store.state.webhooks.find((w) => w.id === webhookId);
  if (!hook) {
    return { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND', status: 404 };
  }
  const hours = Math.min(168, Math.max(1, Number(overlapHours) || 24));
  const now = new Date().toISOString();
  hook.previousSecret = hook.primarySecret;
  hook.previousSecretExpiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  hook.primarySecret = `dpwh_${crypto.randomBytes(20).toString('hex')}`;
  hook.updatedAt = now;

  store.appendAudit({
    action: 'webhook.secret_rotated',
    actor,
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { overlapHours: hours, previousSecretExpiresAt: hook.previousSecretExpiresAt }
  });
  store.save();
  return { webhook: hook };
}

async function deliverToHook(store, hook, eventType, data, options = {}) {
  const urlCheck = validateOutboundUrl(hook.url, {
    allowLocalTestWebhooks: Boolean(options.allowLocalTestWebhooks)
  });
  const deliveryId = randomId('whd');
  const timestampSec = Math.floor(Date.now() / 1000);
  const envelope = {
    id: deliveryId,
    event: eventType,
    workspaceId: store.state.workspace.id,
    timestamp: new Date(timestampSec * 1000).toISOString(),
    data
  };
  const rawBody = JSON.stringify(envelope);

  if (!urlCheck.valid) {
    const blocked = {
      id: deliveryId,
      webhookId: hook.id,
      event: eventType,
      url: hook.url,
      status: 'blocked_ssrf',
      httpStatus: null,
      error: urlCheck.error,
      code: urlCheck.code,
      deliveredAt: new Date().toISOString()
    };
    store.state.webhookDeliveries.push(blocked);
    store.save();
    return blocked;
  }

  const prevValid =
    hook.previousSecret &&
    hook.previousSecretExpiresAt &&
    Date.parse(hook.previousSecretExpiresAt) > Date.now()
      ? hook.previousSecret
      : null;

  const sigHeader = buildSignatureHeader(rawBody, hook.primarySecret, prevValid, timestampSec);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4500);
  if (typeof timeout.unref === 'function') timeout.unref();

  let status = 'failed';
  let httpStatus = null;
  let errorMsg = null;

  try {
    const res = await fetch(hook.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'DPAForge-Webhook/1.0',
        'X-DPAForge-Event': eventType,
        'X-DPAForge-Delivery': deliveryId,
        'X-DPAForge-Signature': sigHeader
      },
      body: rawBody,
      signal: controller.signal
    });
    httpStatus = res.status;
    status = res.ok ? 'delivered' : 'http_error';
    if (!res.ok) {
      errorMsg = `HTTP ${res.status}`;
    }
  } catch (err) {
    errorMsg = err && err.message ? err.message : 'Network error';
  } finally {
    clearTimeout(timeout);
  }

  const record = {
    id: deliveryId,
    webhookId: hook.id,
    event: eventType,
    url: hook.url,
    status,
    httpStatus,
    error: errorMsg,
    dualSecretSigned: Boolean(prevValid),
    deliveredAt: new Date().toISOString()
  };
  store.state.webhookDeliveries.push(record);
  if (store.state.webhookDeliveries.length > 250) {
    store.state.webhookDeliveries.shift();
  }
  store.save();
  return record;
}

async function emitWebhookEvent(store, eventType, data, options = {}) {
  const hooks = (store.state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const results = [];
  for (const hook of hooks) {
    const res = await deliverToHook(store, hook, eventType, data, options);
    results.push(res);
  }
  return results;
}

module.exports = {
  buildSignatureHeader,
  registerWebhook,
  rotateWebhookSecret,
  deliverToHook,
  emitWebhookEvent
};
