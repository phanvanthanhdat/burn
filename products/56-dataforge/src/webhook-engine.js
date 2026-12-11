'use strict';

const crypto = require('crypto');
const {
  randomId,
  sanitizeObject,
  validateOutboundUrl,
  signWebhookPayload,
} = require('./security');

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.label || actor.id || actor.role || 'system';
}

function registerWebhook(store, input, actor = 'admin', opts = {}) {
  const clean = sanitizeObject(input || {});
  const urlCheck = validateOutboundUrl(clean.url, { allowLocalhost: Boolean(opts.allowLocalhost) });
  if (!urlCheck.ok) {
    const err = new Error(urlCheck.reason);
    err.statusCode = 400;
    err.code = urlCheck.code;
    throw err;
  }
  const events = Array.isArray(clean.events) && clean.events.length > 0
    ? clean.events.map((e) => String(e).trim()).filter(Boolean)
    : ['*'];
  const secret = clean.secret && String(clean.secret).length >= 16
    ? String(clean.secret)
    : `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: randomId('whk', 8),
    name: String(clean.name || 'DataForge Webhook').trim().slice(0, 120),
    url: urlCheck.url,
    events,
    secret,
    previousSecret: null,
    active: clean.active !== false,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
    rotatedAt: null,
  };
  store.state.webhooks.push(hook);
  store.appendAudit({
    action: 'webhook.registered',
    actor: actorLabel(actor),
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { url: hook.url, events: hook.events },
  });
  store.save();
  return hook;
}

function rotateWebhookSecret(store, webhookId, actor = 'admin') {
  const hook = store.state.webhooks.find((w) => w.id === webhookId);
  if (!hook) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  hook.previousSecret = hook.secret;
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.rotatedAt = new Date().toISOString();
  store.appendAudit({
    action: 'webhook.secret_rotated',
    actor: actorLabel(actor),
    resourceType: 'webhook',
    resourceId: hook.id,
    details: { rotatedAt: hook.rotatedAt },
  });
  store.save();
  return hook;
}

function deleteWebhook(store, webhookId, actor = 'admin') {
  const idx = store.state.webhooks.findIndex((w) => w.id === webhookId);
  if (idx === -1) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const [removed] = store.state.webhooks.splice(idx, 1);
  store.appendAudit({
    action: 'webhook.deleted',
    actor: actorLabel(actor),
    resourceType: 'webhook',
    resourceId: removed.id,
    details: { url: removed.url },
  });
  store.save();
  return removed;
}

async function deliverSingle(store, hook, eventName, payload, opts = {}) {
  const urlCheck = validateOutboundUrl(hook.url, { allowLocalhost: Boolean(opts.allowLocalhost) });
  const deliveryId = randomId('whd', 8);
  const bodyObj = sanitizeObject({
    deliveryId,
    event: eventName,
    timestamp: new Date().toISOString(),
    workspace: store.state.workspace.slug,
    data: payload,
  });
  const bodyStr = JSON.stringify(bodyObj);
  const sig = signWebhookPayload(bodyStr, hook.secret, hook.previousSecret);
  const record = {
    id: deliveryId,
    webhookId: hook.id,
    url: hook.url,
    event: eventName,
    payload: bodyObj,
    status: 'pending',
    httpStatus: null,
    error: null,
    attempts: 1,
    deliveredAt: new Date().toISOString(),
  };

  if (!urlCheck.ok) {
    record.status = 'blocked_ssrf';
    record.error = `${urlCheck.code}: ${urlCheck.reason}`;
    store.state.webhookDeliveries.unshift(record);
    if (store.state.webhookDeliveries.length > 200) store.state.webhookDeliveries.length = 200;
    store.save();
    return record;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs || 4000);
    const res = await fetch(hook.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'DataForge-Webhook/1.0',
        'x-dataforge-event': eventName,
        'x-dataforge-delivery': deliveryId,
        'x-dataforge-signature': sig.signatureHeader,
      },
      body: bodyStr,
      signal: controller.signal,
    });
    clearTimeout(timer);
    record.httpStatus = res.status;
    record.status = res.ok ? 'delivered' : 'failed';
    if (!res.ok) record.error = `HTTP ${res.status}`;
  } catch (err) {
    record.status = 'failed';
    record.error = err.message || 'Network error';
  }

  store.state.webhookDeliveries.unshift(record);
  if (store.state.webhookDeliveries.length > 200) store.state.webhookDeliveries.length = 200;
  store.save();
  return record;
}

async function dispatchWebhookEvent(store, eventName, payload, opts = {}) {
  const hooks = (store.state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventName))
  );
  const results = [];
  for (const hook of hooks) {
    const rec = await deliverSingle(store, hook, eventName, payload, opts);
    results.push(rec);
  }
  return results;
}

async function replayDelivery(store, deliveryId, actor = 'admin', opts = {}) {
  const orig = (store.state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!orig) {
    const err = new Error('Webhook delivery not found');
    err.statusCode = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const hook = (store.state.webhooks || []).find((w) => w.id === orig.webhookId);
  if (!hook) {
    const err = new Error('Target webhook no longer exists');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverSingle(store, hook, orig.event, orig.payload?.data || {}, opts);
  replayed.replayedFrom = orig.id;
  store.appendAudit({
    action: 'webhook.delivery_replayed',
    actor: actorLabel(actor),
    resourceType: 'webhook_delivery',
    resourceId: replayed.id,
    details: { originalDeliveryId: orig.id, status: replayed.status, httpStatus: replayed.httpStatus },
  });
  store.save();
  return replayed;
}

module.exports = {
  registerWebhook,
  rotateWebhookSecret,
  deleteWebhook,
  dispatchWebhookEvent,
  replayDelivery,
};
