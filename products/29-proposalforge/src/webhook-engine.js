'use strict';

const crypto = require('node:crypto');
const { randomId, assertSafeWebhookUrl } = require('./security');

function buildSignatureHeader(bodyStr, timestampSec, secret, previousSecret = null) {
  const sigPrimary = crypto
    .createHmac('sha256', secret)
    .update(`${timestampSec}.${bodyStr}`)
    .digest('hex');
  const parts = [`t=${timestampSec}`, `v1=${sigPrimary}`];
  if (previousSecret) {
    const sigPrev = crypto
      .createHmac('sha256', previousSecret)
      .update(`${timestampSec}.${bodyStr}`)
      .digest('hex');
    parts.push(`v1_prev=${sigPrev}`);
  }
  return parts.join(',');
}

async function deliverSingleWebhook(state, hook, eventType, payload, options = {}) {
  const deliveryId = randomId('whd');
  const timestampSec = Math.floor(Date.now() / 1000);
  const envelope = {
    id: deliveryId,
    event: eventType,
    createdAt: new Date(timestampSec * 1000).toISOString(),
    workspace: state.workspace.name,
    data: payload
  };
  const bodyStr = JSON.stringify(envelope);

  const prevSecret =
    hook.previousSecret && hook.previousSecretExpiresAt && Date.now() < Date.parse(hook.previousSecretExpiresAt)
      ? hook.previousSecret
      : null;

  const sigHeader = buildSignatureHeader(bodyStr, timestampSec, hook.secret, prevSecret);

  const record = {
    id: deliveryId,
    webhookId: hook.id,
    url: hook.url,
    event: eventType,
    status: 'pending',
    httpStatus: null,
    error: null,
    durationMs: 0,
    attemptedAt: new Date().toISOString()
  };

  const started = Date.now();
  try {
    assertSafeWebhookUrl(hook.url, options);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.webhookTimeoutMs || 4000);
    try {
      const res = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'User-Agent': 'ProposalForge-Webhooks/1.0',
          'X-ProposalForge-Event': eventType,
          'X-ProposalForge-Delivery': deliveryId,
          'X-ProposalForge-Signature': sigHeader
        },
        body: bodyStr,
        signal: controller.signal
      });
      record.httpStatus = res.status;
      record.status = res.ok ? 'delivered' : 'failed';
      if (!res.ok) record.error = `HTTP ${res.status}`;
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    record.status = 'failed';
    record.error = err.message || 'Delivery failed';
  }
  record.durationMs = Date.now() - started;

  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.unshift(record);
  if (state.webhookDeliveries.length > 300) {
    state.webhookDeliveries.length = 300;
  }
  return record;
}

async function dispatchWebhooks(state, eventType, payload, options = {}) {
  const hooks = (state.webhooks || []).filter(
    (h) => h.active !== false && (!Array.isArray(h.events) || h.events.length === 0 || h.events.includes('*') || h.events.includes(eventType))
  );
  const results = [];
  for (const hook of hooks) {
    const rec = await deliverSingleWebhook(state, hook, eventType, payload, options);
    results.push(rec);
  }
  return results;
}

function rotateWebhookSecret(hook, graceHours = 24) {
  const nextSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.previousSecret = hook.secret;
  hook.previousSecretExpiresAt = new Date(Date.now() + Math.max(1, Number(graceHours || 24)) * 3600 * 1000).toISOString();
  hook.secret = nextSecret;
  hook.updatedAt = new Date().toISOString();
  return {
    id: hook.id,
    secret: hook.secret,
    previousSecretExpiresAt: hook.previousSecretExpiresAt
  };
}

module.exports = {
  buildSignatureHeader,
  deliverSingleWebhook,
  dispatchWebhooks,
  rotateWebhookSecret
};
