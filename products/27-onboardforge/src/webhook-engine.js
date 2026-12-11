'use strict';

const crypto = require('node:crypto');
const { randomId, assertSafeWebhookUrl, timingSafeEqualStr } = require('./security');

function signWebhookPayload(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

function buildSignatureHeader(webhook, timestamp, rawBody) {
  const sigs = [`v1=${signWebhookPayload(webhook.secret, timestamp, rawBody)}`];
  if (webhook.previousSecret && webhook.previousSecretExpiresAt) {
    if (new Date(webhook.previousSecretExpiresAt).getTime() > Date.now()) {
      sigs.push(`v1=${signWebhookPayload(webhook.previousSecret, timestamp, rawBody)}`);
    }
  }
  return sigs.join(',');
}

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secret, toleranceSec = 300) {
  if (!signatureHeader || !timestampHeader || !secret) {
    return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  }
  const tsNum = Number(timestampHeader);
  if (!Number.isFinite(tsNum)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const expected = signWebhookPayload(secret, String(timestampHeader), rawBody);
  const candidates = String(signatureHeader)
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.startsWith('v1='))
    .map((part) => part.slice(3));

  const matched = candidates.some((cand) => timingSafeEqualStr(cand, expected));
  return matched ? { valid: true } : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function formatWebhookBody(format, envelope) {
  const summary = `[OnboardForge] ${envelope.event} — ${envelope.data?.clientName || envelope.data?.planTitle || envelope.data?.planId || 'Workspace Event'}`;
  if (format === 'slack') {
    return JSON.stringify({
      text: summary,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: summary.slice(0, 140) } },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `\`\`\`${JSON.stringify(envelope.data, null, 2).slice(0, 1200)}\`\`\``
          }
        }
      ],
      onboardforge: envelope
    });
  }
  if (format === 'discord') {
    return JSON.stringify({
      content: summary,
      embeds: [
        {
          title: `Event: ${envelope.event}`,
          color: 6514417,
          description: `\`\`\`json\n${JSON.stringify(envelope.data, null, 2).slice(0, 1200)}\n\`\`\``,
          timestamp: envelope.createdAt
        }
      ],
      onboardforge: envelope
    });
  }
  return JSON.stringify(envelope);
}

async function deliverSingleWebhook(state, wh, eventName, payload, options = {}) {
  const deliveryId = randomId('whd');
  const timestamp = String(Math.floor(Date.now() / 1000));
  const envelope = {
    id: deliveryId,
    event: eventName,
    workspaceId: options.workspaceId || wh.workspaceId || null,
    createdAt: new Date().toISOString(),
    data: payload
  };
  const rawBody = formatWebhookBody(wh.format || 'json', envelope);
  const sigHeader = buildSignatureHeader(wh, timestamp, rawBody);

  let statusCode = 0;
  let ok = false;
  let error = null;
  const startMs = Date.now();

  try {
    assertSafeWebhookUrl(wh.url, { allowLocalhostWebhooks: Boolean(options.allowLocalhostWebhooks) });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Number(options.timeoutMs || 4000));
    try {
      const res = await fetch(wh.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'OnboardForge-Webhooks/1.0',
          'X-OnboardForge-Event': eventName,
          'X-OnboardForge-Delivery-Id': deliveryId,
          'X-OnboardForge-Timestamp': timestamp,
          'X-OnboardForge-Signature': sigHeader
        },
        body: rawBody,
        signal: controller.signal
      });
      statusCode = res.status;
      ok = res.status >= 200 && res.status < 300;
      if (!ok) error = `HTTP ${res.status}`;
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    error = err.code || err.message || 'NETWORK_ERROR';
  }

  const durationMs = Date.now() - startMs;
  const record = {
    id: deliveryId,
    webhookId: wh.id,
    workspaceId: wh.workspaceId || options.workspaceId || null,
    event: eventName,
    url: wh.url,
    format: wh.format || 'json',
    payload,
    statusCode,
    ok,
    error,
    durationMs,
    createdAt: new Date().toISOString()
  };

  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.unshift(record);
  if (state.webhookDeliveries.length > 250) {
    state.webhookDeliveries.length = 250;
  }
  wh.lastStatus = ok ? 'delivered' : 'failed';
  wh.lastDeliveryAt = record.createdAt;
  return record;
}

async function dispatchWebhookEvent(state, eventName, payload, options = {}) {
  const workspaceId = options.workspaceId || null;
  const webhooks = (state.webhooks || []).filter(
    (wh) =>
      wh.enabled &&
      (!wh.workspaceId || !workspaceId || wh.workspaceId === workspaceId) &&
      Array.isArray(wh.events) &&
      (wh.events.includes('*') || wh.events.includes(eventName))
  );

  const results = [];
  for (const wh of webhooks) {
    const rec = await deliverSingleWebhook(state, wh, eventName, payload, { ...options, workspaceId });
    results.push(rec);
  }
  return results;
}

async function replayWebhookDelivery(state, deliveryId, options = {}) {
  const original = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!original) {
    throw Object.assign(new Error(`Delivery '${deliveryId}' not found`), { statusCode: 404, code: 'DELIVERY_NOT_FOUND' });
  }
  const wh = (state.webhooks || []).find((w) => w.id === original.webhookId);
  if (!wh) {
    throw Object.assign(new Error(`Webhook '${original.webhookId}' not found`), { statusCode: 404, code: 'WEBHOOK_NOT_FOUND' });
  }
  return deliverSingleWebhook(state, wh, original.event, original.payload || {}, {
    ...options,
    workspaceId: original.workspaceId
  });
}

function rotateWebhookSecret(webhook, graceHours = 24) {
  webhook.previousSecret = webhook.secret;
  webhook.previousSecretExpiresAt = new Date(Date.now() + Math.max(1, Number(graceHours || 24)) * 3600 * 1000).toISOString();
  webhook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  webhook.rotatedAt = new Date().toISOString();
  return webhook;
}

module.exports = {
  signWebhookPayload,
  buildSignatureHeader,
  verifyWebhookSignature,
  formatWebhookBody,
  dispatchWebhookEvent,
  replayWebhookDelivery,
  rotateWebhookSecret
};
