'use strict';

const crypto = require('node:crypto');
const { randomId, assertSafeWebhookUrl, timingSafeEqualStr } = require('./security');

function buildSignatureHeader(rawBody, timestamp, webhook) {
  const sigs = [];
  const primarySig = crypto
    .createHmac('sha256', webhook.secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
  sigs.push(`v1=${primarySig}`);
  if (webhook.previousSecret && webhook.previousSecretExpiresAt) {
    if (Date.now() < Date.parse(webhook.previousSecretExpiresAt)) {
      const prevSig = crypto
        .createHmac('sha256', webhook.previousSecret)
        .update(`${timestamp}.${rawBody}`)
        .digest('hex');
      sigs.push(`v1=${prevSig}`);
    }
  }
  return `t=${timestamp},${sigs.join(',')}`;
}

function verifyWebhookSignature(rawBody, signatureHeader, secret, toleranceSec = 300) {
  if (!signatureHeader || !secret) return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  const parts = String(signatureHeader).split(',').map((s) => s.trim());
  let timestamp = null;
  const signatures = [];
  for (const part of parts) {
    if (part.startsWith('t=')) timestamp = Number(part.slice(2));
    else if (part.startsWith('v1=')) signatures.push(part.slice(3));
  }
  if (!timestamp || Number.isNaN(timestamp) || signatures.length === 0) {
    return { valid: false, reason: 'MALFORMED_HEADER' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (toleranceSec > 0 && Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
  const matched = signatures.some((sig) => timingSafeEqualStr(sig, expected));
  return matched ? { valid: true, timestamp } : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

function formatWebhookPayload(webhook, eventType, data) {
  const baseEnvelope = {
    id: randomId('evt'),
    event: eventType,
    workspaceId: webhook.workspaceId,
    timestamp: new Date().toISOString(),
    data
  };
  if (webhook.format === 'slack') {
    return {
      text: `[TrustForge] ${eventType}`,
      blocks: [
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*TrustForge Security Event:* \`${eventType}\`\n\`\`\`${JSON.stringify(data, null, 2).slice(0, 1500)}\`\`\``
          }
        }
      ],
      trustforge: baseEnvelope
    };
  }
  if (webhook.format === 'discord') {
    return {
      content: `**TrustForge Event:** \`${eventType}\``,
      embeds: [
        {
          title: eventType,
          color: 0x0ea5e9,
          description: `\`\`\`json\n${JSON.stringify(data, null, 2).slice(0, 1500)}\n\`\`\``,
          timestamp: baseEnvelope.timestamp
        }
      ],
      trustforge: baseEnvelope
    };
  }
  return baseEnvelope;
}

async function deliverSingleWebhook(webhook, eventType, data, options = {}) {
  const deliveryId = randomId('whd');
  const startedAt = Date.now();
  const payloadObj = formatWebhookPayload(webhook, eventType, data);
  const rawBody = JSON.stringify(payloadObj);
  const timestamp = Math.floor(Date.now() / 1000);
  const signature = buildSignatureHeader(rawBody, timestamp, webhook);

  try {
    assertSafeWebhookUrl(webhook.url, options);
  } catch (err) {
    return {
      id: deliveryId,
      webhookId: webhook.id,
      workspaceId: webhook.workspaceId,
      eventType,
      url: webhook.url,
      status: 'blocked',
      httpStatus: 0,
      durationMs: Date.now() - startedAt,
      error: err.message,
      payload: payloadObj,
      createdAt: new Date().toISOString()
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.webhookTimeoutMs || 5000);
  if (timer.unref) timer.unref();

  try {
    const res = await fetch(webhook.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'TrustForge-Webhook/1.0',
        'X-TrustForge-Event': eventType,
        'X-TrustForge-Delivery': deliveryId,
        'X-TrustForge-Signature': signature
      },
      body: rawBody,
      signal: controller.signal
    });
    clearTimeout(timer);
    const respText = await res.text().catch(() => '');
    return {
      id: deliveryId,
      webhookId: webhook.id,
      workspaceId: webhook.workspaceId,
      eventType,
      url: webhook.url,
      status: res.ok ? 'delivered' : 'failed',
      httpStatus: res.status,
      durationMs: Date.now() - startedAt,
      responseSnippet: respText.slice(0, 240),
      payload: payloadObj,
      createdAt: new Date().toISOString()
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      id: deliveryId,
      webhookId: webhook.id,
      workspaceId: webhook.workspaceId,
      eventType,
      url: webhook.url,
      status: 'failed',
      httpStatus: 0,
      durationMs: Date.now() - startedAt,
      error: err.name === 'AbortError' ? 'Request timed out' : err.message,
      payload: payloadObj,
      createdAt: new Date().toISOString()
    };
  }
}

async function dispatchWebhooks(state, workspaceId, eventType, data, options = {}) {
  const targets = (state.webhooks || []).filter((w) => {
    if (w.workspaceId !== workspaceId || w.status !== 'active') return false;
    if (!Array.isArray(w.events) || w.events.length === 0) return true;
    return w.events.includes('*') || w.events.includes(eventType);
  });
  const deliveries = [];
  for (const wh of targets) {
    const record = await deliverSingleWebhook(wh, eventType, data, options);
    state.webhookDeliveries.unshift(record);
    if (state.webhookDeliveries.length > 500) {
      state.webhookDeliveries.length = 500;
    }
    deliveries.push(record);
  }
  return deliveries;
}

function rotateWebhookSecret(webhook, graceHours = 24) {
  const previous = webhook.secret;
  webhook.previousSecret = previous;
  webhook.previousSecretExpiresAt = new Date(Date.now() + graceHours * 3600 * 1000).toISOString();
  webhook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  webhook.rotatedAt = new Date().toISOString();
  return webhook;
}

module.exports = {
  buildSignatureHeader,
  verifyWebhookSignature,
  formatWebhookPayload,
  deliverSingleWebhook,
  dispatchWebhooks,
  rotateWebhookSecret
};
