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

async function dispatchWebhookEvent(state, eventName, payload, options = {}) {
  const programId = options.programId || null;
  const webhooks = (state.webhooks || []).filter(
    (wh) =>
      wh.enabled &&
      (!wh.programId || !programId || wh.programId === programId) &&
      (Array.isArray(wh.events) && (wh.events.includes('*') || wh.events.includes(eventName)))
  );

  const results = [];
  for (const wh of webhooks) {
    const deliveryId = randomId('whd');
    const timestamp = String(Math.floor(Date.now() / 1000));
    const envelope = {
      id: deliveryId,
      event: eventName,
      programId,
      createdAt: new Date().toISOString(),
      data: payload
    };
    const rawBody = JSON.stringify(envelope);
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
            'User-Agent': 'AffiliateForge-Webhooks/1.0',
            'X-AffiliateForge-Event': eventName,
            'X-AffiliateForge-Delivery-Id': deliveryId,
            'X-AffiliateForge-Timestamp': timestamp,
            'X-AffiliateForge-Signature': sigHeader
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
      event: eventName,
      url: wh.url,
      statusCode,
      ok,
      error,
      durationMs,
      createdAt: new Date().toISOString()
    };
    if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
    state.webhookDeliveries.unshift(record);
    if (state.webhookDeliveries.length > 200) {
      state.webhookDeliveries.length = 200;
    }
    wh.lastStatus = ok ? 'delivered' : 'failed';
    wh.lastDeliveryAt = record.createdAt;
    results.push(record);
  }
  return results;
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
  dispatchWebhookEvent,
  rotateWebhookSecret
};
