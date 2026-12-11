'use strict';

const crypto = require('node:crypto');
const { randomId, assertSafeWebhookUrl, timingSafeEqualStr } = require('./security');

function computeHmacSignature(secret, timestamp, bodyString) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${bodyString}`).digest('hex');
}

function verifyWebhookSignature(rawBody, headers, secret, toleranceSec = 300) {
  const normalizedHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normalizedHeaders[String(k).toLowerCase()] = String(v);
  }
  const ts = normalizedHeaders['x-privacyforge-timestamp'];
  const sigHeader = normalizedHeaders['x-privacyforge-signature'];
  const sigNextHeader = normalizedHeaders['x-privacyforge-signature-next'];
  if (!ts || !sigHeader) {
    return { valid: false, reason: 'MISSING_SIGNATURE_HEADERS' };
  }
  const tsNum = Number(ts);
  if (!Number.isFinite(tsNum)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - tsNum) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody ?? '');
  const expected = `v1=${computeHmacSignature(secret, ts, bodyStr)}`;
  if (timingSafeEqualStr(sigHeader, expected)) {
    return { valid: true, matched: 'primary' };
  }
  if (sigNextHeader && timingSafeEqualStr(sigNextHeader, expected)) {
    return { valid: true, matched: 'secondary' };
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

class WebhookEngine {
  constructor(options = {}) {
    this.allowLoopback = Boolean(options.allowLoopback);
    this.timeoutMs = Number(options.timeoutMs) || 4000;
  }

  async deliverOne(webhook, eventType, payload) {
    assertSafeWebhookUrl(webhook.url, { allowLoopback: this.allowLoopback });
    const deliveryId = randomId('whd');
    const timestamp = String(Math.floor(Date.now() / 1000));
    const envelope = {
      id: deliveryId,
      event: eventType,
      createdAt: new Date().toISOString(),
      data: payload
    };
    const bodyString = JSON.stringify(envelope);
    const sigPrimary = `v1=${computeHmacSignature(webhook.secret, timestamp, bodyString)}`;
    const headers = {
      'Content-Type': 'application/json',
      'User-Agent': 'PrivacyForge-Webhooks/1.0',
      'X-PrivacyForge-Event': eventType,
      'X-PrivacyForge-Delivery': deliveryId,
      'X-PrivacyForge-Timestamp': timestamp,
      'X-PrivacyForge-Signature': sigPrimary
    };
    if (webhook.secondarySecret && (!webhook.secondaryExpiresAt || Date.parse(webhook.secondaryExpiresAt) > Date.now())) {
      headers['X-PrivacyForge-Signature-Next'] = `v1=${computeHmacSignature(webhook.secondarySecret, timestamp, bodyString)}`;
    }

    const started = Date.now();
    let statusCode = 0;
    let ok = false;
    let error = null;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      const res = await fetch(webhook.url, {
        method: 'POST',
        headers,
        body: bodyString,
        signal: controller.signal
      });
      clearTimeout(timer);
      statusCode = res.status;
      ok = res.status >= 200 && res.status < 300;
      if (!ok) {
        error = `HTTP_${res.status}`;
      }
    } catch (err) {
      error = err.name === 'AbortError' ? 'TIMEOUT' : err.message;
    }
    const latencyMs = Date.now() - started;
    return {
      id: deliveryId,
      webhookId: webhook.id,
      event: eventType,
      url: webhook.url,
      ok,
      statusCode,
      latencyMs,
      error,
      payload,
      createdAt: envelope.createdAt
    };
  }

  async dispatch(state, eventType, payload) {
    const webhooks = (state.webhooks || []).filter((w) => {
      if (!w.active) return false;
      if (!Array.isArray(w.events) || w.events.length === 0) return true;
      return w.events.includes('*') || w.events.includes(eventType);
    });
    if (webhooks.length === 0) return [];
    if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
    const results = [];
    for (const wh of webhooks) {
      const rec = await this.deliverOne(wh, eventType, payload);
      state.webhookDeliveries.unshift(rec);
      if (state.webhookDeliveries.length > 200) {
        state.webhookDeliveries.length = 200;
      }
      wh.lastDeliveryAt = rec.createdAt;
      wh.lastStatus = rec.ok ? 'DELIVERED' : 'FAILED';
      results.push(rec);
    }
    return results;
  }
}

module.exports = {
  WebhookEngine,
  computeHmacSignature,
  verifyWebhookSignature
};
