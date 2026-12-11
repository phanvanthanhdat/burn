import crypto from 'node:crypto';
import { sanitizeCustomHeaders, timingSafeEqualStr, validateTargetUrl } from './security.js';

export function signOutboundWebhook(rawBody, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const sig = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${rawBody}`, 'utf8')
    .digest('hex');
  return {
    timestamp: String(timestampSec),
    signature: `v1=${sig}`
  };
}

export function verifyOutboundWebhook(rawBody, signatureHeader, timestampHeader, secret, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'Timestamp missing or outside replay window' };
  }
  const { signature: expected } = signOutboundWebhook(rawBody, secret, ts);
  if (!timingSafeEqualStr(String(signatureHeader || ''), expected)) {
    return { valid: false, reason: 'Invalid HMAC-SHA256 webhook signature' };
  }
  return { valid: true, reason: null };
}

export async function deliverWebhookEvent(webhook, eventType, data, { allowPrivateTargets = false, timeoutMs = 4500 } = {}) {
  const startedAt = Date.now();
  const deliveryId = `whd_${crypto.randomBytes(6).toString('hex')}`;
  const bodyObj = {
    id: deliveryId,
    event: eventType,
    timestamp: new Date().toISOString(),
    data
  };
  const rawBody = JSON.stringify(bodyObj);

  let targetUrl;
  try {
    targetUrl = validateTargetUrl(webhook.url, { allowPrivateTargets });
  } catch (err) {
    return {
      id: deliveryId,
      webhookId: webhook.id,
      event: eventType,
      url: webhook.url,
      status: 'blocked',
      httpStatus: 0,
      latencyMs: Date.now() - startedAt,
      error: err.message,
      timestamp: new Date().toISOString()
    };
  }

  const { timestamp, signature } = signOutboundWebhook(rawBody, webhook.secret);
  const customHeaders = sanitizeCustomHeaders(webhook.headers);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(targetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'LicenseVault-Webhook/1.0',
        'X-LicenseVault-Event': eventType,
        'X-LicenseVault-Delivery': deliveryId,
        'X-LicenseVault-Timestamp': timestamp,
        'X-LicenseVault-Signature': signature,
        ...customHeaders
      },
      body: rawBody,
      signal: controller.signal
    });
    const latencyMs = Date.now() - startedAt;
    return {
      id: deliveryId,
      webhookId: webhook.id,
      event: eventType,
      url: targetUrl,
      status: res.ok ? 'delivered' : 'failed',
      httpStatus: res.status,
      latencyMs,
      error: res.ok ? null : `HTTP ${res.status}`,
      timestamp: new Date().toISOString()
    };
  } catch (err) {
    return {
      id: deliveryId,
      webhookId: webhook.id,
      event: eventType,
      url: targetUrl,
      status: 'failed',
      httpStatus: 0,
      latencyMs: Date.now() - startedAt,
      error: err.name === 'AbortError' ? `Timeout after ${timeoutMs}ms` : err.message,
      timestamp: new Date().toISOString()
    };
  } finally {
    clearTimeout(timer);
  }
}
