// ScopeGuard — HMAC-SHA256 Signed Webhook Dispatcher (Zero-Dependency)

import crypto from 'node:crypto';

export function signWebhookPayload(rawBody, secret) {
  const hmac = crypto
    .createHmac('sha256', String(secret || ''))
    .update(String(rawBody || ''), 'utf8')
    .digest('hex');
  return `sha256=${hmac}`;
}

export function verifyWebhookSignature(rawBody, signatureHeader, secret) {
  if (!signatureHeader || !secret) return false;
  const expected = signWebhookPayload(rawBody, secret);
  const a = Buffer.from(String(signatureHeader), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Dispatches an event webhook if configured, returning a persisted delivery record.
 * Never throws on network errors so primary approval flows remain resilient.
 */
export async function dispatchWebhook({ url, secret, event, payload, timeoutMs = 4000 }) {
  const deliveryId = `wh_${crypto.randomBytes(6).toString('hex')}`;
  const timestamp = new Date().toISOString();

  if (!url || !/^https?:\/\//i.test(url)) {
    return {
      id: deliveryId,
      timestamp,
      event,
      url: url || '',
      status: 'SKIPPED',
      httpStatus: null,
      error: 'No valid webhook URL configured.'
    };
  }

  const envelope = {
    deliveryId,
    event,
    timestamp,
    data: payload
  };
  const rawBody = JSON.stringify(envelope);
  const signature = signWebhookPayload(rawBody, secret || 'scopeguard-default-secret');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'User-Agent': 'ScopeGuard-Webhook/1.0',
        'X-ScopeGuard-Event': event,
        'X-ScopeGuard-Delivery': deliveryId,
        'X-ScopeGuard-Signature': signature
      },
      body: rawBody,
      signal: controller.signal
    });

    clearTimeout(timer);
    return {
      id: deliveryId,
      timestamp,
      event,
      url,
      status: response.ok ? 'DELIVERED' : 'FAILED',
      httpStatus: response.status,
      signaturePrefix: signature.slice(0, 20),
      error: response.ok ? null : `HTTP ${response.status}`
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      id: deliveryId,
      timestamp,
      event,
      url,
      status: 'FAILED',
      httpStatus: null,
      signaturePrefix: signature.slice(0, 20),
      error: err?.name === 'AbortError' ? `Timeout after ${timeoutMs}ms` : String(err?.message || err)
    };
  }
}
