import crypto from 'node:crypto';

/**
 * Signs a webhook payload using HMAC-SHA256.
 */
export function signWebhookPayload(payloadString, secret, timestamp) {
  const data = `${timestamp}.${payloadString}`;
  const signature = crypto.createHmac('sha256', secret).update(data).digest('hex');
  return `sha256=${signature}`;
}

/**
 * Verifies an incoming AgentGate webhook signature using timing-safe comparison.
 */
export function verifyWebhookSignature(payloadString, signatureHeader, timestamp, secret) {
  if (!signatureHeader || !timestamp || !secret) return false;
  const expected = signWebhookPayload(payloadString, secret, timestamp);
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Dispatches a signed webhook notification with timeout protection.
 * Returns a structured delivery report without throwing unhandled errors.
 */
export async function dispatchWebhook(callbackUrl, eventPayload, secret, timeoutMs = 4000) {
  if (!callbackUrl || typeof callbackUrl !== 'string') {
    return { attempted: false, ok: false, reason: 'No callback URL configured' };
  }

  const timestamp = Math.floor(Date.now() / 1000).toString();
  const body = JSON.stringify(eventPayload);
  const signature = signWebhookPayload(body, secret || 'agentgate_webhook_secret', timestamp);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(callbackUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-AgentGate-Signature': signature,
        'X-AgentGate-Timestamp': timestamp,
        'User-Agent': 'AgentGate-Webhook/1.0'
      },
      body,
      signal: controller.signal
    });
    clearTimeout(timer);
    return {
      attempted: true,
      ok: response.ok,
      status: response.status,
      delivered_at: new Date().toISOString()
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      attempted: true,
      ok: false,
      status: 0,
      error: err.name === 'AbortError' ? 'Webhook timeout' : err.message,
      delivered_at: new Date().toISOString()
    };
  }
}
