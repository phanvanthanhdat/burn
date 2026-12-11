import crypto from 'node:crypto';
import { timingSafeEqualStr } from './security.js';

export function signAlertPayload({ payload, secret, timestamp = Math.floor(Date.now() / 1000) }) {
  const raw = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const sig = crypto
    .createHmac('sha256', String(secret))
    .update(`${timestamp}.${raw}`)
    .digest('hex');
  return {
    timestamp: String(timestamp),
    signature: `sha256=${sig}`,
    raw
  };
}

export function verifyAlertSignature({ payload, headers = {}, secret, toleranceSeconds = 300, nowSeconds = Math.floor(Date.now() / 1000) }) {
  const tsHeader = headers['x-slapulse-timestamp'] || headers['X-SLAPulse-Timestamp'];
  const sigHeader = headers['x-slapulse-signature'] || headers['X-SLAPulse-Signature'];
  if (!tsHeader || !sigHeader) {
    return { valid: false, reason: 'MISSING_HEADERS' };
  }
  const ts = Number(tsHeader);
  if (!Number.isFinite(ts) || Math.abs(nowSeconds - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_RANGE' };
  }
  const raw = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const expected = signAlertPayload({ payload: raw, secret, timestamp: ts }).signature;
  if (!timingSafeEqualStr(String(sigHeader), expected)) {
    return { valid: false, reason: 'SIGNATURE_MISMATCH' };
  }
  return { valid: true, timestamp: ts };
}

export async function dispatchAlertWebhook({
  channel,
  eventType,
  data,
  fetchImpl = globalThis.fetch,
  timeoutMs = 5000
}) {
  const bodyObj = {
    event: eventType,
    sentAt: new Date().toISOString(),
    data
  };
  const { timestamp, signature, raw } = signAlertPayload({
    payload: bodyObj,
    secret: channel.secret || 'slapulse_default_secret'
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = Date.now();
  try {
    const res = await fetchImpl(channel.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'SLAPulse-AlertDispatcher/1.0',
        'X-SLAPulse-Event': eventType,
        'X-SLAPulse-Timestamp': timestamp,
        'X-SLAPulse-Signature': signature
      },
      body: raw,
      signal: controller.signal
    });
    const latencyMs = Date.now() - started;
    return {
      ok: res.ok,
      statusCode: res.status,
      latencyMs,
      error: res.ok ? null : `HTTP ${res.status}`
    };
  } catch (err) {
    return {
      ok: false,
      statusCode: 0,
      latencyMs: Date.now() - started,
      error: err.name === 'AbortError' ? `Timeout after ${timeoutMs}ms` : err.message
    };
  } finally {
    clearTimeout(timer);
  }
}
