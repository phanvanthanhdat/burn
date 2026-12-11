import crypto from 'node:crypto';
import { hmacSha256Hex, timingSafeEqualStr, validateWebhookUrl } from './security.js';

/**
 * Signs a webhook body using timestamped HMAC-SHA256.
 * Supports dual-secret rotation (v1 = primary, v1_prev = previousSecret during grace window).
 */
export function buildWebhookSignatureHeader(bodyStr, secret, { timestamp = Math.floor(Date.now() / 1000), previousSecret = null } = {}) {
  const sig = hmacSha256Hex(secret, `${timestamp}.${bodyStr}`);
  const parts = [`t=${timestamp}`, `v1=${sig}`];
  if (previousSecret) {
    const prevSig = hmacSha256Hex(previousSecret, `${timestamp}.${bodyStr}`);
    parts.push(`v1=${prevSig}`);
  }
  return parts.join(',');
}

/**
 * Verifies an incoming X-CronPulse-Signature header against one or more candidate secrets
 * with replay window protection (default 300s).
 */
export function verifyWebhookSignature(bodyStr, headerValue, secretOrSecrets, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, reason: 'Missing signature header' };
  }
  const tokens = headerValue.split(',').map((t) => t.trim());
  let timestamp = null;
  const sigs = [];
  for (const tok of tokens) {
    const [k, v] = tok.split('=');
    if (k === 't') timestamp = Number(v);
    else if (k === 'v1' && v) sigs.push(v);
  }
  if (!Number.isFinite(timestamp) || sigs.length === 0) {
    return { valid: false, reason: 'Malformed signature header' };
  }
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: `Signature timestamp outside ${toleranceSec}s replay tolerance` };
  }

  const secrets = Array.isArray(secretOrSecrets) ? secretOrSecrets : [secretOrSecrets];
  for (const sec of secrets.filter(Boolean)) {
    const expected = hmacSha256Hex(sec, `${timestamp}.${bodyStr}`);
    for (const candidate of sigs) {
      if (timingSafeEqualStr(expected, candidate)) {
        return { valid: true, timestamp };
      }
    }
  }
  return { valid: false, reason: 'Signature mismatch' };
}

function formatChannelPayload(channel, eventType, data) {
  const base = {
    id: `evt_${crypto.randomBytes(8).toString('hex')}`,
    event: eventType,
    timestamp: new Date().toISOString(),
    product: 'CronPulse',
    data
  };

  if (channel.format === 'slack') {
    const emoji = eventType.includes('resolved') || eventType === 'test.ping' ? ':white_check_mark:' : ':rotating_light:';
    const monName = data.monitor?.name || data.monitorName || 'CronPulse';
    const detail = data.incident?.summary || data.message || eventType;
    return {
      ...base,
      text: `${emoji} *CronPulse* [${eventType}] — *${monName}*: ${detail}`
    };
  }

  return base;
}

/**
 * Dispatches an event to all enabled matching webhook channels.
 */
export async function dispatchEventWebhooks(store, eventType, data, { allowPrivate = false, timeoutMs = 4000, channelIds = null } = {}) {
  const channels = store.listWebhooks().filter((w) => {
    if (channelIds && !channelIds.includes(w.id)) return false;
    if (!w.enabled && !channelIds) return false;
    if (Array.isArray(w.events) && w.events.length > 0 && !w.events.includes('*') && !w.events.includes(eventType) && eventType !== 'test.ping') {
      return false;
    }
    if (w.environment && w.environment !== '*' && data.monitor?.environment && data.monitor.environment !== w.environment) {
      return false;
    }
    return true;
  });

  const results = [];
  for (const channel of channels) {
    const deliveryId = `dlv_${crypto.randomBytes(8).toString('hex')}`;
    const check = validateWebhookUrl(channel.url, { allowPrivate });
    if (!check.ok) {
      const failed = store.recordWebhookDelivery({
        id: deliveryId,
        webhookId: channel.id,
        webhookName: channel.name,
        event: eventType,
        url: channel.url,
        status: 'blocked_ssrf',
        httpStatus: 0,
        durationMs: 0,
        error: check.reason
      });
      results.push(failed);
      continue;
    }

    const payload = formatChannelPayload(channel, eventType, data);
    const bodyStr = JSON.stringify(payload);
    const prevSecret = channel.previousSecretExpiresAt && new Date(channel.previousSecretExpiresAt).getTime() > Date.now()
      ? channel.previousSecret
      : null;
    const sigHeader = buildWebhookSignatureHeader(bodyStr, channel.secret, { previousSecret: prevSecret });

    const startedAt = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(channel.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'CronPulse-AlertBot/1.0',
          'x-cronpulse-event': eventType,
          'x-cronpulse-delivery-id': deliveryId,
          'x-cronpulse-signature': sigHeader
        },
        body: bodyStr,
        signal: controller.signal
      });
      clearTimeout(timer);
      const durationMs = Date.now() - startedAt;
      const responseText = (await res.text()).slice(0, 300);
      const record = store.recordWebhookDelivery({
        id: deliveryId,
        webhookId: channel.id,
        webhookName: channel.name,
        event: eventType,
        url: channel.url,
        status: res.ok ? 'delivered' : 'failed',
        httpStatus: res.status,
        durationMs,
        responsePreview: responseText,
        error: res.ok ? null : `HTTP ${res.status}`
      });
      results.push(record);
    } catch (err) {
      clearTimeout(timer);
      const durationMs = Date.now() - startedAt;
      const record = store.recordWebhookDelivery({
        id: deliveryId,
        webhookId: channel.id,
        webhookName: channel.name,
        event: eventType,
        url: channel.url,
        status: 'failed',
        httpStatus: 0,
        durationMs,
        error: err?.name === 'AbortError' ? `Timeout after ${timeoutMs}ms` : String(err?.message || err)
      });
      results.push(record);
    }
  }
  return results;
}
