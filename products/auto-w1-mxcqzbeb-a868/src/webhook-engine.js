import crypto from 'node:crypto';
import { canonicalJson, generateId, validateWebhookUrl } from './security.js';

/**
 * SSRF-Hardened Dual-Secret HMAC-SHA256 Webhook Engine for H2SecForge.
 * Supports secret redaction, dual-secret rotation grace window, and real HTTP delivery.
 */

export function registerWebhook(state, input, options = {}) {
  const { url, events = ['*'], description = '', facilityId = null } = input || {};
  const check = validateWebhookUrl(url, options);
  if (!check.valid) {
    const err = new Error(check.error);
    err.statusCode = 400;
    throw err;
  }
  const secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const hook = {
    id: generateId('wh'),
    url: check.url,
    events: Array.isArray(events) && events.length > 0 ? events : ['*'],
    description,
    facilityId,
    active: true,
    secret,
    previousSecret: null,
    previousSecretExpiresAt: null,
    createdAt: new Date().toISOString(),
  };
  state.webhooks.push(hook);
  return {
    ...redactWebhook(hook),
    initialSecret: secret, // Returned once on creation
  };
}

export function redactWebhook(hook) {
  return {
    id: hook.id,
    url: hook.url,
    events: hook.events,
    description: hook.description,
    facilityId: hook.facilityId,
    active: hook.active,
    secretPreview: hook.secret ? `${hook.secret.slice(0, 10)}••••••••` : null,
    hasGraceSecret: Boolean(hook.previousSecret && hook.previousSecretExpiresAt && Date.now() < Date.parse(hook.previousSecretExpiresAt)),
    previousSecretExpiresAt: hook.previousSecretExpiresAt,
    createdAt: hook.createdAt,
  };
}

export function rotateWebhookSecret(state, webhookId, graceMinutes = 60) {
  const hook = state.webhooks.find((w) => w.id === webhookId);
  if (!hook) throw new Error(`Webhook ${webhookId} not found`);
  hook.previousSecret = hook.secret;
  hook.previousSecretExpiresAt = new Date(Date.now() + Math.max(1, Number(graceMinutes) || 60) * 60000).toISOString();
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  return {
    ...redactWebhook(hook),
    newSecret: hook.secret,
  };
}

export function signWebhookPayload(payloadObj, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const body = canonicalJson(payloadObj);
  const sig = crypto.createHmac('sha256', secret).update(`${timestampSec}.${body}`).digest('hex');
  return {
    body,
    timestampSec,
    signatureHeader: `t=${timestampSec},v1=${sig}`,
  };
}

export function verifyWebhookSignature(rawBody, signatureHeader, secrets) {
  if (!signatureHeader || !rawBody) return false;
  const parts = Object.fromEntries(
    String(signatureHeader)
      .split(',')
      .map((kv) => kv.split('='))
      .filter((pair) => pair.length === 2)
  );
  const ts = parts.t;
  const v1 = parts.v1;
  if (!ts || !v1) return false;
  const secretList = Array.isArray(secrets) ? secrets.filter(Boolean) : [secrets].filter(Boolean);
  for (const sec of secretList) {
    const expected = crypto.createHmac('sha256', sec).update(`${ts}.${rawBody}`).digest('hex');
    if (expected.length === v1.length && crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(v1))) {
      return true;
    }
  }
  return false;
}

export async function dispatchWebhookEvent(state, eventName, payload, options = {}) {
  const matched = state.webhooks.filter(
    (w) =>
      w.active &&
      (w.events.includes('*') || w.events.includes(eventName)) &&
      (!w.facilityId || !payload?.facilityId || w.facilityId === payload.facilityId)
  );

  const results = [];
  for (const hook of matched) {
    const check = validateWebhookUrl(hook.url, options);
    if (!check.valid) {
      const blocked = {
        id: generateId('whd'),
        webhookId: hook.id,
        event: eventName,
        status: 'blocked_ssrf',
        error: check.error,
        timestamp: new Date().toISOString(),
      };
      state.webhookDeliveries.push(blocked);
      results.push(blocked);
      continue;
    }

    const envelope = {
      id: generateId('evt'),
      product: 'H2SecForge',
      event: eventName,
      timestamp: new Date().toISOString(),
      data: payload,
    };
    const signed = signWebhookPayload(envelope, hook.secret);
    const headers = {
      'Content-Type': 'application/json',
      'X-H2SecForge-Event': eventName,
      'X-H2SecForge-Signature': signed.signatureHeader,
    };
    if (hook.previousSecret && hook.previousSecretExpiresAt && Date.now() < Date.parse(hook.previousSecretExpiresAt)) {
      const prevSigned = signWebhookPayload(envelope, hook.previousSecret, signed.timestampSec);
      headers['X-H2SecForge-Signature-Prev'] = prevSigned.signatureHeader;
    }

    let delivery;
    if (options.dryRun) {
      delivery = {
        id: generateId('whd'),
        webhookId: hook.id,
        event: eventName,
        status: 'dry_run_signed',
        httpStatus: 200,
        signatureHeader: signed.signatureHeader,
        timestamp: new Date().toISOString(),
      };
    } else {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), options.timeoutMs || 3000);
        const res = await fetch(hook.url, {
          method: 'POST',
          headers,
          body: signed.body,
          signal: controller.signal,
        });
        clearTimeout(timer);
        delivery = {
          id: generateId('whd'),
          webhookId: hook.id,
          event: eventName,
          status: res.ok ? 'delivered' : 'failed_http',
          httpStatus: res.status,
          timestamp: new Date().toISOString(),
        };
      } catch (err) {
        delivery = {
          id: generateId('whd'),
          webhookId: hook.id,
          event: eventName,
          status: 'failed_network',
          error: err.message,
          timestamp: new Date().toISOString(),
        };
      }
    }
    state.webhookDeliveries.push(delivery);
    results.push(delivery);
  }
  return results;
}
