import crypto from 'node:crypto';
import {
  generateId,
  timingSafeEqualStr,
  validateWebhookUrl,
  sanitizePlainObject,
  appendAudit
} from './security.js';

export const WEBHOOK_EVENTS = [
  'post.created',
  'post.voted',
  'post.status_changed',
  'post.merged',
  'changelog.published',
  'changelog.feedback'
];

export function signWebhookPayload(rawBody, timestampSec, secret) {
  return crypto
    .createHmac('sha256', String(secret))
    .update(`${timestampSec}.${rawBody}`, 'utf8')
    .digest('hex');
}

export function buildSignatureHeader(rawBody, timestampSec, secret, previousSecret = null) {
  const sigs = [`v1=${signWebhookPayload(rawBody, timestampSec, secret)}`];
  if (previousSecret) {
    sigs.push(`v1=${signWebhookPayload(rawBody, timestampSec, previousSecret)}`);
  }
  return `t=${timestampSec},${sigs.join(',')}`;
}

export function verifyWebhookSignature(rawBody, signatureHeader, secret, options = {}) {
  if (typeof signatureHeader !== 'string' || !signatureHeader.includes('v1=')) {
    return { valid: false, error: 'Missing or malformed X-PulseBoard-Signature header' };
  }
  const toleranceSec = options.toleranceSec ?? 300;
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const parts = signatureHeader.split(',').map((s) => s.trim());
  let timestampSec = null;
  const providedSigs = [];
  for (const part of parts) {
    if (part.startsWith('t=')) timestampSec = Number(part.slice(2));
    else if (part.startsWith('v1=')) providedSigs.push(part.slice(3));
  }
  if (!Number.isFinite(timestampSec) || providedSigs.length === 0) {
    return { valid: false, error: 'Invalid signature header format' };
  }
  if (Math.abs(nowSec - timestampSec) > toleranceSec) {
    return { valid: false, error: 'Webhook signature timestamp outside replay tolerance' };
  }
  const expected = signWebhookPayload(rawBody, timestampSec, secret);
  const matched = providedSigs.some((sig) => timingSafeEqualStr(sig, expected));
  return matched ? { valid: true, timestampSec } : { valid: false, error: 'Webhook HMAC signature mismatch' };
}

export function createWebhook(state, input, options = {}) {
  const actor = options.actor || 'admin';
  const nowIso = options.nowIso || new Date().toISOString();
  const clean = sanitizePlainObject(input || {});

  const ws = state.workspaces.find((w) => w.id === clean.workspaceId);
  if (!ws) throw Object.assign(new Error('Workspace not found'), { statusCode: 404 });

  const urlCheck = validateWebhookUrl(clean.url, { allowPrivateWebhooks: options.allowPrivateWebhooks });
  if (!urlCheck.valid) {
    throw Object.assign(new Error(urlCheck.error), { statusCode: 400 });
  }

  const events = Array.isArray(clean.events) && clean.events.length > 0
    ? [...new Set(clean.events.filter((e) => e === '*' || WEBHOOK_EVENTS.includes(e)))]
    : ['*'];

  const format = ['json', 'slack', 'discord'].includes(clean.format) ? clean.format : 'json';
  const secret = clean.secret ? String(clean.secret) : `whsec_${crypto.randomBytes(24).toString('hex')}`;

  const hook = {
    id: generateId('whk', 6),
    workspaceId: ws.id,
    name: String(clean.name || `${format.toUpperCase()} Webhook`).trim().slice(0, 100),
    url: urlCheck.url,
    format,
    events,
    secret,
    previousSecret: null,
    active: clean.active !== false,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.webhooks.push(hook);
  appendAudit(state.auditLog, {
    actor,
    action: 'webhook.created',
    workspaceId: ws.id,
    targetId: hook.id,
    details: { name: hook.name, format: hook.format, events: hook.events }
  });
  return hook;
}

export function rotateWebhookSecret(state, webhookId, actor = 'admin', nowIso = new Date().toISOString()) {
  const hook = state.webhooks.find((h) => h.id === webhookId);
  if (!hook) throw Object.assign(new Error('Webhook not found'), { statusCode: 404 });
  hook.previousSecret = hook.secret;
  hook.secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  hook.updatedAt = nowIso;

  appendAudit(state.auditLog, {
    actor,
    action: 'webhook.secret_rotated',
    workspaceId: hook.workspaceId,
    targetId: hook.id,
    details: { dualSecretActive: true }
  });
  return hook;
}

export function sanitizeWebhook(hook) {
  return {
    id: hook.id,
    workspaceId: hook.workspaceId,
    name: hook.name,
    url: hook.url,
    format: hook.format,
    events: hook.events,
    active: hook.active,
    secretPrefix: hook.secret ? `${hook.secret.slice(0, 12)}...` : null,
    hasPreviousSecret: Boolean(hook.previousSecret),
    createdAt: hook.createdAt,
    updatedAt: hook.updatedAt
  };
}

function formatPayloadForTarget(format, eventName, workspaceName, data) {
  if (format === 'slack') {
    const headline = data?.title || data?.postTitle || eventName;
    const summary = data?.toStatus
      ? `Status moved: *${data.fromStatus}* -> *${data.toStatus}* (${data.notifiedSubscribers || 0} subscribers)`
      : data?.version
        ? `Release *${data.version}* published: ${data.summary || headline}`
        : `Event *${eventName}* triggered on *${workspaceName}*`;
    return {
      text: `[PulseBoard] ${eventName}: ${headline}`,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: `PulseBoard: ${eventName}` } },
        { type: 'section', text: { type: 'mrkdwn', text: `*${headline}*\n${summary}` } }
      ]
    };
  }
  if (format === 'discord') {
    return {
      username: 'PulseBoard',
      embeds: [
        {
          title: `${eventName} — ${data?.title || data?.postTitle || workspaceName}`,
          description: data?.summary || data?.toStatus ? `Status: ${data.fromStatus} -> ${data.toStatus}` : JSON.stringify(data).slice(0, 300),
          color: 6514417,
          timestamp: new Date().toISOString()
        }
      ]
    };
  }
  return {
    id: generateId('ev', 6),
    event: eventName,
    workspaceName,
    timestamp: new Date().toISOString(),
    data
  };
}

export async function dispatchWebhookEvent(state, workspaceId, eventName, data, options = {}) {
  const ws = state.workspaces.find((w) => w.id === workspaceId);
  const matching = state.webhooks.filter(
    (h) => h.workspaceId === workspaceId && h.active && (h.events.includes('*') || h.events.includes(eventName))
  );
  if (matching.length === 0) return [];

  const deliveries = [];
  for (const hook of matching) {
    const res = await sendSingleDelivery(state, hook, eventName, ws?.brandName || 'PulseBoard', data, options);
    deliveries.push(res);
  }
  return deliveries;
}

export async function sendSingleDelivery(state, hook, eventName, workspaceName, data, options = {}) {
  const urlCheck = validateWebhookUrl(hook.url, { allowPrivateWebhooks: options.allowPrivateWebhooks });
  const delivery = {
    id: generateId('dlv', 6),
    webhookId: hook.id,
    workspaceId: hook.workspaceId,
    event: eventName,
    url: hook.url,
    format: hook.format,
    payload: formatPayloadForTarget(hook.format, eventName, workspaceName, data),
    status: 'pending',
    httpStatus: null,
    error: null,
    durationMs: 0,
    createdAt: new Date().toISOString()
  };

  if (!urlCheck.valid) {
    delivery.status = 'blocked_ssrf';
    delivery.error = urlCheck.error;
    state.webhookDeliveries.push(delivery);
    return delivery;
  }

  const rawBody = JSON.stringify(delivery.payload);
  const tsSec = Math.floor(Date.now() / 1000);
  const sigHeader = buildSignatureHeader(rawBody, tsSec, hook.secret, hook.previousSecret);
  const started = Date.now();

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 4000);
    if (typeof timer.unref === 'function') timer.unref();
    try {
      const resp = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'PulseBoard-Webhooks/1.0',
          'X-PulseBoard-Event': eventName,
          'X-PulseBoard-Delivery': delivery.id,
          'X-PulseBoard-Signature': sigHeader
        },
        body: rawBody,
        signal: controller.signal
      });
      delivery.httpStatus = resp.status;
      delivery.status = resp.ok ? 'delivered' : 'failed';
      if (!resp.ok) delivery.error = `HTTP ${resp.status}`;
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    delivery.status = 'failed';
    delivery.error = err.message || 'Network error';
  }
  delivery.durationMs = Date.now() - started;

  state.webhookDeliveries.push(delivery);
  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries.splice(0, state.webhookDeliveries.length - 500);
  }
  return delivery;
}

export async function replayWebhookDelivery(state, deliveryId, options = {}) {
  const original = state.webhookDeliveries.find((d) => d.id === deliveryId);
  if (!original) throw Object.assign(new Error('Webhook delivery not found'), { statusCode: 404 });
  const hook = state.webhooks.find((h) => h.id === original.webhookId);
  if (!hook) throw Object.assign(new Error('Target webhook no longer exists'), { statusCode: 404 });
  const ws = state.workspaces.find((w) => w.id === hook.workspaceId);
  const data = original.payload?.data || original.payload;
  return sendSingleDelivery(state, hook, original.event, ws?.brandName || 'PulseBoard', data, options);
}
