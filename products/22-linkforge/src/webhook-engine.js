import crypto from 'node:crypto';
import { appendAudit, generateId, sanitizePlainObject, timingSafeEqualStr, validateWebhookUrl } from './security.js';

export const WEBHOOK_EVENTS = [
  'link.created',
  'link.expired',
  'link.click_milestone',
  'link.conversion',
  'qr.scanned',
  'domain.verified'
];

export function signWebhookPayload(timestamp, rawBody, primarySecret, previousSecret = null) {
  const base = `${timestamp}.${rawBody}`;
  const v1 = crypto.createHmac('sha256', String(primarySecret)).update(base, 'utf8').digest('hex');
  if (previousSecret) {
    const v1Prev = crypto.createHmac('sha256', String(previousSecret)).update(base, 'utf8').digest('hex');
    return `t=${timestamp},v1=${v1},v1_prev=${v1Prev}`;
  }
  return `t=${timestamp},v1=${v1}`;
}

export function verifyWebhookSignature(rawBody, signatureHeader, secret, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, error: 'Missing X-LinkForge-Signature header' };
  }
  const parts = {};
  for (const segment of signatureHeader.split(',')) {
    const [k, v] = segment.split('=');
    if (k && v) parts[k.trim()] = v.trim();
  }
  const ts = Number(parts.t);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, error: 'Webhook timestamp outside replay tolerance' };
  }
  const expected = crypto.createHmac('sha256', String(secret)).update(`${ts}.${rawBody}`, 'utf8').digest('hex');
  if (parts.v1 && timingSafeEqualStr(parts.v1, expected)) return { valid: true, matched: 'v1', timestamp: ts };
  if (parts.v1_prev && timingSafeEqualStr(parts.v1_prev, expected)) return { valid: true, matched: 'v1_prev', timestamp: ts };
  return { valid: false, error: 'Webhook signature mismatch' };
}

function formatWebhookBody(format, event, payload, deliveryId, timestampIso) {
  if (format === 'slack') {
    return JSON.stringify({
      text: `[LinkForge] ${event}`,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: `LinkForge Event: ${event}` } },
        { type: 'section', text: { type: 'mrkdwn', text: `\`\`\`${JSON.stringify(payload, null, 2).slice(0, 1500)}\`\`\`` } },
        { type: 'context', elements: [{ type: 'mrkdwn', text: `Delivery: \`${deliveryId}\` | ${timestampIso}` }] }
      ]
    });
  }
  if (format === 'discord') {
    return JSON.stringify({
      content: `**[LinkForge]** \`${event}\``,
      embeds: [
        {
          title: event,
          color: 5195493,
          description: `\`\`\`json\n${JSON.stringify(payload, null, 2).slice(0, 1500)}\n\`\`\``,
          footer: { text: `Delivery ${deliveryId}` },
          timestamp: timestampIso
        }
      ]
    });
  }
  return JSON.stringify({ id: deliveryId, event, timestamp: timestampIso, data: payload });
}

export function createWebhookEndpoint(state, input, options = {}, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const urlCheck = validateWebhookUrl(clean.url, { allowPrivateWebhooks: Boolean(options.allowPrivateWebhooks) });
  if (!urlCheck.valid) throw new Error(urlCheck.error);

  const events = Array.isArray(clean.events) && clean.events.length > 0
    ? clean.events.filter((e) => e === '*' || WEBHOOK_EVENTS.includes(e))
    : ['*'];
  if (events.length === 0) throw new Error('At least one valid webhook event is required');

  const secret = clean.secret ? String(clean.secret) : `whsec_${crypto.randomBytes(20).toString('hex')}`;
  const wh = {
    id: generateId('wh', 5),
    workspaceId: clean.workspaceId || null,
    name: String(clean.name || 'Webhook Endpoint').slice(0, 100),
    url: urlCheck.url,
    format: ['json', 'slack', 'discord'].includes(clean.format) ? clean.format : 'json',
    events,
    secret,
    previousSecret: null,
    secretRotatedAt: null,
    active: clean.active !== false,
    createdAt: nowIso
  };
  state.webhooks.push(wh);
  appendAudit(state.auditLog, {
    actor,
    action: 'webhook.created',
    workspaceId: wh.workspaceId,
    targetId: wh.id,
    details: { name: wh.name, url: wh.url, format: wh.format, events: wh.events },
    ts: nowIso
  });
  return wh;
}

export function rotateWebhookSecret(state, webhookId, actor = 'admin', nowIso = new Date().toISOString()) {
  const wh = state.webhooks.find((w) => w.id === webhookId);
  if (!wh) throw new Error('Webhook not found');
  wh.previousSecret = wh.secret;
  wh.secret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
  wh.secretRotatedAt = nowIso;
  appendAudit(state.auditLog, {
    actor,
    action: 'webhook.secret_rotated',
    workspaceId: wh.workspaceId,
    targetId: wh.id,
    details: { rotatedAt: nowIso },
    ts: nowIso
  });
  return wh;
}

export function sanitizeWebhook(wh) {
  return {
    id: wh.id,
    workspaceId: wh.workspaceId,
    name: wh.name,
    url: wh.url,
    format: wh.format,
    events: wh.events,
    secretPreview: `${wh.secret.slice(0, 10)}...`,
    hasPreviousSecret: Boolean(wh.previousSecret),
    secretRotatedAt: wh.secretRotatedAt,
    active: wh.active,
    createdAt: wh.createdAt
  };
}

export async function dispatchWebhookEvent(state, event, payload, options = {}) {
  const matching = state.webhooks.filter((wh) => {
    if (!wh.active) return false;
    if (wh.workspaceId && payload?.workspaceId && wh.workspaceId !== payload.workspaceId) return false;
    return wh.events.includes('*') || wh.events.includes(event);
  });

  const deliveries = [];
  for (const wh of matching) {
    const delivery = await deliverSingleWebhook(state, wh, event, payload, options);
    deliveries.push(delivery);
  }
  return deliveries;
}

export async function deliverSingleWebhook(state, wh, event, payload, options = {}) {
  const deliveryId = generateId('dlv', 6);
  const nowSec = Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();
  const urlCheck = validateWebhookUrl(wh.url, { allowPrivateWebhooks: Boolean(options.allowPrivateWebhooks) });

  const rawBody = formatWebhookBody(wh.format, event, payload, deliveryId, nowIso);
  const signature = signWebhookPayload(nowSec, rawBody, wh.secret, wh.previousSecret);

  const record = {
    id: deliveryId,
    webhookId: wh.id,
    workspaceId: wh.workspaceId || payload?.workspaceId || null,
    event,
    url: wh.url,
    format: wh.format,
    status: 'pending',
    httpStatus: null,
    error: null,
    payload,
    attempts: 1,
    ts: nowIso
  };

  if (!urlCheck.valid) {
    record.status = 'blocked_ssrf';
    record.error = urlCheck.error;
    state.webhookDeliveries.unshift(record);
    if (state.webhookDeliveries.length > 500) state.webhookDeliveries.length = 500;
    return record;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 4000);
  if (typeof timer.unref === 'function') timer.unref();

  try {
    const res = await fetch(wh.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'LinkForge-Webhook/1.0',
        'X-LinkForge-Event': event,
        'X-LinkForge-Delivery': deliveryId,
        'X-LinkForge-Timestamp': String(nowSec),
        'X-LinkForge-Signature': signature
      },
      body: rawBody,
      signal: controller.signal
    });
    record.httpStatus = res.status;
    record.status = res.ok ? 'delivered' : 'failed';
    if (!res.ok) record.error = `HTTP ${res.status}`;
  } catch (err) {
    record.status = 'failed';
    record.error = err.name === 'AbortError' ? 'Timeout' : err.message;
  } finally {
    clearTimeout(timer);
  }

  state.webhookDeliveries.unshift(record);
  if (state.webhookDeliveries.length > 500) state.webhookDeliveries.length = 500;
  return record;
}
