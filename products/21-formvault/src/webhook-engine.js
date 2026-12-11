import crypto from 'node:crypto';
import {
  assertSafeWebhookUrl,
  encryptSecretString,
  decryptSecretString,
  randomId,
  signWebhookPayload,
  appendAuditEntry
} from './security.js';

export const WEBHOOK_FORMATS = Object.freeze(['json', 'slack', 'discord']);

export function sanitizeWebhook(wh) {
  if (!wh) return null;
  return {
    id: wh.id,
    name: wh.name,
    url: wh.url,
    format: wh.format,
    formIds: wh.formIds,
    events: wh.events,
    enabled: wh.enabled,
    hasPreviousSecret: Boolean(wh.previousSecretEnc),
    secretPreview: wh.secretPreview,
    createdAt: wh.createdAt,
    rotatedAt: wh.rotatedAt || null
  };
}

export function createWebhookEndpoint(state, body, { masterSecret, allowPrivate = false, actor = 'admin' }) {
  const url = assertSafeWebhookUrl(body.url, { allowPrivate });
  const format = WEBHOOK_FORMATS.includes(body.format) ? body.format : 'json';
  const rawSecret = body.secret && String(body.secret).trim().length >= 12
    ? String(body.secret).trim()
    : `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const id = randomId('wh', 6);
  const record = {
    id,
    name: String(body.name || 'Webhook Destination').trim().slice(0, 100),
    url,
    format,
    formIds: Array.isArray(body.formIds) && body.formIds.length > 0 ? [...new Set(body.formIds.map(String))] : null,
    events: Array.isArray(body.events) && body.events.length > 0
      ? [...new Set(body.events.map(String))]
      : ['submission.created', 'submission.spam_quarantined', 'submission.status_changed'],
    enabled: body.enabled !== false,
    secretEnc: encryptSecretString(rawSecret, masterSecret, `wh:${id}`),
    previousSecretEnc: null,
    secretPreview: `${rawSecret.slice(0, 10)}...`,
    createdAt: new Date().toISOString(),
    rotatedAt: null
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.unshift(record);
  appendAuditEntry(state, {
    action: 'webhook.created',
    actor,
    targetId: id,
    details: { name: record.name, url: record.url, format: record.format }
  });
  return { webhook: sanitizeWebhook(record), secret: rawSecret };
}

export function rotateWebhookSecret(state, webhookId, { masterSecret, actor = 'admin' }) {
  const wh = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!wh) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const nextSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  wh.previousSecretEnc = wh.secretEnc;
  wh.secretEnc = encryptSecretString(nextSecret, masterSecret, `wh:${wh.id}`);
  wh.secretPreview = `${nextSecret.slice(0, 10)}...`;
  wh.rotatedAt = new Date().toISOString();
  appendAuditEntry(state, {
    action: 'webhook.secret_rotated',
    actor,
    targetId: wh.id,
    details: { name: wh.name }
  });
  return { webhook: sanitizeWebhook(wh), secret: nextSecret };
}

export function deleteWebhookEndpoint(state, webhookId, { actor = 'admin' }) {
  const idx = (state.webhooks || []).findIndex((w) => w.id === webhookId);
  if (idx === -1) {
    const err = new Error('Webhook not found');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const [removed] = state.webhooks.splice(idx, 1);
  appendAuditEntry(state, {
    action: 'webhook.deleted',
    actor,
    targetId: removed.id,
    details: { name: removed.name }
  });
  return sanitizeWebhook(removed);
}

function formatWebhookBody(format, eventName, payload) {
  if (format === 'slack') {
    const summaryLines = [
      `*FormVault Event:* \`${eventName}\``,
      payload.formName ? `*Form:* ${payload.formName}` : null,
      payload.submissionId ? `*Submission:* \`${payload.submissionId}\`` : null,
      payload.verdict ? `*Spam Shield:* ${payload.verdict} (score ${payload.spamScore ?? 0})` : null,
      payload.tags && payload.tags.length ? `*Tags:* ${payload.tags.join(', ')}` : null
    ].filter(Boolean);
    return {
      text: `[FormVault] ${eventName}`,
      blocks: [
        { type: 'section', text: { type: 'mrkdwn', text: summaryLines.join('\n') } }
      ],
      data: payload
    };
  }
  if (format === 'discord') {
    return {
      content: `**[FormVault]** \`${eventName}\``,
      embeds: [
        {
          title: payload.formName || eventName,
          color: payload.verdict === 'quarantined' ? 15105570 : 3066993,
          fields: [
            { name: 'Submission', value: String(payload.submissionId || 'n/a'), inline: true },
            { name: 'Verdict', value: String(payload.verdict || 'clean'), inline: true },
            { name: 'Status', value: String(payload.status || 'new'), inline: true }
          ],
          timestamp: new Date().toISOString()
        }
      ],
      data: payload
    };
  }
  return {
    event: eventName,
    sentAt: new Date().toISOString(),
    data: payload
  };
}

async function deliverToEndpoint(state, wh, eventName, payload, { masterSecret, allowPrivate = false }) {
  assertSafeWebhookUrl(wh.url, { allowPrivate });
  const deliveryId = randomId('del', 6);
  const bodyObj = formatWebhookBody(wh.format, eventName, payload);
  const rawBody = JSON.stringify(bodyObj);
  const tsSec = Math.floor(Date.now() / 1000);
  const activeSecret = decryptSecretString(wh.secretEnc, masterSecret, `wh:${wh.id}`);
  const sigParts = [];
  const primarySig = signWebhookPayload(rawBody, activeSecret, tsSec);
  sigParts.push(primarySig.signature);

  // Dual-secret header: include v1 for previousSecret during zero-downtime rotation
  let combinedSignature = primarySig.signature;
  if (wh.previousSecretEnc) {
    const prevSecret = decryptSecretString(wh.previousSecretEnc, masterSecret, `wh:${wh.id}`);
    const prevMac = crypto
      .createHmac('sha256', prevSecret)
      .update(`${tsSec}.${rawBody}`, 'utf8')
      .digest('hex');
    combinedSignature = `${primarySig.signature},v1=${prevMac}`;
  }

  const startedAt = Date.now();
  let statusCode = 0;
  let ok = false;
  let errorMsg = null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    if (typeof timer.unref === 'function') timer.unref();
    try {
      const resp = await fetch(wh.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'FormVault-Webhook/1.0',
          'X-FormVault-Event': eventName,
          'X-FormVault-Delivery-Id': deliveryId,
          'X-FormVault-Timestamp': String(tsSec),
          'X-FormVault-Signature': combinedSignature
        },
        body: rawBody,
        signal: controller.signal
      });
      statusCode = resp.status;
      ok = resp.ok;
      if (!ok) errorMsg = `HTTP ${resp.status}`;
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    errorMsg = err.message || 'Network delivery failed';
  }

  const record = {
    id: deliveryId,
    webhookId: wh.id,
    webhookName: wh.name,
    event: eventName,
    url: wh.url,
    format: wh.format,
    statusCode,
    ok,
    error: errorMsg,
    durationMs: Date.now() - startedAt,
    payload,
    deliveredAt: new Date().toISOString()
  };
  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.unshift(record);
  if (state.webhookDeliveries.length > 300) state.webhookDeliveries.length = 300;
  return record;
}

export async function dispatchWebhooks(state, eventName, payload, { masterSecret, allowPrivate = false, targetWebhookIds = null }) {
  const endpoints = (state.webhooks || []).filter((wh) => {
    if (!wh.enabled) return false;
    if (Array.isArray(targetWebhookIds) && targetWebhookIds.length > 0) {
      return targetWebhookIds.includes(wh.id);
    }
    if (Array.isArray(wh.formIds) && wh.formIds.length > 0 && payload.formId && !wh.formIds.includes(payload.formId)) {
      return false;
    }
    return (wh.events || []).includes(eventName) || (wh.events || []).includes('*');
  });

  const results = [];
  for (const wh of endpoints) {
    const rec = await deliverToEndpoint(state, wh, eventName, payload, { masterSecret, allowPrivate });
    results.push(rec);
  }
  return results;
}

export async function replayWebhookDelivery(state, deliveryId, { masterSecret, allowPrivate = false, actor = 'admin' }) {
  const existing = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!existing) {
    const err = new Error('Webhook delivery not found');
    err.statusCode = 404;
    err.code = 'DELIVERY_NOT_FOUND';
    throw err;
  }
  const wh = (state.webhooks || []).find((w) => w.id === existing.webhookId);
  if (!wh) {
    const err = new Error('Associated webhook endpoint no longer exists');
    err.statusCode = 404;
    err.code = 'WEBHOOK_NOT_FOUND';
    throw err;
  }
  const replayed = await deliverToEndpoint(state, wh, existing.event, existing.payload, { masterSecret, allowPrivate });
  appendAuditEntry(state, {
    action: 'webhook.replayed',
    actor,
    targetId: replayed.id,
    details: { originalDeliveryId: deliveryId, ok: replayed.ok, statusCode: replayed.statusCode }
  });
  return replayed;
}
