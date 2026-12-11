import crypto from 'node:crypto';
import {
  generateId,
  encryptSecret,
  decryptSecret,
  maskSecret,
  validateWebhookUrl,
  signWebhookPayload,
  appendAuditEntry
} from './security.js';

export function sanitizeWebhook(ep) {
  return {
    id: ep.id,
    name: ep.name,
    url: ep.url,
    events: ep.events,
    active: ep.active,
    secretPreview: ep.secretPreview,
    dualSecretRotationActive: Boolean(ep.previousSecretEnc),
    createdAt: ep.createdAt,
    updatedAt: ep.updatedAt
  };
}

export function createWebhookEndpoint(state, input, { masterSecret, allowPrivate = false, actor = 'system' } = {}) {
  const urlCheck = validateWebhookUrl(input.url, { allowPrivate });
  if (!urlCheck.ok) {
    throw Object.assign(new Error(urlCheck.reason), { statusCode: 400, code: urlCheck.code || 'SSRF_BLOCKED' });
  }
  const parsedHost = new URL(urlCheck.url).hostname;
  const secretPlain = input.secret || `whsec_sv_${crypto.randomBytes(18).toString('hex')}`;
  const now = new Date().toISOString();
  const endpoint = {
    id: generateId('whk'),
    name: String(input.name || parsedHost).trim().slice(0, 120),
    url: urlCheck.url,
    events: Array.isArray(input.events) && input.events.length ? input.events.map(String) : ['*'],
    active: input.active !== undefined ? Boolean(input.active) : true,
    secretEnc: encryptSecret(secretPlain, masterSecret, `webhook:${urlCheck.url}`),
    previousSecretEnc: null,
    secretPreview: maskSecret(secretPlain),
    createdAt: now,
    updatedAt: now
  };
  if (!Array.isArray(state.webhooks)) state.webhooks = [];
  state.webhooks.push(endpoint);
  appendAuditEntry(state, {
    actor,
    action: 'webhook.created',
    targetId: endpoint.id,
    details: { name: endpoint.name, url: endpoint.url, events: endpoint.events }
  });
  return { endpoint: sanitizeWebhook(endpoint), signingSecret: secretPlain };
}

export function rotateWebhookSecret(state, webhookId, { masterSecret, actor = 'system' } = {}) {
  const ep = (state.webhooks || []).find((w) => w.id === webhookId);
  if (!ep) throw Object.assign(new Error('Webhook endpoint not found'), { statusCode: 404, code: 'NOT_FOUND' });
  const newPlain = `whsec_sv_${crypto.randomBytes(18).toString('hex')}`;
  ep.previousSecretEnc = ep.secretEnc;
  ep.secretEnc = encryptSecret(newPlain, masterSecret, `webhook:${ep.url}`);
  ep.secretPreview = maskSecret(newPlain);
  ep.updatedAt = new Date().toISOString();
  appendAuditEntry(state, {
    actor,
    action: 'webhook.secret_rotated',
    targetId: ep.id,
    details: { dualSecretActive: true }
  });
  return { endpoint: sanitizeWebhook(ep), newSigningSecret: newPlain };
}

export function deleteWebhookEndpoint(state, webhookId, { actor = 'system' } = {}) {
  const idx = (state.webhooks || []).findIndex((w) => w.id === webhookId);
  if (idx === -1) throw Object.assign(new Error('Webhook endpoint not found'), { statusCode: 404, code: 'NOT_FOUND' });
  const [removed] = state.webhooks.splice(idx, 1);
  appendAuditEntry(state, {
    actor,
    action: 'webhook.deleted',
    targetId: removed.id,
    details: { url: removed.url }
  });
  return sanitizeWebhook(removed);
}

export async function dispatchWebhookEvent(state, eventType, data, { masterSecret, allowPrivate = false, timeoutMs = 4000 } = {}) {
  const targets = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const deliveries = [];

  for (const ep of targets) {
    const check = validateWebhookUrl(ep.url, { allowPrivate });
    if (!check.ok) {
      const blocked = {
        id: generateId('dlv'),
        webhookId: ep.id,
        eventType,
        url: ep.url,
        status: 'blocked_ssrf',
        statusCode: 0,
        durationMs: 0,
        error: check.reason,
        ts: new Date().toISOString()
      };
      if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
      state.webhookDeliveries.unshift(blocked);
      deliveries.push(blocked);
      continue;
    }

    const primarySecret = decryptSecret(ep.secretEnc, masterSecret, `webhook:${ep.url}`);
    const previousSecret = ep.previousSecretEnc
      ? decryptSecret(ep.previousSecretEnc, masterSecret, `webhook:${ep.url}`)
      : null;

    const eventEnvelope = {
      id: generateId('evt'),
      type: eventType,
      createdAt: new Date().toISOString(),
      data
    };
    const rawBody = JSON.stringify(eventEnvelope);
    const timestampSec = Math.floor(Date.now() / 1000);
    const signatureHeader = signWebhookPayload(rawBody, primarySecret, {
      previousSecret,
      timestampSec
    });

    const record = {
      id: generateId('dlv'),
      webhookId: ep.id,
      eventId: eventEnvelope.id,
      eventType,
      url: ep.url,
      status: 'pending',
      statusCode: 0,
      durationMs: 0,
      error: null,
      ts: new Date().toISOString()
    };

    const t0 = Date.now();
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const res = await fetch(ep.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'SignVault-Webhook/1.0',
          'X-SignVault-Event': eventType,
          'X-SignVault-Delivery': record.id,
          'X-SignVault-Timestamp': String(timestampSec),
          'X-SignVault-Signature': signatureHeader
        },
        body: rawBody,
        signal: controller.signal
      });
      clearTimeout(timer);
      record.durationMs = Date.now() - t0;
      record.statusCode = res.status;
      record.status = res.ok ? 'delivered' : 'failed';
    } catch (err) {
      record.durationMs = Date.now() - t0;
      record.status = 'failed';
      record.error = err.message;
    }

    if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
    state.webhookDeliveries.unshift(record);
    if (state.webhookDeliveries.length > 250) state.webhookDeliveries.length = 250;
    deliveries.push(record);
  }

  return deliveries;
}
