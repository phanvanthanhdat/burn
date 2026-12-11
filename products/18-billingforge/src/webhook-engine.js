import crypto from 'node:crypto';
import {
  generateId,
  encryptSecret,
  decryptSecret,
  maskSecret,
  validateOutboundUrl,
  signWebhookPayload,
  appendAudit
} from './security.js';

export function createWebhookEndpoint(state, input, { masterSecret, allowPrivate = false, actor = 'system' } = {}) {
  const urlCheck = validateOutboundUrl(input.url, { allowPrivate });
  if (!urlCheck.ok) {
    throw Object.assign(new Error(urlCheck.reason), { statusCode: 400, code: 'SSRF_BLOCKED' });
  }
  const secretPlain = input.secret || `whsec_bf_${crypto.randomBytes(18).toString('hex')}`;
  const endpoint = {
    id: generateId('whk'),
    name: String(input.name || urlCheck.hostname).trim(),
    url: urlCheck.url,
    events: Array.isArray(input.events) && input.events.length ? input.events : ['*'],
    active: input.active !== undefined ? Boolean(input.active) : true,
    secretEnc: encryptSecret(secretPlain, masterSecret, `webhook:${urlCheck.url}`),
    previousSecretEnc: null,
    secretPreview: maskSecret(secretPlain),
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
  state.webhooks.push(endpoint);
  appendAudit(state, {
    actor,
    action: 'webhook.created',
    resourceType: 'webhook',
    resourceId: endpoint.id,
    details: { name: endpoint.name, url: endpoint.url, events: endpoint.events }
  });
  return { endpoint: sanitizeWebhook(endpoint), signingSecret: secretPlain };
}

export function rotateWebhookSecret(state, webhookId, { masterSecret, actor = 'system' } = {}) {
  const ep = state.webhooks.find((w) => w.id === webhookId);
  if (!ep) throw Object.assign(new Error('Webhook endpoint not found'), { statusCode: 404, code: 'NOT_FOUND' });
  const newPlain = `whsec_bf_${crypto.randomBytes(18).toString('hex')}`;
  ep.previousSecretEnc = ep.secretEnc;
  ep.secretEnc = encryptSecret(newPlain, masterSecret, `webhook:${ep.url}`);
  ep.secretPreview = maskSecret(newPlain);
  ep.updatedAt = new Date().toISOString();
  appendAudit(state, {
    actor,
    action: 'webhook.secret_rotated',
    resourceType: 'webhook',
    resourceId: ep.id,
    details: { dualSecretActive: true }
  });
  return { endpoint: sanitizeWebhook(ep), newSigningSecret: newPlain };
}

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

export async function dispatchWebhookEvent(state, eventType, data, { masterSecret, allowPrivate = false, timeoutMs = 4000 } = {}) {
  const targets = (state.webhooks || []).filter(
    (w) => w.active && (w.events.includes('*') || w.events.includes(eventType))
  );
  const deliveries = [];

  for (const ep of targets) {
    const check = validateOutboundUrl(ep.url, { allowPrivate });
    if (!check.ok) {
      deliveries.push({
        id: generateId('dlv'),
        webhookId: ep.id,
        eventType,
        url: ep.url,
        status: 'blocked_ssrf',
        statusCode: 0,
        error: check.reason,
        ts: new Date().toISOString()
      });
      continue;
    }

    const secrets = [decryptSecret(ep.secretEnc, masterSecret, `webhook:${ep.url}`)];
    if (ep.previousSecretEnc) {
      secrets.push(decryptSecret(ep.previousSecretEnc, masterSecret, `webhook:${ep.url}`));
    }

    const eventEnvelope = {
      id: generateId('evt'),
      type: eventType,
      createdAt: new Date().toISOString(),
      data
    };
    const rawBody = JSON.stringify(eventEnvelope);
    const { timestamp, signatureHeader } = signWebhookPayload(rawBody, secrets);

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
          'User-Agent': 'BillingForge-Webhook/1.0',
          'X-BillingForge-Event': eventType,
          'X-BillingForge-Delivery': record.id,
          'X-BillingForge-Timestamp': timestamp,
          'X-BillingForge-Signature': signatureHeader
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
    if (state.webhookDeliveries.length > 200) state.webhookDeliveries.length = 200;
    deliveries.push(record);
  }

  return deliveries;
}
