'use strict';

const crypto = require('node:crypto');
const { randomId, assertSafeWebhookUrl } = require('./security');

function signWebhookPayload(rawBody, timestampSec, secret, previousSecret = null) {
  const base = `${timestampSec}.${rawBody}`;
  const v1 = crypto.createHmac('sha256', secret).update(base).digest('hex');
  let header = `t=${timestampSec},v1=${v1}`;
  if (previousSecret) {
    const v1Prev = crypto.createHmac('sha256', previousSecret).update(base).digest('hex');
    header += `,v1_prev=${v1Prev}`;
  }
  return header;
}

function formatWebhookBody(format, eventName, workspaceId, data) {
  const base = {
    id: randomId('evt'),
    event: eventName,
    workspaceId,
    timestamp: new Date().toISOString(),
    data
  };

  if (format === 'slack') {
    return {
      text: `[TicketForge] ${eventName}: ${data.number || data.ticketNumber || data.id || ''}`,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `TicketForge • ${eventName}` }
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*Ticket:* ${data.number || data.ticketNumber || '-'}\n*Subject:* ${data.subject || '-'}\n*Priority:* ${data.priority || '-'} | *Status:* ${data.status || '-'}`
          }
        }
      ],
      _raw: base
    };
  }

  if (format === 'discord') {
    return {
      content: `**TicketForge** • \`${eventName}\``,
      embeds: [
        {
          title: `${data.number || data.ticketNumber || 'Event'} — ${data.subject || eventName}`,
          color: eventName.includes('breach') ? 0xef4444 : 0x6366f1,
          fields: [
            { name: 'Event', value: eventName, inline: true },
            { name: 'Priority', value: String(data.priority || '-'), inline: true },
            { name: 'Status', value: String(data.status || '-'), inline: true }
          ],
          timestamp: base.timestamp
        }
      ],
      _raw: base
    };
  }

  return base;
}

async function deliverSingleWebhook(state, webhook, eventName, workspaceId, data, options = {}) {
  const timestampSec = Math.floor(Date.now() / 1000);
  const bodyObj = formatWebhookBody(webhook.format || 'json', eventName, workspaceId, data);
  const rawBody = JSON.stringify(bodyObj);
  const signature = signWebhookPayload(rawBody, timestampSec, webhook.secret, webhook.previousSecret || null);

  const delivery = {
    id: randomId('whd'),
    webhookId: webhook.id,
    workspaceId,
    event: eventName,
    url: webhook.url,
    format: webhook.format || 'json',
    requestBody: bodyObj,
    signatureHeader: signature,
    status: 'pending',
    httpStatus: null,
    error: null,
    durationMs: 0,
    attempts: 1,
    createdAt: new Date().toISOString()
  };

  const startMs = Date.now();
  try {
    assertSafeWebhookUrl(webhook.url, { allowLocalhostWebhooks: Boolean(options.allowLocalhostWebhooks) });
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), options.timeoutMs || 4000);
    try {
      const res = await fetch(webhook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'TicketForge-Webhooks/1.0',
          'X-TicketForge-Event': eventName,
          'X-TicketForge-Delivery': delivery.id,
          'X-TicketForge-Signature': signature
        },
        body: rawBody,
        signal: controller.signal
      });
      delivery.httpStatus = res.status;
      delivery.status = res.ok ? 'delivered' : 'failed';
      if (!res.ok) delivery.error = `HTTP ${res.status}`;
    } finally {
      clearTimeout(timeout);
    }
  } catch (err) {
    delivery.status = 'failed';
    delivery.error = err.message || 'Delivery failed';
  } finally {
    delivery.durationMs = Date.now() - startMs;
  }

  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  state.webhookDeliveries.push(delivery);
  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries = state.webhookDeliveries.slice(-500);
  }
  return delivery;
}

async function dispatchWebhooks(state, workspaceId, eventName, data, options = {}) {
  const targets = (state.webhooks || []).filter((w) => {
    if (w.workspaceId !== workspaceId || w.active === false) return false;
    if (!Array.isArray(w.events) || w.events.length === 0) return true;
    return w.events.includes('*') || w.events.includes(eventName);
  });

  const deliveries = [];
  for (const wh of targets) {
    const d = await deliverSingleWebhook(state, wh, eventName, workspaceId, data, options);
    deliveries.push(d);
  }
  return deliveries;
}

async function replayWebhookDelivery(state, deliveryId, options = {}) {
  const original = (state.webhookDeliveries || []).find((d) => d.id === deliveryId);
  if (!original) {
    throw Object.assign(new Error('Webhook delivery not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  const webhook = (state.webhooks || []).find((w) => w.id === original.webhookId);
  if (!webhook) {
    throw Object.assign(new Error('Parent webhook not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  const payloadData = original.requestBody?._raw?.data || original.requestBody?.data || {};
  const replayed = await deliverSingleWebhook(state, webhook, original.event, original.workspaceId, payloadData, options);
  replayed.replayedFromId = original.id;
  return replayed;
}

module.exports = {
  signWebhookPayload,
  formatWebhookBody,
  dispatchWebhooks,
  replayWebhookDelivery
};
