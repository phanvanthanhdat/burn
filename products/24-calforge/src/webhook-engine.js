import http from 'node:http';
import https from 'node:https';
import {
  assertSafeWebhookUrl,
  generateId,
  signWebhookPayload
} from './security.js';

export const WEBHOOK_EVENTS = [
  'booking.created',
  'booking.confirmed',
  'booking.declined',
  'booking.rescheduled',
  'booking.cancelled',
  'booking.attendance_updated',
  'booking.reminder_due',
  'routing.submitted',
  'hold.created',
  '*'
];

export function formatWebhookBody(format, eventType, data, meta) {
  if (format === 'slack') {
    const title = data?.eventTypeTitle || data?.formName || eventType;
    const subtitle = data?.inviteeName
      ? `${data.inviteeName} (${data.inviteeEmail || 'n/a'}) — ${data.startAt || ''}`
      : JSON.stringify(data).slice(0, 240);
    return JSON.stringify({
      text: `[CalForge] ${eventType}: ${title}`,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `CalForge: ${eventType}` }
        },
        {
          type: 'section',
          text: { type: 'mrkdwn', text: `*${title}*\n${subtitle}` }
        },
        {
          type: 'context',
          elements: [{ type: 'mrkdwn', text: `Delivery \`${meta.deliveryId}\` • Workspace \`${meta.workspaceId || 'global'}\`` }]
        }
      ]
    });
  }

  if (format === 'discord') {
    const title = data?.eventTypeTitle || data?.formName || eventType;
    return JSON.stringify({
      content: `**[CalForge]** \`${eventType}\` — ${title}`,
      embeds: [
        {
          title: `${eventType}: ${title}`,
          color: eventType.includes('cancel') || eventType.includes('declin') ? 0xef4444 : 0x6366f1,
          fields: [
            { name: 'Invitee', value: String(data?.inviteeName || data?.outcome?.matchedRuleName || 'N/A'), inline: true },
            { name: 'Time', value: String(data?.startAt || meta.timestamp), inline: true }
          ],
          footer: { text: `CalForge Delivery ${meta.deliveryId}` }
        }
      ]
    });
  }

  return JSON.stringify({
    id: meta.deliveryId,
    event: eventType,
    workspaceId: meta.workspaceId || null,
    timestamp: meta.timestamp,
    data
  });
}

function sendHttpRequest(targetUrl, rawBody, headers, timeoutMs = 5000) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch (err) {
      resolve({ ok: false, statusCode: 0, error: err.message, responseSnippet: '' });
      return;
    }

    const client = parsed.protocol === 'https:' ? https : http;
    const req = client.request(
      parsed,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(rawBody, 'utf8'),
          'User-Agent': 'CalForge-Webhook/1.0',
          ...headers
        },
        timeout: timeoutMs
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => {
          if (chunks.length < 16) chunks.push(c);
        });
        res.on('end', () => {
          const snippet = Buffer.concat(chunks).toString('utf8').slice(0, 300);
          const status = res.statusCode || 0;
          resolve({
            ok: status >= 200 && status < 300,
            statusCode: status,
            error: status >= 200 && status < 300 ? null : `HTTP ${status}`,
            responseSnippet: snippet
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Timeout after ${timeoutMs}ms`));
    });
    req.on('error', (err) => {
      resolve({ ok: false, statusCode: 0, error: err.message, responseSnippet: '' });
    });
    req.write(rawBody);
    req.end();
  });
}

export async function dispatchWebhookToEndpoint(state, endpoint, eventType, data, options = {}) {
  const { allowLoopback = false, workspaceId = null, replayOf = null } = options;
  const ssrf = assertSafeWebhookUrl(endpoint.url, { allowLoopback });
  const deliveryId = generateId('whd', 8);
  const timestamp = new Date().toISOString();

  if (!ssrf.safe) {
    const rec = {
      id: deliveryId,
      webhookId: endpoint.id,
      workspaceId: workspaceId || endpoint.workspaceId || null,
      event: eventType,
      url: endpoint.url,
      format: endpoint.format || 'json',
      status: 'blocked_ssrf',
      statusCode: 0,
      attempts: 1,
      error: ssrf.error,
      replayOf,
      payload: data,
      createdAt: timestamp
    };
    state.webhookDeliveries.push(rec);
    if (state.webhookDeliveries.length > 500) state.webhookDeliveries.shift();
    return rec;
  }

  const rawBody = formatWebhookBody(endpoint.format || 'json', eventType, data, {
    deliveryId,
    workspaceId: workspaceId || endpoint.workspaceId || null,
    timestamp
  });

  const signed = signWebhookPayload(rawBody, endpoint.secret, endpoint.previousSecret || null);
  const headers = {
    'X-CalForge-Event': eventType,
    'X-CalForge-Delivery': deliveryId,
    'X-CalForge-Signature': signed.header
  };

  let result = await sendHttpRequest(endpoint.url, rawBody, headers, 4000);
  let attempts = 1;
  if (!result.ok && options.retryOnFailure !== false) {
    attempts = 2;
    result = await sendHttpRequest(endpoint.url, rawBody, headers, 4000);
  }

  const rec = {
    id: deliveryId,
    webhookId: endpoint.id,
    workspaceId: workspaceId || endpoint.workspaceId || null,
    event: eventType,
    url: endpoint.url,
    format: endpoint.format || 'json',
    status: result.ok ? 'delivered' : 'failed',
    statusCode: result.statusCode,
    attempts,
    error: result.error,
    responseSnippet: result.responseSnippet,
    replayOf,
    payload: data,
    createdAt: timestamp
  };
  state.webhookDeliveries.push(rec);
  if (state.webhookDeliveries.length > 500) state.webhookDeliveries.shift();
  return rec;
}

export async function dispatchWebhooks(state, eventType, data, options = {}) {
  const { workspaceId = null, allowLoopback = false } = options;
  const targets = (state.webhooks || []).filter((w) => {
    if (w.enabled === false) return false;
    if (w.workspaceId && workspaceId && w.workspaceId !== workspaceId) return false;
    const subs = Array.isArray(w.events) ? w.events : ['*'];
    return subs.includes('*') || subs.includes(eventType);
  });

  const results = [];
  for (const ep of targets) {
    const res = await dispatchWebhookToEndpoint(state, ep, eventType, data, {
      allowLoopback,
      workspaceId: workspaceId || ep.workspaceId || null
    });
    results.push(res);
  }
  return results;
}
