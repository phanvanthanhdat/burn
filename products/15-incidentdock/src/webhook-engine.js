import { assertSafeWebhookUrl, generateId, signWebhookDual } from './security.js';

export function formatWebhookBody(webhook, eventType, incident, meta = {}) {
  const format = webhook.format || 'json';
  const severityEmoji = { P1: '🔴', P2: '🟠', P3: '🟡', P4: '🔵' }[incident.severity] || '⚪';

  if (format === 'slack') {
    return {
      text: `${severityEmoji} [${incident.severity}] ${incident.incidentKey}: ${incident.title} (${eventType})`,
      blocks: [
        {
          type: 'header',
          text: {
            type: 'plain_text',
            text: `${severityEmoji} ${incident.incidentKey} — ${incident.title}`
          }
        },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*Event:*\n${eventType}` },
            { type: 'mrkdwn', text: `*Severity:*\n${incident.severity}` },
            { type: 'mrkdwn', text: `*Status:*\n${incident.status}` },
            { type: 'mrkdwn', text: `*Alerts Grouped:*\n${incident.alertCount}` }
          ]
        }
      ],
      incidentdock: { eventType, incidentId: incident.id, incidentKey: incident.incidentKey, meta }
    };
  }

  if (format === 'discord') {
    const colorMap = { P1: 0xdc2626, P2: 0xea580c, P3: 0xca8a04, P4: 0x2563eb };
    return {
      content: `${severityEmoji} **${incident.incidentKey}** (${eventType})`,
      embeds: [
        {
          title: `[${incident.severity}] ${incident.title}`,
          color: colorMap[incident.severity] || 0x475569,
          fields: [
            { name: 'Service', value: incident.serviceId, inline: true },
            { name: 'Status', value: incident.status, inline: true },
            { name: 'Alerts', value: String(incident.alertCount), inline: true }
          ],
          timestamp: new Date().toISOString()
        }
      ]
    };
  }

  return {
    id: generateId('evt'),
    event: eventType,
    sentAt: new Date().toISOString(),
    incident: {
      id: incident.id,
      incidentKey: incident.incidentKey,
      title: incident.title,
      serviceId: incident.serviceId,
      severity: incident.severity,
      status: incident.status,
      alertCount: incident.alertCount,
      dedupKey: incident.dedupKey,
      triggeredAt: incident.triggeredAt,
      acknowledgedAt: incident.acknowledgedAt,
      resolvedAt: incident.resolvedAt,
      assignedResponderIds: incident.assignedResponderIds
    },
    meta
  };
}

export async function dispatchWebhooksForEvent(state, eventType, incident, meta = {}, options = {}) {
  const allowPrivate = Boolean(options.allowPrivateWebhooks);
  const timeoutMs = Number(options.timeoutMs) || 4000;
  const hooks = (state.webhooks || []).filter((w) => {
    if (w.enabled === false) return false;
    if (Array.isArray(w.events) && w.events.length > 0 && !w.events.includes('*') && !w.events.includes(eventType)) {
      return false;
    }
    if (Array.isArray(w.serviceIds) && w.serviceIds.length > 0 && !w.serviceIds.includes('*') && !w.serviceIds.includes(incident.serviceId)) {
      return false;
    }
    return true;
  });

  const deliveries = [];
  for (const wh of hooks) {
    const delivery = {
      id: generateId('dlv'),
      webhookId: wh.id,
      webhookName: wh.name,
      eventType,
      incidentId: incident.id,
      incidentKey: incident.incidentKey,
      url: wh.url,
      format: wh.format || 'json',
      attemptedAt: new Date().toISOString(),
      status: 'pending',
      httpStatus: null,
      error: null,
      durationMs: 0
    };

    const started = Date.now();
    try {
      const safeUrl = assertSafeWebhookUrl(wh.url, { allowPrivate });
      const bodyObj = formatWebhookBody(wh, eventType, incident, meta);
      const bodyStr = JSON.stringify(bodyObj);
      const signed = signWebhookDual(bodyStr, wh.secret, wh.previousSecret || null);

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetch(safeUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'User-Agent': 'IncidentDock-Webhook/1.0',
            'X-IncidentDock-Event': eventType,
            'X-IncidentDock-Delivery': delivery.id,
            'X-IncidentDock-Timestamp': signed.timestamp,
            'X-IncidentDock-Signature': signed.signature
          },
          body: bodyStr,
          signal: controller.signal
        });
        delivery.httpStatus = res.status;
        delivery.status = res.ok ? 'delivered' : 'failed';
        if (!res.ok) {
          delivery.error = `HTTP ${res.status}`;
        }
      } finally {
        clearTimeout(timer);
      }
    } catch (err) {
      delivery.status = 'failed';
      delivery.error = err?.code || err?.message || 'DELIVERY_ERROR';
    }
    delivery.durationMs = Date.now() - started;
    state.webhookDeliveries.push(delivery);
    if (state.webhookDeliveries.length > 500) {
      state.webhookDeliveries.splice(0, state.webhookDeliveries.length - 500);
    }
    deliveries.push(delivery);
  }
  return deliveries;
}
