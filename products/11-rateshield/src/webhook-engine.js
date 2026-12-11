import crypto from 'node:crypto';
import { assertWebhookUrlSafe, signWebhookPayload } from './security.js';

export const WEBHOOK_EVENTS = [
  'rate_limit.exceeded',
  'quota.threshold_crossed',
  'wallet.low_balance',
  'wallet.depleted',
  'wallet.overage_started',
  'wallet.credited',
  'reservation.expired',
  'webhook.test'
];

export class WebhookEngine {
  constructor({ allowPrivateWebhooks = false } = {}) {
    this.allowPrivateWebhooks = allowPrivateWebhooks;
  }

  async dispatch(store, eventType, payload, { tenantId = null } = {}) {
    const endpoints = store.listWebhooks().filter((wh) => {
      if (!wh.enabled) return false;
      if (wh.tenantId && wh.tenantId !== '*' && tenantId && wh.tenantId !== tenantId) return false;
      if (Array.isArray(wh.events) && wh.events.length > 0 && !wh.events.includes('*') && !wh.events.includes(eventType)) {
        return false;
      }
      return true;
    });

    const deliveries = [];
    for (const wh of endpoints) {
      const delivery = await this.deliverSingle(store, wh, eventType, payload);
      deliveries.push(delivery);
    }
    return deliveries;
  }

  async deliverSingle(store, endpoint, eventType, payload) {
    const deliveryId = `dlv_${crypto.randomBytes(6).toString('hex')}`;
    const bodyObj = {
      id: deliveryId,
      event: eventType,
      timestamp: new Date().toISOString(),
      data: payload
    };
    const bodyString = JSON.stringify(bodyObj);

    const urlCheck = await assertWebhookUrlSafe(endpoint.url, { allowPrivate: this.allowPrivateWebhooks });
    if (!urlCheck.valid) {
      const failed = {
        id: deliveryId,
        webhookId: endpoint.id,
        webhookName: endpoint.name,
        url: endpoint.url,
        event: eventType,
        status: 'blocked_ssrf',
        httpStatus: 0,
        durationMs: 0,
        error: urlCheck.reason,
        timestamp: new Date().toISOString()
      };
      store.recordWebhookDelivery(failed);
      return failed;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const primarySig = signWebhookPayload(bodyString, endpoint.secret, nowSec);
    const sigHeaders = [primarySig.signature];
    if (endpoint.previousSecret) {
      const prevSig = signWebhookPayload(bodyString, endpoint.previousSecret, nowSec);
      sigHeaders.push(prevSig.signature);
    }

    const startedAt = Date.now();
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(endpoint.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'RateShield-Webhook/1.0',
          'X-RateShield-Event': eventType,
          'X-RateShield-Delivery': deliveryId,
          'X-RateShield-Timestamp': primarySig.timestamp,
          'X-RateShield-Signature': sigHeaders.join(', ')
        },
        body: bodyString,
        signal: controller.signal
      });
      clearTimeout(timer);

      const record = {
        id: deliveryId,
        webhookId: endpoint.id,
        webhookName: endpoint.name,
        url: endpoint.url,
        event: eventType,
        status: res.ok ? 'delivered' : 'failed',
        httpStatus: res.status,
        durationMs: Date.now() - startedAt,
        error: res.ok ? null : `HTTP ${res.status}`,
        timestamp: new Date().toISOString()
      };
      store.recordWebhookDelivery(record);
      return record;
    } catch (err) {
      const record = {
        id: deliveryId,
        webhookId: endpoint.id,
        webhookName: endpoint.name,
        url: endpoint.url,
        event: eventType,
        status: 'failed',
        httpStatus: 0,
        durationMs: Date.now() - startedAt,
        error: err?.message || 'Network delivery error',
        timestamp: new Date().toISOString()
      };
      store.recordWebhookDelivery(record);
      return record;
    }
  }
}
