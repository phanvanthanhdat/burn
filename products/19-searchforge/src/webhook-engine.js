import crypto from 'node:crypto';
import {
  randomId,
  encryptSecret,
  decryptSecret,
  validateWebhookUrl,
  signWebhookPayload
} from './security.js';

export class WebhookEngine {
  constructor(state, { masterSecret, allowPrivate = false } = {}) {
    this.state = state;
    this.masterSecret = masterSecret;
    this.allowPrivate = allowPrivate;
    if (!this.state.webhooks) this.state.webhooks = [];
    if (!this.state.webhookDeliveries) this.state.webhookDeliveries = [];
  }

  createWebhook({ url, events = ['*'], label = 'SearchForge Webhook' }) {
    const check = validateWebhookUrl(url, this.allowPrivate);
    if (!check.valid) {
      const err = new Error(`Webhook URL rejected: ${check.reason}`);
      err.statusCode = 400;
      err.code = check.reason;
      throw err;
    }
    const id = randomId('whk', 6);
    const primarySecret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
    const rec = {
      id,
      label: String(label || 'Webhook'),
      url: check.url,
      events: Array.isArray(events) && events.length > 0 ? events : ['*'],
      enabled: true,
      secretEnc: encryptSecret(primarySecret, this.masterSecret, `whk:${id}`),
      secondarySecretEnc: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    this.state.webhooks.push(rec);
    return {
      ...this.sanitize(rec),
      secret: primarySecret
    };
  }

  rotateSecret(id) {
    const rec = this.state.webhooks.find((w) => w.id === id);
    if (!rec) {
      const err = new Error(`Webhook '${id}' not found`);
      err.statusCode = 404;
      throw err;
    }
    const newSecret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
    rec.secondarySecretEnc = rec.secretEnc;
    rec.secretEnc = encryptSecret(newSecret, this.masterSecret, `whk:${id}`);
    rec.updatedAt = new Date().toISOString();
    return {
      ...this.sanitize(rec),
      secret: newSecret,
      dualSecretActive: true
    };
  }

  deleteWebhook(id) {
    const before = this.state.webhooks.length;
    this.state.webhooks = this.state.webhooks.filter((w) => w.id !== id);
    if (this.state.webhooks.length === before) {
      const err = new Error(`Webhook '${id}' not found`);
      err.statusCode = 404;
      throw err;
    }
    return { deleted: true, id };
  }

  listWebhooks() {
    return this.state.webhooks.map((w) => this.sanitize(w));
  }

  listDeliveries(limit = 50) {
    return this.state.webhookDeliveries.slice(-limit).reverse();
  }

  sanitize(rec) {
    return {
      id: rec.id,
      label: rec.label,
      url: rec.url,
      events: rec.events,
      enabled: rec.enabled,
      dualSecretActive: Boolean(rec.secondarySecretEnc),
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt
    };
  }

  async dispatch(eventType, payload = {}) {
    const matching = this.state.webhooks.filter(
      (w) => w.enabled && (w.events.includes('*') || w.events.includes(eventType))
    );
    const deliveries = [];
    for (const wh of matching) {
      const delivery = await this.deliverOne(wh, eventType, payload);
      deliveries.push(delivery);
    }
    return deliveries;
  }

  async deliverOne(wh, eventType, payload) {
    const deliveryId = randomId('dlv', 6);
    const bodyObj = {
      id: deliveryId,
      event: eventType,
      ts: new Date().toISOString(),
      data: payload
    };
    const bodyStr = JSON.stringify(bodyObj);
    const primary = decryptSecret(wh.secretEnc, this.masterSecret, `whk:${wh.id}`);
    const sig1 = signWebhookPayload(bodyStr, primary);

    const headers = {
      'Content-Type': 'application/json',
      'X-SearchForge-Event': eventType,
      'X-SearchForge-Delivery': deliveryId,
      'X-SearchForge-Signature': sig1.signature
    };

    if (wh.secondarySecretEnc) {
      const secondary = decryptSecret(wh.secondarySecretEnc, this.masterSecret, `whk:${wh.id}`);
      const sig2 = signWebhookPayload(bodyStr, secondary, Number(sig1.timestamp));
      headers['X-SearchForge-Signature-Previous'] = sig2.signature;
    }

    const record = {
      id: deliveryId,
      webhookId: wh.id,
      url: wh.url,
      event: eventType,
      ts: bodyObj.ts,
      status: 'pending',
      httpStatus: null,
      error: null
    };

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(wh.url, {
        method: 'POST',
        headers,
        body: bodyStr,
        signal: controller.signal
      });
      clearTimeout(timer);
      record.httpStatus = res.status;
      record.status = res.ok ? 'delivered' : 'failed';
      if (!res.ok) record.error = `HTTP ${res.status}`;
    } catch (err) {
      record.status = 'failed';
      record.error = err.message;
    }

    this.state.webhookDeliveries.push(record);
    if (this.state.webhookDeliveries.length > 500) {
      this.state.webhookDeliveries.splice(0, this.state.webhookDeliveries.length - 500);
    }
    return record;
  }
}
