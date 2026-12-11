import {
  decryptSecret,
  generateId,
  signWebhookPayload,
  validateOutboundUrl
} from './security.js';

export async function dispatchComplianceWebhooks(state, eventName, payload, { masterSecret, allowPrivateUrls = false, timeoutMs = 4000 } = {}) {
  const webhooks = (state.webhooks || []).filter((w) => {
    if (!w.enabled) return false;
    if (Array.isArray(w.events) && w.events.length && !w.events.includes('*') && !w.events.includes(eventName)) {
      return false;
    }
    if (w.siteId && payload?.siteId && w.siteId !== payload.siteId) {
      return false;
    }
    return true;
  });

  if (!Array.isArray(state.webhookDeliveries)) state.webhookDeliveries = [];
  const results = [];

  for (const wh of webhooks) {
    const urlCheck = validateOutboundUrl(wh.url, { allowPrivate: allowPrivateUrls });
    if (!urlCheck.ok) {
      const delivery = {
        id: generateId('whd'),
        webhookId: wh.id,
        event: eventName,
        url: wh.url,
        status: 'blocked_ssrf',
        statusCode: 0,
        error: urlCheck.reason,
        timestamp: new Date().toISOString()
      };
      state.webhookDeliveries.push(delivery);
      results.push(delivery);
      continue;
    }

    const secrets = [];
    if (wh.secretPrimaryEnc) {
      secrets.push(decryptSecret(wh.secretPrimaryEnc, masterSecret, `webhook:${wh.id}:primary`));
    }
    if (wh.secretSecondaryEnc) {
      secrets.push(decryptSecret(wh.secretSecondaryEnc, masterSecret, `webhook:${wh.id}:secondary`));
    }

    const bodyObj = {
      id: generateId('evt'),
      event: eventName,
      createdAt: new Date().toISOString(),
      data: payload
    };
    const rawBody = JSON.stringify(bodyObj);
    const signed = signWebhookPayload(rawBody, secrets);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetch(wh.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'ConsentVault-Webhook/1.0',
          'X-ConsentVault-Event': eventName,
          'X-ConsentVault-Timestamp': signed.timestamp,
          'X-ConsentVault-Signature': signed.signatureHeader
        },
        body: rawBody,
        signal: controller.signal
      });
      const delivery = {
        id: generateId('whd'),
        webhookId: wh.id,
        event: eventName,
        url: wh.url,
        status: res.ok ? 'delivered' : 'failed',
        statusCode: res.status,
        error: res.ok ? null : `HTTP ${res.status}`,
        timestamp: new Date().toISOString()
      };
      wh.lastStatus = delivery.status;
      wh.lastDeliveredAt = delivery.timestamp;
      state.webhookDeliveries.push(delivery);
      results.push(delivery);
    } catch (err) {
      const delivery = {
        id: generateId('whd'),
        webhookId: wh.id,
        event: eventName,
        url: wh.url,
        status: 'failed',
        statusCode: 0,
        error: err.message || 'Network error',
        timestamp: new Date().toISOString()
      };
      wh.lastStatus = 'failed';
      state.webhookDeliveries.push(delivery);
      results.push(delivery);
    } finally {
      clearTimeout(timer);
    }
  }

  // Retain latest 500 delivery logs
  if (state.webhookDeliveries.length > 500) {
    state.webhookDeliveries.splice(0, state.webhookDeliveries.length - 500);
  }

  return results;
}
