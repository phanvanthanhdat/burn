import {
  decryptSecret,
  generateId,
  signWebhookPayload,
  validateOutboundUrl
} from './security.js';
import { buildRfc8058Headers } from './preference-engine.js';

export function checkThrottle(state, { subscriberId, workflowKey, channel, limit, windowSec, nowMs = Date.now() }) {
  if (!limit || limit <= 0) return { throttled: false, count: 0 };
  const windowMs = Math.max(1, Number(windowSec) || 60) * 1000;
  const cutoff = nowMs - windowMs;
  const count = (state.deliveries || []).filter((d) => {
    if (d.subscriberId !== subscriberId || d.workflowKey !== workflowKey) return false;
    if (channel && d.channel !== channel) return false;
    if (d.status === 'suppressed' || d.status === 'throttled' || d.status === 'cancelled') return false;
    const ts = Date.parse(d.createdAt);
    return Number.isFinite(ts) && ts >= cutoff;
  }).length;
  return { throttled: count >= limit, count, limit, windowSec };
}

export function isProviderCircuitOpen(provider, nowMs = Date.now()) {
  const cb = provider.circuitBreaker;
  if (!cb || cb.state === 'closed') return false;
  if (cb.state === 'open') {
    if (cb.openUntilMs && nowMs >= cb.openUntilMs) {
      cb.state = 'half_open';
      return false;
    }
    return true;
  }
  return false;
}

export function recordProviderSuccess(provider, nowMs = Date.now()) {
  if (!provider.circuitBreaker) {
    provider.circuitBreaker = { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 };
  }
  provider.circuitBreaker.state = 'closed';
  provider.circuitBreaker.consecutiveFailures = 0;
  provider.circuitBreaker.openUntilMs = null;
  provider.stats = provider.stats || { sent: 0, failed: 0, failovers: 0 };
  provider.stats.sent += 1;
  provider.lastSuccessAt = new Date(nowMs).toISOString();
}

export function recordProviderFailure(provider, errorMessage, nowMs = Date.now()) {
  if (!provider.circuitBreaker) {
    provider.circuitBreaker = { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 };
  }
  provider.circuitBreaker.consecutiveFailures += 1;
  provider.stats = provider.stats || { sent: 0, failed: 0, failovers: 0 };
  provider.stats.failed += 1;
  provider.lastError = String(errorMessage || 'Unknown delivery error');
  provider.lastFailureAt = new Date(nowMs).toISOString();

  const threshold = Number(provider.circuitBreaker.threshold) || 3;
  const cooldownMs = Number(provider.circuitBreaker.cooldownMs) || 30000;
  if (provider.circuitBreaker.consecutiveFailures >= threshold) {
    provider.circuitBreaker.state = 'open';
    provider.circuitBreaker.openUntilMs = nowMs + cooldownMs;
  }
}

export function selectOrderedProviders(state, channel) {
  return [...(state.providers || [])]
    .filter((p) => p.enabled !== false && p.channel === channel)
    .sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100));
}

function formatChannelPayload(channel, rendered, subscriber, delivery, rfcHeaders = null) {
  if (channel === 'slack') {
    return {
      text: `${rendered.title || delivery.workflowKey}: ${rendered.text || ''}`,
      attachments: [
        {
          color: rendered.color || '#4f46e5',
          title: rendered.title || delivery.workflowKey,
          text: rendered.text || '',
          footer: `NotifyForge • ${delivery.workflowKey}`
        }
      ]
    };
  }
  if (channel === 'discord') {
    return {
      content: rendered.title || delivery.workflowKey,
      embeds: [
        {
          title: rendered.title || delivery.workflowKey,
          description: rendered.text || '',
          color: parseInt(String(rendered.color || '#4f46e5').replace('#', ''), 16) || 5195493,
          timestamp: new Date().toISOString()
        }
      ]
    };
  }
  if (channel === 'email') {
    return {
      to: subscriber.email,
      subject: rendered.subject || '(No Subject)',
      text: rendered.text || '',
      html: rendered.html || '',
      headers: rfcHeaders ? rfcHeaders.headers : {},
      metadata: {
        deliveryId: delivery.id,
        workflowKey: delivery.workflowKey,
        subscriberId: subscriber.subscriberId
      }
    };
  }
  if (channel === 'sms') {
    return {
      to: subscriber.phone,
      body: rendered.body || '',
      deliveryId: delivery.id
    };
  }
  return {
    event: 'notification.dispatched',
    deliveryId: delivery.id,
    triggerId: delivery.triggerId,
    workflowKey: delivery.workflowKey,
    topicKey: delivery.topicKey,
    subscriberId: subscriber.subscriberId,
    channel,
    rendered,
    timestamp: new Date().toISOString()
  };
}

export async function dispatchThroughProvider({
  state,
  provider,
  delivery,
  subscriber,
  rendered,
  runtimeOptions = {}
}) {
  const startedAt = Date.now();
  const {
    allowPrivateUrls = false,
    signingSecret = 'notifyforge-signing-secret',
    secondarySigningSecret = null,
    masterSecret = 'notifyforge-master-secret',
    baseUrl = 'http://localhost:3016',
    httpTimeoutMs = 5000
  } = runtimeOptions;

  // Sandbox sink mode (zero external network cost, records full inspectable payload)
  if (provider.type === 'sandbox' || provider.mode === 'sandbox') {
    const rfc = delivery.channel === 'email'
      ? buildRfc8058Headers({ baseUrl, subscriber, topicKey: delivery.topicKey, signingSecret })
      : null;
    const wirePayload = formatChannelPayload(delivery.channel, rendered, subscriber, delivery, rfc);
    if (provider.simulateFailure) {
      throw new Error(provider.simulateFailureMessage || 'Simulated provider outage');
    }
    if (!Array.isArray(state.sandboxSink)) state.sandboxSink = [];
    const sinkRecord = {
      id: generateId('sbx'),
      deliveryId: delivery.id,
      providerId: provider.id,
      providerName: provider.name,
      channel: delivery.channel,
      subscriberId: subscriber.subscriberId,
      receivedAt: new Date().toISOString(),
      payload: wirePayload
    };
    state.sandboxSink.unshift(sinkRecord);
    if (state.sandboxSink.length > 300) state.sandboxSink.length = 300;
    return {
      ok: true,
      statusCode: 200,
      latencyMs: Math.max(1, Date.now() - startedAt),
      responseSnippet: `sandbox:${sinkRecord.id}`,
      rfcHeaders: rfc ? rfc.headers : null
    };
  }

  // Real HTTP adapter (email HTTP API, Slack webhook, Discord webhook, generic signed Webhook, SMS HTTP gateway)
  let targetUrl = provider.endpointUrl || '';
  if (delivery.channel === 'slack' && subscriber.slackWebhookUrl) targetUrl = subscriber.slackWebhookUrl;
  if (delivery.channel === 'discord' && subscriber.discordWebhookUrl) targetUrl = subscriber.discordWebhookUrl;
  if (delivery.channel === 'webhook' && subscriber.webhookUrl) targetUrl = subscriber.webhookUrl;

  if (!targetUrl) {
    throw new Error(`No target endpointUrl configured for provider ${provider.name} / channel ${delivery.channel}`);
  }

  const urlCheck = await validateOutboundUrl(targetUrl, { allowPrivate: allowPrivateUrls, resolveDns: false });
  if (!urlCheck.ok) {
    throw new Error(`SSRF_BLOCKED:${urlCheck.reason}`);
  }

  const rfc = delivery.channel === 'email'
    ? buildRfc8058Headers({ baseUrl, subscriber, topicKey: delivery.topicKey, signingSecret })
    : null;
  const wirePayload = formatChannelPayload(delivery.channel, rendered, subscriber, delivery, rfc);
  const rawBody = JSON.stringify(wirePayload);

  const providerSecret = provider.secretEncrypted
    ? decryptSecret(provider.secretEncrypted, masterSecret, `provider:${provider.id}`)
    : (provider.signingSecret || signingSecret);
  const providerSecondary = provider.secondarySecretEncrypted
    ? decryptSecret(provider.secondarySecretEncrypted, masterSecret, `provider:${provider.id}:sec`)
    : secondarySigningSecret;

  const { timestamp, signature } = signWebhookPayload(rawBody, providerSecret, Math.floor(Date.now() / 1000), providerSecondary);

  const headers = {
    'Content-Type': 'application/json',
    'User-Agent': 'NotifyForge/1.0',
    'X-NotifyForge-Delivery-Id': delivery.id,
    'X-NotifyForge-Channel': delivery.channel,
    'X-NotifyForge-Timestamp': timestamp,
    'X-NotifyForge-Signature': signature
  };
  if (provider.apiKeyEncrypted) {
    const apiKey = decryptSecret(provider.apiKeyEncrypted, masterSecret, `provider:${provider.id}:key`);
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  }
  if (rfc && rfc.headers) {
    headers['List-Unsubscribe'] = rfc.headers['List-Unsubscribe'];
    headers['List-Unsubscribe-Post'] = rfc.headers['List-Unsubscribe-Post'];
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), httpTimeoutMs);
  try {
    const res = await fetch(urlCheck.url, {
      method: 'POST',
      headers,
      body: rawBody,
      signal: controller.signal
    });
    const text = await res.text();
    const latencyMs = Math.max(1, Date.now() - startedAt);
    if (!res.ok) {
      const retryAfter = res.headers.get('retry-after');
      const err = new Error(`HTTP_${res.status}: ${text.slice(0, 200)}`);
      err.statusCode = res.status;
      err.retryAfterSec = retryAfter ? Number(retryAfter) : null;
      throw err;
    }
    return {
      ok: true,
      statusCode: res.status,
      latencyMs,
      responseSnippet: text.slice(0, 200),
      rfcHeaders: rfc ? rfc.headers : null
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function attemptChannelDelivery({
  state,
  delivery,
  subscriber,
  rendered,
  sseHub,
  runtimeOptions = {},
  nowMs = Date.now()
}) {
  // In-app inbox delivery (native, zero external dependency, instant SSE push)
  if (delivery.channel === 'in_app') {
    if (!Array.isArray(state.inbox)) state.inbox = [];
    const inboxItem = {
      id: generateId('msg'),
      deliveryId: delivery.id,
      triggerId: delivery.triggerId,
      subscriberId: subscriber.subscriberId,
      tenantId: subscriber.tenantId || 'default',
      workflowKey: delivery.workflowKey,
      topicKey: delivery.topicKey,
      title: rendered.title || delivery.workflowKey,
      body: rendered.body || '',
      actionUrl: rendered.actionUrl || '',
      category: rendered.category || delivery.topicKey,
      read: false,
      readAt: null,
      archived: false,
      createdAt: new Date(nowMs).toISOString()
    };
    state.inbox.unshift(inboxItem);
    if (state.inbox.length > 5000) state.inbox.length = 5000;

    delivery.status = 'delivered';
    delivery.providerId = 'in_app_native';
    delivery.providerName = 'NotifyForge In-App Inbox';
    delivery.inboxMessageId = inboxItem.id;
    delivery.deliveredAt = inboxItem.createdAt;
    delivery.latencyMs = 1;
    delivery.attempts.push({
      attempt: delivery.attempts.length + 1,
      providerId: 'in_app_native',
      status: 'delivered',
      latencyMs: 1,
      at: inboxItem.createdAt
    });

    if (sseHub) {
      sseHub.emitInbox(subscriber.subscriberId, 'notification', inboxItem);
      sseHub.emitStudio('delivery', { deliveryId: delivery.id, channel: 'in_app', status: 'delivered', subscriberId: subscriber.subscriberId });
    }
    return { ok: true, delivery, inboxItem };
  }

  // External channels with Priority Failover + Circuit Breaker
  const providers = selectOrderedProviders(state, delivery.channel);
  if (providers.length === 0) {
    delivery.status = 'dlq';
    delivery.lastError = `NO_PROVIDER_CONFIGURED:${delivery.channel}`;
    delivery.dlqAt = new Date(nowMs).toISOString();
    return { ok: false, delivery, reason: delivery.lastError };
  }

  let attemptedAny = false;
  let lastError = 'All providers skipped or failed';
  let failedPrimaryCount = 0;

  for (let i = 0; i < providers.length; i++) {
    const provider = providers[i];
    if (isProviderCircuitOpen(provider, nowMs)) {
      delivery.attempts.push({
        attempt: delivery.attempts.length + 1,
        providerId: provider.id,
        providerName: provider.name,
        status: 'circuit_open_skipped',
        at: new Date(nowMs).toISOString()
      });
      continue;
    }

    attemptedAny = true;
    try {
      const result = await dispatchThroughProvider({
        state,
        provider,
        delivery,
        subscriber,
        rendered,
        runtimeOptions
      });
      recordProviderSuccess(provider, nowMs);
      if (failedPrimaryCount > 0) {
        provider.stats.failovers = (provider.stats.failovers || 0) + 1;
        delivery.failoverUsed = true;
      }
      delivery.status = 'delivered';
      delivery.providerId = provider.id;
      delivery.providerName = provider.name;
      delivery.deliveredAt = new Date(nowMs).toISOString();
      delivery.latencyMs = result.latencyMs;
      delivery.rfcHeaders = result.rfcHeaders || null;
      delivery.lastError = null;
      delivery.nextRetryAtMs = null;
      delivery.nextRetryAt = null;
      delivery.attempts.push({
        attempt: delivery.attempts.length + 1,
        providerId: provider.id,
        providerName: provider.name,
        status: 'delivered',
        statusCode: result.statusCode,
        latencyMs: result.latencyMs,
        failover: failedPrimaryCount > 0,
        at: delivery.deliveredAt
      });
      if (sseHub) {
        sseHub.emitStudio('delivery', {
          deliveryId: delivery.id,
          channel: delivery.channel,
          status: 'delivered',
          providerName: provider.name,
          failoverUsed: Boolean(delivery.failoverUsed)
        });
      }
      return { ok: true, delivery };
    } catch (err) {
      failedPrimaryCount += 1;
      lastError = err.message || 'Delivery failed';
      recordProviderFailure(provider, lastError, nowMs);
      delivery.attempts.push({
        attempt: delivery.attempts.length + 1,
        providerId: provider.id,
        providerName: provider.name,
        status: 'failed',
        error: lastError,
        at: new Date(nowMs).toISOString()
      });
      // Do not failover on SSRF security violation
      if (lastError.startsWith('SSRF_BLOCKED:')) {
        delivery.status = 'dlq';
        delivery.lastError = lastError;
        delivery.dlqAt = new Date(nowMs).toISOString();
        return { ok: false, delivery, reason: lastError };
      }
    }
  }

  // All providers failed or had open circuits -> schedule retry or move to DLQ
  delivery.retryCount = (delivery.retryCount || 0) + 1;
  const maxRetries = Number(delivery.maxRetries ?? 3);
  delivery.lastError = attemptedAny ? lastError : 'ALL_PROVIDER_CIRCUITS_OPEN';

  if (delivery.retryCount <= maxRetries) {
    const baseDelayMs = Number(runtimeOptions.retryBaseDelayMs ?? 15000);
    const backoffMs = baseDelayMs * Math.pow(2, delivery.retryCount - 1);
    delivery.status = 'retrying';
    delivery.nextRetryAtMs = nowMs + backoffMs;
    delivery.nextRetryAt = new Date(delivery.nextRetryAtMs).toISOString();
  } else {
    delivery.status = 'dlq';
    delivery.nextRetryAtMs = null;
    delivery.nextRetryAt = null;
    delivery.dlqAt = new Date(nowMs).toISOString();
  }

  if (sseHub) {
    sseHub.emitStudio('delivery', {
      deliveryId: delivery.id,
      channel: delivery.channel,
      status: delivery.status,
      error: delivery.lastError
    });
  }
  return { ok: false, delivery, reason: delivery.lastError };
}
