import {
  classifyDeliveryOutcome,
  computeBackoffMs,
  evaluateCircuitBreaker,
  matchesEventFilter,
  parseRetryAfterMs,
  recordCircuitOutcome,
  TokenBucketLimiter
} from './retry-engine.js';
import { evaluatePayloadFilters, transformPayload } from './payload-transform.js';
import { signWebhook } from './signer.js';

export class DeliveryWorker {
  constructor({ store, pollIntervalMs = 1500, fetchImpl = globalThis.fetch, randomFn = Math.random } = {}) {
    this.store = store;
    this.pollIntervalMs = pollIntervalMs;
    this.fetchImpl = fetchImpl;
    this.randomFn = randomFn;
    this.rateLimiter = new TokenBucketLimiter();
    this.timer = null;
    this.processing = false;
  }

  start() {
    if (this.timer || this.pollIntervalMs <= 0) return;
    this.timer = setInterval(() => {
      this.tick().catch(() => {});
    }, this.pollIntervalMs);
    if (typeof this.timer.unref === 'function') {
      this.timer.unref();
    }
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  /**
   * Publish an event, fan out to matching active endpoints (evaluating event globs + payload filters + transforms),
   * and optionally dispatch synchronously.
   */
  async publishAndFanOut({ appId, eventType, payload, idempotencyKey = null, syncDispatch = false }) {
    const created = this.store.createEvent({ appId, eventType, payload, idempotencyKey });
    if (created.deduplicated) {
      return {
        event: created.event,
        deliveries: created.deliveries,
        deduplicated: true
      };
    }

    const { event } = created;
    const candidates = this.store.state.endpoints.filter(
      (ep) => ep.appId === event.appId && ep.status === 'ACTIVE' && matchesEventFilter(event.eventType, ep.eventTypes)
    );

    const createdDeliveries = [];
    for (const ep of candidates) {
      event.matchedEndpointIds.push(ep.id);

      const filterEval = evaluatePayloadFilters(event.payload, ep.payloadFilters);
      if (!filterEval.matched) {
        ep.stats.filteredCount = (ep.stats.filteredCount || 0) + 1;
        const filteredDel = this.store.createDelivery({
          event,
          endpoint: ep,
          status: 'FILTERED',
          filterReason: `Filtered by rule: ${filterEval.failedRule?.path} ${filterEval.failedRule?.op} ${JSON.stringify(filterEval.failedRule?.value)}`
        });
        createdDeliveries.push(filteredDel);
        continue;
      }

      const transformed = transformPayload(event, ep.payloadTransform);
      const del = this.store.createDelivery({
        event,
        endpoint: ep,
        status: 'PENDING',
        transformedPayload: transformed
      });
      createdDeliveries.push(del);
    }

    this.store.save();

    if (syncDispatch && createdDeliveries.length > 0) {
      for (const del of createdDeliveries) {
        if (del.status === 'PENDING') {
          await this.deliverOne(del.id);
        }
      }
    }

    return {
      event,
      deliveries: createdDeliveries.map((d) => this.store.getDelivery(d.id) || d),
      deduplicated: false
    };
  }

  /**
   * Send a synthetic test ping to a specific endpoint (even if paused, unless disabled).
   */
  async sendTestPing(endpointId, actor = 'admin') {
    const ep = this.store.getEndpointRaw(endpointId);
    if (!ep) throw Object.assign(new Error('Endpoint not found'), { statusCode: 404, code: 'ENDPOINT_NOT_FOUND' });

    const { event } = this.store.createEvent({
      appId: ep.appId,
      eventType: 'webhookvault.ping',
      payload: {
        ping: true,
        endpoint_id: ep.id,
        endpoint_name: ep.name,
        triggered_by: actor,
        timestamp: new Date().toISOString()
      }
    });
    event.matchedEndpointIds.push(ep.id);
    const transformed = transformPayload(event, ep.payloadTransform);
    const delivery = this.store.createDelivery({
      event,
      endpoint: ep,
      status: 'PENDING',
      transformedPayload: transformed
    });
    await this.deliverOne(delivery.id, { bypassCircuit: true });
    return this.store.getDelivery(delivery.id);
  }

  /**
   * Process all due pending/retrying deliveries.
   */
  async tick({ nowMs = Date.now() } = {}) {
    if (this.processing) return { processed: 0, skippedBusy: true };
    this.processing = true;
    try {
      const due = this.store.getDueDeliveries(nowMs);
      const results = [];
      for (const del of due) {
        const res = await this.deliverOne(del.id, { nowMs });
        results.push(res);
      }
      return { processed: results.length, results };
    } finally {
      this.processing = false;
    }
  }

  /**
   * Execute one delivery attempt with Standard Webhooks signing, rate limiting, circuit breaker & backoff.
   */
  async deliverOne(deliveryId, { nowMs = Date.now(), bypassCircuit = false } = {}) {
    const delivery = this.store.getDelivery(deliveryId);
    if (!delivery) return { deliveryId, skipped: true, reason: 'NOT_FOUND' };
    if (delivery.status !== 'PENDING' && delivery.status !== 'RETRYING') {
      return { deliveryId, skipped: true, reason: `STATUS_${delivery.status}` };
    }

    const endpoint = this.store.getEndpointRaw(delivery.endpointId);
    if (!endpoint) {
      delivery.status = 'DLQ';
      delivery.lastError = 'ENDPOINT_DELETED';
      delivery.updatedAt = new Date(nowMs).toISOString();
      this.store.save();
      return { deliveryId, outcome: 'DLQ', reason: 'ENDPOINT_DELETED' };
    }

    if (endpoint.status === 'PAUSED' && !bypassCircuit) {
      delivery.nextAttemptAt = new Date(nowMs + 15000).toISOString();
      delivery.updatedAt = new Date(nowMs).toISOString();
      this.store.save();
      return { deliveryId, deferred: true, reason: 'ENDPOINT_PAUSED' };
    }

    if (endpoint.status === 'DISABLED') {
      delivery.status = 'DLQ';
      delivery.lastError = 'ENDPOINT_DISABLED';
      delivery.updatedAt = new Date(nowMs).toISOString();
      this.store.save();
      return { deliveryId, outcome: 'DLQ', reason: 'ENDPOINT_DISABLED' };
    }

    // Circuit Breaker check
    if (!bypassCircuit) {
      const cbEval = evaluateCircuitBreaker(endpoint, nowMs);
      if (!cbEval.allowed) {
        delivery.status = 'RETRYING';
        delivery.nextAttemptAt = cbEval.retryAt || new Date(nowMs + 15000).toISOString();
        delivery.lastError = `CIRCUIT_OPEN_DEFERRED (next probe ${delivery.nextAttemptAt})`;
        delivery.updatedAt = new Date(nowMs).toISOString();
        this.store.save();
        return { deliveryId, deferred: true, reason: 'CIRCUIT_OPEN', nextAttemptAt: delivery.nextAttemptAt };
      }
    }

    // Per-endpoint Token Bucket rate limiter
    if (endpoint.rateLimitPerSec > 0) {
      const rl = this.rateLimiter.consume(endpoint.id, endpoint.rateLimitPerSec, nowMs);
      if (!rl.allowed) {
        delivery.status = 'RETRYING';
        delivery.nextAttemptAt = new Date(nowMs + rl.retryAfterMs).toISOString();
        delivery.lastError = `RATE_LIMITED_LOCAL (retry in ${rl.retryAfterMs}ms)`;
        delivery.updatedAt = new Date(nowMs).toISOString();
        this.store.save();
        return { deliveryId, deferred: true, reason: 'RATE_LIMITED', retryAfterMs: rl.retryAfterMs };
      }
    }

    const attemptNumber = delivery.attemptCount + 1;
    const bodyObject = delivery.transformedPayload !== null && delivery.transformedPayload !== undefined
      ? delivery.transformedPayload
      : { id: delivery.eventId, type: delivery.eventType };
    const bodyStr = JSON.stringify(bodyObject);

    const tsSec = Math.floor(nowMs / 1000);
    const signed = signWebhook({
      msgId: delivery.msgId,
      timestamp: tsSec,
      payload: bodyStr,
      secret: endpoint.secret,
      previousSecret: endpoint.previousSecret,
      previousSecretExpiresAt: endpoint.previousSecretExpiresAt,
      nowMs
    });

    const requestHeaders = {
      'content-type': 'application/json',
      'user-agent': 'WebhookVault/1.0 (+https://webhookvault.dev)',
      ...(endpoint.customHeaders || {}),
      ...signed.headers,
      'x-webhookvault-event': delivery.eventType,
      'x-webhookvault-delivery-id': delivery.id,
      'x-webhookvault-attempt': String(attemptNumber)
    };

    const startedAtMs = Date.now();
    let statusCode = null;
    let responseBodySnippet = '';
    let responseHeaders = {};
    let retryAfterMs = null;
    let fetchError = null;

    try {
      const response = await this.fetchImpl(endpoint.url, {
        method: 'POST',
        headers: requestHeaders,
        body: bodyStr,
        signal: AbortSignal.timeout(endpoint.timeoutMs || 8000)
      });
      statusCode = response.status;
      const retryAfterVal = response.headers?.get?.('retry-after');
      retryAfterMs = parseRetryAfterMs(retryAfterVal, Date.now());
      const contentType = response.headers?.get?.('content-type') || '';
      responseHeaders = {
        'content-type': contentType,
        ...(retryAfterVal ? { 'retry-after': retryAfterVal } : {})
      };
      const rawText = await response.text();
      responseBodySnippet = rawText.slice(0, 2048);
    } catch (err) {
      fetchError = err;
    }

    const completedAtMs = Date.now();
    const latencyMs = Math.max(0, completedAtMs - startedAtMs);
    const classification = classifyDeliveryOutcome({
      statusCode,
      error: fetchError,
      retryOn4xx: Boolean(endpoint.retryPolicy?.retryOn4xx)
    });

    const cbTransition = recordCircuitOutcome(endpoint, {
      success: classification.success,
      nowMs: completedAtMs
    });

    const attemptRecord = {
      attemptNumber,
      startedAt: new Date(startedAtMs).toISOString(),
      completedAt: new Date(completedAtMs).toISOString(),
      latencyMs,
      statusCode,
      outcome: classification.category,
      reason: classification.reason,
      errorMessage: fetchError ? (fetchError.message || String(fetchError)) : null,
      requestHeaders: {
        'webhook-id': requestHeaders['webhook-id'],
        'webhook-timestamp': requestHeaders['webhook-timestamp'],
        'webhook-signature': requestHeaders['webhook-signature'],
        'x-webhookvault-event': requestHeaders['x-webhookvault-event'],
        'x-webhookvault-attempt': requestHeaders['x-webhookvault-attempt']
      },
      responseHeaders,
      responseBodySnippet,
      circuitStateAfter: cbTransition.nextState
    };

    delivery.attempts.push(attemptRecord);
    delivery.attemptCount = attemptNumber;
    delivery.lastStatusCode = statusCode;
    delivery.lastLatencyMs = latencyMs;
    delivery.updatedAt = new Date(completedAtMs).toISOString();

    endpoint.stats.lastDeliveryAt = delivery.updatedAt;
    endpoint.stats.recentLatenciesMs = [...(endpoint.stats.recentLatenciesMs || []), latencyMs].slice(-50);

    if (classification.success) {
      delivery.status = 'DELIVERED';
      delivery.nextAttemptAt = null;
      delivery.lastError = null;
      endpoint.stats.deliveredCount = (endpoint.stats.deliveredCount || 0) + 1;
    } else {
      endpoint.stats.failedCount = (endpoint.stats.failedCount || 0) + 1;
      delivery.lastError = fetchError
        ? `${classification.reason}: ${fetchError.message || String(fetchError)}`
        : `${classification.reason}${responseBodySnippet ? ` — ${responseBodySnippet.slice(0, 180)}` : ''}`;

      const exhausted = attemptNumber >= delivery.maxAttempts;
      if (classification.category === 'PERMANENT_FAIL' || exhausted) {
        delivery.status = 'DLQ';
        delivery.nextAttemptAt = null;
        endpoint.stats.dlqCount = (endpoint.stats.dlqCount || 0) + 1;
      } else {
        delivery.status = 'RETRYING';
        const delayMs = computeBackoffMs(attemptNumber, endpoint.retryPolicy, {
          retryAfterMs,
          randomFn: this.randomFn
        });
        delivery.nextAttemptAt = new Date(completedAtMs + delayMs).toISOString();
      }
    }

    if (cbTransition.tripped) {
      this.store.appendAudit({
        action: 'CIRCUIT_TRIPPED_OPEN',
        actor: 'delivery-worker',
        targetType: 'endpoint',
        targetId: endpoint.id,
        details: {
          consecutiveFailures: endpoint.circuitBreaker.consecutiveFailures,
          nextProbeAt: endpoint.circuitBreaker.nextProbeAt
        }
      });
    } else if (cbTransition.recovered) {
      this.store.appendAudit({
        action: 'CIRCUIT_RECOVERED_CLOSED',
        actor: 'delivery-worker',
        targetType: 'endpoint',
        targetId: endpoint.id,
        details: { deliveryId: delivery.id }
      });
    } else {
      this.store.save();
    }

    return {
      deliveryId: delivery.id,
      status: delivery.status,
      attemptNumber,
      statusCode,
      latencyMs,
      circuitState: cbTransition.nextState
    };
  }

  /**
   * 1-Click Single Delivery Replay: creates a fresh delivery record linked via `replayedFromId`
   * and dispatches immediately when `syncDispatch: true`.
   */
  async replayDelivery(deliveryId, { syncDispatch = true, actor = 'admin', bypassCircuit = true } = {}) {
    const original = this.store.getDelivery(deliveryId);
    if (!original) throw Object.assign(new Error('Delivery not found'), { statusCode: 404, code: 'DELIVERY_NOT_FOUND' });

    const endpoint = this.store.getEndpointRaw(original.endpointId);
    if (!endpoint) throw Object.assign(new Error('Endpoint for delivery no longer exists'), { statusCode: 404, code: 'ENDPOINT_NOT_FOUND' });

    const event = this.store.state.events.find((e) => e.id === original.eventId);
    if (!event) throw Object.assign(new Error('Source event not found'), { statusCode: 404, code: 'EVENT_NOT_FOUND' });

    const fresh = this.store.createDelivery({
      event,
      endpoint,
      status: 'PENDING',
      transformedPayload: original.transformedPayload ?? transformPayload(event, endpoint.payloadTransform),
      replayedFromId: original.id
    });

    this.store.appendAudit({
      action: 'DELIVERY_REPLAYED',
      actor,
      targetType: 'delivery',
      targetId: fresh.id,
      details: { replayedFromId: original.id, endpointId: endpoint.id, eventType: event.eventType }
    });

    if (syncDispatch) {
      await this.deliverOne(fresh.id, { bypassCircuit });
    }

    return this.store.getDelivery(fresh.id);
  }

  /**
   * Bulk DLQ Replay with optional `dryRun` preview, endpoint/eventType/time filters, and concurrency limit.
   */
  async replayDlq({ endpointId = null, eventType = null, since = null, until = null, limit = 50, dryRun = false, syncDispatch = false, actor = 'admin' } = {}) {
    const sinceMs = since ? Date.parse(since) : null;
    const untilMs = until ? Date.parse(until) : null;
    const maxItems = Math.min(200, Math.max(1, Number(limit) || 50));

    const matching = this.store.state.deliveries
      .filter((d) => {
        if (d.status !== 'DLQ') return false;
        if (endpointId && d.endpointId !== endpointId) return false;
        if (eventType && d.eventType !== eventType && !d.eventType.includes(eventType)) return false;
        const createdMs = Date.parse(d.createdAt);
        if (sinceMs && !Number.isNaN(sinceMs) && createdMs < sinceMs) return false;
        if (untilMs && !Number.isNaN(untilMs) && createdMs > untilMs) return false;
        return true;
      })
      .slice(0, maxItems);

    if (dryRun) {
      return {
        dryRun: true,
        matchedCount: matching.length,
        sampleDeliveryIds: matching.slice(0, 10).map((d) => d.id)
      };
    }

    const replayed = [];
    for (const item of matching) {
      try {
        const fresh = await this.replayDelivery(item.id, { syncDispatch, actor, bypassCircuit: true });
        replayed.push({ originalId: item.id, newDeliveryId: fresh.id, status: fresh.status });
      } catch (err) {
        replayed.push({ originalId: item.id, error: err.message });
      }
    }

    this.store.appendAudit({
      action: 'BULK_DLQ_REPLAY',
      actor,
      targetType: 'dlq',
      targetId: endpointId || 'ALL',
      details: { matchedCount: matching.length, replayedCount: replayed.length, eventType }
    });

    return {
      dryRun: false,
      matchedCount: matching.length,
      replayedCount: replayed.length,
      replayed
    };
  }
}
