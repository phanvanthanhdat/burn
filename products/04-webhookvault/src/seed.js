import { generateSigningSecret, signWebhook } from './signer.js';

/**
 * Populate realistic commercial demo data when the store is empty.
 */
export function seedDemoData(store, { baseUrl = 'http://127.0.0.1:4040' } = {}) {
  if (store.state.applications.length > 0) return;

  const now = Date.now();
  const minsAgo = (m) => new Date(now - m * 60_000).toISOString();

  // 1. Applications
  const finpay = store.createApp({
    name: 'FinPay Billing Core',
    environment: 'production',
    description: 'High-volume SaaS billing, subscription renewals, and payout webhooks'
  }, 'seed');

  const cloudshop = store.createApp({
    name: 'CloudShop Commerce',
    environment: 'production',
    description: 'Order lifecycle, inventory sync, and fulfillment partner notifications'
  }, 'seed');

  // 2. Built-in Sandbox Sink for instant local end-to-end testing
  const liveSink = store.createSandboxSink({
    name: 'Demo Live Webhook Receiver',
    statusCode: 200,
    delayMs: 35,
    responseBody: { received: true, service: 'finpay-demo-receiver' }
  });

  // 3. Endpoints (use allowPrivateTargets temporarily for the built-in demo sandbox URL)
  const prevAllow = store.allowPrivateTargets;
  store.allowPrivateTargets = true;

  const epSandbox = store.createEndpoint({
    appId: finpay.id,
    name: 'Built-in Live Sandbox Sink',
    url: `${baseUrl}/api/sandbox/sink/${liveSink.id}`,
    description: 'Interactive local webhook receiver — toggle 200/429/500/400 status in Sandbox tab',
    eventTypes: ['invoice.*', 'payment.*', 'webhookvault.ping'],
    rateLimitPerSec: 25,
    retryPolicy: { maxAttempts: 4, baseDelayMs: 1200, backoffFactor: 2, maxDelayMs: 60000, jitterRatio: 0.1 },
    circuitBreaker: { enabled: true, failureThreshold: 5, cooldownMs: 45000 }
  }, 'seed');

  const epErp = store.createEndpoint({
    appId: finpay.id,
    name: 'Legacy NetSuite ERP Sync',
    url: 'https://erp-sync.acme-enterprise.example/hooks/billing',
    description: 'Enterprise ERP webhook consumer experiencing upstream 502 timeouts (Open Circuit Demo)',
    eventTypes: ['invoice.paid', 'payout.settled'],
    rateLimitPerSec: 10,
    retryPolicy: { maxAttempts: 5, baseDelayMs: 2000, backoffFactor: 2, maxDelayMs: 120000, jitterRatio: 0.15 },
    circuitBreaker: { enabled: true, failureThreshold: 3, cooldownMs: 120000 }
  }, 'seed');

  const epSlack = store.createEndpoint({
    appId: finpay.id,
    name: 'Ops Slack Escalation Channel',
    url: 'https://hooks.slack.example/services/T000/B000/DEMO',
    description: 'Transforms high-value failed payment events into Slack Block Kit cards',
    eventTypes: ['payment.failed', 'invoice.payment_failed'],
    payloadFilters: [{ path: 'amount_usd', op: 'gte', value: 100 }],
    payloadTransform: { mode: 'slack_card' }
  }, 'seed');

  const epFulfillment = store.createEndpoint({
    appId: cloudshop.id,
    name: '3PL Warehouse Fulfillment API',
    url: 'https://api.shipfast-3pl.example/v2/webhooks/orders',
    description: 'Real-time order dispatch notifications with dual-secret rotation active',
    eventTypes: ['order.*'],
    customHeaders: { 'X-Partner-Tier': 'enterprise' }
  }, 'seed');

  store.allowPrivateTargets = prevAllow;

  // Activate dual-secret rotation on Fulfillment endpoint so users see active grace period
  const epFulfillmentRaw = store.getEndpointRaw(epFulfillment.id);
  epFulfillmentRaw.previousSecret = generateSigningSecret();
  epFulfillmentRaw.previousSecretExpiresAt = new Date(now + 18 * 3600_000).toISOString();

  // Trip Circuit Breaker on Legacy ERP endpoint for immediate demo realism
  const epErpRaw = store.getEndpointRaw(epErp.id);
  epErpRaw.circuitBreaker.state = 'OPEN';
  epErpRaw.circuitBreaker.consecutiveFailures = 5;
  epErpRaw.circuitBreaker.openedAt = minsAgo(4);
  epErpRaw.circuitBreaker.nextProbeAt = new Date(now + 10 * 60_000).toISOString();
  epErpRaw.circuitBreaker.tripCount = 2;

  // 4. Seed Historical Events & Deliveries (Delivered, DLQ, Filtered)
  const ev1 = store.createEvent({
    appId: finpay.id,
    eventType: 'invoice.paid',
    idempotencyKey: 'idem_inv_2026_0941',
    payload: {
      invoice_id: 'inv_90412',
      customer_email: 'finance@northstar.io',
      amount_usd: 1490,
      currency: 'USD',
      plan: 'Scale Annual'
    }
  }).event;
  ev1.createdAt = minsAgo(28);
  ev1.matchedEndpointIds = [epSandbox.id, epErp.id];

  const epSandboxRaw = store.getEndpointRaw(epSandbox.id);
  const del1 = store.createDelivery({
    event: ev1,
    endpoint: epSandboxRaw,
    status: 'DELIVERED',
    transformedPayload: { id: ev1.id, type: ev1.eventType, app_id: finpay.id, created_at: ev1.createdAt, data: ev1.payload }
  });
  const sig1 = signWebhook({ msgId: del1.msgId, timestamp: Math.floor((now - 28 * 60_000) / 1000), payload: del1.transformedPayload, secret: epSandboxRaw.secret });
  del1.attemptCount = 1;
  del1.nextAttemptAt = null;
  del1.lastStatusCode = 200;
  del1.lastLatencyMs = 42;
  del1.createdAt = minsAgo(28);
  del1.updatedAt = minsAgo(28);
  del1.attempts.push({
    attemptNumber: 1,
    startedAt: minsAgo(28),
    completedAt: minsAgo(28),
    latencyMs: 42,
    statusCode: 200,
    outcome: 'DELIVERED',
    reason: 'HTTP_2XX',
    errorMessage: null,
    requestHeaders: { ...sig1.headers, 'x-webhookvault-event': ev1.eventType, 'x-webhookvault-attempt': '1' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBodySnippet: '{"received":true,"service":"finpay-demo-receiver"}',
    circuitStateAfter: 'CLOSED'
  });
  epSandboxRaw.stats.deliveredCount = 1;
  epSandboxRaw.stats.recentLatenciesMs = [42];

  // DLQ delivery for ERP endpoint (3 failed attempts: 502 -> 504 -> 502)
  const del2 = store.createDelivery({
    event: ev1,
    endpoint: epErpRaw,
    status: 'DLQ',
    transformedPayload: { id: ev1.id, type: ev1.eventType, app_id: finpay.id, created_at: ev1.createdAt, data: ev1.payload }
  });
  del2.attemptCount = 3;
  del2.maxAttempts = 3;
  del2.nextAttemptAt = null;
  del2.lastStatusCode = 502;
  del2.lastLatencyMs = 1840;
  del2.lastError = 'HTTP_502 — <html>Bad Gateway: upstream ERP pool exhausted</html>';
  del2.createdAt = minsAgo(28);
  del2.updatedAt = minsAgo(19);
  del2.attempts.push(
    {
      attemptNumber: 1,
      startedAt: minsAgo(28),
      completedAt: minsAgo(28),
      latencyMs: 920,
      statusCode: 502,
      outcome: 'RETRYABLE',
      reason: 'HTTP_502',
      errorMessage: null,
      requestHeaders: { 'webhook-id': del2.msgId, 'x-webhookvault-event': ev1.eventType, 'x-webhookvault-attempt': '1' },
      responseHeaders: { 'content-type': 'text/html' },
      responseBodySnippet: '<html>Bad Gateway: upstream ERP pool exhausted</html>',
      circuitStateAfter: 'CLOSED'
    },
    {
      attemptNumber: 2,
      startedAt: minsAgo(24),
      completedAt: minsAgo(24),
      latencyMs: 3110,
      statusCode: 504,
      outcome: 'RETRYABLE',
      reason: 'HTTP_504',
      errorMessage: null,
      requestHeaders: { 'webhook-id': del2.msgId, 'x-webhookvault-event': ev1.eventType, 'x-webhookvault-attempt': '2' },
      responseHeaders: { 'content-type': 'text/plain' },
      responseBodySnippet: 'Gateway Timeout waiting for ERP lock',
      circuitStateAfter: 'CLOSED'
    },
    {
      attemptNumber: 3,
      startedAt: minsAgo(19),
      completedAt: minsAgo(19),
      latencyMs: 1840,
      statusCode: 502,
      outcome: 'RETRYABLE',
      reason: 'HTTP_502',
      errorMessage: null,
      requestHeaders: { 'webhook-id': del2.msgId, 'x-webhookvault-event': ev1.eventType, 'x-webhookvault-attempt': '3' },
      responseHeaders: { 'content-type': 'text/html' },
      responseBodySnippet: '<html>Bad Gateway: upstream ERP pool exhausted</html>',
      circuitStateAfter: 'OPEN'
    }
  );
  epErpRaw.stats.failedCount = 3;
  epErpRaw.stats.dlqCount = 1;
  epErpRaw.stats.recentLatenciesMs = [920, 3110, 1840];

  // Event 2: High-value payment failure -> Slack Card Delivered + Sandbox Delivered
  const ev2 = store.createEvent({
    appId: finpay.id,
    eventType: 'payment.failed',
    idempotencyKey: 'idem_pay_fail_882',
    payload: {
      payment_id: 'pi_77821',
      customer_email: 'billing@vanguardlabs.co',
      amount_usd: 499,
      decline_code: 'insufficient_funds',
      retry_scheduled: true
    }
  }).event;
  ev2.createdAt = minsAgo(12);
  ev2.matchedEndpointIds = [epSandbox.id, epSlack.id];

  const epSlackRaw = store.getEndpointRaw(epSlack.id);
  const del3 = store.createDelivery({
    event: ev2,
    endpoint: epSlackRaw,
    status: 'DELIVERED',
    transformedPayload: {
      text: `[WebhookVault] payment.failed (${ev2.id})`,
      blocks: [{ type: 'header', text: { type: 'plain_text', text: 'Webhook Event: payment.failed' } }]
    }
  });
  del3.attemptCount = 1;
  del3.nextAttemptAt = null;
  del3.lastStatusCode = 200;
  del3.lastLatencyMs = 118;
  del3.createdAt = minsAgo(12);
  del3.updatedAt = minsAgo(12);
  del3.attempts.push({
    attemptNumber: 1,
    startedAt: minsAgo(12),
    completedAt: minsAgo(12),
    latencyMs: 118,
    statusCode: 200,
    outcome: 'DELIVERED',
    reason: 'HTTP_2XX',
    errorMessage: null,
    requestHeaders: { 'webhook-id': del3.msgId, 'x-webhookvault-event': ev2.eventType, 'x-webhookvault-attempt': '1' },
    responseHeaders: { 'content-type': 'text/plain' },
    responseBodySnippet: 'ok',
    circuitStateAfter: 'CLOSED'
  });
  epSlackRaw.stats.deliveredCount = 1;
  epSlackRaw.stats.recentLatenciesMs = [118];

  // Event 3: Low-value payment failure -> Filtered on Slack endpoint!
  const ev3 = store.createEvent({
    appId: finpay.id,
    eventType: 'payment.failed',
    payload: {
      payment_id: 'pi_77829',
      customer_email: 'starter@indieapp.dev',
      amount_usd: 19,
      decline_code: 'expired_card'
    }
  }).event;
  ev3.createdAt = minsAgo(7);
  ev3.matchedEndpointIds = [epSlack.id];
  const delFiltered = store.createDelivery({
    event: ev3,
    endpoint: epSlackRaw,
    status: 'FILTERED',
    filterReason: 'Filtered by rule: amount_usd gte 100'
  });
  delFiltered.createdAt = minsAgo(7);
  delFiltered.updatedAt = minsAgo(7);
  epSlackRaw.stats.filteredCount = 1;

  // Event 4: CloudShop order shipped -> Delivered with Dual-Secret Signature
  const ev4 = store.createEvent({
    appId: cloudshop.id,
    eventType: 'order.shipped',
    idempotencyKey: 'idem_ord_55012',
    payload: {
      order_id: 'ORD-55012',
      carrier: 'DHL Express',
      tracking_number: 'DHL998120341',
      items_count: 3
    }
  }).event;
  ev4.createdAt = minsAgo(5);
  ev4.matchedEndpointIds = [epFulfillment.id];
  const del4 = store.createDelivery({
    event: ev4,
    endpoint: epFulfillmentRaw,
    status: 'DELIVERED',
    transformedPayload: { id: ev4.id, type: ev4.eventType, app_id: cloudshop.id, created_at: ev4.createdAt, data: ev4.payload }
  });
  const sig4 = signWebhook({
    msgId: del4.msgId,
    timestamp: Math.floor((now - 5 * 60_000) / 1000),
    payload: del4.transformedPayload,
    secret: epFulfillmentRaw.secret,
    previousSecret: epFulfillmentRaw.previousSecret,
    previousSecretExpiresAt: epFulfillmentRaw.previousSecretExpiresAt
  });
  del4.attemptCount = 1;
  del4.nextAttemptAt = null;
  del4.lastStatusCode = 200;
  del4.lastLatencyMs = 89;
  del4.createdAt = minsAgo(5);
  del4.updatedAt = minsAgo(5);
  del4.attempts.push({
    attemptNumber: 1,
    startedAt: minsAgo(5),
    completedAt: minsAgo(5),
    latencyMs: 89,
    statusCode: 200,
    outcome: 'DELIVERED',
    reason: 'HTTP_2XX',
    errorMessage: null,
    requestHeaders: { ...sig4.headers, 'x-webhookvault-event': ev4.eventType, 'x-webhookvault-attempt': '1' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBodySnippet: '{"status":"accepted","dual_sig_verified":true}',
    circuitStateAfter: 'CLOSED'
  });
  epFulfillmentRaw.stats.deliveredCount = 1;
  epFulfillmentRaw.stats.recentLatenciesMs = [89];

  // Event 5: Second DLQ item for Bulk Replay demo (400 permanent error)
  const ev5 = store.createEvent({
    appId: finpay.id,
    eventType: 'payout.settled',
    payload: {
      payout_id: 'po_44108',
      merchant_id: 'mch_901',
      amount_usd: 12400,
      settlement_bank: 'Mercury Checking'
    }
  }).event;
  ev5.createdAt = minsAgo(3);
  ev5.matchedEndpointIds = [epErp.id];
  const del5 = store.createDelivery({
    event: ev5,
    endpoint: epErpRaw,
    status: 'DLQ',
    transformedPayload: { id: ev5.id, type: ev5.eventType, app_id: finpay.id, created_at: ev5.createdAt, data: ev5.payload }
  });
  del5.attemptCount = 1;
  del5.maxAttempts = 5;
  del5.nextAttemptAt = null;
  del5.lastStatusCode = 422;
  del5.lastLatencyMs = 154;
  del5.lastError = 'HTTP_422_NON_RETRYABLE — {"error":"missing ledger_account_code"}';
  del5.createdAt = minsAgo(3);
  del5.updatedAt = minsAgo(3);
  del5.attempts.push({
    attemptNumber: 1,
    startedAt: minsAgo(3),
    completedAt: minsAgo(3),
    latencyMs: 154,
    statusCode: 422,
    outcome: 'PERMANENT_FAIL',
    reason: 'HTTP_422_NON_RETRYABLE',
    errorMessage: null,
    requestHeaders: { 'webhook-id': del5.msgId, 'x-webhookvault-event': ev5.eventType, 'x-webhookvault-attempt': '1' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBodySnippet: '{"error":"missing ledger_account_code"}',
    circuitStateAfter: 'OPEN'
  });
  epErpRaw.stats.failedCount += 1;
  epErpRaw.stats.dlqCount += 1;

  store.save();
}
