import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

import {
  computeV1Signature,
  generateSigningSecret,
  maskSecret,
  signWebhook,
  verifyWebhookSignature
} from '../src/signer.js';
import { validateTargetUrl } from '../src/security.js';
import {
  classifyDeliveryOutcome,
  computeBackoffMs,
  evaluateCircuitBreaker,
  matchesEventFilter,
  parseRetryAfterMs,
  recordCircuitOutcome,
  TokenBucketLimiter
} from '../src/retry-engine.js';
import { evaluatePayloadFilters, transformPayload } from '../src/payload-transform.js';
import { createWebhookVaultServer } from '../src/server.js';
import { createWebhookVerifier, WebhookVaultClient, WebhookVaultError } from '../sdk/index.js';

/**
 * Helper: spin up a controllable local HTTP webhook receiver for real integration tests.
 */
async function createMockReceiver() {
  const received = [];
  let behavior = { statusCode: 200, body: { ok: true }, headers: {} };

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const rawBody = Buffer.concat(chunks).toString('utf8');
    let json = null;
    try { json = JSON.parse(rawBody); } catch { /* ignore */ }

    received.push({
      method: req.method,
      url: req.url,
      headers: { ...req.headers },
      rawBody,
      json
    });

    const outHeaders = { 'Content-Type': 'application/json', ...(behavior.headers || {}) };
    res.writeHead(behavior.statusCode, outHeaders);
    res.end(typeof behavior.body === 'string' ? behavior.body : JSON.stringify(behavior.body));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  return {
    url: `http://127.0.0.1:${port}/webhook`,
    received,
    setBehavior(next) {
      behavior = { ...behavior, ...next };
    },
    async close() {
      await new Promise((resolve) => server.close(resolve));
    }
  };
}

test('1. Standard Webhooks HMAC-SHA256 signing, replay protection & dual-secret rotation', () => {
  const oldSecret = generateSigningSecret();
  const newSecret = generateSigningSecret();
  assert.ok(oldSecret.startsWith('whsec_'));
  assert.ok(maskSecret(oldSecret).includes('...'));

  const payload = JSON.stringify({ id: 'evt_1', amount: 4900 });
  const nowSec = 1_760_000_000;
  const nowMs = nowSec * 1000;

  // Dual-secret active grace window
  const signed = signWebhook({
    msgId: 'msg_test_001',
    timestamp: nowSec,
    payload,
    secret: newSecret,
    previousSecret: oldSecret,
    previousSecretExpiresAt: new Date(nowMs + 3600_000).toISOString(),
    nowMs
  });

  assert.equal(signed.signatures.length, 2);
  assert.ok(signed.signatureHeader.includes(' '));

  // Verify with NEW secret
  const checkNew = verifyWebhookSignature({
    payload,
    headers: signed.headers,
    secret: newSecret,
    nowSec
  });
  assert.equal(checkNew.valid, true);
  assert.equal(checkNew.matchedVersion, 'v1');
  assert.equal(checkNew.matchedTokenIndex, 0);

  // Verify with OLD secret during grace period
  const checkOld = verifyWebhookSignature({
    payload,
    headers: signed.headers,
    secret: oldSecret,
    nowSec
  });
  assert.equal(checkOld.valid, true);
  assert.equal(checkOld.matchedTokenIndex, 1);

  // Tampered payload fails
  const tampered = verifyWebhookSignature({
    payload: JSON.stringify({ id: 'evt_1', amount: 999999 }),
    headers: signed.headers,
    secret: newSecret,
    nowSec
  });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.reason, 'SIGNATURE_MISMATCH');

  // Replay attack outside tolerance fails
  const replayed = verifyWebhookSignature({
    payload,
    headers: signed.headers,
    secret: newSecret,
    toleranceSeconds: 300,
    nowSec: nowSec + 600
  });
  assert.equal(replayed.valid, false);
  assert.equal(replayed.reason, 'TIMESTAMP_OUT_OF_TOLERANCE');

  // Expired grace period omits old secret
  const afterGrace = signWebhook({
    msgId: 'msg_test_002',
    timestamp: nowSec,
    payload,
    secret: newSecret,
    previousSecret: oldSecret,
    previousSecretExpiresAt: new Date(nowMs - 1000).toISOString(),
    nowMs
  });
  assert.equal(afterGrace.signatures.length, 1);
  assert.equal(
    verifyWebhookSignature({ payload, headers: afterGrace.headers, secret: oldSecret, nowSec }).valid,
    false
  );

  // Deterministic computeV1Signature check
  const direct = computeV1Signature({ msgId: 'msg_test_002', timestamp: nowSec, payload, secret: newSecret });
  assert.equal(direct, afterGrace.signatures[0]);
});

test('2. SSRF URL protection blocks cloud metadata, private IPs, and unsafe protocols', () => {
  assert.equal(validateTargetUrl('https://hooks.customer.com/v1/events').valid, true);
  assert.equal(validateTargetUrl('file:///etc/passwd').code, 'DISALLOWED_PROTOCOL');
  assert.equal(validateTargetUrl('gopher://127.0.0.1:6379/_INFO').code, 'DISALLOWED_PROTOCOL');

  // Metadata endpoints blocked even when allowPrivateTargets=true
  assert.equal(validateTargetUrl('http://169.254.169.254/latest/meta-data/', { allowPrivateTargets: true }).code, 'SSRF_METADATA_BLOCKED');
  assert.equal(validateTargetUrl('http://metadata.google.internal/computeMetadata/v1/', { allowPrivateTargets: true }).code, 'SSRF_METADATA_BLOCKED');

  // Private/loopback blocked by default
  assert.equal(validateTargetUrl('http://127.0.0.1:8080/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
  assert.equal(validateTargetUrl('http://10.0.1.50/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
  assert.equal(validateTargetUrl('http://192.168.1.25/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
  assert.equal(validateTargetUrl('http://[::1]:3000/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
  assert.equal(validateTargetUrl('http://localhost:4000/hook').code, 'SSRF_PRIVATE_HOST_BLOCKED');

  // Private/loopback allowed when explicitly opted-in for internal/local microservices
  assert.equal(validateTargetUrl('http://127.0.0.1:8080/hook', { allowPrivateTargets: true }).valid, true);
});

test('3. Retry Engine: event glob matching, exponential backoff, Retry-After & HTTP classification', () => {
  assert.equal(matchesEventFilter('invoice.paid', ['*']), true);
  assert.equal(matchesEventFilter('invoice.paid', ['invoice.*']), true);
  assert.equal(matchesEventFilter('payment.intent.failed', ['*.failed']), true);
  assert.equal(matchesEventFilter('order.created', ['invoice.*', 'payment.*']), false);

  const policy = { baseDelayMs: 1000, backoffFactor: 2, maxDelayMs: 10000, jitterRatio: 0 };
  assert.equal(computeBackoffMs(1, policy), 1000);
  assert.equal(computeBackoffMs(2, policy), 2000);
  assert.equal(computeBackoffMs(3, policy), 4000);
  assert.equal(computeBackoffMs(6, policy), 10000); // clamped to maxDelayMs

  // Respect Retry-After header (seconds & clamped)
  assert.equal(parseRetryAfterMs('12'), 12000);
  assert.equal(computeBackoffMs(1, policy, { retryAfterMs: 7500 }), 7500);
  assert.equal(computeBackoffMs(1, policy, { retryAfterMs: 99000 }), 10000);

  // HTTP status classification
  assert.equal(classifyDeliveryOutcome({ statusCode: 204 }).category, 'DELIVERED');
  assert.equal(classifyDeliveryOutcome({ statusCode: 429 }).category, 'RETRYABLE');
  assert.equal(classifyDeliveryOutcome({ statusCode: 503 }).category, 'RETRYABLE');
  assert.equal(classifyDeliveryOutcome({ statusCode: 400 }).category, 'PERMANENT_FAIL');
  assert.equal(classifyDeliveryOutcome({ statusCode: 422 }).category, 'PERMANENT_FAIL');
  assert.equal(classifyDeliveryOutcome({ statusCode: 422, retryOn4xx: true }).category, 'RETRYABLE');
  assert.equal(classifyDeliveryOutcome({ error: new Error('ECONNREFUSED') }).category, 'RETRYABLE');
});

test('4. Safe declarative payload filters & zero-eval payload transformations', () => {
  const payload = { amount_usd: 250, currency: 'USD', customer: { tier: 'enterprise', email: 'cto@acme.io' } };

  const matchRes = evaluatePayloadFilters(payload, [
    { path: 'amount_usd', op: 'gte', value: 100 },
    { path: 'currency', op: 'in', value: ['USD', 'EUR'] },
    { path: 'customer.email', op: 'contains', value: '@acme.io' }
  ]);
  assert.equal(matchRes.matched, true);

  const failRes = evaluatePayloadFilters(payload, [
    { path: 'amount_usd', op: 'gte', value: 1000 }
  ]);
  assert.equal(failRes.matched, false);

  // Prototype pollution guard
  const protoCheck = evaluatePayloadFilters(payload, [{ path: '__proto__.polluted', op: 'exists', value: true }]);
  assert.equal(protoCheck.matched, false);

  const event = { id: 'evt_99', appId: 'app_1', eventType: 'invoice.paid', createdAt: '2026-12-04T00:00:00Z', payload };

  const picked = transformPayload(event, { mode: 'pick', fields: ['amount_usd', 'customer.tier'] });
  assert.deepEqual(picked.data, { amount_usd: 250, customer: { tier: 'enterprise' } });

  const renamed = transformPayload(event, { mode: 'rename', mapping: { amount_usd: 'total', 'customer.email': 'recipient' } });
  assert.deepEqual(renamed, { total: 250, recipient: 'cto@acme.io' });

  const slack = transformPayload(event, { mode: 'slack_card' });
  assert.ok(slack.text.includes('invoice.paid'));
  assert.ok(Array.isArray(slack.blocks) && slack.blocks.length >= 2);
});

test('5. Circuit Breaker transitions (CLOSED -> OPEN -> HALF_OPEN -> CLOSED) & TokenBucketLimiter', () => {
  const ep = {
    id: 'ep_cb_1',
    circuitBreaker: { enabled: true, failureThreshold: 3, cooldownMs: 5000, state: 'CLOSED', consecutiveFailures: 0 }
  };

  let t = 1_000_000;
  recordCircuitOutcome(ep, { success: false, nowMs: t });
  recordCircuitOutcome(ep, { success: false, nowMs: t + 100 });
  assert.equal(ep.circuitBreaker.state, 'CLOSED');

  const trip = recordCircuitOutcome(ep, { success: false, nowMs: t + 200 });
  assert.equal(trip.tripped, true);
  assert.equal(ep.circuitBreaker.state, 'OPEN');

  // Blocked during cooldown
  const duringCooldown = evaluateCircuitBreaker(ep, t + 1000);
  assert.equal(duringCooldown.allowed, false);
  assert.equal(duringCooldown.state, 'OPEN');

  // After cooldown -> transitions to HALF_OPEN probe
  const afterCooldown = evaluateCircuitBreaker(ep, t + 6000);
  assert.equal(afterCooldown.allowed, true);
  assert.equal(afterCooldown.state, 'HALF_OPEN');

  // Probe success -> recovers to CLOSED
  const recover = recordCircuitOutcome(ep, { success: true, nowMs: t + 6100 });
  assert.equal(recover.recovered, true);
  assert.equal(ep.circuitBreaker.state, 'CLOSED');
  assert.equal(ep.circuitBreaker.consecutiveFailures, 0);

  // Token bucket rate limiter
  const limiter = new TokenBucketLimiter();
  assert.equal(limiter.consume('ep_rl', 2, 1000).allowed, true);
  assert.equal(limiter.consume('ep_rl', 2, 1000).allowed, true);
  const blocked = limiter.consume('ep_rl', 2, 1000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterMs >= 400);
  assert.equal(limiter.consume('ep_rl', 2, 1600).allowed, true);
});

test('6. Live HTTP API auth, security headers, SSRF rejection & secret masking', async () => {
  const srv = createWebhookVaultServer({
    port: 0,
    apiKey: 'wv_test_secret_key',
    dataFile: null,
    allowPrivateTargets: false,
    seedDemo: false,
    workerPollIntervalMs: 0
  });
  await srv.start();

  try {
    // Public health check
    const health = await fetch(`${srv.url}/api/health`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');

    // Unauthenticated API call rejected
    const unauth = await fetch(`${srv.url}/api/overview`);
    assert.equal(unauth.status, 401);

    // Authenticated via Bearer token
    const appRes = await fetch(`${srv.url}/api/apps`, {
      method: 'POST',
      headers: { Authorization: 'Bearer wv_test_secret_key', 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Security Test App' })
    });
    assert.equal(appRes.status, 201);
    const { application } = await appRes.json();

    // SSRF blocked when allowPrivateTargets=false
    const ssrfRes = await fetch(`${srv.url}/api/endpoints`, {
      method: 'POST',
      headers: { 'X-API-Key': 'wv_test_secret_key', 'Content-Type': 'application/json' },
      body: JSON.stringify({ appId: application.id, url: 'http://127.0.0.1:9999/internal' })
    });
    assert.equal(ssrfRes.status, 400);
    const ssrfBody = await ssrfRes.json();
    assert.equal(ssrfBody.error, 'SSRF_PRIVATE_IP_BLOCKED');

    // Public URL accepted, full secret returned ONCE on creation, masked on GET
    const epRes = await fetch(`${srv.url}/api/endpoints`, {
      method: 'POST',
      headers: { 'X-API-Key': 'wv_test_secret_key', 'Content-Type': 'application/json' },
      body: JSON.stringify({ appId: application.id, url: 'https://webhooks.partner.example/in', eventTypes: ['*'] })
    });
    assert.equal(epRes.status, 201);
    const { endpoint: createdEp } = await epRes.json();
    assert.ok(createdEp.secret.startsWith('whsec_'));

    const getEpRes = await fetch(`${srv.url}/api/endpoints/${createdEp.id}`, {
      headers: { 'X-API-Key': 'wv_test_secret_key' }
    });
    const { endpoint: fetchedEp } = await getEpRes.json();
    assert.equal(fetchedEp.secret, undefined);
    assert.ok(fetchedEp.secretMasked.startsWith('whsec_'));

    // Audited reveal secret
    const revealRes = await fetch(`${srv.url}/api/endpoints/${createdEp.id}/reveal-secret`, {
      method: 'POST',
      headers: { 'X-API-Key': 'wv_test_secret_key' }
    });
    const revealed = await revealRes.json();
    assert.equal(revealed.secret, createdEp.secret);
  } finally {
    await srv.stop();
  }
});

test('7. Live E2E delivery, idempotency deduplication, payload filtering & Slack card transform', async () => {
  const receiver = await createMockReceiver();
  const srv = createWebhookVaultServer({
    port: 0,
    apiKey: 'wv_e2e_key',
    dataFile: null,
    allowPrivateTargets: true,
    seedDemo: false,
    workerPollIntervalMs: 0
  });
  await srv.start();

  try {
    const headers = { 'X-API-Key': 'wv_e2e_key', 'Content-Type': 'application/json' };
    const { application: app } = await (await fetch(`${srv.url}/api/apps`, {
      method: 'POST', headers, body: JSON.stringify({ name: 'Billing Core' })
    })).json();

    // Endpoint 1: Standard passthrough
    const { endpoint: epMain } = await (await fetch(`${srv.url}/api/endpoints`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        appId: app.id,
        name: 'Primary Receiver',
        url: receiver.url,
        eventTypes: ['invoice.*']
      })
    })).json();

    // Endpoint 2: High-value Slack card transformer
    await fetch(`${srv.url}/api/endpoints`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        appId: app.id,
        name: 'Slack VIP Alerts',
        url: receiver.url,
        eventTypes: ['invoice.*'],
        payloadFilters: [{ path: 'amount', op: 'gte', value: 500 }],
        payloadTransform: { mode: 'slack_card' }
      })
    });

    // Publish high-value event with Idempotency-Key -> BOTH endpoints receive live HTTP POST
    const pub1 = await (await fetch(`${srv.url}/api/events`, {
      method: 'POST',
      headers: { ...headers, 'Idempotency-Key': 'idem_high_1001' },
      body: JSON.stringify({
        appId: app.id,
        eventType: 'invoice.paid',
        payload: { invoice_id: 'INV-1001', amount: 1200 },
        syncDispatch: true
      })
    })).json();

    assert.equal(pub1.deduplicated, false);
    assert.equal(pub1.deliveries.length, 2);
    assert.ok(pub1.deliveries.every((d) => d.status === 'DELIVERED'));
    assert.equal(receiver.received.length, 2);

    // Verify Standard Webhooks HMAC signature on real HTTP request!
    const verifier = createWebhookVerifier({ secret: epMain.secret });
    const sigRes = verifier.verify({
      rawBody: receiver.received[0].rawBody,
      headers: receiver.received[0].headers
    });
    assert.equal(sigRes.valid, true);

    // Second request should be transformed Slack Block Kit card
    assert.ok(Array.isArray(receiver.received[1].json.blocks));
    assert.ok(receiver.received[1].json.text.includes('invoice.paid'));

    // Duplicate publish with same Idempotency-Key -> deduplicated=true, NO extra HTTP call!
    const pubDupRes = await fetch(`${srv.url}/api/events`, {
      method: 'POST',
      headers: { ...headers, 'Idempotency-Key': 'idem_high_1001' },
      body: JSON.stringify({
        appId: app.id,
        eventType: 'invoice.paid',
        payload: { invoice_id: 'INV-1001', amount: 1200 },
        syncDispatch: true
      })
    });
    assert.equal(pubDupRes.status, 200);
    const pubDup = await pubDupRes.json();
    assert.equal(pubDup.deduplicated, true);
    assert.equal(receiver.received.length, 2);

    // Low-value event -> Slack VIP Alerts is FILTERED (only 1 live HTTP call made)
    const pubLow = await (await fetch(`${srv.url}/api/events`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        appId: app.id,
        eventType: 'invoice.paid',
        payload: { invoice_id: 'INV-1002', amount: 49 },
        syncDispatch: true
      })
    })).json();

    assert.equal(pubLow.deliveries.length, 2);
    assert.equal(pubLow.deliveries.filter((d) => d.status === 'DELIVERED').length, 1);
    assert.equal(pubLow.deliveries.filter((d) => d.status === 'FILTERED').length, 1);
    assert.equal(receiver.received.length, 3);
  } finally {
    await srv.stop();
    await receiver.close();
  }
});

test('8. Live retry -> DLQ exhaustion, instant 422 DLQ, circuit breaker trip, reset & bulk DLQ replay', async () => {
  const receiver = await createMockReceiver();
  const srv = createWebhookVaultServer({
    port: 0,
    apiKey: 'wv_dlq_key',
    dataFile: null,
    allowPrivateTargets: true,
    seedDemo: false,
    workerPollIntervalMs: 0
  });
  await srv.start();

  try {
    const headers = { 'X-API-Key': 'wv_dlq_key', 'Content-Type': 'application/json' };
    const { application: app } = await (await fetch(`${srv.url}/api/apps`, {
      method: 'POST', headers, body: JSON.stringify({ name: 'Resilience App' })
    })).json();

    const { endpoint: ep } = await (await fetch(`${srv.url}/api/endpoints`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        appId: app.id,
        name: 'Flaky ERP',
        url: receiver.url,
        eventTypes: ['order.*'],
        retryPolicy: { maxAttempts: 2, baseDelayMs: 50, backoffFactor: 1, jitterRatio: 0 },
        circuitBreaker: { enabled: true, failureThreshold: 3, cooldownMs: 60000 }
      })
    })).json();

    // 1. Target returns 503 -> Attempt 1 RETRYING, Attempt 2 -> DLQ
    receiver.setBehavior({ statusCode: 503, body: { error: 'maintenance' } });
    const pub503 = await (await fetch(`${srv.url}/api/events`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ appId: app.id, eventType: 'order.created', payload: { id: 'o1' }, syncDispatch: true })
    })).json();
    const del503Id = pub503.deliveries[0].id;
    assert.equal(pub503.deliveries[0].status, 'RETRYING');
    assert.equal(pub503.deliveries[0].attemptCount, 1);

    // Advance worker clock past backoff delay -> Attempt 2 fails -> moves to DLQ
    await srv.worker.tick({ nowMs: Date.now() + 5000 });
    const del503After = srv.store.getDelivery(del503Id);
    assert.equal(del503After.status, 'DLQ');
    assert.equal(del503After.attemptCount, 2);

    // 2. Target returns 422 -> Permanent fail -> Immediate DLQ on attempt 1 AND trips Circuit Breaker (3rd consecutive failure)!
    receiver.setBehavior({ statusCode: 422, body: { error: 'invalid_schema' } });
    const pub422 = await (await fetch(`${srv.url}/api/events`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ appId: app.id, eventType: 'order.updated', payload: { id: 'o2' }, syncDispatch: true })
    })).json();
    assert.equal(pub422.deliveries[0].status, 'DLQ');
    assert.equal(pub422.deliveries[0].attemptCount, 1);

    // Circuit Breaker must now be OPEN
    const epState = srv.store.getEndpoint(ep.id);
    assert.equal(epState.circuitBreaker.state, 'OPEN');

    // 3. New event while circuit is OPEN gets DEFERRED (no HTTP call sent to receiver!)
    const countBeforeOpen = receiver.received.length;
    const pubDeferred = await (await fetch(`${srv.url}/api/events`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ appId: app.id, eventType: 'order.paid', payload: { id: 'o3' }, syncDispatch: true })
    })).json();
    assert.equal(receiver.received.length, countBeforeOpen);
    assert.equal(pubDeferred.deliveries[0].status, 'RETRYING');
    assert.ok(pubDeferred.deliveries[0].lastError.includes('CIRCUIT_OPEN_DEFERRED'));

    // 4. Target recovers to 200 OK -> Reset Circuit Breaker + Worker Tick delivers deferred item!
    receiver.setBehavior({ statusCode: 200, body: { recovered: true } });
    const resetRes = await (await fetch(`${srv.url}/api/endpoints/${ep.id}/circuit/reset`, {
      method: 'POST', headers
    })).json();
    assert.equal(resetRes.endpoint.circuitBreaker.state, 'CLOSED');
    assert.equal(resetRes.resumedDeliveries, 1);

    await srv.worker.tick();
    assert.equal(srv.store.getDelivery(pubDeferred.deliveries[0].id).status, 'DELIVERED');

    // 5. Dry-Run Bulk DLQ Replay preview
    const dryRun = await (await fetch(`${srv.url}/api/dlq/replay`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ endpointId: ep.id, dryRun: true })
    })).json();
    assert.equal(dryRun.dryRun, true);
    assert.equal(dryRun.matchedCount, 2);

    // 6. Execute Real Bulk DLQ Replay (syncDispatch=true) -> Both DLQ deliveries recover!
    const bulkRes = await (await fetch(`${srv.url}/api/dlq/replay`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ endpointId: ep.id, dryRun: false, syncDispatch: true })
    })).json();
    assert.equal(bulkRes.replayedCount, 2);
    assert.ok(bulkRes.replayed.every((r) => r.status === 'DELIVERED'));
  } finally {
    await srv.stop();
    await receiver.close();
  }
});

test('9. Live dual-secret zero-downtime rotation over real HTTP', async () => {
  const receiver = await createMockReceiver();
  const srv = createWebhookVaultServer({
    port: 0,
    apiKey: 'wv_rot_key',
    dataFile: null,
    allowPrivateTargets: true,
    seedDemo: false,
    workerPollIntervalMs: 0
  });
  await srv.start();

  try {
    const headers = { 'X-API-Key': 'wv_rot_key', 'Content-Type': 'application/json' };
    const { application: app } = await (await fetch(`${srv.url}/api/apps`, {
      method: 'POST', headers, body: JSON.stringify({ name: 'Rotation App' })
    })).json();

    const { endpoint: ep } = await (await fetch(`${srv.url}/api/endpoints`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ appId: app.id, url: receiver.url, eventTypes: ['*'] })
    })).json();
    const originalSecret = ep.secret;

    const { endpoint: rotated } = await (await fetch(`${srv.url}/api/endpoints/${ep.id}/rotate-secret`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ gracePeriodSeconds: 3600 })
    })).json();
    const newSecret = rotated.secret;
    assert.notEqual(newSecret, originalSecret);
    assert.equal(rotated.rotationActive, true);

    await fetch(`${srv.url}/api/events`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ appId: app.id, eventType: 'key.test', payload: { ok: 1 }, syncDispatch: true })
    });

    assert.equal(receiver.received.length, 1);
    const req = receiver.received[0];
    assert.equal(req.headers['webhook-signature'].split(' ').length, 2);

    // BOTH old and new secrets verify the exact same live delivery!
    assert.equal(verifyWebhookSignature({ payload: req.rawBody, headers: req.headers, secret: originalSecret }).valid, true);
    assert.equal(verifyWebhookSignature({ payload: req.rawBody, headers: req.headers, secret: newSecret }).valid, true);
  } finally {
    await srv.stop();
    await receiver.close();
  }
});

test('10. Built-in Sandbox Sink, Prometheus /metrics, Formula-Safe BOM CSV, Forensic Bundle & Audit Tamper Detection', async () => {
  const srv = createWebhookVaultServer({
    port: 0,
    apiKey: 'wv_ops_key',
    dataFile: null,
    allowPrivateTargets: true,
    seedDemo: true,
    workerPollIntervalMs: 0
  });
  await srv.start();

  try {
    const headers = { 'X-API-Key': 'wv_ops_key', 'Content-Type': 'application/json' };

    // 1. Trigger live test ping against seeded Built-in Sandbox Sink endpoint
    const { endpoints } = await (await fetch(`${srv.url}/api/endpoints`, { headers })).json();
    const sandboxEp = endpoints.find((e) => e.url.includes('/api/sandbox/sink/'));
    assert.ok(sandboxEp, 'Seeded sandbox endpoint should exist');

    const { delivery: pingDel } = await (await fetch(`${srv.url}/api/endpoints/${sandboxEp.id}/test`, {
      method: 'POST', headers
    })).json();
    assert.equal(pingDel.status, 'DELIVERED');
    assert.equal(pingDel.lastStatusCode, 200);

    // Sandbox sink captured the request and verified its HMAC signature!
    const { sinks } = await (await fetch(`${srv.url}/api/sandbox/sinks`, { headers })).json();
    assert.ok(sinks[0].receivedCount >= 1);
    assert.equal(sinks[0].requests[0].signatureCheck.valid, true);

    // 2. Prometheus /metrics exposition
    const metricsRes = await fetch(`${srv.url}/metrics`);
    assert.equal(metricsRes.status, 200);
    const metricsText = await metricsRes.text();
    assert.ok(metricsText.includes('webhookvault_deliveries_total{status="delivered"}'));
    assert.ok(metricsText.includes('webhookvault_dlq_size'));
    assert.ok(metricsText.includes('webhookvault_endpoint_circuit_open'));

    // 3. Formula-injection-safe UTF-8 BOM CSV export
    // Inject a malicious formula into a delivery error string to verify neutralization
    srv.store.state.deliveries[0].lastError = '=CMD("calc")';
    const csvRes = await fetch(`${srv.url}/api/exports/deliveries.csv`, { headers });
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const csvText = csvBuf.toString('utf8');
    assert.ok(csvText.includes("'=CMD"));

    // 4. Forensic incident bundle & audit chain tamper detection
    const bundle = await (await fetch(`${srv.url}/api/exports/incident-bundle.json`, { headers })).json();
    assert.equal(bundle.bundleType, 'WEBHOOKVAULT_FORENSIC_INCIDENT_BUNDLE');
    assert.equal(bundle.auditIntegrity.valid, true);
    assert.ok(bundle.dlqCount >= 2);

    // Tamper with audit entry and verify detection
    srv.store.state.auditLog[0].actor = 'malicious_editor';
    const tamperedAudit = await (await fetch(`${srv.url}/api/audit/verify`, { headers })).json();
    assert.equal(tamperedAudit.valid, false);
    assert.equal(tamperedAudit.reason, 'HASH_TAMPERED');
  } finally {
    await srv.stop();
  }
});

test('11. Official WebhookVaultClient SDK & createWebhookVerifier Express-compatible middleware', async () => {
  const receiver = await createMockReceiver();
  const srv = createWebhookVaultServer({
    port: 0,
    apiKey: 'wv_sdk_key',
    dataFile: null,
    allowPrivateTargets: true,
    seedDemo: false,
    workerPollIntervalMs: 0
  });
  await srv.start();

  try {
    const client = new WebhookVaultClient({ baseUrl: srv.url, apiKey: 'wv_sdk_key' });
    const health = await client.health();
    assert.equal(health.status, 'ok');

    const { application: app } = await client.createApp({ name: 'SDK Test App', environment: 'staging' });
    const { endpoint: ep } = await client.createEndpoint({
      appId: app.id,
      name: 'SDK Receiver',
      url: receiver.url,
      eventTypes: ['subscription.*']
    });

    const pub = await client.publishEvent({
      appId: app.id,
      eventType: 'subscription.renewed',
      payload: { plan: 'pro', seats: 12 },
      idempotencyKey: 'sdk_idem_001',
      syncDispatch: true
    });
    assert.equal(pub.deliveries.length, 1);
    assert.equal(pub.deliveries[0].status, 'DELIVERED');

    // Replay single delivery via SDK
    const replayed = await client.replayDelivery(pub.deliveries[0].id);
    assert.equal(replayed.delivery.status, 'DELIVERED');
    assert.equal(replayed.delivery.replayedFromId, pub.deliveries[0].id);

    // Audit & metrics via SDK
    const audit = await client.verifyAuditChain();
    assert.equal(audit.valid, true);
    const prom = await client.getPrometheusMetrics();
    assert.ok(prom.includes('webhookvault_events_total'));

    // Auth failure throws structured WebhookVaultError
    const badClient = new WebhookVaultClient({ baseUrl: srv.url, apiKey: 'wrong_key' });
    await assert.rejects(
      () => badClient.getOverview(),
      (err) => err instanceof WebhookVaultError && err.statusCode === 401
    );

    // Express/Connect-compatible verifier middleware test
    const verifier = createWebhookVerifier({ secret: ep.secret });
    const liveReq = receiver.received[0];

    let nextCalled = false;
    const mockReqOk = { rawBody: liveReq.rawBody, headers: liveReq.headers };
    const mockResOk = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
    verifier.middleware(mockReqOk, mockResOk, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(mockReqOk.webhookVerification.valid, true);

    // Invalid signature -> responds 401 and does NOT call next()
    let nextCalledBad = false;
    let statusSent = null;
    const mockReqBad = { rawBody: '{"tampered":true}', headers: liveReq.headers };
    const mockResBad = {
      status(c) { statusSent = c; return this; },
      json(b) { this.body = b; },
      writeHead(c) { statusSent = c; },
      end(b) { this.body = b; }
    };
    verifier.middleware(mockReqBad, mockResBad, () => { nextCalledBad = true; });
    assert.equal(nextCalledBad, false);
    assert.equal(statusSent, 401);
  } finally {
    await srv.stop();
    await receiver.close();
  }
});
