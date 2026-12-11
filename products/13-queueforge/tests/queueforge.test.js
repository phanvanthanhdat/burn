import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { createQueueForgeServer } from '../src/server.js';
import { calculateBackoffMs } from '../src/queue-engine.js';
import { getNextCronRuns, parseCronExpression } from '../src/cron-engine.js';
import { validateDagDefinition } from '../src/dag-engine.js';
import { assertSafeUrl, verifyWebhookSignature } from '../src/security.js';
import { createWebhookVerifierMiddleware, QueueForgeClient } from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'queueforge.js');

function tempDataFile(label) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `qf-${label}-`));
  return { dir, file: path.join(dir, 'state.json') };
}

async function withServer(opts, fn) {
  const tmp = opts.dataFile ? null : tempDataFile('srv');
  const dataFile = opts.dataFile || tmp.file;
  const adminKey = opts.adminKey || 'qf_test_master_key';
  const srv = createQueueForgeServer({
    port: 0,
    host: '127.0.0.1',
    adminKey,
    dataFile,
    seed: opts.seed ?? false,
    tickIntervalMs: opts.tickIntervalMs ?? 0,
    allowPrivateWebhooks: opts.allowPrivateWebhooks ?? false
  });
  const addr = await srv.start();
  const client = new QueueForgeClient({ baseUrl: addr.url, apiKey: adminKey });
  try {
    await fn({ srv, addr, client, adminKey, dataFile });
  } finally {
    await srv.stop();
    if (tmp && !opts.keepTmp) {
      fs.rmSync(tmp.dir, { recursive: true, force: true });
    }
  }
}

test('1. Priority lanes, FIFO ordering, idempotency deduplication & batch enqueue', async () => {
  await withServer({}, async ({ client }) => {
    await client.createQueue({ name: 'orders', maxConcurrency: 10 });

    const low = await client.enqueue({ queue: 'orders', name: 'low-1', priority: 4, payload: { n: 1 } });
    const norm = await client.enqueue({ queue: 'orders', name: 'norm-1', priority: 3, payload: { n: 2 } });
    const crit1 = await client.enqueue({ queue: 'orders', name: 'crit-1', priority: 1, idempotencyKey: 'idem-abc', payload: { n: 3 } });
    const critDup = await client.enqueue({ queue: 'orders', name: 'crit-dup', priority: 1, idempotencyKey: 'idem-abc', payload: { n: 999 } });
    const crit2 = await client.enqueue({ queue: 'orders', name: 'crit-2', priority: 1, payload: { n: 4 } });

    assert.equal(low.deduplicated, false);
    assert.equal(crit1.deduplicated, false);
    assert.equal(critDup.deduplicated, true);
    assert.equal(critDup.job.id, crit1.job.id);

    const batch = await client.enqueueBatch([
      { queue: 'orders', name: 'high-1', priority: 2 },
      { queue: 'orders', name: 'high-dup', priority: 2, idempotencyKey: 'idem-abc' }
    ]);
    assert.equal(batch.count, 2);
    assert.equal(batch.deduplicatedCount, 1);

    const claimed = await client.claim('orders', { workerId: 'w-1', limit: 10 });
    assert.deepEqual(
      claimed.jobs.map((j) => j.name),
      ['crit-1', 'crit-2', 'high-1', 'norm-1', 'low-1']
    );
    assert.equal(norm.job.priority, 3);
  });
});

test('2. Delayed job scheduling, time-based promotion & cancellation', async () => {
  await withServer({}, async ({ client }) => {
    await client.createQueue({ name: 'emails' });
    const baseNow = Date.now();

    const delayed = await client.enqueue({
      queue: 'emails',
      name: 'send-later',
      delayMs: 5000,
      nowMs: baseNow
    });
    assert.equal(delayed.job.status, 'delayed');

    const toCancel = await client.enqueue({
      queue: 'emails',
      name: 'cancel-me',
      delayMs: 5000,
      nowMs: baseNow
    });

    const cancelled = await client.cancelJob(toCancel.job.id, 'User unsubscribed');
    assert.equal(cancelled.job.status, 'cancelled');

    // Before due time -> nothing claimable
    const earlyClaim = await client.claim('emails', { workerId: 'w-delay', limit: 5 });
    assert.equal(earlyClaim.jobs.length, 0);

    // Trigger scheduler tick at baseNow + 6000
    const tick = await client.tickScheduler(baseNow + 6000);
    assert.equal(tick.summary.promotedDelayed, 1);

    const claimed = await client.claim('emails', { workerId: 'w-delay', limit: 5 });
    assert.equal(claimed.jobs.length, 1);
    assert.equal(claimed.jobs[0].id, delayed.job.id);
  });
});

test('3. Per-queue pause/resume, concurrency cap & sliding-window rate limiting', async () => {
  await withServer({}, async ({ client }) => {
    await client.createQueue({ name: 'throttled', maxConcurrency: 2, rateLimitPerMin: 3 });
    for (let i = 1; i <= 5; i += 1) {
      await client.enqueue({ queue: 'throttled', name: `task-${i}` });
    }

    await client.pauseQueue('throttled');
    const pausedClaim = await client.claim('throttled', { workerId: 'w-1', limit: 5 });
    assert.equal(pausedClaim.jobs.length, 0);
    assert.equal(pausedClaim.reason, 'QUEUE_PAUSED');

    await client.resumeQueue('throttled');
    const firstBatch = await client.claim('throttled', { workerId: 'w-1', limit: 5 });
    assert.equal(firstBatch.jobs.length, 2); // capped by maxConcurrency=2

    // While 2 are active, concurrency limit blocks claiming
    const blockedCon = await client.claim('throttled', { workerId: 'w-2', limit: 5 });
    assert.equal(blockedCon.jobs.length, 0);
    assert.equal(blockedCon.reason, 'CONCURRENCY_LIMIT_REACHED');

    // Complete both jobs -> concurrency frees up, but rateLimitPerMin=3 allows only 1 more
    for (const j of firstBatch.jobs) {
      await client.complete(j.id, { leaseToken: j.leaseToken, result: { ok: true } });
    }
    const secondBatch = await client.claim('throttled', { workerId: 'w-1', limit: 5 });
    assert.equal(secondBatch.jobs.length, 1);
    await client.complete(secondBatch.jobs[0].id, { leaseToken: secondBatch.jobs[0].leaseToken });

    // 4th job blocked by rateLimitPerMin=3
    const rateBlocked = await client.claim('throttled', { workerId: 'w-1', limit: 5 });
    assert.equal(rateBlocked.jobs.length, 0);
    assert.equal(rateBlocked.reason, 'RATE_LIMIT_REACHED');
  });
});

test('4. Worker lease protocol, heartbeat progress/logs, lease conflict (409) & stalled lease reaper', async () => {
  await withServer({}, async ({ client }) => {
    await client.createQueue({ name: 'video', defaultLeaseMs: 2000, defaultMaxAttempts: 2 });
    const { job } = await client.enqueue({ queue: 'video', name: 'transcode-4k', maxAttempts: 2 });

    const { jobs } = await client.claim('video', { workerId: 'worker-a', leaseMs: 2000 });
    assert.equal(jobs.length, 1);
    const leased = jobs[0];
    assert.ok(leased.leaseToken);

    // Valid heartbeat updates progress & appends log
    const hb = await client.heartbeat(leased.id, {
      leaseToken: leased.leaseToken,
      extendMs: 2000,
      progress: 55,
      log: 'Encoded 55% of frames'
    });
    assert.equal(hb.job.progress, 55);
    assert.equal(hb.job.logs.length, 1);

    // Wrong leaseToken rejected with 409 LEASE_CONFLICT
    await assert.rejects(
      () => client.heartbeat(leased.id, { leaseToken: 'lease_forged', progress: 99 }),
      (err) => err.statusCode === 409 && err.code === 'LEASE_CONFLICT'
    );

    // Simulate lease expiry via scheduler tick -> reaped & scheduled for retry
    const futureNow = Date.parse(hb.job.leaseExpiresAt) + 5000;
    const tick = await client.tickScheduler(futureNow);
    assert.equal(tick.summary.reapedStalled, 1);
    assert.equal(tick.summary.stalledToDead, 0);

    const afterReap = await client.getJob(job.id);
    assert.equal(afterReap.job.status, 'delayed');
    assert.match(afterReap.job.lastError, /lease expired/i);
  });
});

test('5. Retry backoff strategies (exponential/linear/fixed), non-retryable fast-DLQ & attemptHistory', async () => {
  assert.equal(calculateBackoffMs({ attempt: 1, strategy: 'exponential', baseDelayMs: 1000, jitter: false }), 1000);
  assert.equal(calculateBackoffMs({ attempt: 3, strategy: 'exponential', baseDelayMs: 1000, jitter: false }), 4000);
  assert.equal(calculateBackoffMs({ attempt: 3, strategy: 'linear', baseDelayMs: 500, jitter: false }), 1500);
  assert.equal(calculateBackoffMs({ attempt: 4, strategy: 'fixed', baseDelayMs: 750, jitter: false }), 750);
  assert.equal(calculateBackoffMs({ attempt: 10, strategy: 'exponential', baseDelayMs: 1000, maxDelayMs: 5000, jitter: false }), 5000);

  await withServer({}, async ({ client }) => {
    await client.createQueue({ name: 'payments' });
    const { job } = await client.enqueue({ queue: 'payments', name: 'charge-card', maxAttempts: 5 });
    const { jobs } = await client.claim('payments', { workerId: 'w-pay' });

    // Non-retryable failure immediately moves to DLQ on attempt 1
    const failRes = await client.fail(jobs[0].id, {
      leaseToken: jobs[0].leaseToken,
      error: 'CARD_DECLINED_PERMANENT',
      retryable: false
    });
    assert.equal(failRes.willRetry, false);
    assert.equal(failRes.job.status, 'dead');
    assert.equal(failRes.job.attemptHistory.length, 1);
    assert.equal(failRes.job.id, job.id);
  });
});

test('6. Dead-Letter Queue (DLQ) dry-run preview, single replay with payload override & bulk replay', async () => {
  await withServer({}, async ({ client }) => {
    await client.createQueue({ name: 'hooks' });
    await client.createQueue({ name: 'hooks-recovery' });

    for (const errMsg of ['HTTP 503 Upstream Down', 'HTTP 503 Gateway Timeout', 'HTTP 400 Bad Payload']) {
      await client.enqueue({ queue: 'hooks', name: errMsg, maxAttempts: 1, payload: { bad: true }, tags: ['partner-a'] });
    }

    const { jobs } = await client.claim('hooks', { workerId: 'w-1', limit: 5 });
    for (const j of jobs) {
      await client.fail(j.id, { leaseToken: j.leaseToken, error: j.name });
    }

    const dlqList = await client.listDlq({ queue: 'hooks' });
    assert.equal(dlqList.total, 3);

    // Dry-run bulk replay matching only HTTP 503
    const dry = await client.replayDlq({ queue: 'hooks', errorPattern: '503', dryRun: true });
    assert.equal(dry.dryRun, true);
    assert.equal(dry.matchedCount, 2);
    assert.equal(dry.replayedCount, 0);

    // Execute bulk replay for HTTP 503
    const bulk = await client.replayDlq({ queue: 'hooks', errorPattern: '503', dryRun: false });
    assert.equal(bulk.replayedCount, 2);

    // Single replay of remaining 400 job with mutated payload & targetQueue
    const remaining = await client.listDlq({ queue: 'hooks' });
    assert.equal(remaining.total, 1);
    const replayed = await client.replayJob(remaining.jobs[0].id, {
      payload: { bad: false, fixed: true },
      targetQueue: 'hooks-recovery',
      resetAttempts: true
    });
    assert.equal(replayed.job.status, 'queued');
    assert.equal(replayed.job.queue, 'hooks-recovery');
    assert.equal(replayed.job.attempts, 0);
    assert.deepEqual(replayed.job.payload, { bad: false, fixed: true });
  });
});

test('7. DAG Workflow validation: Kahn cycle detection (400 DAG_CYCLE_DETECTED) & missing dependency rejection', async () => {
  assert.throws(
    () =>
      validateDagDefinition([
        { id: 'a', queue: 'q', dependsOn: ['c'] },
        { id: 'b', queue: 'q', dependsOn: ['a'] },
        { id: 'c', queue: 'q', dependsOn: ['b'] }
      ]),
    (err) => err.code === 'DAG_CYCLE_DETECTED'
  );

  await withServer({}, async ({ client }) => {
    await assert.rejects(
      () =>
        client.createWorkflow({
          name: 'Cyclic DAG',
          nodes: [
            { id: 'step1', queue: 'q1', dependsOn: ['step2'] },
            { id: 'step2', queue: 'q1', dependsOn: ['step1'] }
          ]
        }),
      (err) => err.statusCode === 400 && err.code === 'DAG_CYCLE_DETECTED'
    );

    await assert.rejects(
      () =>
        client.createWorkflow({
          name: 'Missing Dep DAG',
          nodes: [{ id: 'step1', queue: 'q1', dependsOn: ['ghost_node'] }]
        }),
      (err) => err.statusCode === 400 && err.code === 'DAG_MISSING_DEPENDENCY'
    );
  });
});

test('8. Diamond DAG fan-out/fan-in execution with {{steps.*.output.*}} template interpolation & upstreamResults', async () => {
  await withServer({}, async ({ client }) => {
    const { workflow } = await client.createWorkflow({
      name: 'Diamond ETL',
      tenantId: 'tenant-diamond',
      input: { bucket: 'raw-data' },
      nodes: [
        { id: 'extract', queue: 'etl', payload: { src: '{{workflow.input.bucket}}' } },
        { id: 'branch_a', queue: 'etl', dependsOn: ['extract'], payload: { file: '{{steps.extract.output.file}}', mode: 'a' } },
        { id: 'branch_b', queue: 'etl', dependsOn: ['extract'], payload: { file: '{{steps.extract.output.file}}', mode: 'b' } },
        {
          id: 'join_load',
          queue: 'etl',
          dependsOn: ['branch_a', 'branch_b'],
          payload: { countA: '{{steps.branch_a.output.rows}}', countB: '{{steps.branch_b.output.rows}}' }
        }
      ]
    });

    assert.equal(workflow.depth, 3);
    assert.deepEqual(workflow.layers, [['extract'], ['branch_a', 'branch_b'], ['join_load']]);

    // Step 1: only 'extract' should be queued initially
    const c1 = await client.claim('etl', { workerId: 'w-etl', limit: 5 });
    assert.equal(c1.jobs.length, 1);
    assert.equal(c1.jobs[0].nodeId, 'extract');
    assert.deepEqual(c1.jobs[0].payload, { src: 'raw-data' });

    await client.complete(c1.jobs[0].id, {
      leaseToken: c1.jobs[0].leaseToken,
      result: { file: 'batch-42.parquet' }
    });

    // Step 2: fan-out -> both branch_a and branch_b are now queued
    const c2 = await client.claim('etl', { workerId: 'w-etl', limit: 5 });
    assert.equal(c2.jobs.length, 2);
    const byNode = Object.fromEntries(c2.jobs.map((j) => [j.nodeId, j]));
    assert.equal(byNode.branch_a.payload.file, 'batch-42.parquet');
    assert.equal(byNode.branch_b.payload.file, 'batch-42.parquet');

    // Complete branch_a only -> join_load must NOT run yet
    await client.complete(byNode.branch_a.id, { leaseToken: byNode.branch_a.leaseToken, result: { rows: 100 } });
    const midClaim = await client.claim('etl', { workerId: 'w-etl', limit: 5 });
    assert.equal(midClaim.jobs.length, 0);

    // Complete branch_b -> fan-in join_load now enqueues with interpolated numbers & upstreamResults
    await client.complete(byNode.branch_b.id, { leaseToken: byNode.branch_b.leaseToken, result: { rows: 250 } });
    const c3 = await client.claim('etl', { workerId: 'w-etl', limit: 5 });
    assert.equal(c3.jobs.length, 1);
    assert.equal(c3.jobs[0].nodeId, 'join_load');
    assert.deepEqual(c3.jobs[0].payload, { countA: 100, countB: 250 });
    assert.deepEqual(c3.jobs[0].upstreamResults, { branch_a: { rows: 100 }, branch_b: { rows: 250 } });

    const done = await client.complete(c3.jobs[0].id, { leaseToken: c3.jobs[0].leaseToken, result: { loaded: 350 } });
    assert.equal(done.workflow.status, 'completed');
  });
});

test('9. DAG failure policies (continue_on_error + always cleanup) & partial retry-failed preserving completed nodes', async () => {
  await withServer({}, async ({ client }) => {
    const { workflow } = await client.createWorkflow({
      name: 'Resilient Pipeline',
      failurePolicy: 'continue_on_error',
      nodes: [
        { id: 'prepare', queue: 'pipe', maxAttempts: 1 },
        { id: 'risky', queue: 'pipe', dependsOn: ['prepare'], maxAttempts: 1 },
        { id: 'finalize', queue: 'pipe', dependsOn: ['risky'], joinPolicy: 'all_succeeded', maxAttempts: 1 },
        { id: 'cleanup', queue: 'pipe', dependsOn: ['risky'], joinPolicy: 'always', maxAttempts: 1 }
      ]
    });

    // Complete 'prepare'
    const c1 = await client.claim('pipe', { workerId: 'w-1' });
    await client.complete(c1.jobs[0].id, { leaseToken: c1.jobs[0].leaseToken, result: { prepared: true } });

    // Fail 'risky' -> 'finalize' gets skipped, 'cleanup' (joinPolicy=always) still gets enqueued
    const c2 = await client.claim('pipe', { workerId: 'w-1' });
    assert.equal(c2.jobs[0].nodeId, 'risky');
    await client.fail(c2.jobs[0].id, { leaseToken: c2.jobs[0].leaseToken, error: 'Transient API outage' });

    const c3 = await client.claim('pipe', { workerId: 'w-1', limit: 5 });
    assert.equal(c3.jobs.length, 1);
    assert.equal(c3.jobs[0].nodeId, 'cleanup');
    await client.complete(c3.jobs[0].id, { leaseToken: c3.jobs[0].leaseToken, result: { cleaned: true } });

    const midWf = await client.getWorkflow(workflow.id);
    assert.equal(midWf.workflow.status, 'partial_failed');
    assert.equal(midWf.workflow.nodes.find((n) => n.id === 'finalize').status, 'skipped');

    // Retry failed nodes -> 'prepare' stays completed (NOT re-run), 'risky' runs immediately!
    const retryRes = await client.retryFailedWorkflow(workflow.id);
    assert.deepEqual(retryRes.resetNodes.sort(), ['finalize', 'risky']);

    const c4 = await client.claim('pipe', { workerId: 'w-1', limit: 5 });
    assert.equal(c4.jobs.length, 1);
    assert.equal(c4.jobs[0].nodeId, 'risky');
    await client.complete(c4.jobs[0].id, { leaseToken: c4.jobs[0].leaseToken, result: { recovered: true } });

    const c5 = await client.claim('pipe', { workerId: 'w-1', limit: 5 });
    assert.equal(c5.jobs.length, 1);
    assert.equal(c5.jobs[0].nodeId, 'finalize');
    const finalRes = await client.complete(c5.jobs[0].id, { leaseToken: c5.jobs[0].leaseToken, result: { shipped: true } });
    assert.equal(finalRes.workflow.status, 'completed');
  });
});

test('10. 5-field POSIX/Vixie Cron engine & schedule overlap skip policy', async () => {
  const parsed = parseCronExpression('@hourly');
  assert.equal(parsed.expanded, '0 * * * *');

  const runs = getNextCronRuns('*/15 9-10 * JAN-DEC MON-FRI', 4, new Date('2026-12-04T09:00:00.000Z'));
  assert.deepEqual(runs, [
    '2026-12-04T09:15:00.000Z',
    '2026-12-04T09:30:00.000Z',
    '2026-12-04T09:45:00.000Z',
    '2026-12-04T10:00:00.000Z'
  ]);

  assert.throws(() => parseCronExpression('99 * * * *'), (err) => err.code === 'INVALID_CRON_EXPRESSION');

  await withServer({}, async ({ client }) => {
    const { schedule } = await client.createSchedule({
      name: 'Every-Minute Sync',
      cron: '* * * * *',
      queue: 'cron-jobs',
      overlapPolicy: 'skip',
      payload: { sync: true }
    });

    const due1 = Date.parse(schedule.nextRunAt) + 1000;
    const t1 = await client.tickScheduler(due1);
    assert.equal(t1.summary.schedulesTriggered, 1);

    // Previous job is still queued -> overlapPolicy='skip' skips second trigger
    const due2 = due1 + 65000;
    const t2 = await client.tickScheduler(due2);
    assert.equal(t2.summary.schedulesTriggered, 0);

    // Complete first job, then next due tick triggers cleanly
    const { jobs } = await client.claim('cron-jobs', { workerId: 'w-cron' });
    await client.complete(jobs[0].id, { leaseToken: jobs[0].leaseToken });

    const due3 = due2 + 65000;
    const t3 = await client.tickScheduler(due3);
    assert.equal(t3.summary.schedulesTriggered, 1);
  });
});

test('11. Scoped RBAC API tokens: least-privilege scopes, allowedQueues restriction & revocation', async () => {
  await withServer({}, async ({ addr, client }) => {
    await client.createQueue({ name: 'allowed-q' });
    await client.createQueue({ name: 'secret-q' });

    const res = await fetch(`${addr.url}/api/tokens`, {
      method: 'POST',
      headers: { authorization: 'Bearer qf_test_master_key', 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'scoped-worker',
        role: 'worker',
        allowedQueues: ['allowed-q'],
        tenantId: 'tenant-alpha'
      })
    });
    const { token, record } = await res.json();
    assert.equal(res.status, 201);
    assert.ok(token.startsWith('qf_wrk_'));

    const workerClient = new QueueForgeClient({ baseUrl: addr.url, apiKey: token });

    // Allowed queue succeeds and pins tenantId
    const enq = await workerClient.enqueue({ queue: 'allowed-q', name: 'ok-job', tenantId: 'other-tenant' });
    assert.equal(enq.job.tenantId, 'tenant-alpha');

    // Disallowed queue returns 403 QUEUE_ACCESS_DENIED
    await assert.rejects(
      () => workerClient.enqueue({ queue: 'secret-q', name: 'nope' }),
      (err) => err.statusCode === 403 && err.code === 'QUEUE_ACCESS_DENIED'
    );

    // Worker role lacks dlq:replay scope -> 403 FORBIDDEN_SCOPE
    await assert.rejects(
      () => workerClient.replayDlq({ dryRun: true }),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_SCOPE'
    );

    // Revoke token -> 401 TOKEN_REVOKED
    const revRes = await fetch(`${addr.url}/api/tokens/${record.id}`, {
      method: 'DELETE',
      headers: { authorization: 'Bearer qf_test_master_key' }
    });
    assert.equal(revRes.status, 200);

    await assert.rejects(
      () => workerClient.listQueues(),
      (err) => err.statusCode === 401 && err.code === 'TOKEN_REVOKED'
    );
  });
});

test('12. SSRF Guard blocks localhost, RFC1918 private IPs, AWS/GCP cloud metadata & credentialed URLs', () => {
  const blocked = [
    'http://127.0.0.1:8080/hook',
    'http://localhost/admin',
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://10.0.0.12/internal',
    'http://192.168.1.50/hook',
    'http://172.16.0.1/hook',
    'https://user:pass@hooks.example.com/events',
    'file:///etc/passwd'
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeUrl(url), (err) => err.code === 'SSRF_BLOCKED', `Expected SSRF block for ${url}`);
  }
  assert.equal(assertSafeUrl('https://hooks.example.com/queueforge'), 'https://hooks.example.com/queueforge');
});

test('13. Live HMAC-SHA256 Alert Webhooks: dead-letter delivery & zero-downtime dual-secret rotation', async () => {
  const received = [];
  const receiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        event: req.headers['x-queueforge-event'],
        signature: req.headers['x-queueforge-signature'],
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
  });

  await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
  const receiverUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

  try {
    await withServer({ allowPrivateWebhooks: true }, async ({ srv, addr, client }) => {
      const regRes = await fetch(`${addr.url}/api/webhooks`, {
        method: 'POST',
        headers: { authorization: 'Bearer qf_test_master_key', 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'Test Sink', url: receiverUrl, events: ['job.dead'] })
      });
      const { webhook, secret: secretV1 } = await regRes.json();
      assert.equal(regRes.status, 201);

      // Rotate secret -> dual-secret header signs with both v1 (new) and v1_prev (old)
      const rotRes = await fetch(`${addr.url}/api/webhooks/${webhook.id}/rotate-secret`, {
        method: 'POST',
        headers: { authorization: 'Bearer qf_test_master_key', 'content-type': 'application/json' },
        body: JSON.stringify({ graceSeconds: 3600 })
      });
      const { secret: secretV2 } = await rotRes.json();
      assert.notEqual(secretV1, secretV2);

      // Cause a job to enter DLQ -> triggers live job.dead webhook
      await client.createQueue({ name: 'wh-q' });
      await client.enqueue({ queue: 'wh-q', name: 'fail-to-dlq', maxAttempts: 1 });
      const { jobs } = await client.claim('wh-q', { workerId: 'w-wh' });
      await client.fail(jobs[0].id, { leaseToken: jobs[0].leaseToken, error: 'Boom' });
      await srv.waitForWebhooks();

      assert.equal(received.length, 1);
      assert.equal(received[0].event, 'job.dead');
      assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].signature, secretV2).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].signature, secretV1).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].signature, 'wrong_secret').valid, false);
    });
  } finally {
    receiver.closeAllConnections?.();
    await new Promise((r) => receiver.close(r));
  }
});

test('14. Zero-Leakage Signed Customer Portal: strict tenant isolation & tamper rejection', async () => {
  await withServer({ seed: true }, async ({ addr }) => {
    const linkRes = await fetch(`${addr.url}/api/portal/links`, {
      method: 'POST',
      headers: { authorization: 'Bearer qf_test_master_key', 'content-type': 'application/json' },
      body: JSON.stringify({ tenantId: 'acme-corp', label: 'Acme Status', ttlSeconds: 3600 })
    });
    const { token } = await linkRes.json();
    assert.equal(linkRes.status, 201);

    const statusRes = await fetch(`${addr.url}/api/portal/status?token=${encodeURIComponent(token)}`);
    const data = await statusRes.json();
    assert.equal(statusRes.status, 200);
    assert.equal(data.tenantId, 'acme-corp');
    assert.ok(data.workflows.length >= 1);
    assert.ok(data.jobs.length >= 1);

    // Zero cross-tenant leakage (finops-io must never appear)
    const serialized = JSON.stringify(data);
    assert.ok(!serialized.includes('finops-io'));
    assert.ok(!serialized.includes('leaseToken'));
    assert.ok(!serialized.includes('workerId'));

    // Tampered token rejected
    const badRes = await fetch(`${addr.url}/api/portal/status?token=${encodeURIComponent(token + 'tamper')}`);
    assert.equal(badRes.status, 401);
  });
});

test('15. Real-time SSE Event Stream (/api/stream) pushes live job.enqueued events', async () => {
  await withServer({}, async ({ addr, client }) => {
    await client.createQueue({ name: 'live-q' });

    const controller = new AbortController();
    const res = await fetch(`${addr.url}/api/stream`, {
      headers: { authorization: 'Bearer qf_test_master_key' },
      signal: controller.signal
    });
    assert.equal(res.status, 200);

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial connected event
    const firstChunk = await reader.read();
    buffer += decoder.decode(firstChunk.value, { stream: true });
    assert.match(buffer, /event: connected/);

    // Enqueue a job and confirm SSE push
    const { job } = await client.enqueue({ queue: 'live-q', name: 'sse-ping-job' });
    const nextChunk = await reader.read();
    buffer += decoder.decode(nextChunk.value, { stream: true });
    assert.match(buffer, /event: job\.enqueued/);
    assert.ok(buffer.includes(job.id));

    controller.abort();
  });
});

test('16. Exports: Formula-safe UTF-8 BOM CSV, XSS-safe A4 HTML report, Prometheus /metrics & Forensic Bundle', async () => {
  await withServer({}, async ({ addr, client }) => {
    await client.createQueue({ name: 'export-q' });
    await client.enqueue({
      queue: 'export-q',
      name: '=HYPERLINK("http://evil.example","Click")',
      payload: { note: '<script>alert(1)</script>' }
    });
    const { jobs } = await client.claim('export-q', { workerId: 'w-exp' });
    await client.fail(jobs[0].id, {
      leaseToken: jobs[0].leaseToken,
      error: '<img src=x onerror=alert(1)>',
      retryable: false
    });

    // CSV: check raw EF BB BF UTF-8 BOM + formula neutralization
    const csvRes = await fetch(`${addr.url}/api/exports/jobs.csv`, {
      headers: { authorization: 'Bearer qf_test_master_key' }
    });
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.deepEqual([...csvBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    const csvText = csvBuf.toString('utf8');
    assert.ok(csvText.includes(`"'=HYPERLINK(""http://evil.example"",""Click"")"`));

    // HTML report: XSS escaped
    const htmlRes = await fetch(`${addr.url}/api/exports/report.html`, {
      headers: { authorization: 'Bearer qf_test_master_key' }
    });
    const html = await htmlRes.text();
    assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));

    // Prometheus metrics
    const prom = await client.metrics();
    assert.match(prom, /queueforge_jobs_total\{queue="export-q",status="dead"\} 1/);

    // Forensic bundle
    const bundleRes = await fetch(`${addr.url}/api/exports/forensic-bundle`, {
      headers: { authorization: 'Bearer qf_test_master_key' }
    });
    const bundle = await bundleRes.json();
    assert.equal(bundle.bundleType, 'queueforge-forensic-bundle');
    assert.equal(bundle.auditVerification.valid, true);
    assert.equal(bundle.dlqSnapshot.length, 1);
  });
});

test('17. Tamper-Evident SHA-256 Audit Chain detects retroactive state mutation', async () => {
  await withServer({ seed: true }, async ({ srv, client }) => {
    await client.createQueue({ name: 'audited-q' });
    const okCheck = await client.verifyAudit();
    assert.equal(okCheck.valid, true);
    assert.ok(okCheck.totalEntries >= 2);

    // Tamper directly with an earlier audit summary
    srv.store.state.auditLog[0].summary = 'TAMPERED_ENTRY';
    const badCheck = await client.verifyAudit();
    assert.equal(badCheck.valid, false);
    assert.equal(badCheck.brokenAtSeq, 1);
  });
});

test('18. Official SDK QueueWorker end-to-end polling, progress, completion, failure & webhook middleware', async () => {
  await withServer({}, async ({ client }) => {
    await client.createQueue({ name: 'sdk-jobs' });
    const j1 = await client.enqueue({ queue: 'sdk-jobs', name: 'double', payload: { x: 21 } });
    const j2 = await client.enqueue({ queue: 'sdk-jobs', name: 'explode', payload: { fail: true }, maxAttempts: 1 });

    const processed = [];
    const worker = client.createWorker({
      queue: 'sdk-jobs',
      workerId: 'sdk-worker-1',
      concurrency: 2,
      pollIntervalMs: 50,
      heartbeatIntervalMs: 500,
      handler: async (job, ctx) => {
        await ctx.progress(50, 'Halfway done');
        processed.push(job.id);
        if (job.payload.fail) {
          const e = new Error('Intentional worker error');
          e.retryable = false;
          throw e;
        }
        return { doubled: job.payload.x * 2 };
      }
    });

    worker.start();
    const deadline = Date.now() + 4000;
    while (Date.now() < deadline) {
      const a = (await client.getJob(j1.job.id)).job;
      const b = (await client.getJob(j2.job.id)).job;
      if (a.status === 'completed' && b.status === 'dead') break;
      await new Promise((r) => setTimeout(r, 60));
    }
    await worker.stop();

    const final1 = (await client.getJob(j1.job.id)).job;
    const final2 = (await client.getJob(j2.job.id)).job;
    assert.equal(final1.status, 'completed');
    assert.deepEqual(final1.result, { doubled: 42 });
    assert.equal(final1.logs.length, 1);
    assert.equal(final2.status, 'dead');
    assert.equal(processed.length, 2);

    // Verify Express-compatible webhook middleware
    const mw = createWebhookVerifierMiddleware({ secret: 'sec_123' });
    let nextCalled = false;
    const mockRes = { statusCode: 200, setHeader() {}, end() {} };
    mw({ headers: { 'x-queueforge-signature': 't=1,v1=bad' }, rawBody: '{}' }, mockRes, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(mockRes.statusCode, 401);
  });
});

test('19. Atomic persistence reload across server restart & Official CLI execution', async () => {
  const tmp = tempDataFile('persist');
  let persistedJobId = null;

  try {
    await withServer({ dataFile: tmp.file, keepTmp: true }, async ({ addr, client }) => {
      await client.createQueue({ name: 'durable-q' });
      const { job } = await client.enqueue({ queue: 'durable-q', name: 'survive-restart', payload: { key: 'val' } });
      persistedJobId = job.id;

      // Exercise official CLI against live server
      const healthCli = await execFileAsync(process.execPath, [CLI_PATH, 'health', '--url', addr.url, '--key', 'qf_test_master_key']);
      const healthObj = JSON.parse(healthCli.stdout);
      assert.equal(healthObj.status, 'ok');
      assert.equal(healthObj.zeroRedis, true);

      const cronCli = await execFileAsync(process.execPath, [
        CLI_PATH,
        'cron-preview',
        '0 12 * * *',
        '--count',
        '3',
        '--url',
        addr.url,
        '--key',
        'qf_test_master_key'
      ]);
      const cronObj = JSON.parse(cronCli.stdout);
      assert.equal(cronObj.nextRuns.length, 3);
    });

    // Restart fresh server pointing at same dataFile -> verify job & audit survived cleanly
    await withServer({ dataFile: tmp.file, keepTmp: true }, async ({ client }) => {
      const reloaded = await client.getJob(persistedJobId);
      assert.equal(reloaded.job.name, 'survive-restart');
      assert.deepEqual(reloaded.job.payload, { key: 'val' });
      const audit = await client.verifyAudit();
      assert.equal(audit.valid, true);
    });
  } finally {
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});
