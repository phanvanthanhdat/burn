import { randomId, safeEqual, sanitizeErrorString } from './security.js';
import { getNextCronRun, parseCronExpression } from './cron-engine.js';
import {
  evaluateDagTransitions,
  interpolateTemplate,
  VALID_FAILURE_POLICIES,
  validateDagDefinition
} from './dag-engine.js';

export const PRIORITY_LABELS = {
  1: 'critical',
  2: 'high',
  3: 'normal',
  4: 'low'
};

function httpError(statusCode, code, message, details = undefined) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

export function calculateBackoffMs({
  attempt = 1,
  strategy = 'exponential',
  baseDelayMs = 1000,
  maxDelayMs = 60000,
  jitter = true
} = {}) {
  const safeAttempt = Math.max(1, Number(attempt) || 1);
  const safeBase = Math.max(50, Number(baseDelayMs) || 1000);
  const safeMax = Math.max(safeBase, Number(maxDelayMs) || 60000);

  let delay;
  if (strategy === 'fixed') {
    delay = safeBase;
  } else if (strategy === 'linear') {
    delay = safeBase * safeAttempt;
  } else {
    delay = safeBase * Math.pow(2, safeAttempt - 1);
  }
  delay = Math.min(safeMax, delay);

  if (jitter) {
    const spread = delay * 0.2;
    const offset = (Math.random() * 2 - 1) * spread;
    delay = Math.max(50, Math.round(delay + offset));
  }
  return Math.round(delay);
}

export function ensureQueue(state, name, config = {}) {
  const cleanName = String(name || '').trim();
  if (!cleanName || !/^[a-zA-Z0-9_.:-]{1,64}$/.test(cleanName)) {
    throw httpError(400, 'INVALID_QUEUE_NAME', `Invalid queue name "${cleanName}". Use alphanumeric, _, -, ., or : (max 64 chars)`);
  }
  let queue = state.queues.find((q) => q.name === cleanName);
  if (!queue) {
    queue = {
      name: cleanName,
      description: String(config.description || '').slice(0, 240),
      paused: Boolean(config.paused),
      maxConcurrency: Math.min(1000, Math.max(1, Number(config.maxConcurrency) || 25)),
      rateLimitPerMin: Math.max(0, Number(config.rateLimitPerMin) || 0), // 0 = unlimited
      defaultLeaseMs: Math.min(3600000, Math.max(1000, Number(config.defaultLeaseMs) || 30000)),
      defaultMaxAttempts: Math.min(20, Math.max(1, Number(config.defaultMaxAttempts) || 3)),
      backlogAlertThreshold: Math.max(0, Number(config.backlogAlertThreshold) || 100),
      lastBacklogAlertAt: null,
      recentClaims: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    state.queues.push(queue);
  }
  return queue;
}

export function upsertQueue(store, input, actor = 'admin') {
  const cleanName = String(input?.name || '').trim();
  if (!cleanName || !/^[a-zA-Z0-9_.:-]{1,64}$/.test(cleanName)) {
    throw httpError(400, 'INVALID_QUEUE_NAME', `Invalid queue name "${cleanName}"`);
  }
  let queue = store.state.queues.find((q) => q.name === cleanName);
  const isNew = !queue;
  if (!queue) {
    queue = ensureQueue(store.state, cleanName, input);
  } else {
    if (input.description !== undefined) queue.description = String(input.description).slice(0, 240);
    if (input.paused !== undefined) queue.paused = Boolean(input.paused);
    if (input.maxConcurrency !== undefined) {
      queue.maxConcurrency = Math.min(1000, Math.max(1, Number(input.maxConcurrency) || 25));
    }
    if (input.rateLimitPerMin !== undefined) {
      queue.rateLimitPerMin = Math.max(0, Number(input.rateLimitPerMin) || 0);
    }
    if (input.defaultLeaseMs !== undefined) {
      queue.defaultLeaseMs = Math.min(3600000, Math.max(1000, Number(input.defaultLeaseMs) || 30000));
    }
    if (input.defaultMaxAttempts !== undefined) {
      queue.defaultMaxAttempts = Math.min(20, Math.max(1, Number(input.defaultMaxAttempts) || 3));
    }
    if (input.backlogAlertThreshold !== undefined) {
      queue.backlogAlertThreshold = Math.max(0, Number(input.backlogAlertThreshold) || 0);
    }
    queue.updatedAt = new Date().toISOString();
  }
  store.appendAudit({
    action: isNew ? 'queue.created' : 'queue.updated',
    actor,
    resourceType: 'queue',
    resourceId: queue.name,
    summary: `${isNew ? 'Created' : 'Updated'} queue ${queue.name} (concurrency=${queue.maxConcurrency}, paused=${queue.paused})`
  });
  return { queue, created: isNew };
}

export function enqueueJob(store, input, { actor = 'api', nowMs = Date.now(), emit = null, persist = true } = {}) {
  const queueName = String(input?.queue || '').trim();
  if (!queueName) {
    throw httpError(400, 'QUEUE_REQUIRED', 'Field "queue" is required');
  }
  const queue = ensureQueue(store.state, queueName);

  const idempotencyKey = input.idempotencyKey ? String(input.idempotencyKey).trim().slice(0, 128) : null;
  const dedupWindowMs = Math.max(1000, Number(input.dedupWindowMs) || 24 * 60 * 60 * 1000);
  if (idempotencyKey) {
    const existing = store.state.jobs.find(
      (j) =>
        j.queue === queue.name &&
        j.idempotencyKey === idempotencyKey &&
        j.status !== 'cancelled' &&
        nowMs - Date.parse(j.createdAt) <= dedupWindowMs
    );
    if (existing) {
      return { job: existing, deduplicated: true };
    }
  }

  const priority = Number.isInteger(input.priority) ? Math.min(4, Math.max(1, input.priority)) : 3;
  let availableMs = nowMs;
  if (input.runAt) {
    const parsedRunAt = Date.parse(input.runAt);
    if (Number.isNaN(parsedRunAt)) {
      throw httpError(400, 'INVALID_RUN_AT', `Invalid ISO timestamp for runAt: ${input.runAt}`);
    }
    availableMs = Math.max(nowMs, parsedRunAt);
  } else if (input.delayMs && Number(input.delayMs) > 0) {
    availableMs = nowMs + Math.round(Number(input.delayMs));
  }

  const status = availableMs > nowMs ? 'delayed' : 'queued';
  const maxAttempts = Number.isInteger(input.maxAttempts)
    ? Math.min(20, Math.max(1, input.maxAttempts))
    : queue.defaultMaxAttempts;

  const backoffInput = input.backoff || {};
  const backoff = {
    strategy: ['exponential', 'linear', 'fixed'].includes(backoffInput.strategy)
      ? backoffInput.strategy
      : 'exponential',
    baseDelayMs: Math.max(50, Number(backoffInput.baseDelayMs) || 1000),
    maxDelayMs: Math.max(100, Number(backoffInput.maxDelayMs) || 60000),
    jitter: backoffInput.jitter !== false
  };

  store.state.jobSeq = (store.state.jobSeq || 0) + 1;
  const createdIso = new Date(nowMs).toISOString();
  const job = {
    id: randomId('job'),
    seq: store.state.jobSeq,
    queue: queue.name,
    name: String(input.name || `${queue.name}:task`).slice(0, 120),
    tenantId: String(input.tenantId || 'default').slice(0, 64),
    status,
    priority,
    payload: input.payload ?? {},
    upstreamResults: input.upstreamResults ?? null,
    idempotencyKey,
    tags: Array.isArray(input.tags) ? [...new Set(input.tags.map((t) => String(t).slice(0, 64)))] : [],
    workflowId: input.workflowId || null,
    nodeId: input.nodeId || null,
    scheduleId: input.scheduleId || null,
    attempts: 0,
    maxAttempts,
    backoff,
    leaseToken: null,
    leaseExpiresAt: null,
    workerId: null,
    progress: 0,
    logs: [],
    attemptHistory: [],
    result: null,
    lastError: null,
    createdAt: createdIso,
    availableAt: new Date(availableMs).toISOString(),
    startedAt: null,
    completedAt: null,
    deadAt: null,
    cancelledAt: null,
    durationMs: null,
    replayedFromJobId: input.replayedFromJobId || null,
    createdBy: actor
  };

  store.state.jobs.push(job);
  if (persist) store.persist();
  emit?.('job.enqueued', { jobId: job.id, queue: job.queue, status: job.status, priority: job.priority, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
  return { job, deduplicated: false };
}

export function promoteDueDelayedJobs(state, nowMs = Date.now()) {
  let promoted = 0;
  for (const job of state.jobs) {
    if (job.status === 'delayed' && Date.parse(job.availableAt) <= nowMs) {
      job.status = 'queued';
      promoted += 1;
    }
  }
  return promoted;
}

export function claimJobs(store, { queue: queueName, workerId = 'worker-anonymous', leaseMs = null, limit = 1, nowMs = Date.now(), emit = null } = {}) {
  const queue = store.state.queues.find((q) => q.name === queueName);
  if (!queue) {
    throw httpError(404, 'QUEUE_NOT_FOUND', `Queue "${queueName}" does not exist`);
  }

  // Register worker heartbeat even if no jobs are claimed
  registerWorkerHeartbeat(store.state, { workerId, queue: queueName, nowMs });

  if (queue.paused) {
    store.persist();
    return { jobs: [], reason: 'QUEUE_PAUSED' };
  }

  promoteDueDelayedJobs(store.state, nowMs);

  const activeCount = store.state.jobs.filter((j) => j.queue === queueName && j.status === 'active').length;
  const availableConcurrency = Math.max(0, queue.maxConcurrency - activeCount);
  if (availableConcurrency === 0) {
    store.persist();
    return { jobs: [], reason: 'CONCURRENCY_LIMIT_REACHED' };
  }

  // Sliding 60-second rate limit enforcement
  const cutoff = nowMs - 60000;
  queue.recentClaims = (queue.recentClaims || []).filter((ts) => ts > cutoff);
  let rateRemaining = Infinity;
  if (queue.rateLimitPerMin > 0) {
    rateRemaining = Math.max(0, queue.rateLimitPerMin - queue.recentClaims.length);
    if (rateRemaining === 0) {
      store.persist();
      return { jobs: [], reason: 'RATE_LIMIT_REACHED' };
    }
  }

  const maxToClaim = Math.min(Math.max(1, Math.min(50, Number(limit) || 1)), availableConcurrency, rateRemaining);
  const candidates = store.state.jobs
    .filter((j) => j.queue === queueName && j.status === 'queued')
    .sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      const availDiff = Date.parse(a.availableAt) - Date.parse(b.availableAt);
      if (availDiff !== 0) return availDiff;
      return (a.seq || 0) - (b.seq || 0);
    });

  const effectiveLeaseMs = Math.min(3600000, Math.max(1000, Number(leaseMs) || queue.defaultLeaseMs || 30000));
  const claimed = [];
  const nowIso = new Date(nowMs).toISOString();
  const expiresIso = new Date(nowMs + effectiveLeaseMs).toISOString();

  for (const job of candidates.slice(0, maxToClaim)) {
    job.status = 'active';
    job.attempts += 1;
    job.workerId = String(workerId).slice(0, 120);
    job.leaseToken = randomId('lease');
    job.leaseExpiresAt = expiresIso;
    job.startedAt = nowIso;
    queue.recentClaims.push(nowMs);
    syncWorkflowNodeStatus(store.state, job);
    claimed.push(job);
    emit?.('job.claimed', { jobId: job.id, queue: job.queue, workerId: job.workerId, attempt: job.attempts, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
  }

  store.persist();
  return { jobs: claimed, reason: claimed.length > 0 ? 'OK' : 'QUEUE_EMPTY' };
}

export function registerWorkerHeartbeat(state, { workerId, queue = null, nowMs = Date.now(), meta = {} }) {
  const id = String(workerId || 'worker-anonymous').slice(0, 120);
  let worker = state.workers.find((w) => w.id === id);
  const nowIso = new Date(nowMs).toISOString();
  if (!worker) {
    worker = {
      id,
      queues: queue ? [queue] : [],
      lastSeenAt: nowIso,
      startedAt: nowIso,
      jobsCompleted: 0,
      jobsFailed: 0,
      meta
    };
    state.workers.push(worker);
  } else {
    worker.lastSeenAt = nowIso;
    if (queue && !worker.queues.includes(queue)) worker.queues.push(queue);
    if (meta && Object.keys(meta).length > 0) worker.meta = { ...worker.meta, ...meta };
  }
  return worker;
}

export function heartbeatJob(store, jobId, { leaseToken, workerId = null, extendMs = 30000, progress = undefined, log = undefined, nowMs = Date.now(), emit = null } = {}) {
  const job = store.state.jobs.find((j) => j.id === jobId);
  if (!job) throw httpError(404, 'JOB_NOT_FOUND', `Job "${jobId}" not found`);
  if (job.status !== 'active') {
    throw httpError(409, 'JOB_NOT_ACTIVE', `Job "${jobId}" is in status "${job.status}", cannot heartbeat`);
  }
  if (!leaseToken || !safeEqual(job.leaseToken, leaseToken)) {
    throw httpError(409, 'LEASE_CONFLICT', 'Lease token mismatch or lease already reclaimed');
  }

  const safeExtend = Math.min(3600000, Math.max(1000, Number(extendMs) || 30000));
  job.leaseExpiresAt = new Date(nowMs + safeExtend).toISOString();
  if (progress !== undefined) {
    job.progress = Math.min(100, Math.max(0, Math.round(Number(progress) || 0)));
  }
  if (log !== undefined && log !== null) {
    job.logs.push({
      ts: new Date(nowMs).toISOString(),
      message: String(log).slice(0, 500)
    });
    if (job.logs.length > 100) job.logs.shift();
  }
  registerWorkerHeartbeat(store.state, { workerId: workerId || job.workerId, queue: job.queue, nowMs });
  store.persist();
  emit?.('worker.heartbeat', { jobId: job.id, queue: job.queue, workerId: job.workerId, progress: job.progress, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
  return job;
}

export function completeJob(store, jobId, { leaseToken, result = null, nowMs = Date.now(), emit = null, onWebhook = null } = {}) {
  const job = store.state.jobs.find((j) => j.id === jobId);
  if (!job) throw httpError(404, 'JOB_NOT_FOUND', `Job "${jobId}" not found`);
  if (job.status !== 'active') {
    throw httpError(409, 'JOB_NOT_ACTIVE', `Job "${jobId}" is in status "${job.status}", cannot complete`);
  }
  if (!leaseToken || !safeEqual(job.leaseToken, leaseToken)) {
    throw httpError(409, 'LEASE_CONFLICT', 'Lease token mismatch or lease expired');
  }

  const nowIso = new Date(nowMs).toISOString();
  job.status = 'completed';
  job.progress = 100;
  job.result = result;
  job.completedAt = nowIso;
  job.durationMs = job.startedAt ? Math.max(0, nowMs - Date.parse(job.startedAt)) : 0;
  job.attemptHistory.push({
    attempt: job.attempts,
    workerId: job.workerId,
    status: 'completed',
    startedAt: job.startedAt,
    finishedAt: nowIso,
    durationMs: job.durationMs
  });
  const worker = store.state.workers.find((w) => w.id === job.workerId);
  if (worker) {
    worker.jobsCompleted += 1;
    worker.lastSeenAt = nowIso;
  }
  job.leaseToken = null;
  job.leaseExpiresAt = null;

  syncWorkflowNodeStatus(store.state, job);
  emit?.('job.completed', { jobId: job.id, queue: job.queue, durationMs: job.durationMs, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
  onWebhook?.('job.completed', { jobId: job.id, queue: job.queue, name: job.name, tenantId: job.tenantId, durationMs: job.durationMs });

  let workflow = null;
  if (job.workflowId) {
    workflow = advanceWorkflowById(store, job.workflowId, { nowMs, emit, onWebhook });
  }

  store.persist();
  return { job, workflow };
}

export function failJob(store, jobId, { leaseToken, error = 'Worker reported failure', retryable = true, retryAfterMs = null, nowMs = Date.now(), emit = null, onWebhook = null, bypassLeaseCheck = false } = {}) {
  const job = store.state.jobs.find((j) => j.id === jobId);
  if (!job) throw httpError(404, 'JOB_NOT_FOUND', `Job "${jobId}" not found`);
  if (job.status !== 'active') {
    throw httpError(409, 'JOB_NOT_ACTIVE', `Job "${jobId}" is in status "${job.status}", cannot fail`);
  }
  if (!bypassLeaseCheck && (!leaseToken || !safeEqual(job.leaseToken, leaseToken))) {
    throw httpError(409, 'LEASE_CONFLICT', 'Lease token mismatch or lease expired');
  }

  const nowIso = new Date(nowMs).toISOString();
  const errorStr = sanitizeErrorString(error);
  const durationMs = job.startedAt ? Math.max(0, nowMs - Date.parse(job.startedAt)) : 0;

  job.lastError = errorStr;
  job.attemptHistory.push({
    attempt: job.attempts,
    workerId: job.workerId,
    status: 'failed',
    error: errorStr,
    startedAt: job.startedAt,
    finishedAt: nowIso,
    durationMs
  });
  const worker = store.state.workers.find((w) => w.id === job.workerId);
  if (worker) {
    worker.jobsFailed += 1;
    worker.lastSeenAt = nowIso;
  }

  job.leaseToken = null;
  job.leaseExpiresAt = null;

  let willRetry = retryable !== false && job.attempts < job.maxAttempts;
  let nextDelayMs = 0;

  if (willRetry) {
    nextDelayMs = retryAfterMs !== null && Number(retryAfterMs) >= 0
      ? Math.round(Number(retryAfterMs))
      : calculateBackoffMs({
          attempt: job.attempts,
          strategy: job.backoff?.strategy,
          baseDelayMs: job.backoff?.baseDelayMs,
          maxDelayMs: job.backoff?.maxDelayMs,
          jitter: job.backoff?.jitter
        });
    job.status = nextDelayMs > 0 ? 'delayed' : 'queued';
    job.availableAt = new Date(nowMs + nextDelayMs).toISOString();
    syncWorkflowNodeStatus(store.state, job);
    emit?.('job.failed', { jobId: job.id, queue: job.queue, attempt: job.attempts, willRetry: true, nextDelayMs, error: errorStr, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
  } else {
    job.status = 'dead';
    job.deadAt = nowIso;
    syncWorkflowNodeStatus(store.state, job);
    emit?.('job.dead', { jobId: job.id, queue: job.queue, attempts: job.attempts, error: errorStr, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
    onWebhook?.('job.dead', {
      jobId: job.id,
      queue: job.queue,
      name: job.name,
      tenantId: job.tenantId,
      attempts: job.attempts,
      maxAttempts: job.maxAttempts,
      error: errorStr
    });
  }

  let workflow = null;
  if (!willRetry && job.workflowId) {
    workflow = advanceWorkflowById(store, job.workflowId, { nowMs, emit, onWebhook });
  }

  store.persist();
  return { job, willRetry, nextDelayMs, workflow };
}

export function cancelJob(store, jobId, { actor = 'admin', reason = 'Cancelled by operator', nowMs = Date.now(), emit = null } = {}) {
  const job = store.state.jobs.find((j) => j.id === jobId);
  if (!job) throw httpError(404, 'JOB_NOT_FOUND', `Job "${jobId}" not found`);
  if (!['queued', 'delayed'].includes(job.status)) {
    throw httpError(409, 'JOB_CANNOT_CANCEL', `Only queued or delayed jobs can be cancelled (current status: "${job.status}")`);
  }
  job.status = 'cancelled';
  job.cancelledAt = new Date(nowMs).toISOString();
  job.lastError = String(reason || 'Cancelled').slice(0, 500);
  syncWorkflowNodeStatus(store.state, job);
  store.appendAudit({
    tenantId: job.tenantId,
    action: 'job.cancelled',
    actor,
    resourceType: 'job',
    resourceId: job.id,
    summary: `Cancelled job ${job.id} in queue ${job.queue}: ${job.lastError}`
  });
  emit?.('job.cancelled', { jobId: job.id, queue: job.queue, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
  return job;
}

export function replayJob(store, jobId, { payload = undefined, resetAttempts = true, targetQueue = null, actor = 'admin', nowMs = Date.now(), emit = null, onWebhook = null } = {}) {
  const job = store.state.jobs.find((j) => j.id === jobId);
  if (!job) throw httpError(404, 'JOB_NOT_FOUND', `Job "${jobId}" not found`);
  if (!['dead', 'cancelled', 'completed'].includes(job.status)) {
    throw httpError(409, 'JOB_NOT_REPLAYABLE', `Job "${jobId}" in status "${job.status}" cannot be replayed`);
  }

  const destinationQueue = targetQueue ? String(targetQueue).trim() : job.queue;
  ensureQueue(store.state, destinationQueue);

  const nowIso = new Date(nowMs).toISOString();
  job.queue = destinationQueue;
  if (payload !== undefined) job.payload = payload;
  if (resetAttempts) job.attempts = 0;
  job.status = 'queued';
  job.availableAt = nowIso;
  job.deadAt = null;
  job.cancelledAt = null;
  job.completedAt = null;
  job.leaseToken = null;
  job.leaseExpiresAt = null;
  job.progress = 0;
  job.logs.push({ ts: nowIso, message: `Replayed by ${actor}${targetQueue ? ` -> queue ${destinationQueue}` : ''}` });

  syncWorkflowNodeStatus(store.state, job);

  store.appendAudit({
    tenantId: job.tenantId,
    action: 'dlq.job_replayed',
    actor,
    resourceType: 'job',
    resourceId: job.id,
    summary: `Replayed job ${job.id} into queue ${job.queue} (resetAttempts=${Boolean(resetAttempts)})`
  });
  emit?.('job.replayed', { jobId: job.id, queue: job.queue, tenantId: job.tenantId }, { tenantId: job.tenantId, queue: job.queue });
  onWebhook?.('job.replayed', { jobId: job.id, queue: job.queue, name: job.name, tenantId: job.tenantId, actor });
  return job;
}

export function replayDlqBulk(store, { queue = null, tag = null, errorPattern = null, limit = 100, dryRun = false, resetAttempts = true, actor = 'admin', nowMs = Date.now(), emit = null, onWebhook = null } = {}) {
  const safeLimit = Math.min(500, Math.max(1, Number(limit) || 100));
  const patternLower = errorPattern ? String(errorPattern).toLowerCase() : null;

  const matched = store.state.jobs.filter((j) => {
    if (j.status !== 'dead') return false;
    if (queue && j.queue !== queue) return false;
    if (tag && !j.tags.includes(tag)) return false;
    if (patternLower && !String(j.lastError || '').toLowerCase().includes(patternLower)) return false;
    return true;
  }).slice(0, safeLimit);

  if (dryRun) {
    return {
      dryRun: true,
      matchedCount: matched.length,
      replayedCount: 0,
      jobs: matched.map((j) => ({
        id: j.id,
        queue: j.queue,
        name: j.name,
        attempts: j.attempts,
        lastError: j.lastError,
        deadAt: j.deadAt
      }))
    };
  }

  const replayedIds = [];
  for (const job of matched) {
    replayJob(store, job.id, { resetAttempts, actor, nowMs, emit, onWebhook });
    replayedIds.push(job.id);
  }

  store.appendAudit({
    action: 'dlq.bulk_replayed',
    actor,
    resourceType: 'dlq',
    resourceId: queue || 'all',
    summary: `Bulk replayed ${replayedIds.length} dead-letter jobs (queue=${queue || '*'}, tag=${tag || '*'})`,
    metadata: { replayedCount: replayedIds.length, queue, tag, errorPattern }
  });

  return {
    dryRun: false,
    matchedCount: matched.length,
    replayedCount: replayedIds.length,
    replayedIds
  };
}

function syncWorkflowNodeStatus(state, job) {
  if (!job.workflowId || !job.nodeId) return;
  const wf = state.workflows.find((w) => w.id === job.workflowId);
  if (!wf) return;
  const node = wf.nodes.find((n) => n.id === job.nodeId);
  if (!node) return;
  node.jobId = job.id;
  node.status = job.status;
  node.attempts = job.attempts;
  node.output = job.result;
  node.lastError = job.lastError;
  node.durationMs = job.durationMs;
  node.updatedAt = new Date().toISOString();
}

export function createWorkflow(store, input, { actor = 'api', nowMs = Date.now(), emit = null, onWebhook = null } = {}) {
  const name = String(input?.name || '').trim();
  if (!name) throw httpError(400, 'WORKFLOW_NAME_REQUIRED', 'Field "name" is required');

  const failurePolicy = input.failurePolicy || 'fail_fast';
  if (!VALID_FAILURE_POLICIES.has(failurePolicy)) {
    throw httpError(400, 'INVALID_FAILURE_POLICY', `Invalid failurePolicy "${failurePolicy}". Use fail_fast or continue_on_error`);
  }

  const dag = validateDagDefinition(input.nodes);
  const nowIso = new Date(nowMs).toISOString();

  const workflow = {
    id: randomId('wf'),
    name: name.slice(0, 140),
    tenantId: String(input.tenantId || 'default').slice(0, 64),
    status: 'running',
    failurePolicy,
    input: input.input ?? {},
    tags: Array.isArray(input.tags) ? [...new Set(input.tags.map((t) => String(t).slice(0, 64)))] : [],
    layers: dag.layers,
    edges: dag.edges,
    depth: dag.depth,
    nodes: dag.nodes.map((n) => ({
      ...n,
      status: 'pending',
      jobId: null,
      attempts: 0,
      output: null,
      lastError: null,
      durationMs: null,
      updatedAt: nowIso
    })),
    createdAt: nowIso,
    updatedAt: nowIso,
    completedAt: null,
    createdBy: actor
  };

  store.state.workflows.push(workflow);
  store.appendAudit({
    tenantId: workflow.tenantId,
    action: 'workflow.created',
    actor,
    resourceType: 'workflow',
    resourceId: workflow.id,
    summary: `Created DAG workflow "${workflow.name}" (${workflow.nodes.length} nodes, depth=${workflow.depth}, policy=${workflow.failurePolicy})`
  });

  advanceWorkflow(store, workflow, { nowMs, emit, onWebhook });
  store.persist();
  return workflow;
}

export function advanceWorkflowById(store, workflowId, opts = {}) {
  const wf = store.state.workflows.find((w) => w.id === workflowId);
  if (!wf) return null;
  return advanceWorkflow(store, wf, opts);
}

export function advanceWorkflow(store, workflow, { nowMs = Date.now(), emit = null, onWebhook = null } = {}) {
  const prevStatus = workflow.status;
  const { toEnqueue, toSkip, toCancel, nextWorkflowStatus } = evaluateDagTransitions(workflow);
  const nowIso = new Date(nowMs).toISOString();

  for (const nodeId of toSkip) {
    const node = workflow.nodes.find((n) => n.id === nodeId);
    if (node) {
      node.status = 'skipped';
      node.updatedAt = nowIso;
    }
  }

  for (const nodeId of toCancel) {
    const node = workflow.nodes.find((n) => n.id === nodeId);
    if (node) {
      node.status = 'cancelled';
      node.updatedAt = nowIso;
    }
  }

  const stepContext = {};
  for (const n of workflow.nodes) {
    stepContext[n.id] = {
      status: n.status,
      output: n.output,
      lastError: n.lastError
    };
  }
  const templateCtx = {
    workflow: {
      id: workflow.id,
      name: workflow.name,
      tenantId: workflow.tenantId,
      input: workflow.input
    },
    steps: stepContext
  };

  for (const nodeId of toEnqueue) {
    const node = workflow.nodes.find((n) => n.id === nodeId);
    if (!node) continue;

    const upstreamResults = {};
    for (const depId of node.dependsOn) {
      const dep = workflow.nodes.find((d) => d.id === depId);
      if (dep) upstreamResults[depId] = dep.output;
    }

    const resolvedPayload = interpolateTemplate(node.payload, templateCtx);
    const { job } = enqueueJob(
      store,
      {
        queue: node.queue,
        name: `${workflow.name}::${node.id}`,
        tenantId: workflow.tenantId,
        payload: resolvedPayload,
        upstreamResults,
        priority: node.priority,
        maxAttempts: node.maxAttempts,
        backoff: node.backoff,
        delayMs: node.delayMs,
        tags: [...new Set([...workflow.tags, ...node.tags, `workflow:${workflow.id}`])],
        workflowId: workflow.id,
        nodeId: node.id
      },
      { actor: `workflow:${workflow.id}`, nowMs, emit, persist: false }
    );

    node.jobId = job.id;
    node.status = job.status;
    node.updatedAt = nowIso;
  }

  workflow.status = nextWorkflowStatus;
  workflow.updatedAt = nowIso;
  if (['completed', 'failed', 'partial_failed'].includes(workflow.status) && !workflow.completedAt) {
    workflow.completedAt = nowIso;
  }

  emit?.('workflow.updated', {
    workflowId: workflow.id,
    name: workflow.name,
    status: workflow.status,
    tenantId: workflow.tenantId
  }, { tenantId: workflow.tenantId });

  if (prevStatus !== workflow.status) {
    if (workflow.status === 'completed') {
      onWebhook?.('workflow.completed', {
        workflowId: workflow.id,
        name: workflow.name,
        tenantId: workflow.tenantId,
        nodeCount: workflow.nodes.length
      });
    } else if (workflow.status === 'failed' || workflow.status === 'partial_failed') {
      onWebhook?.('workflow.failed', {
        workflowId: workflow.id,
        name: workflow.name,
        tenantId: workflow.tenantId,
        status: workflow.status,
        failedNodes: workflow.nodes.filter((n) => n.status === 'dead' || n.status === 'failed').map((n) => n.id)
      });
    }
  }

  return workflow;
}

export function retryFailedWorkflow(store, workflowId, { actor = 'admin', nowMs = Date.now(), emit = null, onWebhook = null } = {}) {
  const workflow = store.state.workflows.find((w) => w.id === workflowId);
  if (!workflow) throw httpError(404, 'WORKFLOW_NOT_FOUND', `Workflow "${workflowId}" not found`);

  const nowIso = new Date(nowMs).toISOString();
  const resetNodes = [];
  for (const node of workflow.nodes) {
    if (['dead', 'failed', 'skipped', 'cancelled'].includes(node.status)) {
      node.status = 'pending';
      node.lastError = null;
      node.jobId = null;
      node.updatedAt = nowIso;
      resetNodes.push(node.id);
    }
  }
  if (resetNodes.length === 0) {
    throw httpError(409, 'NO_FAILED_NODES', 'Workflow has no failed, dead, skipped, or cancelled nodes to retry');
  }

  workflow.status = 'running';
  workflow.completedAt = null;
  workflow.updatedAt = nowIso;

  advanceWorkflow(store, workflow, { nowMs, emit, onWebhook });
  store.appendAudit({
    tenantId: workflow.tenantId,
    action: 'workflow.retried_failed',
    actor,
    resourceType: 'workflow',
    resourceId: workflow.id,
    summary: `Retried failed/downstream nodes [${resetNodes.join(', ')}] in workflow "${workflow.name}"`
  });
  store.persist();
  return { workflow, resetNodes };
}

export function cancelWorkflow(store, workflowId, { actor = 'admin', nowMs = Date.now(), emit = null } = {}) {
  const workflow = store.state.workflows.find((w) => w.id === workflowId);
  if (!workflow) throw httpError(404, 'WORKFLOW_NOT_FOUND', `Workflow "${workflowId}" not found`);

  const nowIso = new Date(nowMs).toISOString();
  workflow.status = 'cancelled';
  workflow.completedAt = nowIso;
  workflow.updatedAt = nowIso;

  for (const node of workflow.nodes) {
    if (node.status === 'pending') {
      node.status = 'cancelled';
      node.updatedAt = nowIso;
    } else if (node.jobId) {
      const job = store.state.jobs.find((j) => j.id === node.jobId);
      if (job && ['queued', 'delayed'].includes(job.status)) {
        job.status = 'cancelled';
        job.cancelledAt = nowIso;
        job.lastError = 'Parent workflow cancelled';
        node.status = 'cancelled';
        node.updatedAt = nowIso;
      }
    }
  }

  store.appendAudit({
    tenantId: workflow.tenantId,
    action: 'workflow.cancelled',
    actor,
    resourceType: 'workflow',
    resourceId: workflow.id,
    summary: `Cancelled DAG workflow "${workflow.name}"`
  });
  emit?.('workflow.updated', { workflowId: workflow.id, name: workflow.name, status: 'cancelled', tenantId: workflow.tenantId }, { tenantId: workflow.tenantId });
  return workflow;
}

export function createSchedule(store, input, { actor = 'admin', nowMs = Date.now() } = {}) {
  const name = String(input?.name || '').trim();
  if (!name) throw httpError(400, 'SCHEDULE_NAME_REQUIRED', 'Field "name" is required');

  const cron = String(input?.cron || '').trim();
  parseCronExpression(cron); // validates cron syntax

  const targetType = input.targetType === 'workflow' ? 'workflow' : 'job';
  if (targetType === 'job') {
    if (!input.queue) throw httpError(400, 'QUEUE_REQUIRED', 'Job schedule requires "queue"');
    ensureQueue(store.state, input.queue);
  } else {
    validateDagDefinition(input.workflowTemplate?.nodes);
  }

  const overlapPolicy = ['skip', 'allow'].includes(input.overlapPolicy) ? input.overlapPolicy : 'skip';
  const nextRun = getNextCronRun(cron, new Date(nowMs));
  const nowIso = new Date(nowMs).toISOString();

  const schedule = {
    id: randomId('sch'),
    name: name.slice(0, 120),
    tenantId: String(input.tenantId || 'default').slice(0, 64),
    cron,
    targetType,
    queue: targetType === 'job' ? String(input.queue).trim() : null,
    payload: input.payload ?? {},
    priority: Number.isInteger(input.priority) ? Math.min(4, Math.max(1, input.priority)) : 3,
    maxAttempts: Number.isInteger(input.maxAttempts) ? Math.min(20, Math.max(1, input.maxAttempts)) : 3,
    workflowTemplate: targetType === 'workflow' ? input.workflowTemplate : null,
    overlapPolicy,
    enabled: input.enabled !== false,
    runCount: 0,
    lastRunAt: null,
    lastTriggeredId: null,
    nextRunAt: nextRun.toISOString(),
    createdAt: nowIso,
    updatedAt: nowIso
  };

  store.state.schedules.push(schedule);
  store.appendAudit({
    tenantId: schedule.tenantId,
    action: 'schedule.created',
    actor,
    resourceType: 'schedule',
    resourceId: schedule.id,
    summary: `Created cron schedule "${schedule.name}" (${schedule.cron}) -> ${schedule.targetType}`
  });
  return schedule;
}

export function triggerSchedule(store, schedule, { actor = 'scheduler', nowMs = Date.now(), emit = null, onWebhook = null, force = false } = {}) {
  if (!force && schedule.overlapPolicy === 'skip' && schedule.lastTriggeredId) {
    if (schedule.targetType === 'job') {
      const prevJob = store.state.jobs.find((j) => j.id === schedule.lastTriggeredId);
      if (prevJob && ['queued', 'delayed', 'active'].includes(prevJob.status)) {
        return { skipped: true, reason: 'OVERLAP_ACTIVE_JOB' };
      }
    } else {
      const prevWf = store.state.workflows.find((w) => w.id === schedule.lastTriggeredId);
      if (prevWf && prevWf.status === 'running') {
        return { skipped: true, reason: 'OVERLAP_ACTIVE_WORKFLOW' };
      }
    }
  }

  let triggeredResource = null;
  if (schedule.targetType === 'job') {
    const { job } = enqueueJob(
      store,
      {
        queue: schedule.queue,
        name: `[cron] ${schedule.name}`,
        tenantId: schedule.tenantId,
        payload: schedule.payload,
        priority: schedule.priority,
        maxAttempts: schedule.maxAttempts,
        tags: ['scheduled', `schedule:${schedule.id}`],
        scheduleId: schedule.id
      },
      { actor, nowMs, emit, persist: false }
    );
    schedule.lastTriggeredId = job.id;
    triggeredResource = { type: 'job', id: job.id };
  } else {
    const wf = createWorkflow(
      store,
      {
        name: `[cron] ${schedule.name}`,
        tenantId: schedule.tenantId,
        failurePolicy: schedule.workflowTemplate.failurePolicy || 'fail_fast',
        input: schedule.workflowTemplate.input || {},
        nodes: schedule.workflowTemplate.nodes,
        tags: ['scheduled', `schedule:${schedule.id}`]
      },
      { actor, nowMs, emit, onWebhook }
    );
    schedule.lastTriggeredId = wf.id;
    triggeredResource = { type: 'workflow', id: wf.id };
  }

  schedule.runCount += 1;
  schedule.lastRunAt = new Date(nowMs).toISOString();
  schedule.nextRunAt = getNextCronRun(schedule.cron, new Date(nowMs)).toISOString();
  schedule.updatedAt = schedule.lastRunAt;

  onWebhook?.('schedule.triggered', {
    scheduleId: schedule.id,
    name: schedule.name,
    cron: schedule.cron,
    triggeredResource
  });
  store.persist();
  return { skipped: false, triggeredResource };
}

export function tickScheduler(store, { nowMs = Date.now(), emit = null, onWebhook = null } = {}) {
  const summary = {
    promotedDelayed: 0,
    reapedStalled: 0,
    stalledToDead: 0,
    schedulesTriggered: 0,
    backlogAlerts: 0
  };

  // 1. Promote due delayed jobs
  summary.promotedDelayed = promoteDueDelayedJobs(store.state, nowMs);

  // 2. Reap expired leases on active jobs
  const stalledJobs = store.state.jobs.filter(
    (j) => j.status === 'active' && j.leaseExpiresAt && Date.parse(j.leaseExpiresAt) <= nowMs
  );
  for (const job of stalledJobs) {
    summary.reapedStalled += 1;
    const expiredWorker = job.workerId;
    const res = failJob(store, job.id, {
      error: `Worker lease expired without heartbeat (worker=${expiredWorker}, leaseExpiredAt=${job.leaseExpiresAt})`,
      retryable: true,
      nowMs,
      emit,
      onWebhook,
      bypassLeaseCheck: true
    });
    if (!res.willRetry) summary.stalledToDead += 1;
    onWebhook?.('job.stalled', {
      jobId: job.id,
      queue: job.queue,
      workerId: expiredWorker,
      attempts: job.attempts,
      movedToDlq: !res.willRetry
    });
    store.appendAudit({
      tenantId: job.tenantId,
      action: 'job.lease_reaped',
      actor: 'reaper',
      resourceType: 'job',
      resourceId: job.id,
      summary: `Reaped stalled lease for job ${job.id} from worker ${expiredWorker} (willRetry=${res.willRetry})`
    });
  }

  // 3. Fire due cron schedules
  for (const schedule of store.state.schedules) {
    if (!schedule.enabled) continue;
    if (schedule.nextRunAt && Date.parse(schedule.nextRunAt) <= nowMs) {
      const result = triggerSchedule(store, schedule, { actor: 'cron-scheduler', nowMs, emit, onWebhook });
      if (!result.skipped) summary.schedulesTriggered += 1;
      else {
        schedule.nextRunAt = getNextCronRun(schedule.cron, new Date(nowMs)).toISOString();
      }
    }
  }

  // 4. Backlog high watermark alerts (10 minute cooldown)
  for (const queue of store.state.queues) {
    if (!queue.backlogAlertThreshold || queue.backlogAlertThreshold <= 0) continue;
    const backlog = store.state.jobs.filter(
      (j) => j.queue === queue.name && (j.status === 'queued' || j.status === 'delayed')
    ).length;
    const cooldownPassed = !queue.lastBacklogAlertAt || nowMs - Date.parse(queue.lastBacklogAlertAt) > 600000;
    if (backlog >= queue.backlogAlertThreshold && cooldownPassed) {
      queue.lastBacklogAlertAt = new Date(nowMs).toISOString();
      summary.backlogAlerts += 1;
      onWebhook?.('queue.backlog_high', {
        queue: queue.name,
        backlog,
        threshold: queue.backlogAlertThreshold
      });
    }
  }

  if (
    summary.promotedDelayed > 0 ||
    summary.reapedStalled > 0 ||
    summary.schedulesTriggered > 0 ||
    summary.backlogAlerts > 0
  ) {
    store.persist();
  }
  return summary;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

export function computeMetrics(state, nowMs = Date.now()) {
  const byStatus = { queued: 0, delayed: 0, active: 0, completed: 0, dead: 0, cancelled: 0 };
  const durations = [];

  for (const job of state.jobs) {
    if (byStatus[job.status] !== undefined) byStatus[job.status] += 1;
    if (job.status === 'completed' && typeof job.durationMs === 'number') {
      durations.push(job.durationMs);
    }
  }
  durations.sort((a, b) => a - b);

  const queues = state.queues.map((q) => {
    const counts = { queued: 0, delayed: 0, active: 0, completed: 0, dead: 0, cancelled: 0 };
    const qDurations = [];
    for (const j of state.jobs) {
      if (j.queue !== q.name) continue;
      if (counts[j.status] !== undefined) counts[j.status] += 1;
      if (j.status === 'completed' && typeof j.durationMs === 'number') qDurations.push(j.durationMs);
    }
    qDurations.sort((a, b) => a - b);
    const totalFinished = counts.completed + counts.dead;
    const successRate = totalFinished > 0 ? Number(((counts.completed / totalFinished) * 100).toFixed(2)) : 100;
    return {
      name: q.name,
      description: q.description,
      paused: q.paused,
      maxConcurrency: q.maxConcurrency,
      rateLimitPerMin: q.rateLimitPerMin,
      defaultLeaseMs: q.defaultLeaseMs,
      defaultMaxAttempts: q.defaultMaxAttempts,
      backlogAlertThreshold: q.backlogAlertThreshold,
      counts,
      p50Ms: percentile(qDurations, 50),
      p95Ms: percentile(qDurations, 95),
      successRate
    };
  });

  const activeWorkers = (state.workers || []).filter((w) => nowMs - Date.parse(w.lastSeenAt) <= 120000);
  const workflowsByStatus = { running: 0, completed: 0, failed: 0, partial_failed: 0, cancelled: 0 };
  for (const wf of state.workflows || []) {
    if (workflowsByStatus[wf.status] !== undefined) workflowsByStatus[wf.status] += 1;
  }

  return {
    ts: new Date(nowMs).toISOString(),
    totals: {
      queues: state.queues.length,
      jobs: state.jobs.length,
      byStatus,
      workflows: (state.workflows || []).length,
      workflowsByStatus,
      schedules: (state.schedules || []).length,
      activeSchedules: (state.schedules || []).filter((s) => s.enabled).length,
      workersOnline: activeWorkers.length,
      workersTotal: (state.workers || []).length,
      p50LatencyMs: percentile(durations, 50),
      p95LatencyMs: percentile(durations, 95)
    },
    queues
  };
}
