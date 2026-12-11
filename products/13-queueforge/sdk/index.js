import { verifyWebhookSignature } from '../src/security.js';

export { verifyWebhookSignature };

export class QueueForgeError extends Error {
  constructor(message, { statusCode = 500, code = 'QUEUEFORGE_ERROR', details = undefined } = {}) {
    super(message);
    this.name = 'QueueForgeError';
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export class QueueForgeClient {
  constructor({ baseUrl = 'http://127.0.0.1:4013', apiKey = '', timeoutMs = 10000 } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  async _request(method, routePath, { body = undefined, query = null, rawText = false } = {}) {
    const url = new URL(`${this.baseUrl}${routePath}`);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
      }
    }

    const headers = { accept: rawText ? 'text/plain, text/csv, text/html' : 'application/json' };
    if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
    if (body !== undefined) headers['content-type'] = 'application/json';

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      if (rawText) {
        const text = await res.text();
        if (!res.ok) throw new QueueForgeError(text || `HTTP ${res.status}`, { statusCode: res.status });
        return text;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new QueueForgeError(data?.error?.message || `HTTP ${res.status}`, {
          statusCode: res.status,
          code: data?.error?.code || 'HTTP_ERROR',
          details: data?.error?.details
        });
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this._request('GET', '/health');
  }

  metrics() {
    return this._request('GET', '/metrics', { rawText: true });
  }

  overview() {
    return this._request('GET', '/api/overview');
  }

  listQueues() {
    return this._request('GET', '/api/queues');
  }

  createQueue(input) {
    return this._request('POST', '/api/queues', { body: input });
  }

  pauseQueue(name) {
    return this._request('POST', `/api/queues/${encodeURIComponent(name)}/pause`);
  }

  resumeQueue(name) {
    return this._request('POST', `/api/queues/${encodeURIComponent(name)}/resume`);
  }

  enqueue(input) {
    return this._request('POST', '/api/jobs', { body: input });
  }

  enqueueBatch(jobs) {
    return this._request('POST', '/api/jobs/batch', { body: { jobs } });
  }

  listJobs(filters = {}) {
    return this._request('GET', '/api/jobs', { query: filters });
  }

  getJob(jobId) {
    return this._request('GET', `/api/jobs/${encodeURIComponent(jobId)}`);
  }

  claim(queue, { workerId = 'sdk-worker', leaseMs = 30000, limit = 1 } = {}) {
    return this._request('POST', `/api/queues/${encodeURIComponent(queue)}/claim`, {
      body: { workerId, leaseMs, limit }
    });
  }

  heartbeat(jobId, { leaseToken, workerId, extendMs = 30000, progress, log } = {}) {
    return this._request('POST', `/api/jobs/${encodeURIComponent(jobId)}/heartbeat`, {
      body: { leaseToken, workerId, extendMs, progress, log }
    });
  }

  complete(jobId, { leaseToken, result = null } = {}) {
    return this._request('POST', `/api/jobs/${encodeURIComponent(jobId)}/complete`, {
      body: { leaseToken, result }
    });
  }

  fail(jobId, { leaseToken, error, retryable = true, retryAfterMs = null } = {}) {
    return this._request('POST', `/api/jobs/${encodeURIComponent(jobId)}/fail`, {
      body: { leaseToken, error: error instanceof Error ? error.message : String(error), retryable, retryAfterMs }
    });
  }

  cancelJob(jobId, reason = 'Cancelled via SDK') {
    return this._request('POST', `/api/jobs/${encodeURIComponent(jobId)}/cancel`, { body: { reason } });
  }

  replayJob(jobId, opts = {}) {
    return this._request('POST', `/api/jobs/${encodeURIComponent(jobId)}/replay`, { body: opts });
  }

  listDlq(filters = {}) {
    return this._request('GET', '/api/dlq', { query: filters });
  }

  replayDlq(opts = {}) {
    return this._request('POST', '/api/dlq/replay', { body: opts });
  }

  createWorkflow(input) {
    return this._request('POST', '/api/workflows', { body: input });
  }

  listWorkflows(filters = {}) {
    return this._request('GET', '/api/workflows', { query: filters });
  }

  getWorkflow(workflowId) {
    return this._request('GET', `/api/workflows/${encodeURIComponent(workflowId)}`);
  }

  retryFailedWorkflow(workflowId) {
    return this._request('POST', `/api/workflows/${encodeURIComponent(workflowId)}/retry-failed`);
  }

  cancelWorkflow(workflowId) {
    return this._request('POST', `/api/workflows/${encodeURIComponent(workflowId)}/cancel`);
  }

  createSchedule(input) {
    return this._request('POST', '/api/schedules', { body: input });
  }

  listSchedules() {
    return this._request('GET', '/api/schedules');
  }

  previewCron(cron, count = 5) {
    return this._request('POST', '/api/schedules/preview', { body: { cron, count } });
  }

  triggerSchedule(scheduleId) {
    return this._request('POST', `/api/schedules/${encodeURIComponent(scheduleId)}/trigger`);
  }

  verifyAudit() {
    return this._request('GET', '/api/audit/verify');
  }

  tickScheduler(nowMs = undefined) {
    return this._request('POST', '/api/scheduler/tick', { body: nowMs ? { nowMs } : {} });
  }

  createWorker(options) {
    return new QueueWorker({ client: this, ...options });
  }
}

export class QueueWorker {
  constructor({
    client,
    queue,
    workerId = `worker-${process.pid}`,
    concurrency = 2,
    leaseMs = 30000,
    heartbeatIntervalMs = 10000,
    pollIntervalMs = 250,
    handler,
    onError = null
  }) {
    if (!client) throw new Error('QueueWorker requires a QueueForgeClient instance');
    if (!queue) throw new Error('QueueWorker requires a queue name');
    if (typeof handler !== 'function') throw new Error('QueueWorker requires an async handler(job, ctx)');

    this.client = client;
    this.queue = queue;
    this.workerId = workerId;
    this.concurrency = Math.max(1, Number(concurrency) || 1);
    this.leaseMs = Math.max(2000, Number(leaseMs) || 30000);
    this.heartbeatIntervalMs = Math.max(500, Math.min(this.leaseMs / 2, Number(heartbeatIntervalMs) || 10000));
    this.pollIntervalMs = Math.max(50, Number(pollIntervalMs) || 250);
    this.handler = handler;
    this.onError = onError;

    this.running = false;
    this.inFlight = new Set();
    this._pollTimer = null;
  }

  start() {
    if (this.running) return this;
    this.running = true;
    this._schedulePoll(0);
    return this;
  }

  _schedulePoll(delayMs) {
    if (!this.running) return;
    this._pollTimer = setTimeout(() => this._pollOnce(), delayMs);
    this._pollTimer.unref?.();
  }

  async _pollOnce() {
    if (!this.running) return;
    const capacity = this.concurrency - this.inFlight.size;
    if (capacity <= 0) {
      this._schedulePoll(this.pollIntervalMs);
      return;
    }

    try {
      const { jobs = [] } = await this.client.claim(this.queue, {
        workerId: this.workerId,
        leaseMs: this.leaseMs,
        limit: capacity
      });
      for (const job of jobs) {
        const execPromise = this._executeJob(job).finally(() => this.inFlight.delete(execPromise));
        this.inFlight.add(execPromise);
      }
      this._schedulePoll(jobs.length > 0 ? 10 : this.pollIntervalMs);
    } catch (err) {
      this.onError?.(err);
      this._schedulePoll(Math.min(5000, this.pollIntervalMs * 4));
    }
  }

  async _executeJob(job) {
    const leaseToken = job.leaseToken;
    let finished = false;
    const hbTimer = setInterval(() => {
      if (finished) return;
      this.client
        .heartbeat(job.id, { leaseToken, workerId: this.workerId, extendMs: this.leaseMs })
        .catch((err) => this.onError?.(err));
    }, this.heartbeatIntervalMs);
    hbTimer.unref?.();

    const ctx = {
      workerId: this.workerId,
      leaseToken,
      upstreamResults: job.upstreamResults || {},
      progress: (percent, log = undefined) =>
        this.client.heartbeat(job.id, {
          leaseToken,
          workerId: this.workerId,
          extendMs: this.leaseMs,
          progress: percent,
          log
        }),
      log: (message) =>
        this.client.heartbeat(job.id, {
          leaseToken,
          workerId: this.workerId,
          extendMs: this.leaseMs,
          log: message
        })
    };

    try {
      const result = await this.handler(job, ctx);
      finished = true;
      clearInterval(hbTimer);
      await this.client.complete(job.id, { leaseToken, result: result ?? { ok: true } });
    } catch (err) {
      finished = true;
      clearInterval(hbTimer);
      const retryable = err?.retryable !== false;
      const retryAfterMs = typeof err?.retryAfterMs === 'number' ? err.retryAfterMs : null;
      await this.client
        .fail(job.id, { leaseToken, error: err?.message || String(err), retryable, retryAfterMs })
        .catch((reportErr) => this.onError?.(reportErr));
    }
  }

  async stop() {
    this.running = false;
    if (this._pollTimer) {
      clearTimeout(this._pollTimer);
      this._pollTimer = null;
    }
    if (this.inFlight.size > 0) {
      await Promise.allSettled([...this.inFlight]);
    }
  }
}

export function createWebhookVerifierMiddleware({ secret, toleranceSec = 300, headerName = 'x-queueforge-signature' }) {
  return (req, res, next) => {
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});
    const header = req.headers?.[headerName];
    const check = verifyWebhookSignature(rawBody, header, secret, { toleranceSec });
    if (!check.valid) {
      res.statusCode = 401;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: { code: 'INVALID_WEBHOOK_SIGNATURE', message: check.reason } }));
      return;
    }
    req.queueForgeWebhookVerified = true;
    next();
  };
}
