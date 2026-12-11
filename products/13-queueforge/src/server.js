import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  assertSafeUrl,
  createApiTokenRecord,
  hasScope,
  isQueueAllowedForAuth,
  randomId,
  safeEqual,
  sha256Hex,
  signPortalToken,
  verifyAuditChain,
  verifyPortalToken
} from './security.js';
import { getNextCronRuns, parseCronExpression } from './cron-engine.js';
import {
  cancelJob,
  cancelWorkflow,
  claimJobs,
  completeJob,
  computeMetrics,
  createSchedule,
  createWorkflow,
  enqueueJob,
  failJob,
  heartbeatJob,
  replayDlqBulk,
  replayJob,
  retryFailedWorkflow,
  tickScheduler,
  triggerSchedule,
  upsertQueue
} from './queue-engine.js';
import { deliverSingleWebhook, dispatchWebhooks, WEBHOOK_EVENTS } from './webhook-engine.js';
import {
  exportForensicBundle,
  exportJobsCsv,
  exportOperationsReportHtml,
  exportPrometheusMetrics
} from './exporters.js';
import { SseHub } from './sse-hub.js';
import { QueueForgeStore } from './store.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders
  });
  res.end(payload);
}

function sendError(res, statusCode, code, message, details = undefined) {
  const body = { error: { code, message } };
  if (details !== undefined) body.error.details = details;
  sendJson(res, statusCode, body);
}

async function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request payload exceeds 2MB limit');
        err.statusCode = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error('Malformed JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filePath) {
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    return false;
  }
  const ext = path.extname(resolved).toLowerCase();
  res.writeHead(200, {
    'content-type': MIME_TYPES[ext] || 'application/octet-stream',
    'cache-control': 'no-cache'
  });
  fs.createReadStream(resolved).pipe(res);
  return true;
}

export function createQueueForgeServer({
  port = Number(process.env.PORT || 4013),
  host = process.env.HOST || '127.0.0.1',
  adminKey = process.env.QUEUEFORGE_ADMIN_KEY || 'qf_admin_dev_key',
  dataFile = process.env.QUEUEFORGE_DATA_FILE || path.resolve(__dirname, '..', 'data', 'queueforge.json'),
  seed = true,
  tickIntervalMs = 2000,
  allowPrivateWebhooks = process.env.QUEUEFORGE_ALLOW_PRIVATE_WEBHOOKS === 'true'
} = {}) {
  const store = new QueueForgeStore({ dataFile, seed });
  const sseHub = new SseHub();

  const emitEvent = (event, data, filter = {}) => {
    sseHub.broadcast(event, data, filter);
  };

  const pendingWebhooks = new Set();
  const triggerWebhook = (eventType, data) => {
    const p = dispatchWebhooks(store, eventType, data, { allowPrivateWebhooks })
      .catch(() => [])
      .finally(() => pendingWebhooks.delete(p));
    pendingWebhooks.add(p);
    return p;
  };

  function authenticate(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    const rawKey = bearer || req.headers['x-api-key'] || urlObj.searchParams.get('apiKey') || '';

    if (!rawKey) return null;
    if (safeEqual(rawKey, adminKey)) {
      return {
        isMasterAdmin: true,
        actor: 'master-admin',
        role: 'admin',
        scopes: ['admin'],
        allowedQueues: null,
        tenantId: null
      };
    }

    const tokenHash = sha256Hex(rawKey);
    const tokenRec = (store.state.tokens || []).find((t) => safeEqual(t.tokenHash, tokenHash));
    if (!tokenRec) return null;
    if (tokenRec.revoked) return { revoked: true };
    if (tokenRec.expiresAt && Date.parse(tokenRec.expiresAt) <= Date.now()) return { expired: true };

    tokenRec.lastUsedAt = new Date().toISOString();
    return {
      isMasterAdmin: false,
      tokenId: tokenRec.id,
      actor: `token:${tokenRec.name}`,
      role: tokenRec.role,
      scopes: tokenRec.scopes || [],
      allowedQueues: tokenRec.allowedQueues || null,
      tenantId: tokenRec.tenantId || null
    };
  }

  function requireAuth(req, res, urlObj, requiredScope = null) {
    const auth = authenticate(req, urlObj);
    if (!auth) {
      sendError(res, 401, 'UNAUTHORIZED', 'Missing or invalid API key');
      return null;
    }
    if (auth.revoked) {
      sendError(res, 401, 'TOKEN_REVOKED', 'API token has been revoked');
      return null;
    }
    if (auth.expired) {
      sendError(res, 401, 'TOKEN_EXPIRED', 'API token has expired');
      return null;
    }
    if (requiredScope && !hasScope(auth, requiredScope)) {
      sendError(res, 403, 'FORBIDDEN_SCOPE', `Token lacks required scope "${requiredScope}"`);
      return null;
    }
    return auth;
  }

  function assertTenantMatch(auth, tenantId) {
    if (!auth || auth.isMasterAdmin || !auth.tenantId) return true;
    return !tenantId || auth.tenantId === tenantId;
  }

  function sanitizeWebhookEndpoint(wh) {
    return {
      id: wh.id,
      name: wh.name,
      url: wh.url,
      events: wh.events,
      enabled: wh.enabled,
      secretPreview: wh.secret ? `${wh.secret.slice(0, 10)}...` : null,
      hasDualRotationActive: Boolean(wh.previousSecret && (!wh.previousSecretExpiresAt || Date.parse(wh.previousSecretExpiresAt) > Date.now())),
      previousSecretExpiresAt: wh.previousSecretExpiresAt || null,
      lastDeliveryAt: wh.lastDeliveryAt || null,
      lastStatus: wh.lastStatus || null,
      createdAt: wh.createdAt
    };
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = decodeURIComponent(urlObj.pathname);
    const method = (req.method || 'GET').toUpperCase();

    try {
      // --- PUBLIC HEALTH & METRICS ---
      if (method === 'GET' && pathname === '/health') {
        const metrics = computeMetrics(store.state);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'queueforge',
          version: '1.0.0',
          zeroRedis: true,
          uptimeSec: Math.round(process.uptime()),
          queues: metrics.totals.queues,
          jobs: metrics.totals.jobs,
          dlq: metrics.totals.byStatus.dead,
          workflows: metrics.totals.workflows
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        res.writeHead(200, {
          'content-type': 'text/plain; version=0.0.4; charset=utf-8',
          'cache-control': 'no-store'
        });
        return res.end(exportPrometheusMetrics(store.state));
      }

      // --- STATIC OPERATIONS STUDIO & PORTAL ---
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        if (serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'))) return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        if (serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'))) return;
      }
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        const rel = pathname.replace(/^\/+/, '');
        if (rel && !rel.includes('..') && serveStaticFile(res, path.join(PUBLIC_DIR, rel))) return;
      }

      // --- ZERO-LEAKAGE SIGNED CUSTOMER PORTAL API ---
      if (method === 'GET' && pathname === '/api/portal/status') {
        const portalToken = urlObj.searchParams.get('token') || req.headers['x-portal-token'] || '';
        const verified = verifyPortalToken(store.state.portalSigningSecret, portalToken);
        if (!verified.valid) {
          return sendError(res, 401, 'INVALID_PORTAL_TOKEN', verified.reason);
        }
        const tenantId = verified.payload.tid;
        const tenantWorkflows = store.state.workflows
          .filter((w) => w.tenantId === tenantId)
          .map((w) => ({
            id: w.id,
            name: w.name,
            status: w.status,
            failurePolicy: w.failurePolicy,
            depth: w.depth,
            layers: w.layers,
            edges: w.edges,
            createdAt: w.createdAt,
            completedAt: w.completedAt,
            nodes: w.nodes.map((n) => ({
              id: n.id,
              name: n.name,
              queue: n.queue,
              layer: n.layer,
              status: n.status,
              attempts: n.attempts,
              durationMs: n.durationMs,
              updatedAt: n.updatedAt
            }))
          }));

        const tenantJobs = store.state.jobs
          .filter((j) => j.tenantId === tenantId)
          .slice(-100)
          .reverse()
          .map((j) => ({
            id: j.id,
            queue: j.queue,
            name: j.name,
            status: j.status,
            priority: j.priority,
            progress: j.progress,
            attempts: j.attempts,
            maxAttempts: j.maxAttempts,
            workflowId: j.workflowId,
            createdAt: j.createdAt,
            completedAt: j.completedAt,
            durationMs: j.durationMs
          }));

        const statusSummary = { queued: 0, delayed: 0, active: 0, completed: 0, dead: 0, cancelled: 0 };
        for (const j of tenantJobs) {
          if (statusSummary[j.status] !== undefined) statusSummary[j.status] += 1;
        }

        return sendJson(res, 200, {
          tenantId,
          label: verified.payload.lbl,
          expiresAt: new Date(verified.payload.exp * 1000).toISOString(),
          summary: {
            workflows: tenantWorkflows.length,
            jobs: tenantJobs.length,
            byStatus: statusSummary
          },
          workflows: tenantWorkflows,
          jobs: tenantJobs
        });
      }

      if (method === 'POST' && pathname === '/api/portal/links') {
        const auth = requireAuth(req, res, urlObj, 'admin');
        if (!auth) return;
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim();
        if (!tenantId) return sendError(res, 400, 'TENANT_REQUIRED', 'Field "tenantId" is required');
        const ttlSeconds = Math.min(86400 * 90, Math.max(60, Number(body.ttlSeconds) || 86400 * 7));
        const token = signPortalToken(store.state.portalSigningSecret, {
          tenantId,
          label: body.label || `${tenantId} Pipeline Status`,
          ttlSeconds
        });
        store.appendAudit({
          tenantId,
          action: 'portal.link_issued',
          actor: auth.actor,
          resourceType: 'portal',
          resourceId: tenantId,
          summary: `Issued signed zero-leakage customer portal link for tenant "${tenantId}" (ttl=${ttlSeconds}s)`
        });
        return sendJson(res, 201, {
          tenantId,
          token,
          portalPath: `/portal?token=${encodeURIComponent(token)}`,
          expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString()
        });
      }

      // --- OVERVIEW & SSE STREAM ---
      if (method === 'GET' && pathname === '/api/overview') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const metrics = computeMetrics(store.state);
        const auditStatus = verifyAuditChain(store.state.auditLog);
        return sendJson(res, 200, {
          metrics,
          workers: store.state.workers.slice(0, 50),
          auditStatus,
          recentDlq: store.state.jobs.filter((j) => j.status === 'dead').slice(-10).reverse(),
          recentWorkflows: store.state.workflows.slice(-10).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/stream') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const queue = urlObj.searchParams.get('queue') || null;
        sseHub.add(res, { tenantId: auth.tenantId || null, queue });
        return;
      }

      if (method === 'POST' && pathname === '/api/scheduler/tick') {
        const auth = requireAuth(req, res, urlObj, 'admin');
        if (!auth) return;
        const body = await readJsonBody(req);
        const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();
        const summary = tickScheduler(store, { nowMs, emit: emitEvent, onWebhook: triggerWebhook });
        return sendJson(res, 200, { ok: true, summary });
      }

      // --- QUEUES ---
      if (method === 'GET' && pathname === '/api/queues') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const metrics = computeMetrics(store.state);
        const queues = metrics.queues.filter((q) => isQueueAllowedForAuth(auth, q.name));
        return sendJson(res, 200, { queues });
      }

      if (method === 'POST' && pathname === '/api/queues') {
        const auth = requireAuth(req, res, urlObj, 'queues:write');
        if (!auth) return;
        const body = await readJsonBody(req);
        const { queue, created } = upsertQueue(store, body, auth.actor);
        return sendJson(res, created ? 201 : 200, { queue, created });
      }

      const queueMatch = pathname.match(/^\/api\/queues\/([^/]+)$/);
      if (method === 'PATCH' && queueMatch) {
        const auth = requireAuth(req, res, urlObj, 'queues:write');
        if (!auth) return;
        const queueName = queueMatch[1];
        const existing = store.state.queues.find((q) => q.name === queueName);
        if (!existing) return sendError(res, 404, 'QUEUE_NOT_FOUND', `Queue "${queueName}" not found`);
        const body = await readJsonBody(req);
        const { queue } = upsertQueue(store, { ...body, name: queueName }, auth.actor);
        return sendJson(res, 200, { queue });
      }

      const queueActionMatch = pathname.match(/^\/api\/queues\/([^/]+)\/(pause|resume|claim)$/);
      if (method === 'POST' && queueActionMatch) {
        const [, queueName, action] = queueActionMatch;
        if (action === 'claim') {
          const auth = requireAuth(req, res, urlObj, 'jobs:work');
          if (!auth) return;
          if (!isQueueAllowedForAuth(auth, queueName)) {
            return sendError(res, 403, 'QUEUE_ACCESS_DENIED', `Token is not authorized to work queue "${queueName}"`);
          }
          const body = await readJsonBody(req);
          const result = claimJobs(store, {
            queue: queueName,
            workerId: body.workerId || auth.actor,
            leaseMs: body.leaseMs,
            limit: body.limit,
            nowMs: body.nowMs ? Number(body.nowMs) : Date.now(),
            emit: emitEvent
          });
          return sendJson(res, 200, result);
        }

        const auth = requireAuth(req, res, urlObj, 'queues:write');
        if (!auth) return;
        const queue = store.state.queues.find((q) => q.name === queueName);
        if (!queue) return sendError(res, 404, 'QUEUE_NOT_FOUND', `Queue "${queueName}" not found`);
        queue.paused = action === 'pause';
        queue.updatedAt = new Date().toISOString();
        store.appendAudit({
          action: action === 'pause' ? 'queue.paused' : 'queue.resumed',
          actor: auth.actor,
          resourceType: 'queue',
          resourceId: queue.name,
          summary: `${action === 'pause' ? 'Paused' : 'Resumed'} queue ${queue.name}`
        });
        return sendJson(res, 200, { queue });
      }

      // --- JOBS ---
      if (method === 'GET' && pathname === '/api/jobs') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const queue = urlObj.searchParams.get('queue');
        const status = urlObj.searchParams.get('status');
        const tenantId = urlObj.searchParams.get('tenantId');
        const workflowId = urlObj.searchParams.get('workflowId');
        const tag = urlObj.searchParams.get('tag');
        const search = (urlObj.searchParams.get('search') || '').trim().toLowerCase();
        const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit')) || 100));

        let jobs = store.state.jobs.filter((j) => isQueueAllowedForAuth(auth, j.queue) && assertTenantMatch(auth, j.tenantId));
        if (queue) jobs = jobs.filter((j) => j.queue === queue);
        if (status) jobs = jobs.filter((j) => j.status === status);
        if (tenantId) jobs = jobs.filter((j) => j.tenantId === tenantId);
        if (workflowId) jobs = jobs.filter((j) => j.workflowId === workflowId);
        if (tag) jobs = jobs.filter((j) => j.tags.includes(tag));
        if (search) {
          jobs = jobs.filter(
            (j) =>
              j.id.toLowerCase().includes(search) ||
              j.name.toLowerCase().includes(search) ||
              j.queue.toLowerCase().includes(search) ||
              String(j.lastError || '').toLowerCase().includes(search)
          );
        }

        const total = jobs.length;
        const sliced = jobs.slice(-limit).reverse();
        return sendJson(res, 200, { total, jobs: sliced });
      }

      if (method === 'POST' && pathname === '/api/jobs') {
        const auth = requireAuth(req, res, urlObj, 'jobs:enqueue');
        if (!auth) return;
        const body = await readJsonBody(req);
        if (body.queue && !isQueueAllowedForAuth(auth, body.queue)) {
          return sendError(res, 403, 'QUEUE_ACCESS_DENIED', `Token cannot enqueue into queue "${body.queue}"`);
        }
        const tenantId = auth.tenantId || body.tenantId || 'default';
        const { job, deduplicated } = enqueueJob(
          store,
          { ...body, tenantId },
          { actor: auth.actor, nowMs: body.nowMs ? Number(body.nowMs) : Date.now(), emit: emitEvent }
        );
        return sendJson(res, deduplicated ? 200 : 201, { job, deduplicated });
      }

      if (method === 'POST' && pathname === '/api/jobs/batch') {
        const auth = requireAuth(req, res, urlObj, 'jobs:enqueue');
        if (!auth) return;
        const body = await readJsonBody(req);
        if (!Array.isArray(body.jobs) || body.jobs.length === 0) {
          return sendError(res, 400, 'EMPTY_BATCH', 'Field "jobs" must be a non-empty array');
        }
        if (body.jobs.length > 500) {
          return sendError(res, 400, 'BATCH_TOO_LARGE', 'Maximum 500 jobs per batch request');
        }
        for (const item of body.jobs) {
          if (item.queue && !isQueueAllowedForAuth(auth, item.queue)) {
            return sendError(res, 403, 'QUEUE_ACCESS_DENIED', `Token cannot enqueue into queue "${item.queue}"`);
          }
        }
        const results = [];
        for (const item of body.jobs) {
          const tenantId = auth.tenantId || item.tenantId || 'default';
          results.push(enqueueJob(store, { ...item, tenantId }, { actor: auth.actor, emit: emitEvent, persist: false }));
        }
        store.persist();
        return sendJson(res, 201, {
          count: results.length,
          deduplicatedCount: results.filter((r) => r.deduplicated).length,
          jobs: results.map((r) => r.job)
        });
      }

      const jobIdMatch = pathname.match(/^\/api\/jobs\/([^/]+)$/);
      if (method === 'GET' && jobIdMatch) {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const job = store.state.jobs.find((j) => j.id === jobIdMatch[1]);
        if (!job) return sendError(res, 404, 'JOB_NOT_FOUND', `Job "${jobIdMatch[1]}" not found`);
        if (!isQueueAllowedForAuth(auth, job.queue) || !assertTenantMatch(auth, job.tenantId)) {
          return sendError(res, 403, 'FORBIDDEN', 'Access denied to this job');
        }
        return sendJson(res, 200, { job });
      }

      const jobActionMatch = pathname.match(/^\/api\/jobs\/([^/]+)\/(heartbeat|complete|fail|cancel|replay)$/);
      if (method === 'POST' && jobActionMatch) {
        const [, jobId, action] = jobActionMatch;
        const existingJob = store.state.jobs.find((j) => j.id === jobId);
        if (!existingJob) return sendError(res, 404, 'JOB_NOT_FOUND', `Job "${jobId}" not found`);

        const scopeByAction = {
          heartbeat: 'jobs:work',
          complete: 'jobs:work',
          fail: 'jobs:work',
          cancel: 'jobs:enqueue',
          replay: 'dlq:replay'
        };
        const auth = requireAuth(req, res, urlObj, scopeByAction[action]);
        if (!auth) return;
        if (!isQueueAllowedForAuth(auth, existingJob.queue) || !assertTenantMatch(auth, existingJob.tenantId)) {
          return sendError(res, 403, 'FORBIDDEN', 'Token lacks access to this job queue/tenant');
        }
        const body = await readJsonBody(req);
        const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();

        if (action === 'heartbeat') {
          const job = heartbeatJob(store, jobId, { ...body, nowMs, emit: emitEvent });
          return sendJson(res, 200, { job });
        }
        if (action === 'complete') {
          const out = completeJob(store, jobId, { ...body, nowMs, emit: emitEvent, onWebhook: triggerWebhook });
          return sendJson(res, 200, out);
        }
        if (action === 'fail') {
          const out = failJob(store, jobId, { ...body, nowMs, emit: emitEvent, onWebhook: triggerWebhook });
          return sendJson(res, 200, out);
        }
        if (action === 'cancel') {
          const job = cancelJob(store, jobId, { actor: auth.actor, reason: body.reason, nowMs, emit: emitEvent });
          return sendJson(res, 200, { job });
        }
        if (action === 'replay') {
          const job = replayJob(store, jobId, {
            payload: body.payload,
            resetAttempts: body.resetAttempts !== false,
            targetQueue: body.targetQueue || null,
            actor: auth.actor,
            nowMs,
            emit: emitEvent,
            onWebhook: triggerWebhook
          });
          return sendJson(res, 200, { job });
        }
      }

      // --- DEAD-LETTER QUEUE (DLQ) ---
      if (method === 'GET' && pathname === '/api/dlq') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const queue = urlObj.searchParams.get('queue');
        const tag = urlObj.searchParams.get('tag');
        const errorPattern = (urlObj.searchParams.get('errorPattern') || '').trim().toLowerCase();

        let jobs = store.state.jobs.filter(
          (j) => j.status === 'dead' && isQueueAllowedForAuth(auth, j.queue) && assertTenantMatch(auth, j.tenantId)
        );
        if (queue) jobs = jobs.filter((j) => j.queue === queue);
        if (tag) jobs = jobs.filter((j) => j.tags.includes(tag));
        if (errorPattern) jobs = jobs.filter((j) => String(j.lastError || '').toLowerCase().includes(errorPattern));

        return sendJson(res, 200, { total: jobs.length, jobs: jobs.reverse() });
      }

      if (method === 'POST' && pathname === '/api/dlq/replay') {
        const auth = requireAuth(req, res, urlObj, 'dlq:replay');
        if (!auth) return;
        const body = await readJsonBody(req);
        const result = replayDlqBulk(store, {
          queue: body.queue || null,
          tag: body.tag || null,
          errorPattern: body.errorPattern || null,
          limit: body.limit,
          dryRun: Boolean(body.dryRun),
          resetAttempts: body.resetAttempts !== false,
          actor: auth.actor,
          emit: emitEvent,
          onWebhook: triggerWebhook
        });
        return sendJson(res, 200, result);
      }

      // --- DAG WORKFLOWS ---
      if (method === 'GET' && pathname === '/api/workflows') {
        const auth = requireAuth(req, res, urlObj, 'workflows:read');
        if (!auth) return;
        const status = urlObj.searchParams.get('status');
        const tenantId = urlObj.searchParams.get('tenantId');
        let workflows = store.state.workflows.filter((w) => assertTenantMatch(auth, w.tenantId));
        if (status) workflows = workflows.filter((w) => w.status === status);
        if (tenantId) workflows = workflows.filter((w) => w.tenantId === tenantId);
        return sendJson(res, 200, { total: workflows.length, workflows: workflows.slice(-100).reverse() });
      }

      if (method === 'POST' && pathname === '/api/workflows') {
        const auth = requireAuth(req, res, urlObj, 'workflows:write');
        if (!auth) return;
        const body = await readJsonBody(req);
        const tenantId = auth.tenantId || body.tenantId || 'default';
        const workflow = createWorkflow(
          store,
          { ...body, tenantId },
          { actor: auth.actor, emit: emitEvent, onWebhook: triggerWebhook }
        );
        return sendJson(res, 201, { workflow });
      }

      const wfIdMatch = pathname.match(/^\/api\/workflows\/([^/]+)$/);
      if (method === 'GET' && wfIdMatch) {
        const auth = requireAuth(req, res, urlObj, 'workflows:read');
        if (!auth) return;
        const workflow = store.state.workflows.find((w) => w.id === wfIdMatch[1]);
        if (!workflow) return sendError(res, 404, 'WORKFLOW_NOT_FOUND', `Workflow "${wfIdMatch[1]}" not found`);
        if (!assertTenantMatch(auth, workflow.tenantId)) return sendError(res, 403, 'FORBIDDEN', 'Tenant mismatch');
        return sendJson(res, 200, { workflow });
      }

      const wfActionMatch = pathname.match(/^\/api\/workflows\/([^/]+)\/(retry-failed|cancel)$/);
      if (method === 'POST' && wfActionMatch) {
        const [, workflowId, action] = wfActionMatch;
        const auth = requireAuth(req, res, urlObj, 'workflows:write');
        if (!auth) return;
        if (action === 'retry-failed') {
          const out = retryFailedWorkflow(store, workflowId, { actor: auth.actor, emit: emitEvent, onWebhook: triggerWebhook });
          return sendJson(res, 200, out);
        }
        const workflow = cancelWorkflow(store, workflowId, { actor: auth.actor, emit: emitEvent });
        return sendJson(res, 200, { workflow });
      }

      // --- CRON SCHEDULES ---
      if (method === 'GET' && pathname === '/api/schedules') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const schedules = store.state.schedules.filter((s) => assertTenantMatch(auth, s.tenantId));
        return sendJson(res, 200, { schedules });
      }

      if (method === 'POST' && pathname === '/api/schedules/preview') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const body = await readJsonBody(req);
        const parsed = parseCronExpression(body.cron);
        const nextRuns = getNextCronRuns(body.cron, body.count || 5, body.fromDate ? new Date(body.fromDate) : new Date());
        return sendJson(res, 200, { expression: parsed.expression, expanded: parsed.expanded, nextRuns });
      }

      if (method === 'POST' && pathname === '/api/schedules') {
        const auth = requireAuth(req, res, urlObj, 'schedules:write');
        if (!auth) return;
        const body = await readJsonBody(req);
        const tenantId = auth.tenantId || body.tenantId || 'default';
        const schedule = createSchedule(store, { ...body, tenantId }, { actor: auth.actor });
        return sendJson(res, 201, { schedule });
      }

      const schIdMatch = pathname.match(/^\/api\/schedules\/([^/]+)$/);
      if (method === 'PATCH' && schIdMatch) {
        const auth = requireAuth(req, res, urlObj, 'schedules:write');
        if (!auth) return;
        const sch = store.state.schedules.find((s) => s.id === schIdMatch[1]);
        if (!sch) return sendError(res, 404, 'SCHEDULE_NOT_FOUND', `Schedule "${schIdMatch[1]}" not found`);
        const body = await readJsonBody(req);
        if (body.cron !== undefined) {
          parseCronExpression(body.cron);
          sch.cron = String(body.cron).trim();
          sch.nextRunAt = getNextCronRuns(sch.cron, 1)[0];
        }
        if (body.enabled !== undefined) sch.enabled = Boolean(body.enabled);
        if (body.name !== undefined) sch.name = String(body.name).slice(0, 120);
        if (body.payload !== undefined) sch.payload = body.payload;
        if (body.overlapPolicy && ['skip', 'allow'].includes(body.overlapPolicy)) sch.overlapPolicy = body.overlapPolicy;
        sch.updatedAt = new Date().toISOString();
        store.appendAudit({
          tenantId: sch.tenantId,
          action: 'schedule.updated',
          actor: auth.actor,
          resourceType: 'schedule',
          resourceId: sch.id,
          summary: `Updated schedule "${sch.name}" (enabled=${sch.enabled}, cron=${sch.cron})`
        });
        return sendJson(res, 200, { schedule: sch });
      }

      if (method === 'DELETE' && schIdMatch) {
        const auth = requireAuth(req, res, urlObj, 'schedules:write');
        if (!auth) return;
        const idx = store.state.schedules.findIndex((s) => s.id === schIdMatch[1]);
        if (idx === -1) return sendError(res, 404, 'SCHEDULE_NOT_FOUND', `Schedule "${schIdMatch[1]}" not found`);
        const [removed] = store.state.schedules.splice(idx, 1);
        store.appendAudit({
          tenantId: removed.tenantId,
          action: 'schedule.deleted',
          actor: auth.actor,
          resourceType: 'schedule',
          resourceId: removed.id,
          summary: `Deleted cron schedule "${removed.name}"`
        });
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      const schTriggerMatch = pathname.match(/^\/api\/schedules\/([^/]+)\/trigger$/);
      if (method === 'POST' && schTriggerMatch) {
        const auth = requireAuth(req, res, urlObj, 'schedules:write');
        if (!auth) return;
        const sch = store.state.schedules.find((s) => s.id === schTriggerMatch[1]);
        if (!sch) return sendError(res, 404, 'SCHEDULE_NOT_FOUND', `Schedule "${schTriggerMatch[1]}" not found`);
        const result = triggerSchedule(store, sch, {
          actor: auth.actor,
          emit: emitEvent,
          onWebhook: triggerWebhook,
          force: true
        });
        return sendJson(res, 200, { schedule: sch, ...result });
      }

      // --- SCOPED API TOKENS ---
      if (method === 'GET' && pathname === '/api/tokens') {
        const auth = requireAuth(req, res, urlObj, 'admin');
        if (!auth) return;
        const tokens = store.state.tokens.map(({ tokenHash, ...rest }) => rest);
        return sendJson(res, 200, { tokens });
      }

      if (method === 'POST' && pathname === '/api/tokens') {
        const auth = requireAuth(req, res, urlObj, 'admin');
        if (!auth) return;
        const body = await readJsonBody(req);
        const { token, record } = createApiTokenRecord({
          name: body.name,
          role: body.role || 'worker',
          scopes: body.scopes,
          allowedQueues: body.allowedQueues,
          tenantId: body.tenantId || null,
          expiresAt: body.expiresAt || null,
          createdBy: auth.actor
        });
        store.state.tokens.push(record);
        store.appendAudit({
          tenantId: record.tenantId,
          action: 'token.created',
          actor: auth.actor,
          resourceType: 'token',
          resourceId: record.id,
          summary: `Issued API token "${record.name}" (role=${record.role}, scopes=${record.scopes.join(',')})`
        });
        const { tokenHash, ...safeRecord } = record;
        return sendJson(res, 201, { token, record: safeRecord });
      }

      const tokenIdMatch = pathname.match(/^\/api\/tokens\/([^/]+)$/);
      if (method === 'DELETE' && tokenIdMatch) {
        const auth = requireAuth(req, res, urlObj, 'admin');
        if (!auth) return;
        const rec = store.state.tokens.find((t) => t.id === tokenIdMatch[1]);
        if (!rec) return sendError(res, 404, 'TOKEN_NOT_FOUND', `Token "${tokenIdMatch[1]}" not found`);
        rec.revoked = true;
        rec.revokedAt = new Date().toISOString();
        store.appendAudit({
          tenantId: rec.tenantId,
          action: 'token.revoked',
          actor: auth.actor,
          resourceType: 'token',
          resourceId: rec.id,
          summary: `Revoked API token "${rec.name}"`
        });
        return sendJson(res, 200, { revoked: true, id: rec.id });
      }

      // --- SIGNED ALERT WEBHOOKS ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        const auth = requireAuth(req, res, urlObj, 'admin');
        if (!auth) return;
        return sendJson(res, 200, {
          supportedEvents: WEBHOOK_EVENTS,
          webhooks: store.state.webhooks.map(sanitizeWebhookEndpoint),
          deliveries: store.state.webhookDeliveries.slice(0, 50)
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const auth = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!auth) return;
        const body = await readJsonBody(req);
        const safeUrl = assertSafeUrl(body.url, { allowPrivate: allowPrivateWebhooks });
        const events = Array.isArray(body.events) && body.events.length > 0 ? body.events : ['job.dead', 'job.stalled', 'workflow.failed'];
        const secret = body.secret ? String(body.secret) : `whsec_${randomId('qf')}`;
        const endpoint = {
          id: randomId('wh'),
          name: String(body.name || 'Alert Webhook').slice(0, 120),
          url: safeUrl,
          events,
          secret,
          previousSecret: null,
          previousSecretExpiresAt: null,
          enabled: body.enabled !== false,
          lastDeliveryAt: null,
          lastStatus: null,
          createdAt: new Date().toISOString()
        };
        store.state.webhooks.push(endpoint);
        store.appendAudit({
          action: 'webhook.created',
          actor: auth.actor,
          resourceType: 'webhook',
          resourceId: endpoint.id,
          summary: `Registered webhook "${endpoint.name}" -> ${endpoint.url} (${endpoint.events.join(',')})`
        });
        return sendJson(res, 201, { webhook: sanitizeWebhookEndpoint(endpoint), secret });
      }

      const whActionMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/(rotate-secret|test)$/);
      if (method === 'POST' && whActionMatch) {
        const [, whId, action] = whActionMatch;
        const auth = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!auth) return;
        const endpoint = store.state.webhooks.find((w) => w.id === whId);
        if (!endpoint) return sendError(res, 404, 'WEBHOOK_NOT_FOUND', `Webhook "${whId}" not found`);

        if (action === 'rotate-secret') {
          const body = await readJsonBody(req);
          const graceSeconds = Math.min(86400 * 14, Math.max(60, Number(body.graceSeconds) || 86400));
          const newSecret = `whsec_${randomId('qf')}`;
          endpoint.previousSecret = endpoint.secret;
          endpoint.previousSecretExpiresAt = new Date(Date.now() + graceSeconds * 1000).toISOString();
          endpoint.secret = newSecret;
          store.appendAudit({
            action: 'webhook.secret_rotated',
            actor: auth.actor,
            resourceType: 'webhook',
            resourceId: endpoint.id,
            summary: `Rotated signing secret for webhook "${endpoint.name}" (dual-secret grace=${graceSeconds}s)`
          });
          return sendJson(res, 200, {
            webhook: sanitizeWebhookEndpoint(endpoint),
            secret: newSecret,
            previousSecretExpiresAt: endpoint.previousSecretExpiresAt
          });
        }

        const delivery = await deliverSingleWebhook(
          endpoint,
          'webhook.test',
          { message: 'QueueForge live HMAC webhook verification ping', webhookId: endpoint.id },
          { allowPrivateWebhooks }
        );
        store.state.webhookDeliveries.unshift(delivery);
        endpoint.lastDeliveryAt = delivery.ts;
        endpoint.lastStatus = delivery.ok ? 'delivered' : 'failed';
        store.persist();
        return sendJson(res, 200, { delivery });
      }

      const whIdMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whIdMatch) {
        const auth = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!auth) return;
        const idx = store.state.webhooks.findIndex((w) => w.id === whIdMatch[1]);
        if (idx === -1) return sendError(res, 404, 'WEBHOOK_NOT_FOUND', `Webhook "${whIdMatch[1]}" not found`);
        const [removed] = store.state.webhooks.splice(idx, 1);
        store.appendAudit({
          action: 'webhook.deleted',
          actor: auth.actor,
          resourceType: 'webhook',
          resourceId: removed.id,
          summary: `Deleted webhook "${removed.name}"`
        });
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      // --- AUDIT CHAIN & EXPORTS ---
      if (method === 'GET' && pathname === '/api/audit') {
        const auth = requireAuth(req, res, urlObj, 'audit:read');
        if (!auth) return;
        const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit')) || 100));
        return sendJson(res, 200, {
          total: store.state.auditLog.length,
          entries: store.state.auditLog.slice(-limit).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        const auth = requireAuth(req, res, urlObj, 'audit:read');
        if (!auth) return;
        return sendJson(res, 200, verifyAuditChain(store.state.auditLog));
      }

      if (method === 'GET' && pathname === '/api/exports/jobs.csv') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const queue = urlObj.searchParams.get('queue');
        const status = urlObj.searchParams.get('status');
        let jobs = store.state.jobs.filter((j) => isQueueAllowedForAuth(auth, j.queue) && assertTenantMatch(auth, j.tenantId));
        if (queue) jobs = jobs.filter((j) => j.queue === queue);
        if (status) jobs = jobs.filter((j) => j.status === status);
        const csv = exportJobsCsv(jobs);
        res.writeHead(200, {
          'content-type': 'text/csv; charset=utf-8',
          'content-disposition': 'attachment; filename="queueforge-jobs.csv"',
          'cache-control': 'no-store'
        });
        return res.end(Buffer.from(csv, 'utf8'));
      }

      if (method === 'GET' && pathname === '/api/exports/report.html') {
        const auth = requireAuth(req, res, urlObj, 'jobs:read');
        if (!auth) return;
        const html = exportOperationsReportHtml(store.state);
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store'
        });
        return res.end(html);
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle') {
        const auth = requireAuth(req, res, urlObj, 'audit:read');
        if (!auth) return;
        return sendJson(res, 200, exportForensicBundle(store.state), {
          'content-disposition': 'attachment; filename="queueforge-forensic-bundle.json"'
        });
      }

      return sendError(res, 404, 'NOT_FOUND', `Route ${method} ${pathname} not found`);
    } catch (err) {
      const status = err.statusCode || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendError(res, status, code, err.message || 'Internal server error', err.details);
    }
  }

  const server = http.createServer(handleRequest);
  let schedulerTimer = null;

  return {
    server,
    store,
    sseHub,
    async waitForWebhooks() {
      if (pendingWebhooks.size > 0) {
        await Promise.allSettled([...pendingWebhooks]);
      }
    },
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.off('error', reject);
          if (tickIntervalMs > 0) {
            schedulerTimer = setInterval(() => {
              tickScheduler(store, { emit: emitEvent, onWebhook: triggerWebhook });
            }, tickIntervalMs);
            schedulerTimer.unref?.();
          }
          const addr = server.address();
          const actualPort = typeof addr === 'object' && addr ? addr.port : port;
          resolve({
            host,
            port: actualPort,
            url: `http://${host}:${actualPort}`
          });
        });
      });
    },
    async stop() {
      if (schedulerTimer) {
        clearInterval(schedulerTimer);
        schedulerTimer = null;
      }
      await this.waitForWebhooks();
      sseHub.closeAll();
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

// Direct CLI/node startup entrypoint
const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const instance = createQueueForgeServer();
  instance
    .start()
    .then(({ url }) => {
      console.log(`[QueueForge] Zero-Redis Job Queue & DAG Studio running at ${url}`);
      console.log(`[QueueForge] Default Admin Key: ${process.env.QUEUEFORGE_ADMIN_KEY || 'qf_admin_dev_key'}`);
    })
    .catch((err) => {
      console.error('[QueueForge] Failed to start:', err);
      process.exit(1);
    });
}
