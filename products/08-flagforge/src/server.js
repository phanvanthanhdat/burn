import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FlagForgeStore } from './store.js';
import { evaluateAllFlags, evaluateFlag } from './evaluator.js';
import { analyzeExperiment } from './experiments.js';
import {
  authenticateRequest,
  authorizeAccess,
  createRateLimiter,
  hmacSha256Hex,
  sha256Hex,
  validateWebhookUrl
} from './security.js';
import { SseHub } from './sse-hub.js';
import { dispatchWebhookEvent } from './webhook-dispatcher.js';
import {
  detectStaleFlags,
  exportFlagsCsv,
  exportForensicBundle,
  exportGovernanceHtml,
  exportPrometheusMetrics
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png'
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(status, {
    'content-type': contentType,
    'x-content-type-options': 'nosniff',
    ...extraHeaders
  });
  res.end(text);
}

async function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('Request payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const fullPath = path.resolve(PUBLIC_DIR, rel);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    return false;
  }
  const ext = path.extname(fullPath).toLowerCase();
  res.writeHead(200, {
    'content-type': MIME_TYPES[ext] || 'application/octet-stream',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY'
  });
  fs.createReadStream(fullPath).pipe(res);
  return true;
}

export function createFlagForgeServer(options = {}) {
  const adminApiKey = options.adminApiKey || process.env.FLAGFORGE_API_KEY || 'ff_admin_dev_key_2026';
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.resolve(__dirname, '..', 'data', 'flagforge-state.json');
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks ?? process.env.FLAGFORGE_ALLOW_PRIVATE_WEBHOOKS === 'true');
  const publicMetrics = Boolean(options.publicMetrics ?? process.env.FLAGFORGE_PUBLIC_METRICS === 'true');
  const startedAt = Date.now();

  const store = options.store || new FlagForgeStore({ dataFile, seedDemo: options.seedDemo !== false });
  const sseHub = new SseHub({ heartbeatMs: options.sseHeartbeatMs ?? 20_000 });
  const evalRateLimiter = createRateLimiter({ windowMs: 60_000, max: options.rateLimitMax || 600 });

  function notifyChange(eventName, payload, { environment = '*', clientSideOnlyVisible = true, webhookPayload = null } = {}) {
    sseHub.broadcast(eventName, { ...payload, revision: store.snapshotRevision, timestamp: new Date().toISOString() }, { environment, clientSideOnlyVisible });
    if (webhookPayload !== false) {
      dispatchWebhookEvent(store, eventName, webhookPayload || payload, { allowPrivate: allowPrivateWebhooks }).catch(() => {});
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method || 'GET';

    // CORS headers for browser & SDK requests
    res.setHeader('access-control-allow-origin', '*');
    res.setHeader('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('access-control-allow-headers', 'content-type, x-api-key, x-sdk-key, authorization, if-none-match');

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // --- Public Health ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'FlagForge',
          version: '1.0.0',
          uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
          environments: store.listEnvironments().map((e) => e.key),
          flagsCount: store.listFlags().length,
          sseClients: sseHub.getStats().connectedClients,
          snapshotRevision: store.snapshotRevision
        });
      }

      // --- Prometheus /metrics ---
      if (method === 'GET' && pathname === '/metrics') {
        if (!publicMetrics) {
          const auth = authenticateRequest(req, adminApiKey, store, urlObj);
          const perm = authorizeAccess(auth, { requireAdmin: true });
          if (!perm.allowed) return sendJson(res, 401, { error: perm.reason || auth.error });
        }
        return sendText(res, 200, exportPrometheusMetrics(store, sseHub), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // --- Static Operations Studio UI ---
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        if (serveStatic(req, res, pathname)) return;
      }

      // --- Authenticate all /api/v1/* routes ---
      if (!pathname.startsWith('/api/v1/')) {
        return sendJson(res, 404, { error: 'Route not found' });
      }

      const auth = authenticateRequest(req, adminApiKey, store, urlObj);
      if (!auth.authenticated) {
        return sendJson(res, 401, { error: auth.error });
      }

      const requireAdmin = () => {
        const perm = authorizeAccess(auth, { requireAdmin: true });
        if (!perm.allowed) {
          sendJson(res, 403, { error: perm.reason });
          return false;
        }
        return true;
      };

      // ============================================================
      // 1. REAL-TIME SDK SNAPSHOT, SSE STREAM & EVALUATION
      // ============================================================

      if (method === 'GET' && pathname === '/api/v1/sdk/snapshot') {
        const env = urlObj.searchParams.get('environment') || auth.keyRecord?.environment || 'production';
        const perm = authorizeAccess(auth, { environment: env, allowClientSdk: true });
        if (!perm.allowed) return sendJson(res, 403, { error: perm.reason });
        if (!store.getEnvironment(env)) return sendJson(res, 404, { error: `Environment "${env}" not found` });

        const clientSideOnly = auth.role === 'client_sdk';
        const snapshot = store.buildSnapshot({ environment: env, clientSideOnly });
        const { generatedAt: _ignoredGeneratedAt, ...stableSnapshot } = snapshot;
        const stableStr = JSON.stringify(stableSnapshot);
        const payloadStr = JSON.stringify(snapshot);
        const etag = `"ff-${sha256Hex(stableStr).slice(0, 16)}"`;
        const signature = hmacSha256Hex(adminApiKey, payloadStr);

        if (req.headers['if-none-match'] === etag) {
          res.writeHead(304, { etag, 'x-flagforge-revision': String(snapshot.revision) });
          res.end();
          return;
        }

        return sendJson(res, 200, snapshot, {
          etag,
          'x-flagforge-revision': String(snapshot.revision),
          'x-flagforge-snapshot-sig': `sha256=${signature}`
        });
      }

      if (method === 'GET' && pathname === '/api/v1/sdk/stream') {
        const env = urlObj.searchParams.get('environment') || auth.keyRecord?.environment || 'production';
        const perm = authorizeAccess(auth, { environment: env, allowClientSdk: true });
        if (!perm.allowed) return sendJson(res, 403, { error: perm.reason });
        if (env !== '*' && !store.getEnvironment(env)) return sendJson(res, 404, { error: `Environment "${env}" not found` });

        const clientSideOnly = auth.role === 'client_sdk';
        res.writeHead(200, {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache, no-transform',
          connection: 'keep-alive',
          'x-accel-buffering': 'no'
        });

        const client = sseHub.addClient(res, {
          environment: env,
          clientSideOnly,
          label: urlObj.searchParams.get('client') || auth.actor
        });

        // Push initial full snapshot immediately upon connection
        const initialEnv = env === '*' ? 'production' : env;
        const snapshot = store.buildSnapshot({ environment: initialEnv, clientSideOnly });
        sseHub.sendToClient(client, 'snapshot', snapshot);

        req.on('close', () => {
          sseHub.removeClient(client.id);
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/evaluate') {
        const clientIp = req.socket.remoteAddress || 'local';
        const rl = evalRateLimiter(`${auth.actor}:${clientIp}`);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded', retryAfterSec: rl.retryAfterSec });
        }

        const body = await readJsonBody(req);
        const env = body.environment || auth.keyRecord?.environment || 'production';
        const perm = authorizeAccess(auth, { environment: env, allowClientSdk: true });
        if (!perm.allowed) return sendJson(res, 403, { error: perm.reason });

        const envMeta = store.getEnvironment(env);
        if (!envMeta) return sendJson(res, 404, { error: `Environment "${env}" not found` });

        const context = body.context || { key: 'anonymous' };
        const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();
        const clientSideOnly = auth.role === 'client_sdk';
        const flagsList = store.listFlags();
        const flagsMap = new Map(flagsList.map((f) => [f.key, f]));
        const segmentsMap = new Map(store.listSegments().map((s) => [s.key, s]));

        if (body.flagKey) {
          const flag = flagsMap.get(body.flagKey);
          if (!flag || (clientSideOnly && !flag.clientSideAvailable)) {
            return sendJson(res, 404, {
              error: clientSideOnly ? `Flag "${body.flagKey}" is not available to client-side keys` : `Flag "${body.flagKey}" not found`
            });
          }
          const result = evaluateFlag(flag, {
            environment: env,
            context,
            flagsMap,
            segmentsMap,
            globalKillSwitch: Boolean(envMeta.globalKillSwitch),
            nowMs
          });
          store.recordEvaluation(env, flag.key);
          if (body.trackExposure !== false && result.reason?.inExperiment && context.key) {
            store.recordExposure({ flagKey: flag.key, environment: env, contextKey: context.key, variationKey: result.variationKey });
          }
          return sendJson(res, 200, result);
        }

        const results = evaluateAllFlags(flagsList, {
          environment: env,
          context,
          segmentsMap,
          globalKillSwitch: Boolean(envMeta.globalKillSwitch),
          clientSideOnly,
          nowMs
        });
        for (const fk of Object.keys(results)) {
          store.recordEvaluation(env, fk);
        }
        return sendJson(res, 200, { environment: env, contextKey: context.key ?? null, flags: results });
      }

      // ============================================================
      // 2. EXPOSURE & CONVERSION EVENT INGESTION (SDK + ADMIN)
      // ============================================================

      if (method === 'POST' && pathname === '/api/v1/events/exposure') {
        const body = await readJsonBody(req);
        const env = body.environment || auth.keyRecord?.environment || 'production';
        const perm = authorizeAccess(auth, { environment: env, allowClientSdk: true });
        if (!perm.allowed) return sendJson(res, 403, { error: perm.reason });
        const recorded = store.recordExposure({ ...body, environment: env });
        return sendJson(res, 201, { recordedCount: recorded.length, records: recorded });
      }

      if (method === 'POST' && pathname === '/api/v1/events/conversion') {
        const body = await readJsonBody(req);
        const env = body.environment || auth.keyRecord?.environment || 'production';
        const perm = authorizeAccess(auth, { environment: env, allowClientSdk: true });
        if (!perm.allowed) return sendJson(res, 403, { error: perm.reason });
        const recorded = store.recordConversion({ ...body, environment: env });
        return sendJson(res, 201, { recordedCount: recorded.length, records: recorded });
      }

      if (method === 'POST' && pathname === '/api/v1/events/batch') {
        const body = await readJsonBody(req);
        const env = body.environment || auth.keyRecord?.environment || 'production';
        const perm = authorizeAccess(auth, { environment: env, allowClientSdk: true });
        if (!perm.allowed) return sendJson(res, 403, { error: perm.reason });
        let expCount = 0;
        let convCount = 0;
        for (const e of Array.isArray(body.exposures) ? body.exposures : []) {
          expCount += store.recordExposure({ ...e, environment: e.environment || env }).length;
        }
        for (const c of Array.isArray(body.conversions) ? body.conversions : []) {
          convCount += store.recordConversion({ ...c, environment: c.environment || env }).length;
        }
        return sendJson(res, 201, { exposuresRecorded: expCount, conversionsRecorded: convCount });
      }

      // ============================================================
      // 3. OVERVIEW & ENVIRONMENTS (ADMIN ONLY)
      // ============================================================

      if (method === 'GET' && pathname === '/api/v1/overview') {
        if (!requireAdmin()) return;
        const env = urlObj.searchParams.get('environment') || 'production';
        const flags = store.listFlags();
        const stale = detectStaleFlags(flags, { environment: env });
        const auditStatus = store.verifyAudit();
        const experiments = store.listExperiments();
        const envObj = store.getEnvironment(env);

        return sendJson(res, 200, {
          environment: env,
          environmentMeta: envObj,
          environments: store.listEnvironments(),
          kpis: {
            totalFlags: flags.length,
            enabledFlags: flags.filter((f) => f.environments?.[env]?.enabled && !f.environments?.[env]?.killSwitchActive).length,
            activeKillSwitches: flags.filter((f) => f.environments?.[env]?.killSwitchActive).length + (envObj?.globalKillSwitch ? 1 : 0),
            totalEvaluations: store.getTotalEvaluations(),
            connectedSseClients: sseHub.getStats().connectedClients,
            runningExperiments: experiments.filter((e) => e.status === 'RUNNING').length,
            segmentsCount: store.listSegments().length,
            staleFlagsCount: stale.length
          },
          sse: sseHub.getStats(),
          auditVerification: auditStatus,
          evaluationCounts: store.getEvaluationCounts()
        });
      }

      if (method === 'GET' && pathname === '/api/v1/environments') {
        if (!requireAdmin()) return;
        return sendJson(res, 200, { environments: store.listEnvironments() });
      }

      if (method === 'POST' && pathname === '/api/v1/environments') {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const envObj = store.createEnvironment(body, auth.actor);
        return sendJson(res, 201, { environment: envObj });
      }

      const envKillMatch = pathname.match(/^\/api\/v1\/environments\/([^/]+)\/killswitch$/);
      if (method === 'POST' && envKillMatch) {
        if (!requireAdmin()) return;
        const envKey = decodeURIComponent(envKillMatch[1]);
        const body = await readJsonBody(req);
        const envObj = store.setGlobalKillSwitch(envKey, body, auth.actor);
        notifyChange(
          'environment.killswitch',
          { environment: envKey, globalKillSwitch: envObj.globalKillSwitch, reason: envObj.globalKillSwitchReason },
          { environment: envKey, clientSideOnlyVisible: true }
        );
        return sendJson(res, 200, { environment: envObj });
      }

      // ============================================================
      // 4. FEATURE FLAGS CRUD, TOGGLE, KILL-SWITCH, ROLLBACK, STALE
      // ============================================================

      if (method === 'GET' && pathname === '/api/v1/flags') {
        if (!requireAdmin()) return;
        const search = urlObj.searchParams.get('search') || '';
        const tag = urlObj.searchParams.get('tag') || '';
        return sendJson(res, 200, {
          flags: store.listFlags({ search, tag }),
          evaluationCounts: store.getEvaluationCounts()
        });
      }

      if (method === 'POST' && pathname === '/api/v1/flags') {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const flag = store.createFlag(body, auth.actor);
        notifyChange('flag.updated', { flagKey: flag.key, flag }, { environment: '*', clientSideOnlyVisible: Boolean(flag.clientSideAvailable) });
        return sendJson(res, 201, { flag });
      }

      if (method === 'GET' && pathname === '/api/v1/flags-stale') {
        if (!requireAdmin()) return;
        const env = urlObj.searchParams.get('environment') || 'production';
        const days = Number(urlObj.searchParams.get('days')) || 30;
        return sendJson(res, 200, {
          environment: env,
          staleDays: days,
          staleFlags: detectStaleFlags(store.listFlags(), { environment: env, staleDays: days })
        });
      }

      const flagToggleMatch = pathname.match(/^\/api\/v1\/flags\/([^/]+)\/toggle$/);
      if (method === 'POST' && flagToggleMatch) {
        if (!requireAdmin()) return;
        const key = decodeURIComponent(flagToggleMatch[1]);
        const body = await readJsonBody(req);
        const env = body.environment || 'production';
        const flag = store.toggleFlag(key, env, Boolean(body.enabled), auth.actor);
        notifyChange(
          'flag.updated',
          { flagKey: flag.key, environment: env, flag },
          { environment: env, clientSideOnlyVisible: Boolean(flag.clientSideAvailable) }
        );
        return sendJson(res, 200, { flag });
      }

      const flagKillMatch = pathname.match(/^\/api\/v1\/flags\/([^/]+)\/killswitch$/);
      if (method === 'POST' && flagKillMatch) {
        if (!requireAdmin()) return;
        const key = decodeURIComponent(flagKillMatch[1]);
        const body = await readJsonBody(req);
        const env = body.environment || 'production';
        const flag = store.setFlagKillSwitch(key, env, { active: Boolean(body.active), reason: body.reason || '' }, auth.actor);
        notifyChange(
          body.active ? 'flag.killed' : 'flag.updated',
          { flagKey: flag.key, environment: env, killSwitchActive: Boolean(body.active), reason: body.reason || '', flag },
          { environment: env, clientSideOnlyVisible: Boolean(flag.clientSideAvailable) }
        );
        return sendJson(res, 200, { flag });
      }

      const flagRollbackMatch = pathname.match(/^\/api\/v1\/flags\/([^/]+)\/rollback$/);
      if (method === 'POST' && flagRollbackMatch) {
        if (!requireAdmin()) return;
        const key = decodeURIComponent(flagRollbackMatch[1]);
        const body = await readJsonBody(req);
        const flag = store.rollbackFlag(key, body.version, auth.actor);
        notifyChange('flag.updated', { flagKey: flag.key, rolledBackTo: body.version, flag }, { environment: '*', clientSideOnlyVisible: Boolean(flag.clientSideAvailable) });
        return sendJson(res, 200, { flag });
      }

      const flagEnvMatch = pathname.match(/^\/api\/v1\/flags\/([^/]+)\/environments\/([^/]+)$/);
      if (method === 'PUT' && flagEnvMatch) {
        if (!requireAdmin()) return;
        const key = decodeURIComponent(flagEnvMatch[1]);
        const env = decodeURIComponent(flagEnvMatch[2]);
        const body = await readJsonBody(req);
        const flag = store.updateFlagEnvironment(key, env, body, auth.actor);
        notifyChange(
          'flag.updated',
          { flagKey: flag.key, environment: env, flag },
          { environment: env, clientSideOnlyVisible: Boolean(flag.clientSideAvailable) }
        );
        return sendJson(res, 200, { flag });
      }

      const flagKeyMatch = pathname.match(/^\/api\/v1\/flags\/([^/]+)$/);
      if (flagKeyMatch) {
        if (!requireAdmin()) return;
        const key = decodeURIComponent(flagKeyMatch[1]);
        if (method === 'GET') {
          const flag = store.getFlag(key);
          if (!flag) return sendJson(res, 404, { error: `Flag "${key}" not found` });
          return sendJson(res, 200, { flag });
        }
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const flag = store.updateFlag(key, body, auth.actor);
          notifyChange('flag.updated', { flagKey: flag.key, flag }, { environment: '*', clientSideOnlyVisible: Boolean(flag.clientSideAvailable) });
          return sendJson(res, 200, { flag });
        }
        if (method === 'DELETE') {
          const removed = store.deleteFlag(key, auth.actor);
          notifyChange('flag.deleted', { flagKey: removed.key }, { environment: '*', clientSideOnlyVisible: Boolean(removed.clientSideAvailable) });
          return sendJson(res, 200, { deleted: true, flagKey: removed.key });
        }
      }

      // ============================================================
      // 5. USER SEGMENTS
      // ============================================================

      if (method === 'GET' && pathname === '/api/v1/segments') {
        if (!requireAdmin()) return;
        return sendJson(res, 200, { segments: store.listSegments() });
      }

      if (method === 'POST' && pathname === '/api/v1/segments') {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const segment = store.createSegment(body, auth.actor);
        notifyChange('segment.updated', { segmentKey: segment.key, segment }, { environment: '*', clientSideOnlyVisible: false });
        return sendJson(res, 201, { segment });
      }

      const segKeyMatch = pathname.match(/^\/api\/v1\/segments\/([^/]+)$/);
      if (segKeyMatch) {
        if (!requireAdmin()) return;
        const key = decodeURIComponent(segKeyMatch[1]);
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const segment = store.updateSegment(key, body, auth.actor);
          notifyChange('segment.updated', { segmentKey: segment.key, segment }, { environment: '*', clientSideOnlyVisible: false });
          return sendJson(res, 200, { segment });
        }
        if (method === 'DELETE') {
          const removed = store.deleteSegment(key, auth.actor);
          notifyChange('segment.deleted', { segmentKey: removed.key }, { environment: '*', clientSideOnlyVisible: false });
          return sendJson(res, 200, { deleted: true, segmentKey: removed.key });
        }
      }

      // ============================================================
      // 6. A/B EXPERIMENTS
      // ============================================================

      if (method === 'GET' && pathname === '/api/v1/experiments') {
        if (!requireAdmin()) return;
        const list = store.listExperiments().map((exp) => ({
          ...exp,
          analysis: analyzeExperiment(exp, store.getExperimentExposures(exp.id), store.getExperimentConversions(exp.id))
        }));
        return sendJson(res, 200, { experiments: list });
      }

      if (method === 'POST' && pathname === '/api/v1/experiments') {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const exp = store.createExperiment(body, auth.actor);
        const analysis = analyzeExperiment(exp, [], []);
        return sendJson(res, 201, { experiment: { ...exp, analysis } });
      }

      const expPromoteMatch = pathname.match(/^\/api\/v1\/experiments\/([^/]+)\/promote$/);
      if (method === 'POST' && expPromoteMatch) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(expPromoteMatch[1]);
        const body = await readJsonBody(req);
        const exp = store.getExperiment(id);
        if (!exp) return sendJson(res, 404, { error: `Experiment "${id}" not found` });
        const analysis = analyzeExperiment(exp, store.getExperimentExposures(id), store.getExperimentConversions(id));
        const winnerKey = body.variationKey || analysis.recommendedWinner;
        if (!winnerKey) {
          return sendJson(res, 400, { error: 'No variationKey provided and no statistically significant winner available yet' });
        }
        const { experiment, flag } = store.promoteExperimentWinner(id, winnerKey, auth.actor);
        notifyChange(
          'experiment.winner.promoted',
          { experimentId: experiment.id, flagKey: flag.key, environment: experiment.environment, winnerVariation: winnerKey, flag },
          { environment: experiment.environment, clientSideOnlyVisible: Boolean(flag.clientSideAvailable) }
        );
        return sendJson(res, 200, { experiment, flag });
      }

      const expIdMatch = pathname.match(/^\/api\/v1\/experiments\/([^/]+)$/);
      if (expIdMatch) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(expIdMatch[1]);
        if (method === 'GET') {
          const exp = store.getExperiment(id);
          if (!exp) return sendJson(res, 404, { error: `Experiment "${id}" not found` });
          const analysis = analyzeExperiment(exp, store.getExperimentExposures(id), store.getExperimentConversions(id));
          return sendJson(res, 200, { experiment: { ...exp, analysis } });
        }
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const exp = store.updateExperiment(id, body, auth.actor);
          return sendJson(res, 200, { experiment: exp });
        }
      }

      // ============================================================
      // 7. SDK KEYS & WEBHOOKS
      // ============================================================

      if (method === 'GET' && pathname === '/api/v1/sdk-keys') {
        if (!requireAdmin()) return;
        const keys = store.listSdkKeys().map(({ keyHash, ...safe }) => safe);
        return sendJson(res, 200, { sdkKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/v1/sdk-keys') {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const created = store.createSdkKey(body, auth.actor);
        return sendJson(res, 201, { sdkKey: created });
      }

      const revokeKeyMatch = pathname.match(/^\/api\/v1\/sdk-keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeKeyMatch) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(revokeKeyMatch[1]);
        const revoked = store.revokeSdkKey(id, auth.actor);
        return sendJson(res, 200, { sdkKey: revoked });
      }

      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        if (!requireAdmin()) return;
        const hooks = store.listWebhooks().map(({ secret, ...safe }) => ({ ...safe, secretPreview: `${secret.slice(0, 10)}…` }));
        return sendJson(res, 200, { webhooks: hooks, deliveries: store.listWebhookDeliveries(30) });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const check = validateWebhookUrl(body.url, { allowPrivate: allowPrivateWebhooks });
        if (!check.ok) {
          return sendJson(res, 400, { error: `SSRF Guard Blocked: ${check.reason}` });
        }
        const hook = store.createWebhook({ ...body, url: check.url }, auth.actor);
        return sendJson(res, 201, { webhook: hook });
      }

      if (method === 'GET' && pathname === '/api/v1/webhooks/deliveries') {
        if (!requireAdmin()) return;
        return sendJson(res, 200, { deliveries: store.listWebhookDeliveries(50) });
      }

      const whTestMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/test$/);
      if (method === 'POST' && whTestMatch) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(whTestMatch[1]);
        const hook = store.getWebhook(id);
        if (!hook) return sendJson(res, 404, { error: `Webhook "${id}" not found` });
        const deliveries = await dispatchWebhookEvent(
          {
            listWebhooks: () => [hook],
            recordWebhookDelivery: (d) => store.recordWebhookDelivery(d)
          },
          'webhook.test',
          { webhookId: hook.id, message: 'FlagForge signed webhook test ping' },
          { allowPrivate: allowPrivateWebhooks }
        );
        return sendJson(res, 200, { delivery: deliveries[0] });
      }

      const whDelMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(whDelMatch[1]);
        const removed = store.deleteWebhook(id, auth.actor);
        return sendJson(res, 200, { deleted: true, id: removed.id });
      }

      // ============================================================
      // 8. AUDIT & COMMERCIAL EXPORTS
      // ============================================================

      if (method === 'GET' && pathname === '/api/v1/audit') {
        if (!requireAdmin()) return;
        const limit = Math.min(200, Number(urlObj.searchParams.get('limit')) || 100);
        const chain = store.getAuditChain();
        return sendJson(res, 200, {
          total: chain.length,
          verification: store.verifyAudit(),
          entries: chain.slice(-limit).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        if (!requireAdmin()) return;
        return sendJson(res, 200, store.verifyAudit());
      }

      if (method === 'GET' && pathname === '/api/v1/exports/flags.csv') {
        if (!requireAdmin()) return;
        const env = urlObj.searchParams.get('environment') || 'production';
        const csv = exportFlagsCsv(store.listFlags(), { environment: env, evaluationCounts: store.getEvaluationCounts() });
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'content-disposition': `attachment; filename="flagforge-${env}-flags.csv"`
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/governance.html') {
        if (!requireAdmin()) return;
        const env = urlObj.searchParams.get('environment') || 'production';
        const html = exportGovernanceHtml(store, { environment: env });
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/v1/exports/forensic.json') {
        if (!requireAdmin()) return;
        const bundle = exportForensicBundle(store);
        return sendJson(res, 200, bundle, {
          'content-disposition': 'attachment; filename="flagforge-forensic-bundle.json"'
        });
      }

      return sendJson(res, 404, { error: `Unknown endpoint: ${method} ${pathname}` });
    } catch (err) {
      const code = err.statusCode || (err.message?.includes('not found') ? 404 : 400);
      return sendJson(res, code, { error: err.message || 'Internal server error' });
    }
  });

  return {
    server,
    store,
    sseHub,
    adminApiKey,
    close: async () => {
      sseHub.closeAll();
      await new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

// Run standalone when executed directly
const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT || 4080);
  const host = process.env.HOST || '127.0.0.1';
  const app = createFlagForgeServer();
  app.server.listen(port, host, () => {
    console.log(`FlagForge Server listening on http://${host}:${port}`);
    console.log(`Admin API Key: ${app.adminApiKey}`);
  });
}
