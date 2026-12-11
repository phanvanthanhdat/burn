import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CronPulseStore } from './store.js';
import { MonitorEvaluator, computeWorkspaceMetrics } from './monitor-evaluator.js';
import { SseHub } from './sse-hub.js';
import { parseCron, getNextRuns, isValidTimezone } from './cron-parser.js';
import { verifyAuditChain } from './audit-chain.js';
import { dispatchEventWebhooks } from './webhook-dispatcher.js';
import {
  authenticateRequest,
  authorizeAccess,
  createRateLimiter,
  validateWebhookUrl
} from './security.js';
import {
  renderStatusBadgeSvg,
  renderPrometheusMetrics,
  exportRunsCsv,
  exportIncidentsCsv,
  exportComplianceReportHtml,
  exportForensicBundle
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8'
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(statusCode, {
    'content-type': contentType,
    ...extraHeaders
  });
  res.end(text);
}

async function readRequestBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

async function parseJsonOrTextBody(req) {
  const raw = await readRequestBody(req);
  if (!raw || !raw.trim()) return { raw: '', json: null };
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('application/json') || raw.trim().startsWith('{')) {
    try {
      return { raw, json: JSON.parse(raw) };
    } catch {
      return { raw, json: null };
    }
  }
  return { raw, json: null };
}

function maskWebhook(w, revealSecret = false) {
  return {
    ...w,
    secret: revealSecret ? w.secret : `${String(w.secret || '').slice(0, 10)}••••••••`,
    previousSecret: w.previousSecret ? (revealSecret ? w.previousSecret : '•••••••• (grace)') : null
  };
}

function serveStaticFile(res, relFile) {
  const fullPath = path.resolve(PUBLIC_DIR, relFile);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Not found' });
  }
  const ext = path.extname(fullPath);
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, {
    'content-type': MIME_TYPES[ext] || 'application/octet-stream',
    'x-content-type-options': 'nosniff'
  });
  res.end(content);
}

export function createServer(options = {}) {
  const port = options.port ?? Number(process.env.PORT || 4090);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const adminApiKey = options.adminApiKey || process.env.CRONPULSE_API_KEY || 'cp_admin_dev_key_2026';
  const dataFile = options.dataFile ?? path.resolve(__dirname, '../data/cronpulse-state.json');
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks ?? (process.env.CRONPULSE_ALLOW_PRIVATE_WEBHOOKS === 'true'));
  const seed = options.seed !== false;
  const sweepIntervalMs = options.sweepIntervalMs ?? 15_000;

  const store = new CronPulseStore(dataFile, { seed });
  const sseHub = new SseHub();
  const evaluator = new MonitorEvaluator(store, { sseHub, allowPrivateWebhooks, sweepIntervalMs });
  const rateLimit = createRateLimiter({ windowMs: 60_000, max: options.rateLimitMax ?? 600 });
  const startedAt = Date.now();

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // Common security headers
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'SAMEORIGIN');

    try {
      // ---- 1. HEALTH & PROMETHEUS METRICS ----
      if (method === 'GET' && pathname === '/health') {
        const metrics = computeWorkspaceMetrics(store);
        return sendJson(res, 200, {
          ok: true,
          service: 'cronpulse',
          version: '1.0.0',
          uptimeSec: Math.round((Date.now() - startedAt) / 1000),
          monitors: metrics.totalMonitors,
          openIncidents: metrics.openIncidents
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8', {
          'cache-control': 'no-cache'
        });
      }

      // ---- 2. STATIC UI & PUBLIC STATUS PAGE ----
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/status' || pathname === '/status.html')) {
        return serveStaticFile(res, 'status.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/status.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // ---- 3. PUBLIC ZERO-LEAKAGE STATUS JSON & SVG BADGES ----
      if (method === 'GET' && pathname === '/api/public/status') {
        const publicMonitors = store
          .listMonitors()
          .filter((m) => m.publicVisible)
          .map((m) => {
            const recent = store.listRunsForMonitor(m.id, 30).filter((r) => r.status !== 'running' && r.status !== 'log');
            const okCount = recent.filter((r) => r.status === 'success' || r.status === 'anomaly').length;
            const successRatePct = recent.length ? Number(((okCount / recent.length) * 100).toFixed(2)) : 100;
            return {
              name: m.name,
              slug: m.slug,
              environment: m.environment,
              scheduleType: m.scheduleType,
              schedule: m.scheduleType === 'interval' ? `Every ${m.intervalSec}s` : m.cronExpression,
              timezone: m.timezone,
              status: m.paused ? 'paused' : m.status,
              lastPingAt: m.lastPingAt,
              nextExpectedAt: m.nextExpectedAt,
              lastDurationMs: m.lastDurationMs,
              p95DurationMs: m.baselineStats?.p95Ms ?? 0,
              successRatePct,
              recentStatuses: recent.slice(0, 14).map((r) => ({ status: r.status, finishedAt: r.finishedAt, durationMs: r.durationMs }))
            };
          });

        const hasDown = publicMonitors.some((m) => m.status === 'down');
        const hasWarn = publicMonitors.some((m) => ['anomaly', 'late', 'degraded'].includes(m.status));
        const overallStatus = hasDown ? 'degraded' : (hasWarn ? 'warning' : 'operational');

        return sendJson(res, 200, {
          service: 'CronPulse Public Job Health',
          overallStatus,
          generatedAt: new Date().toISOString(),
          monitors: publicMonitors
        });
      }

      const badgeMatch = pathname.match(/^\/badge\/([a-z0-9-]+)\.svg$/i);
      if (method === 'GET' && badgeMatch) {
        const slug = badgeMatch[1];
        const mon = store.findMonitorBySlug(slug);
        if (!mon || !mon.publicVisible) {
          return sendText(res, 404, renderStatusBadgeSvg(slug, 'not found'), 'image/svg+xml; charset=utf-8', {
            'cache-control': 'no-cache, max-age=0'
          });
        }
        const status = mon.paused ? 'paused' : mon.status;
        return sendText(res, 200, renderStatusBadgeSvg(mon.slug, status), 'image/svg+xml; charset=utf-8', {
          'cache-control': 'no-cache, max-age=0'
        });
      }

      // ---- 4. PUBLIC PING INGESTION (/ping/:pingKey[/:action]) ----
      const pingMatch = pathname.match(/^\/ping\/([^/]+)(?:\/(start|complete|fail|log))?$/);
      if (pingMatch && (method === 'GET' || method === 'POST')) {
        const clientIp = req.socket?.remoteAddress || 'unknown';
        const rl = rateLimit(`ping:${clientIp}`);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded', retryAfterSec: rl.retryAfterSec });
        }

        const pingKey = decodeURIComponent(pingMatch[1]);
        const action = pingMatch[2] || 'complete';
        const monitor = store.findMonitorByPingKey(pingKey);
        if (!monitor) {
          return sendJson(res, 404, { error: 'Unknown monitor ping key' });
        }

        const { raw, json } = method === 'POST' ? await parseJsonOrTextBody(req) : { raw: '', json: null };
        const exitCode = json?.exitCode ?? reqUrl.searchParams.get('exitCode');
        const durationMs = json?.durationMs ?? reqUrl.searchParams.get('durationMs');
        const runId = json?.runId ?? reqUrl.searchParams.get('runId');
        const host = json?.host ?? reqUrl.searchParams.get('host') ?? req.headers['x-cronpulse-host'] ?? '';
        const bodyOutput = json?.output ?? json?.message ?? (json ? '' : raw);
        const output = bodyOutput || reqUrl.searchParams.get('msg') || '';
        const nowIsoParam = json?.nowIso ?? reqUrl.searchParams.get('nowIso');
        const nowMs = nowIsoParam && Number.isFinite(new Date(nowIsoParam).getTime()) ? new Date(nowIsoParam).getTime() : Date.now();

        const result = await evaluator.ingestPing(monitor, {
          event: action,
          runId,
          exitCode,
          durationMs,
          output,
          host,
          nowMs,
          actor: `ping:${monitor.slug}`
        });

        return sendJson(res, 200, {
          ok: true,
          monitorId: result.monitor.id,
          slug: result.monitor.slug,
          status: result.monitor.status,
          nextExpectedAt: result.monitor.nextExpectedAt,
          runId: result.run?.id || null,
          durationMs: result.run?.durationMs ?? null,
          anomalies: result.anomalies || [],
          incidentId: result.incident?.id || null,
          resolvedIncidents: (result.resolvedIncidents || []).map((i) => i.id),
          ignored: Boolean(result.ignored),
          reason: result.reason || null
        });
      }

      // ---- 5. AUTHENTICATED API ROUTES ----
      if (pathname.startsWith('/api/')) {
        const auth = authenticateRequest(req, adminApiKey, store, reqUrl);
        if (!auth.authenticated) {
          return sendJson(res, 401, { error: auth.error });
        }

        const requireScope = (scope, env = null) => {
          const check = authorizeAccess(auth, { scope, environment: env });
          if (!check.allowed) {
            sendJson(res, 403, { error: check.reason });
            return false;
          }
          return true;
        };

        // SSE Live Stream
        if (method === 'GET' && pathname === '/api/stream') {
          if (!requireScope('read')) return;
          sseHub.subscribe(res, { environment: auth.environment || '*' });
          return;
        }

        // Overview KPIs
        if (method === 'GET' && pathname === '/api/overview') {
          if (!requireScope('read')) return;
          const monitors = store.listMonitors({ environment: auth.environment === '*' ? null : auth.environment });
          const metrics = computeWorkspaceMetrics(store);
          const auditCheck = verifyAuditChain(store.listAuditEntries());
          const upcoming = monitors
            .filter((m) => !m.paused && m.nextExpectedAt)
            .sort((a, b) => new Date(a.nextExpectedAt).getTime() - new Date(b.nextExpectedAt).getTime())
            .slice(0, 8)
            .map((m) => ({
              id: m.id,
              name: m.name,
              slug: m.slug,
              environment: m.environment,
              status: m.status,
              nextExpectedAt: m.nextExpectedAt
            }));
          return sendJson(res, 200, {
            metrics,
            auditCheck,
            upcoming,
            recentIncidents: store.listIncidents().slice(0, 8),
            recentRuns: store.listAllRuns(12),
            sseClients: sseHub.size()
          });
        }

        // Cron Expression Tester / Predictor
        if (method === 'POST' && pathname === '/api/cron/preview') {
          if (!requireScope('read')) return;
          const { json } = await parseJsonOrTextBody(req);
          const expr = String(json?.expression || '').trim();
          const tz = String(json?.timezone || 'UTC').trim();
          const count = Math.min(20, Math.max(1, Number(json?.count || 5)));
          if (!isValidTimezone(tz)) {
            return sendJson(res, 400, { valid: false, error: `Invalid IANA timezone: ${tz}` });
          }
          try {
            const parsed = parseCron(expr);
            const nextRuns = getNextRuns(expr, count, new Date(), tz);
            return sendJson(res, 200, {
              valid: true,
              expression: parsed.expression,
              expanded: parsed.expanded,
              description: parsed.description,
              timezone: tz,
              nextRuns
            });
          } catch (err) {
            return sendJson(res, 400, { valid: false, error: err.message });
          }
        }

        // Monitors Collection
        if (method === 'GET' && pathname === '/api/monitors') {
          if (!requireScope('read')) return;
          const envFilter = auth.environment !== '*' ? auth.environment : (reqUrl.searchParams.get('environment') || null);
          const monitors = store.listMonitors({
            environment: envFilter,
            status: reqUrl.searchParams.get('status') || null,
            tag: reqUrl.searchParams.get('tag') || null,
            q: reqUrl.searchParams.get('q') || null
          });
          return sendJson(res, 200, { monitors });
        }

        if (method === 'POST' && pathname === '/api/monitors') {
          const { json } = await parseJsonOrTextBody(req);
          const targetEnv = json?.environment || 'production';
          if (!requireScope('manage', targetEnv)) return;
          try {
            const created = store.createMonitor(json || {}, auth.actor);
            sseHub.broadcast('monitor.created', { monitor: created }, created.environment);
            return sendJson(res, 201, { monitor: created });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }

        // Single Monitor & Actions
        const monMatch = pathname.match(/^\/api\/monitors\/([^/]+)(?:\/(pause|resume|rotate-ping-key|runs))?$/);
        if (monMatch) {
          const monId = decodeURIComponent(monMatch[1]);
          const subAction = monMatch[2] || null;
          const existing = store.findMonitorById(monId);
          if (!existing) return sendJson(res, 404, { error: 'Monitor not found' });

          if (method === 'GET' && !subAction) {
            if (!requireScope('read', existing.environment)) return;
            const runs = store.listRunsForMonitor(existing.id, 50);
            const incidents = store.listIncidents({ monitorId: existing.id });
            let nextRuns = [];
            try {
              if (existing.scheduleType === 'cron') {
                nextRuns = getNextRuns(existing.cronExpression, 5, new Date(), existing.timezone || 'UTC');
              } else if (existing.nextExpectedAt) {
                const base = new Date(existing.nextExpectedAt).getTime();
                for (let i = 0; i < 5; i++) {
                  nextRuns.push(new Date(base + i * existing.intervalSec * 1000).toISOString());
                }
              }
            } catch {
              nextRuns = [];
            }
            return sendJson(res, 200, { monitor: existing, runs, incidents, nextRuns });
          }

          if (method === 'GET' && subAction === 'runs') {
            if (!requireScope('read', existing.environment)) return;
            const limit = Math.min(200, Math.max(1, Number(reqUrl.searchParams.get('limit') || 50)));
            return sendJson(res, 200, { runs: store.listRunsForMonitor(existing.id, limit) });
          }

          if (method === 'PATCH' && !subAction) {
            if (!requireScope('manage', existing.environment)) return;
            const { json } = await parseJsonOrTextBody(req);
            try {
              const updated = store.updateMonitor(existing.id, json || {}, auth.actor);
              sseHub.broadcast('monitor.updated', { monitor: updated }, updated.environment);
              return sendJson(res, 200, { monitor: updated });
            } catch (err) {
              return sendJson(res, 400, { error: err.message });
            }
          }

          if (method === 'DELETE' && !subAction) {
            if (!requireScope('manage', existing.environment)) return;
            store.deleteMonitor(existing.id, auth.actor);
            sseHub.broadcast('monitor.deleted', { monitorId: existing.id }, existing.environment);
            return sendJson(res, 200, { ok: true, deletedId: existing.id });
          }

          if (method === 'POST' && subAction === 'pause') {
            if (!requireScope('manage', existing.environment)) return;
            const updated = store.setMonitorPaused(existing.id, true, auth.actor);
            return sendJson(res, 200, { monitor: updated });
          }

          if (method === 'POST' && subAction === 'resume') {
            if (!requireScope('manage', existing.environment)) return;
            const updated = store.setMonitorPaused(existing.id, false, auth.actor);
            return sendJson(res, 200, { monitor: updated });
          }

          if (method === 'POST' && subAction === 'rotate-ping-key') {
            if (!requireScope('manage', existing.environment)) return;
            const updated = store.rotateMonitorPingKey(existing.id, auth.actor);
            return sendJson(res, 200, { monitor: updated });
          }
        }

        // Global Runs List
        if (method === 'GET' && pathname === '/api/runs') {
          if (!requireScope('read')) return;
          const limit = Math.min(200, Math.max(1, Number(reqUrl.searchParams.get('limit') || 60)));
          const monitorsById = new Map(store.listMonitors().map((m) => [m.id, m]));
          const runs = store.listAllRuns(limit)
            .filter((r) => {
              if (auth.environment === '*') return true;
              const m = monitorsById.get(r.monitorId);
              return m && m.environment === auth.environment;
            })
            .map((r) => ({
              ...r,
              monitorName: monitorsById.get(r.monitorId)?.name || r.monitorId,
              monitorSlug: monitorsById.get(r.monitorId)?.slug || '',
              environment: monitorsById.get(r.monitorId)?.environment || ''
            }));
          return sendJson(res, 200, { runs });
        }

        // Manual / Deterministic Dead-Man's-Switch Sweep
        if (method === 'POST' && pathname === '/api/evaluate') {
          if (!requireScope('manage')) return;
          const { json } = await parseJsonOrTextBody(req);
          const nowMs = json?.nowIso && Number.isFinite(new Date(json.nowIso).getTime())
            ? new Date(json.nowIso).getTime()
            : Date.now();
          const report = await evaluator.evaluateAll(nowMs);
          return sendJson(res, 200, { ok: true, report });
        }

        // Incidents
        if (method === 'GET' && pathname === '/api/incidents') {
          if (!requireScope('read')) return;
          const incidents = store.listIncidents({
            status: reqUrl.searchParams.get('status') || null,
            monitorId: reqUrl.searchParams.get('monitorId') || null
          }).filter((i) => auth.environment === '*' || i.environment === auth.environment);
          return sendJson(res, 200, { incidents });
        }

        const incMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/(ack|resolve)$/);
        if (incMatch && method === 'POST') {
          const incId = decodeURIComponent(incMatch[1]);
          const action = incMatch[2];
          const existingInc = store.findIncidentById(incId);
          if (!existingInc) return sendJson(res, 404, { error: 'Incident not found' });
          if (!requireScope('manage', existingInc.environment)) return;

          if (action === 'ack') {
            const updated = store.acknowledgeIncident(incId, auth.actor);
            return sendJson(res, 200, { incident: updated });
          }
          if (action === 'resolve') {
            const { json } = await parseJsonOrTextBody(req);
            const updated = store.resolveIncidentById(incId, {
              actor: auth.actor,
              note: json?.note || 'Resolved manually from Operations Studio'
            });
            const mon = store.findMonitorById(updated.monitorId);
            if (mon) {
              const remainingOpen = store.listIncidents({ status: 'open', monitorId: mon.id });
              if (remainingOpen.length === 0 && !mon.paused) {
                store.updateMonitorRuntime(mon.id, { status: 'up' });
              }
              await dispatchEventWebhooks(store, 'incident.resolved', { monitor: mon, incident: updated }, { allowPrivate: allowPrivateWebhooks });
            }
            sseHub.broadcast('incident.resolved', { incident: updated }, updated.environment);
            return sendJson(res, 200, { incident: updated });
          }
        }

        // Maintenance Windows
        if (method === 'GET' && pathname === '/api/maintenance') {
          if (!requireScope('read')) return;
          return sendJson(res, 200, { maintenanceWindows: store.listMaintenanceWindows() });
        }
        if (method === 'POST' && pathname === '/api/maintenance') {
          if (!requireScope('manage')) return;
          const { json } = await parseJsonOrTextBody(req);
          try {
            const win = store.createMaintenanceWindow(json || {}, auth.actor);
            return sendJson(res, 201, { maintenanceWindow: win });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        const mntMatch = pathname.match(/^\/api\/maintenance\/([^/]+)$/);
        if (mntMatch) {
          const mntId = decodeURIComponent(mntMatch[1]);
          if (method === 'PATCH') {
            if (!requireScope('manage')) return;
            const { json } = await parseJsonOrTextBody(req);
            const updated = store.updateMaintenanceWindow(mntId, json || {}, auth.actor);
            if (!updated) return sendJson(res, 404, { error: 'Maintenance window not found' });
            return sendJson(res, 200, { maintenanceWindow: updated });
          }
          if (method === 'DELETE') {
            if (!requireScope('manage')) return;
            const ok = store.deleteMaintenanceWindow(mntId, auth.actor);
            if (!ok) return sendJson(res, 404, { error: 'Maintenance window not found' });
            return sendJson(res, 200, { ok: true, deletedId: mntId });
          }
        }

        // Alert Webhooks
        if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
          if (!requireScope('read')) return;
          return sendJson(res, 200, { deliveries: store.listWebhookDeliveries(80) });
        }
        if (method === 'GET' && pathname === '/api/webhooks') {
          if (!requireScope('admin')) return;
          return sendJson(res, 200, { webhooks: store.listWebhooks().map((w) => maskWebhook(w, false)) });
        }
        if (method === 'POST' && pathname === '/api/webhooks') {
          if (!requireScope('admin')) return;
          const { json } = await parseJsonOrTextBody(req);
          const urlCheck = validateWebhookUrl(json?.url, { allowPrivate: allowPrivateWebhooks });
          if (!urlCheck.ok) {
            return sendJson(res, 400, { error: `SSRF Guard rejected webhook URL: ${urlCheck.reason}` });
          }
          try {
            const created = store.createWebhook({ ...json, url: urlCheck.url }, auth.actor);
            return sendJson(res, 201, { webhook: maskWebhook(created, true) });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        const whMatch = pathname.match(/^\/api\/webhooks\/([^/]+)(?:\/(rotate-secret|test))?$/);
        if (whMatch) {
          const whId = decodeURIComponent(whMatch[1]);
          const action = whMatch[2] || null;
          if (!requireScope('admin')) return;
          const existingWh = store.findWebhookById(whId);
          if (!existingWh) return sendJson(res, 404, { error: 'Webhook channel not found' });

          if (method === 'PATCH' && !action) {
            const { json } = await parseJsonOrTextBody(req);
            const updated = store.updateWebhook(whId, json || {}, auth.actor);
            return sendJson(res, 200, { webhook: maskWebhook(updated, false) });
          }
          if (method === 'DELETE' && !action) {
            store.deleteWebhook(whId, auth.actor);
            return sendJson(res, 200, { ok: true, deletedId: whId });
          }
          if (method === 'POST' && action === 'rotate-secret') {
            const { json } = await parseJsonOrTextBody(req);
            const rotated = store.rotateWebhookSecret(whId, json?.graceHours ?? 24, auth.actor);
            return sendJson(res, 200, { webhook: maskWebhook(rotated, true) });
          }
          if (method === 'POST' && action === 'test') {
            const deliveries = await dispatchEventWebhooks(
              store,
              'test.ping',
              { message: 'CronPulse signed webhook connectivity verification', webhookId: whId },
              { allowPrivate: allowPrivateWebhooks, channelIds: [whId] }
            );
            return sendJson(res, 200, { ok: true, delivery: deliveries[0] || null });
          }
        }

        // Scoped API Tokens
        if (method === 'GET' && pathname === '/api/tokens') {
          if (!requireScope('admin')) return;
          return sendJson(res, 200, { tokens: store.listTokens() });
        }
        if (method === 'POST' && pathname === '/api/tokens') {
          if (!requireScope('admin')) return;
          const { json } = await parseJsonOrTextBody(req);
          try {
            const issued = store.createToken(json || {}, auth.actor);
            return sendJson(res, 201, issued);
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        const tokRevoke = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
        if (tokRevoke && method === 'POST') {
          if (!requireScope('admin')) return;
          const revoked = store.revokeToken(decodeURIComponent(tokRevoke[1]), auth.actor);
          if (!revoked) return sendJson(res, 404, { error: 'Token not found' });
          return sendJson(res, 200, { token: revoked });
        }

        // Audit Trail & Cryptographic Verification
        if (method === 'GET' && pathname === '/api/audit') {
          if (!requireScope('read')) return;
          const entries = store.listAuditEntries();
          return sendJson(res, 200, {
            verification: verifyAuditChain(entries),
            entries: [...entries].reverse()
          });
        }
        if (method === 'GET' && pathname === '/api/audit/verify') {
          if (!requireScope('read')) return;
          return sendJson(res, 200, verifyAuditChain(store.listAuditEntries()));
        }

        // Exports (CSV, HTML, Forensic Bundle)
        if (method === 'GET' && pathname === '/api/export/runs.csv') {
          if (!requireScope('read')) return;
          const csv = exportRunsCsv(store, reqUrl.searchParams.get('monitorId') || null);
          return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
            'content-disposition': 'attachment; filename="cronpulse-runs.csv"'
          });
        }
        if (method === 'GET' && pathname === '/api/export/incidents.csv') {
          if (!requireScope('read')) return;
          const csv = exportIncidentsCsv(store);
          return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
            'content-disposition': 'attachment; filename="cronpulse-incidents.csv"'
          });
        }
        if (method === 'GET' && pathname === '/api/export/report.html') {
          if (!requireScope('read')) return;
          const html = exportComplianceReportHtml(store);
          return sendText(res, 200, html, 'text/html; charset=utf-8');
        }
        if (method === 'GET' && pathname === '/api/export/forensic-bundle') {
          if (!requireScope('admin')) return;
          const bundle = exportForensicBundle(store);
          return sendJson(res, 200, bundle, {
            'content-disposition': 'attachment; filename="cronpulse-forensic-bundle.json"'
          });
        }

        return sendJson(res, 404, { error: `Unknown API route: ${method} ${pathname}` });
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      if (err?.message === 'PAYLOAD_TOO_LARGE') {
        return sendJson(res, 413, { error: 'Request payload exceeds 256KB limit' });
      }
      return sendJson(res, 500, { error: 'Internal server error', detail: err?.message });
    }
  });

  return {
    server,
    store,
    evaluator,
    sseHub,
    adminApiKey,
    start() {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          evaluator.start();
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    stop() {
      evaluator.stop();
      sseHub.closeAll();
      return new Promise((resolve) => {
        server.close(() => resolve());
      });
    }
  };
}

// Direct CLI entrypoint
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
  const instance = createServer();
  instance.start().then(({ url }) => {
    console.log(`[CronPulse] Server listening on ${url}`);
    console.log(`[CronPulse] Operations Studio: ${url}/`);
    console.log(`[CronPulse] Public Status Page: ${url}/status`);
    console.log(`[CronPulse] Prometheus Metrics: ${url}/metrics`);
  });
}
