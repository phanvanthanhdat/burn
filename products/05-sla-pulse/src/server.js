import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyAlertSignature } from './alert-dispatcher.js';
import { generateStatusBadgeSvg } from './exporters.js';
import { MonitorWorker } from './monitor-worker.js';
import { inspectTlsCertificate } from './probe-engine.js';
import { extractApiKey, timingSafeEqualStr } from './security.js';
import { seedDemoData } from './seed.js';
import { evaluateCreditTier } from './sla-engine.js';
import { SLAPulseStore } from './store.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.ico': 'image/x-icon'
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function sendJson(res, statusCode, payload) {
  setSecurityHeaders(res);
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(statusCode, { 'Content-Type': contentType, ...extraHeaders });
  res.end(body);
}

async function readRawBody(req, maxBytes = 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('Request payload exceeds 1MB limit'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' });
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJsonBody(req) {
  const raw = await readRawBody(req);
  if (!raw.trim()) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw Object.assign(new Error('Invalid JSON request body'), { statusCode: 400, code: 'INVALID_JSON' });
  }
}

function serveStaticFile(res, filename) {
  const safePath = path.resolve(PUBLIC_DIR, filename);
  if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath)) {
    return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
  }
  const ext = path.extname(safePath).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const content = fs.readFileSync(safePath);
  setSecurityHeaders(res);
  res.writeHead(200, { 'Content-Type': mime });
  res.end(content);
}

export function createSLAPulseServer({
  port = Number(process.env.PORT) || 4050,
  host = process.env.HOST || '127.0.0.1',
  apiKey = process.env.SLAPULSE_API_KEY || 'slap_demo_admin_key_2026',
  dataFile = process.env.SLAPULSE_DATA_FILE !== undefined
    ? (process.env.SLAPULSE_DATA_FILE || null)
    : path.resolve(__dirname, '..', 'data', 'slapulse-state.json'),
  allowPrivateTargets = process.env.SLAPULSE_ALLOW_PRIVATE_TARGETS === 'true',
  seedDemo = true,
  workerPollIntervalMs = 15000,
  fetchImpl = globalThis.fetch,
  tlsInspector = inspectTlsCertificate
} = {}) {
  const store = new SLAPulseStore({ dataFile, allowPrivateTargets });
  const worker = new MonitorWorker({
    store,
    pollIntervalMs: workerPollIntervalMs,
    fetchImpl,
    tlsInspector
  });

  let actualBaseUrl = `http://${host}:${port}`;

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url || '/', actualBaseUrl);
      const pathname = parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // 1. Static Frontend Assets (Agency Console & White-Label Client Status Page)
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, 'styles.css');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, 'app.js');
      }
      if (method === 'GET' && pathname === '/status.js') {
        return serveStaticFile(res, 'status.js');
      }
      if (method === 'GET' && /^\/status\/[^/]+\/?$/.test(pathname)) {
        return serveStaticFile(res, 'status.html');
      }

      // 2. Public Health & Prometheus Metrics
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'slapulse',
          version: '1.0.0',
          allowPrivateTargets: store.allowPrivateTargets,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', store.exportPrometheusMetrics());
      }

      // 3. Public White-Label Status Feed & Embeddable SVG Badge (NO AUTH, ZERO INTERNAL LEAKAGE)
      const publicStatusMatch = pathname.match(/^\/api\/public\/status\/([^/]+)$/);
      if (method === 'GET' && publicStatusMatch) {
        const slug = decodeURIComponent(publicStatusMatch[1]);
        const payload = store.getPublicStatusBySlug(slug);
        if (!payload) {
          return sendJson(res, 404, { error: 'STATUS_PAGE_NOT_FOUND', message: 'Public status page not found' });
        }
        return sendJson(res, 200, payload);
      }

      const badgeMatch = pathname.match(/^\/api\/public\/badge\/([^/]+)\.svg$/);
      if (method === 'GET' && badgeMatch) {
        const slug = decodeURIComponent(badgeMatch[1]);
        const payload = store.getPublicStatusBySlug(slug);
        if (!payload) {
          return sendJson(res, 404, { error: 'STATUS_PAGE_NOT_FOUND', message: 'Status badge not found' });
        }
        const svg = generateStatusBadgeSvg({
          label: payload.brand.logoText || payload.brand.name,
          status: payload.overallStatus,
          uptimePct: payload.uptime30dPct
        });
        return sendText(res, 200, 'image/svg+xml; charset=utf-8', svg, {
          'Cache-Control': 'no-cache, max-age=30'
        });
      }

      // 4. Inbound Heartbeat / Cron Dead-Man's-Switch Receiver (Token-authenticated)
      const hbMatch = pathname.match(/^\/api\/heartbeat\/([^/]+)$/);
      if ((method === 'POST' || method === 'GET') && hbMatch) {
        const token = decodeURIComponent(hbMatch[1]);
        const body = method === 'POST' ? await readJsonBody(req) : {};
        const result = store.recordHeartbeat(token, body);
        // Auto-resolve open heartbeat incident if one exists
        const openInc = store.findOpenIncidentForMonitor(result.monitor.id);
        if (openInc && openInc.autoDetected) {
          store.addIncidentUpdate(openInc.id, {
            status: 'RESOLVED',
            message: 'Heartbeat ping received; cron monitor automatically recovered.'
          }, 'heartbeat');
        }
        return sendJson(res, 200, {
          ok: true,
          monitorId: result.monitor.id,
          receivedAt: result.monitor.lastHeartbeatAt
        });
      }

      // 5. Authenticate all remaining /api/* routes with timing-safe API key verification
      if (pathname.startsWith('/api/')) {
        const providedKey = extractApiKey(req.headers);
        if (!providedKey || !timingSafeEqualStr(providedKey, apiKey)) {
          return sendJson(res, 401, {
            error: 'UNAUTHORIZED',
            message: 'Missing or invalid API key. Supply X-API-Key or Authorization: Bearer <key>.'
          });
        }
      }

      // 6. Overview
      if (method === 'GET' && pathname === '/api/overview') {
        return sendJson(res, 200, { ...store.getOverview(), baseUrl: actualBaseUrl });
      }

      // 7. Clients CRUD & SLA Reports
      if (method === 'GET' && pathname === '/api/clients') {
        return sendJson(res, 200, { clients: store.listClients() });
      }
      if (method === 'POST' && pathname === '/api/clients') {
        const body = await readJsonBody(req);
        const client = store.createClient(body, 'api');
        return sendJson(res, 201, { client });
      }

      const clientReportHtmlMatch = pathname.match(/^\/api\/clients\/([^/]+)\/sla-report\.html$/);
      if (method === 'GET' && clientReportHtmlMatch) {
        const clientId = decodeURIComponent(clientReportHtmlMatch[1]);
        const periodDays = Math.max(1, Math.min(365, Number(parsedUrl.searchParams.get('days')) || 30));
        const html = store.getClientSlaReportHtml(clientId, { periodDays });
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      const clientReportJsonMatch = pathname.match(/^\/api\/clients\/([^/]+)\/sla-report$/);
      if (method === 'GET' && clientReportJsonMatch) {
        const clientId = decodeURIComponent(clientReportJsonMatch[1]);
        const periodDays = Math.max(1, Math.min(365, Number(parsedUrl.searchParams.get('days')) || 30));
        const report = store.getClientSlaReport(clientId, { periodDays });
        return sendJson(res, 200, { report });
      }

      const clientIdMatch = pathname.match(/^\/api\/clients\/([^/]+)$/);
      if (clientIdMatch) {
        const clientId = decodeURIComponent(clientIdMatch[1]);
        if (method === 'GET') {
          const client = store.getClient(clientId);
          if (!client) return sendJson(res, 404, { error: 'CLIENT_NOT_FOUND', message: 'Client not found' });
          return sendJson(res, 200, { client });
        }
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const client = store.updateClient(clientId, body, 'api');
          return sendJson(res, 200, { client });
        }
      }

      // 8. Interactive SLA Credit What-If Simulator
      if (method === 'POST' && pathname === '/api/sla/simulate') {
        const body = await readJsonBody(req);
        const periodDays = Math.max(1, Math.min(365, Number(body.periodDays) || 30));
        const slaTargetPct = Number(body.slaTargetPct ?? 99.9);
        const downtimeMinutes = Math.max(0, Number(body.downtimeMinutes) || 0);
        const retainerMonthlyUsd = Math.max(0, Number(body.retainerMonthlyUsd) || 0);
        const totalMinutes = periodDays * 24 * 60;
        const allowedMinutes = Math.round(totalMinutes * ((100 - slaTargetPct) / 100) * 100) / 100;
        const achievedUptimePct = Math.round(Math.max(0, ((totalMinutes - downtimeMinutes) / totalMinutes) * 100) * 10000) / 10000;
        const evaluation = evaluateCreditTier(achievedUptimePct, slaTargetPct, body.creditTiers, retainerMonthlyUsd);
        return sendJson(res, 200, {
          simulation: {
            periodDays,
            slaTargetPct,
            allowedDowntimeMinutes: allowedMinutes,
            simulatedDowntimeMinutes: downtimeMinutes,
            achievedUptimePct,
            retainerMonthlyUsd,
            ...evaluation
          }
        });
      }

      // 9. Monitors CRUD & Live Probe Trigger
      if (method === 'GET' && pathname === '/api/monitors') {
        const clientId = parsedUrl.searchParams.get('clientId');
        const status = parsedUrl.searchParams.get('status');
        const type = parsedUrl.searchParams.get('type');
        return sendJson(res, 200, { monitors: store.listMonitors({ clientId, status, type }) });
      }
      if (method === 'POST' && pathname === '/api/monitors') {
        const body = await readJsonBody(req);
        const monitor = store.createMonitor(body, 'api');
        return sendJson(res, 201, {
          monitor,
          heartbeatUrl: monitor.heartbeatToken ? `${actualBaseUrl}/api/heartbeat/${monitor.heartbeatToken}` : null
        });
      }

      const monProbeMatch = pathname.match(/^\/api\/monitors\/([^/]+)\/probe$/);
      if (method === 'POST' && monProbeMatch) {
        const monId = decodeURIComponent(monProbeMatch[1]);
        const result = await worker.runProbeForMonitor(monId, { force: true });
        return sendJson(res, 200, result);
      }

      const monIdMatch = pathname.match(/^\/api\/monitors\/([^/]+)$/);
      if (monIdMatch) {
        const monId = decodeURIComponent(monIdMatch[1]);
        if (method === 'GET') {
          const monitor = store.getMonitor(monId);
          if (!monitor) return sendJson(res, 404, { error: 'MONITOR_NOT_FOUND', message: 'Monitor not found' });
          return sendJson(res, 200, { monitor });
        }
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const monitor = store.updateMonitor(monId, body, 'api');
          return sendJson(res, 200, { monitor });
        }
        if (method === 'DELETE') {
          return sendJson(res, 200, store.deleteMonitor(monId, 'api'));
        }
      }

      // 10. Checks History & Manual Worker Tick
      if (method === 'GET' && pathname === '/api/checks') {
        const clientId = parsedUrl.searchParams.get('clientId');
        const monitorId = parsedUrl.searchParams.get('monitorId');
        const status = parsedUrl.searchParams.get('status');
        const limit = parsedUrl.searchParams.get('limit');
        return sendJson(res, 200, { checks: store.listChecks({ clientId, monitorId, status, limit }) });
      }
      if (method === 'POST' && pathname === '/api/worker/tick') {
        const body = await readJsonBody(req);
        const result = await worker.tick({ forceAll: Boolean(body.forceAll) });
        return sendJson(res, 200, result);
      }

      // 11. Incidents CRUD & Timeline Updates
      if (method === 'GET' && pathname === '/api/incidents') {
        const clientId = parsedUrl.searchParams.get('clientId');
        const status = parsedUrl.searchParams.get('status');
        return sendJson(res, 200, { incidents: store.listIncidents({ clientId, status }) });
      }
      if (method === 'POST' && pathname === '/api/incidents') {
        const body = await readJsonBody(req);
        const incident = store.createIncident(body, 'api');
        return sendJson(res, 201, { incident });
      }

      const incUpdMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/updates$/);
      if (method === 'POST' && incUpdMatch) {
        const incId = decodeURIComponent(incUpdMatch[1]);
        const body = await readJsonBody(req);
        const incident = store.addIncidentUpdate(incId, body, 'api');
        return sendJson(res, 200, { incident });
      }

      // 12. Maintenance Windows
      if (method === 'GET' && pathname === '/api/maintenance') {
        const clientId = parsedUrl.searchParams.get('clientId');
        return sendJson(res, 200, { maintenanceWindows: store.listMaintenanceWindows({ clientId }) });
      }
      if (method === 'POST' && pathname === '/api/maintenance') {
        const body = await readJsonBody(req);
        const maintenanceWindow = store.createMaintenanceWindow(body, 'api');
        return sendJson(res, 201, { maintenanceWindow });
      }

      // 13. Alert Channels & Signature Verification Helper
      if (method === 'GET' && pathname === '/api/alerts/channels') {
        const clientId = parsedUrl.searchParams.get('clientId');
        return sendJson(res, 200, {
          channels: store.listAlertChannels({ clientId, includeSecret: false }),
          deliveries: store.listAlertDeliveries(50)
        });
      }
      if (method === 'POST' && pathname === '/api/alerts/channels') {
        const body = await readJsonBody(req);
        const channel = store.createAlertChannel(body, 'api');
        return sendJson(res, 201, { channel });
      }
      if (method === 'POST' && pathname === '/api/alerts/verify-signature') {
        const body = await readJsonBody(req);
        const verification = verifyAlertSignature({
          payload: body.payload,
          headers: body.headers || {
            'x-slapulse-timestamp': body.timestamp,
            'x-slapulse-signature': body.signature
          },
          secret: body.secret
        });
        return sendJson(res, 200, { verification });
      }

      // 14. Exports & Audit Trail
      if (method === 'GET' && pathname === '/api/exports/checks.csv') {
        const clientId = parsedUrl.searchParams.get('clientId');
        const monitorId = parsedUrl.searchParams.get('monitorId');
        const csv = store.exportChecksCsv({ clientId, monitorId });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="slapulse-checks.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const clientId = parsedUrl.searchParams.get('clientId');
        const csv = store.exportIncidentsCsv({ clientId });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="slapulse-incidents.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/audit') {
        const limit = parsedUrl.searchParams.get('limit');
        return sendJson(res, 200, {
          integrity: store.verifyAuditChain(),
          entries: store.listAuditLog({ limit })
        });
      }
      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, store.verifyAuditChain());
      }

      return sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', message: `No route matched ${method} ${pathname}` });
    } catch (err) {
      const code = err.statusCode || 500;
      return sendJson(res, code, {
        error: err.code || 'INTERNAL_ERROR',
        message: err.message || 'Unexpected server error'
      });
    }
  });

  async function start() {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        resolve();
      });
    });
    const addr = server.address();
    actualBaseUrl = `http://${host}:${addr.port}`;
    if (seedDemo) {
      seedDemoData(store);
    }
    worker.start();
    return { port: addr.port, host, url: actualBaseUrl };
  }

  async function stop() {
    worker.stop();
    await new Promise((resolve) => server.close(resolve));
  }

  return {
    server,
    store,
    worker,
    apiKey,
    start,
    stop,
    get url() {
      return actualBaseUrl;
    }
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const instance = createSLAPulseServer();
  instance.start().then(({ url }) => {
    console.log(`SLAPulse Agency Console running at ${url}`);
    console.log(`Example White-Label Status Page: ${url}/status/apexpay`);
    console.log(`Prometheus metrics: ${url}/metrics`);
  });
}
