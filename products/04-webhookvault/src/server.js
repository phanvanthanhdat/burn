import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DeliveryWorker } from './delivery-worker.js';
import { extractApiKey, timingSafeEqualStr } from './security.js';
import { seedDemoData } from './seed.js';
import { verifyWebhookSignature } from './signer.js';
import { WebhookVaultStore } from './store.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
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

export function createWebhookVaultServer({
  port = Number(process.env.PORT) || 4040,
  host = process.env.HOST || '127.0.0.1',
  apiKey = process.env.WV_API_KEY || 'wv_demo_admin_key_2026',
  dataFile = process.env.WV_DATA_FILE !== undefined
    ? (process.env.WV_DATA_FILE || null)
    : path.resolve(__dirname, '..', 'data', 'webhookvault-state.json'),
  allowPrivateTargets = process.env.WV_ALLOW_PRIVATE_TARGETS === 'true',
  seedDemo = true,
  workerPollIntervalMs = 1500,
  fetchImpl = globalThis.fetch
} = {}) {
  const store = new WebhookVaultStore({ dataFile, allowPrivateTargets });
  const worker = new DeliveryWorker({ store, pollIntervalMs: workerPollIntervalMs, fetchImpl });

  let actualBaseUrl = `http://${host}:${port}`;

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url || '/', actualBaseUrl);
      const pathname = parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // 1. Static Studio UI assets (public)
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, 'styles.css');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, 'app.js');
      }

      // 2. Public health & Prometheus metrics
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'webhookvault',
          version: '1.0.0',
          allowPrivateTargets: store.allowPrivateTargets,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', store.exportPrometheusMetrics());
      }

      // 3. Built-in Sandbox Sink Receiver (accepts webhook POSTs directly without admin key, verifies signature if matched)
      const sinkPostMatch = pathname.match(/^\/api\/sandbox\/sink\/([^/]+)$/);
      if (method === 'POST' && sinkPostMatch) {
        const sinkId = decodeURIComponent(sinkPostMatch[1]);
        const sink = store.getSandboxSink(sinkId);
        if (!sink) {
          return sendJson(res, 404, { error: 'SINK_NOT_FOUND', message: 'Sandbox sink does not exist' });
        }
        const rawBody = await readRawBody(req);
        let parsedBody = rawBody;
        try { parsedBody = JSON.parse(rawBody); } catch { /* keep string */ }

        if (sink.delayMs > 0) {
          await new Promise((r) => setTimeout(r, sink.delayMs));
        }

        // Check signature against any endpoint pointing to this sink
        const linkedEp = store.state.endpoints.find((e) => e.url.includes(`/api/sandbox/sink/${sinkId}`));
        let signatureCheck = null;
        if (linkedEp) {
          signatureCheck = verifyWebhookSignature({
            payload: rawBody,
            headers: req.headers,
            secret: linkedEp.secret
          });
          if (!signatureCheck.valid && linkedEp.previousSecret) {
            const prevCheck = verifyWebhookSignature({
              payload: rawBody,
              headers: req.headers,
              secret: linkedEp.previousSecret
            });
            if (prevCheck.valid) {
              signatureCheck = { ...prevCheck, matchedPreviousSecret: true };
            }
          }
        }

        store.recordSandboxReceipt(sinkId, {
          headers: {
            'webhook-id': req.headers['webhook-id'] || null,
            'webhook-timestamp': req.headers['webhook-timestamp'] || null,
            'webhook-signature': req.headers['webhook-signature'] || null,
            'x-webhookvault-event': req.headers['x-webhookvault-event'] || null,
            'x-webhookvault-attempt': req.headers['x-webhookvault-attempt'] || null
          },
          body: parsedBody,
          respondedStatus: sink.statusCode,
          signatureCheck
        });

        const extraHeaders = {};
        if (sink.retryAfterSec !== null && sink.retryAfterSec !== undefined) {
          extraHeaders['Retry-After'] = String(sink.retryAfterSec);
        }
        return sendText(
          res,
          sink.statusCode,
          'application/json; charset=utf-8',
          JSON.stringify(sink.responseBody ?? { ok: sink.statusCode < 300 }),
          extraHeaders
        );
      }

      // 4. Authenticate all remaining /api/* routes with timing-safe API key verification
      if (pathname.startsWith('/api/')) {
        const providedKey = extractApiKey(req.headers);
        if (!providedKey || !timingSafeEqualStr(providedKey, apiKey)) {
          return sendJson(res, 401, {
            error: 'UNAUTHORIZED',
            message: 'Missing or invalid API key. Supply X-API-Key or Authorization: Bearer <key>.'
          });
        }
      }

      // 5. Overview & Analytics
      if (method === 'GET' && pathname === '/api/overview') {
        return sendJson(res, 200, store.getOverview());
      }

      // 6. Applications
      if (method === 'GET' && pathname === '/api/apps') {
        return sendJson(res, 200, { applications: store.listApps() });
      }
      if (method === 'POST' && pathname === '/api/apps') {
        const body = await readJsonBody(req);
        const app = store.createApp(body, 'api');
        return sendJson(res, 201, { application: app });
      }

      // 7. Endpoints CRUD & Lifecycle
      if (method === 'GET' && pathname === '/api/endpoints') {
        const appId = parsedUrl.searchParams.get('appId');
        const status = parsedUrl.searchParams.get('status');
        return sendJson(res, 200, { endpoints: store.listEndpoints({ appId, status }) });
      }
      if (method === 'POST' && pathname === '/api/endpoints') {
        const body = await readJsonBody(req);
        const ep = store.createEndpoint(body, 'api');
        return sendJson(res, 201, { endpoint: ep });
      }

      const epActionMatch = pathname.match(/^\/api\/endpoints\/([^/]+)\/(rotate-secret|reveal-secret|test)$/);
      if (method === 'POST' && epActionMatch) {
        const epId = decodeURIComponent(epActionMatch[1]);
        const action = epActionMatch[2];
        if (action === 'rotate-secret') {
          const body = await readJsonBody(req);
          const ep = store.rotateEndpointSecret(epId, body, 'api');
          return sendJson(res, 200, { endpoint: ep });
        }
        if (action === 'reveal-secret') {
          const revealed = store.revealEndpointSecret(epId, 'api');
          return sendJson(res, 200, revealed);
        }
        if (action === 'test') {
          const delivery = await worker.sendTestPing(epId, 'api');
          return sendJson(res, 200, { delivery });
        }
      }

      const epCircuitMatch = pathname.match(/^\/api\/endpoints\/([^/]+)\/circuit\/reset$/);
      if (method === 'POST' && epCircuitMatch) {
        const epId = decodeURIComponent(epCircuitMatch[1]);
        const result = store.resetCircuitBreaker(epId, 'api');
        return sendJson(res, 200, result);
      }

      const epIdMatch = pathname.match(/^\/api\/endpoints\/([^/]+)$/);
      if (epIdMatch) {
        const epId = decodeURIComponent(epIdMatch[1]);
        if (method === 'GET') {
          const ep = store.getEndpoint(epId, { includeSecret: false });
          if (!ep) return sendJson(res, 404, { error: 'ENDPOINT_NOT_FOUND', message: 'Endpoint not found' });
          return sendJson(res, 200, { endpoint: ep });
        }
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const ep = store.updateEndpoint(epId, body, 'api');
          return sendJson(res, 200, { endpoint: ep });
        }
        if (method === 'DELETE') {
          const result = store.deleteEndpoint(epId, 'api');
          return sendJson(res, 200, result);
        }
      }

      // 8. Events
      if (method === 'GET' && pathname === '/api/events') {
        const appId = parsedUrl.searchParams.get('appId');
        const eventType = parsedUrl.searchParams.get('eventType');
        const limit = parsedUrl.searchParams.get('limit');
        return sendJson(res, 200, { events: store.listEvents({ appId, eventType, limit }) });
      }
      if (method === 'POST' && pathname === '/api/events') {
        const body = await readJsonBody(req);
        const headerIdem = req.headers['idempotency-key'];
        const idempotencyKey = body.idempotencyKey || (typeof headerIdem === 'string' ? headerIdem.trim() : null);
        const result = await worker.publishAndFanOut({
          appId: body.appId,
          eventType: body.eventType,
          payload: body.payload,
          idempotencyKey,
          syncDispatch: Boolean(body.syncDispatch)
        });
        return sendJson(res, result.deduplicated ? 200 : 202, result);
      }

      const eventIdMatch = pathname.match(/^\/api\/events\/([^/]+)$/);
      if (method === 'GET' && eventIdMatch) {
        const ev = store.getEvent(decodeURIComponent(eventIdMatch[1]));
        if (!ev) return sendJson(res, 404, { error: 'EVENT_NOT_FOUND', message: 'Event not found' });
        return sendJson(res, 200, { event: ev });
      }

      // 9. Deliveries & 1-Click Replay
      if (method === 'GET' && pathname === '/api/deliveries') {
        const appId = parsedUrl.searchParams.get('appId');
        const endpointId = parsedUrl.searchParams.get('endpointId');
        const status = parsedUrl.searchParams.get('status');
        const eventType = parsedUrl.searchParams.get('eventType');
        const limit = parsedUrl.searchParams.get('limit');
        return sendJson(res, 200, {
          deliveries: store.listDeliveries({ appId, endpointId, status, eventType, limit })
        });
      }

      const delReplayMatch = pathname.match(/^\/api\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && delReplayMatch) {
        const delId = decodeURIComponent(delReplayMatch[1]);
        const body = await readJsonBody(req);
        const delivery = await worker.replayDelivery(delId, {
          syncDispatch: body.syncDispatch !== false,
          bypassCircuit: body.bypassCircuit !== false,
          actor: 'api'
        });
        return sendJson(res, 200, { delivery });
      }

      const delIdMatch = pathname.match(/^\/api\/deliveries\/([^/]+)$/);
      if (method === 'GET' && delIdMatch) {
        const delivery = store.getDelivery(decodeURIComponent(delIdMatch[1]));
        if (!delivery) return sendJson(res, 404, { error: 'DELIVERY_NOT_FOUND', message: 'Delivery not found' });
        return sendJson(res, 200, { delivery });
      }

      // 10. Dead-Letter Queue (DLQ) & Bulk Replay
      if (method === 'GET' && pathname === '/api/dlq') {
        const endpointId = parsedUrl.searchParams.get('endpointId');
        const eventType = parsedUrl.searchParams.get('eventType');
        const limit = parsedUrl.searchParams.get('limit');
        const items = store.listDeliveries({ status: 'DLQ', endpointId, eventType, limit });
        return sendJson(res, 200, { count: items.length, deliveries: items });
      }
      if (method === 'POST' && pathname === '/api/dlq/replay') {
        const body = await readJsonBody(req);
        const result = await worker.replayDlq({
          endpointId: body.endpointId || null,
          eventType: body.eventType || null,
          since: body.since || null,
          until: body.until || null,
          limit: body.limit || 50,
          dryRun: Boolean(body.dryRun),
          syncDispatch: Boolean(body.syncDispatch),
          actor: 'api'
        });
        return sendJson(res, 200, result);
      }

      // 11. Manual Worker Tick
      if (method === 'POST' && pathname === '/api/worker/tick') {
        const result = await worker.tick();
        return sendJson(res, 200, result);
      }

      // 12. Interactive HMAC Signature Verifier Debugger
      if (method === 'POST' && pathname === '/api/signature/verify') {
        const body = await readJsonBody(req);
        const verification = verifyWebhookSignature({
          payload: body.payload,
          headers: body.headers || {
            'webhook-id': body.msgId,
            'webhook-timestamp': body.timestamp,
            'webhook-signature': body.signature
          },
          secret: body.secret,
          toleranceSeconds: body.toleranceSeconds !== undefined ? Number(body.toleranceSeconds) : 300
        });
        return sendJson(res, 200, { verification });
      }

      // 13. Tamper-Evident Audit Log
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

      // 14. Sandbox Sinks Management
      if (method === 'GET' && pathname === '/api/sandbox/sinks') {
        return sendJson(res, 200, { sinks: store.listSandboxSinks(), baseUrl: actualBaseUrl });
      }
      if (method === 'POST' && pathname === '/api/sandbox/sinks') {
        const body = await readJsonBody(req);
        const sink = store.createSandboxSink(body);
        return sendJson(res, 201, { sink, sinkUrl: `${actualBaseUrl}/api/sandbox/sink/${sink.id}` });
      }
      const sinkPatchMatch = pathname.match(/^\/api\/sandbox\/sinks\/([^/]+)$/);
      if (method === 'PATCH' && sinkPatchMatch) {
        const body = await readJsonBody(req);
        const sink = store.updateSandboxSink(decodeURIComponent(sinkPatchMatch[1]), body);
        return sendJson(res, 200, { sink });
      }

      // 15. Exports (CSV + Forensic Incident Bundle)
      if (method === 'GET' && pathname === '/api/exports/deliveries.csv') {
        const status = parsedUrl.searchParams.get('status');
        const endpointId = parsedUrl.searchParams.get('endpointId');
        const csv = store.exportDeliveriesCsv({ status, endpointId });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="webhookvault-deliveries.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/incident-bundle.json') {
        const bundle = store.exportIncidentBundle();
        return sendText(res, 200, 'application/json; charset=utf-8', JSON.stringify(bundle, null, 2), {
          'Content-Disposition': 'attachment; filename="webhookvault-incident-bundle.json"'
        });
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
      seedDemoData(store, { baseUrl: actualBaseUrl });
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

// Direct CLI execution entrypoint
const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const instance = createWebhookVaultServer();
  instance.start().then(({ url }) => {
    console.log(`WebhookVault Gateway running at ${url}`);
    console.log(`Prometheus metrics: ${url}/metrics`);
  });
}
