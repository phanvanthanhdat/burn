// ScopeGuard — Zero-Dependency HTTP Server, REST API & 1-Click Client Approval Portal

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { ScopeGuardStore, ScopeGuardError } from './store.js';
import { renderChangeOrderDocumentHtml, exportChangeOrdersCsv } from './exporters.js';
import { analyzeProjectScopeHealth } from './scope-engine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) {
        reject(new ScopeGuardError('Request payload exceeds 2MB limit.', 413, 'PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new ScopeGuardError('Invalid JSON request body.', 400, 'INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function checkApiAuth(req, apiKey) {
  if (!apiKey) return true;
  const xKey = req.headers['x-api-key'] || '';
  if (xKey && safeEqual(xKey, apiKey)) return true;
  const auth = req.headers['authorization'] || '';
  if (auth.startsWith('Bearer ') && safeEqual(auth.slice(7).trim(), apiKey)) return true;
  return false;
}

function getClientMeta(req) {
  const forwarded = req.headers['x-forwarded-for'];
  const ip =
    (typeof forwarded === 'string' && forwarded.split(',')[0].trim()) ||
    req.socket?.remoteAddress ||
    'unknown';
  return {
    ipAddress: ip,
    userAgent: String(req.headers['user-agent'] || 'unknown')
  };
}

function serveStaticFile(res, filePath) {
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    sendText(res, 404, 'text/plain; charset=utf-8', 'Not Found');
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const content = fs.readFileSync(filePath);
  sendText(res, 200, contentType, content);
}

export function createScopeGuardServer(options = {}) {
  const dataPath = options.dataPath || path.join(ROOT_DIR, 'data', 'scopeguard-state.json');
  const apiKey = options.apiKey ?? process.env.SCOPEGUARD_API_KEY ?? '';
  const store = new ScopeGuardStore(dataPath);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = url.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // ---- PUBLIC ROUTES (No Agency API Key required) ----

      if (method === 'GET' && pathname === '/api/health') {
        const integrity = store.verifyAuditIntegrity();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'ScopeGuard',
          version: '1.0.0',
          auditIntegrityValid: integrity.valid,
          timestamp: new Date().toISOString()
        });
      }

      // Public 1-Click Client Approval Portal HTML shell
      if (method === 'GET' && /^\/portal\/[^/]+$/.test(pathname)) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }

      // Public Client Portal API (secured via HMAC-SHA256 magic-link token)
      const portalMatch = pathname.match(/^\/api\/portal\/([^/]+)(\/respond)?$/);
      if (portalMatch) {
        const token = decodeURIComponent(portalMatch[1]);
        const isRespond = Boolean(portalMatch[2]);
        const clientMeta = getClientMeta(req);

        if (method === 'GET' && !isRespond) {
          const view = store.getPortalViewByToken(token, clientMeta);
          return sendJson(res, 200, view);
        }
        if (method === 'POST' && isRespond) {
          const body = await readJsonBody(req);
          const result = await store.respondToPortalToken(token, body, clientMeta);
          return sendJson(res, 200, result);
        }
      }

      // ---- PROTECTED AGENCY API ROUTES ----
      if (pathname.startsWith('/api/')) {
        if (!checkApiAuth(req, apiKey)) {
          return sendJson(res, 401, {
            error: 'Unauthorized. Provide X-API-Key or Authorization: Bearer <key>.',
            code: 'UNAUTHORIZED'
          });
        }

        // Dashboard
        if (method === 'GET' && pathname === '/api/dashboard') {
          return sendJson(res, 200, store.getDashboardSummary());
        }

        // Settings
        if (method === 'GET' && pathname === '/api/settings') {
          return sendJson(res, 200, store.getPublicSettings());
        }
        if (method === 'PATCH' && pathname === '/api/settings') {
          const body = await readJsonBody(req);
          return sendJson(res, 200, store.updateSettings(body));
        }

        // Projects
        if (method === 'GET' && pathname === '/api/projects') {
          return sendJson(res, 200, { projects: store.listProjects() });
        }
        if (method === 'POST' && pathname === '/api/projects') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, store.createProject(body));
        }
        const projectAuditMatch = pathname.match(/^\/api\/projects\/([^/]+)\/audit-bundle$/);
        if (method === 'GET' && projectAuditMatch) {
          const bundle = store.getProjectAuditBundle(decodeURIComponent(projectAuditMatch[1]));
          return sendText(
            res,
            200,
            'application/json; charset=utf-8',
            JSON.stringify(bundle, null, 2),
            {
              'Content-Disposition': `attachment; filename="scopeguard-audit-${bundle.project.code}.json"`
            }
          );
        }
        const projectMatch = pathname.match(/^\/api\/projects\/([^/]+)$/);
        if (projectMatch) {
          const id = decodeURIComponent(projectMatch[1]);
          if (method === 'GET') return sendJson(res, 200, store.getProject(id));
          if (method === 'PATCH') {
            const body = await readJsonBody(req);
            return sendJson(res, 200, store.updateProject(id, body));
          }
        }

        // Scope Requests & Triage
        if (method === 'GET' && pathname === '/api/requests') {
          const projectId = url.searchParams.get('projectId') || null;
          return sendJson(res, 200, { requests: store.listRequests(projectId) });
        }
        if (method === 'POST' && pathname === '/api/requests') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, store.createScopeRequest(body));
        }
        const reqConvertMatch = pathname.match(/^\/api\/requests\/([^/]+)\/convert$/);
        if (method === 'POST' && reqConvertMatch) {
          const body = await readJsonBody(req);
          const co = store.convertRequestToChangeOrder(decodeURIComponent(reqConvertMatch[1]), body);
          return sendJson(res, 201, co);
        }

        // Change Orders
        if (method === 'GET' && pathname === '/api/change-orders') {
          const projectId = url.searchParams.get('projectId') || null;
          const status = url.searchParams.get('status') || null;
          return sendJson(res, 200, {
            changeOrders: store.listChangeOrders({ projectId, status })
          });
        }
        if (method === 'POST' && pathname === '/api/change-orders') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, store.createChangeOrder(body));
        }

        const coActionMatch = pathname.match(/^\/api\/change-orders\/([^/]+)\/(send|revise|document)$/);
        if (coActionMatch) {
          const id = decodeURIComponent(coActionMatch[1]);
          const action = coActionMatch[2];

          if (method === 'POST' && action === 'send') {
            const body = await readJsonBody(req);
            const result = await store.sendChangeOrder(id, body);
            return sendJson(res, 200, result);
          }
          if (method === 'POST' && action === 'revise') {
            const body = await readJsonBody(req);
            const result = store.reviseChangeOrder(id, body);
            return sendJson(res, 200, result);
          }
          if (method === 'GET' && action === 'document') {
            const co = store.getChangeOrder(id);
            const project = store.state.projects.find((p) => p.id === co.projectId);
            const health = analyzeProjectScopeHealth(
              project,
              store.state.changeOrders,
              store.state.scopeRequests
            );
            const html = renderChangeOrderDocumentHtml({
              agency: store.getPublicSettings(),
              project,
              changeOrder: co,
              projectHealth: health
            });
            return sendText(res, 200, 'text/html; charset=utf-8', html);
          }
        }

        const coMatch = pathname.match(/^\/api\/change-orders\/([^/]+)$/);
        if (coMatch) {
          const id = decodeURIComponent(coMatch[1]);
          if (method === 'GET') return sendJson(res, 200, store.getChangeOrder(id));
          if (method === 'PATCH') {
            const body = await readJsonBody(req);
            return sendJson(res, 200, store.updateChangeOrder(id, body));
          }
        }

        // Audit Trail & Webhooks
        if (method === 'GET' && pathname === '/api/audit') {
          const limit = Number(url.searchParams.get('limit') || 100);
          return sendJson(res, 200, { entries: store.listAudit(limit) });
        }
        if (method === 'GET' && pathname === '/api/audit/verify') {
          return sendJson(res, 200, store.verifyAuditIntegrity());
        }
        if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
          return sendJson(res, 200, { deliveries: store.listWebhookDeliveries() });
        }

        // Reports CSV Export
        if (method === 'GET' && pathname === '/api/reports/export.csv') {
          const csv = exportChangeOrdersCsv({
            projects: store.state.projects,
            changeOrders: store.state.changeOrders
          });
          return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
            'Content-Disposition': 'attachment; filename="scopeguard-change-orders.csv"'
          });
        }

        return sendJson(res, 404, { error: 'API route not found.', code: 'NOT_FOUND' });
      }

      // ---- STATIC ASSETS (Agency Console UI) ----
      const safeRelPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const resolvedPath = path.resolve(PUBLIC_DIR, safeRelPath);
      if (!resolvedPath.startsWith(PUBLIC_DIR)) {
        return sendText(res, 403, 'text/plain; charset=utf-8', 'Forbidden');
      }
      return serveStaticFile(res, resolvedPath);
    } catch (err) {
      if (err instanceof ScopeGuardError) {
        return sendJson(res, err.statusCode, { error: err.message, code: err.code });
      }
      return sendJson(res, 500, {
        error: err?.message || 'Internal Server Error',
        code: 'INTERNAL_ERROR'
      });
    }
  });

  return { server, store };
}

// Start directly when run via `node src/server.js`
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = Number(process.env.PORT || 4030);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createScopeGuardServer();
  server.listen(port, host, () => {
    console.log(`ScopeGuard server running at http://${host}:${port}`);
  });
}
