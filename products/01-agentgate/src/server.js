import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AgentGateStore } from './store.js';
import { extractApiKey, verifyApiKey } from './auth.js';
import { dispatchWebhook } from './webhook-dispatcher.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');
const MAX_BODY_BYTES = 256 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, data) {
  const payload = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS'
  });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(res, pathname) {
  const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const fullPath = path.resolve(PUBLIC_DIR, relPath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    return false;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': content.length,
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(content);
  return true;
}

export function createApp(options = {}) {
  const store = options.store || new AgentGateStore({
    dataDir: options.dataDir ?? path.resolve(__dirname, '../data'),
    apiKey: options.apiKey,
    webhookSecret: options.webhookSecret,
    seedDemo: options.seedDemo ?? true
  });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    const method = req.method || 'GET';

    if (method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key',
        'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS'
      });
      res.end();
      return;
    }

    // Public health endpoint
    if (method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, {
        status: 'ok',
        service: 'agentgate',
        version: '1.0.0',
        uptime_seconds: Math.round(process.uptime())
      });
      return;
    }

    // Demo bootstrap info for local dashboard UI (returns workspace name and demo key hint)
    if (method === 'GET' && pathname === '/api/bootstrap') {
      sendJson(res, 200, {
        workspace: store.state.workspace,
        demo_api_key: store.demoApiKey
      });
      return;
    }

    // Protected /api/v1/* routes
    if (pathname.startsWith('/api/v1/')) {
      const providedKey = extractApiKey(req);
      const authRecord = verifyApiKey(providedKey, store.getApiKeys());
      if (!authRecord) {
        sendJson(res, 401, {
          error: 'UNAUTHORIZED',
          message: 'Valid Bearer token or X-API-Key header is required.'
        });
        return;
      }

      try {
        // GET /api/v1/metrics
        if (method === 'GET' && pathname === '/api/v1/metrics') {
          sendJson(res, 200, store.getMetrics());
          return;
        }

        // POST /api/v1/simulate
        if (method === 'POST' && pathname === '/api/v1/simulate') {
          const action = store.simulateNextAction();
          sendJson(res, 201, { action });
          return;
        }

        // GET /api/v1/actions
        if (method === 'GET' && pathname === '/api/v1/actions') {
          const actions = store.listActions({
            status: url.searchParams.get('status'),
            agent_id: url.searchParams.get('agent_id'),
            search: url.searchParams.get('search')
          });
          sendJson(res, 200, { count: actions.length, actions });
          return;
        }

        // POST /api/v1/actions
        if (method === 'POST' && pathname === '/api/v1/actions') {
          const body = await readJsonBody(req);
          if (!body.agent_id || !body.tool_name) {
            sendJson(res, 400, {
              error: 'VALIDATION_ERROR',
              message: 'Fields "agent_id" and "tool_name" are required.'
            });
            return;
          }
          const action = store.submitAction(body, authRecord.name);
          sendJson(res, 201, { action });
          return;
        }

        // Match /api/v1/actions/:id(/approve|/reject)?
        const actionMatch = pathname.match(/^\/api\/v1\/actions\/([^/]+)(?:\/(approve|reject))?$/);
        if (actionMatch) {
          const [, actionId, subAction] = actionMatch;

          if (method === 'GET' && !subAction) {
            const action = store.getAction(actionId);
            if (!action) {
              sendJson(res, 404, { error: 'NOT_FOUND', message: `Action ${actionId} not found.` });
              return;
            }
            sendJson(res, 200, { action });
            return;
          }

          if (method === 'POST' && (subAction === 'approve' || subAction === 'reject')) {
            const body = await readJsonBody(req);
            const result = store.reviewAction(actionId, {
              decision: subAction === 'approve' ? 'APPROVE' : 'REJECT',
              reviewer: body.reviewer || authRecord.name,
              note: body.note || ''
            });
            if (result.error === 'NOT_FOUND') {
              sendJson(res, 404, { error: 'NOT_FOUND', message: `Action ${actionId} not found.` });
              return;
            }
            if (result.error === 'ALREADY_DECIDED') {
              sendJson(res, 409, {
                error: 'ALREADY_DECIDED',
                message: `Action ${actionId} is already in status ${result.action.status}.`,
                action: result.action
              });
              return;
            }

            let webhook = null;
            if (result.action.callback_url) {
              webhook = await dispatchWebhook(
                result.action.callback_url,
                {
                  event: subAction === 'approve' ? 'action.approved' : 'action.rejected',
                  action: result.action
                },
                store.webhookSecret
              );
              store.recordWebhookDelivery(actionId, webhook);
            }

            sendJson(res, 200, { action: result.action, webhook });
            return;
          }
        }

        // GET / POST /api/v1/policies
        if (pathname === '/api/v1/policies') {
          if (method === 'GET') {
            const policies = store.listPolicies();
            sendJson(res, 200, { count: policies.length, policies });
            return;
          }
          if (method === 'POST') {
            const body = await readJsonBody(req);
            if (!body.name || !Array.isArray(body.conditions) || body.conditions.length === 0) {
              sendJson(res, 400, {
                error: 'VALIDATION_ERROR',
                message: 'Fields "name" and non-empty "conditions" array are required.'
              });
              return;
            }
            const policy = store.createPolicy(body, authRecord.name);
            sendJson(res, 201, { policy });
            return;
          }
        }

        // PATCH / DELETE /api/v1/policies/:id
        const policyMatch = pathname.match(/^\/api\/v1\/policies\/([^/]+)$/);
        if (policyMatch) {
          const [, policyId] = policyMatch;
          if (method === 'PATCH') {
            const body = await readJsonBody(req);
            const updated = store.updatePolicy(policyId, body, authRecord.name);
            if (!updated) {
              sendJson(res, 404, { error: 'NOT_FOUND', message: `Policy ${policyId} not found.` });
              return;
            }
            sendJson(res, 200, { policy: updated });
            return;
          }
          if (method === 'DELETE') {
            const ok = store.deletePolicy(policyId, authRecord.name);
            if (!ok) {
              sendJson(res, 404, { error: 'NOT_FOUND', message: `Policy ${policyId} not found.` });
              return;
            }
            sendJson(res, 200, { deleted: true, id: policyId });
            return;
          }
        }

        // GET /api/v1/audit & /api/v1/audit/verify
        if (method === 'GET' && pathname === '/api/v1/audit') {
          const limit = Math.min(500, Math.max(1, Number(url.searchParams.get('limit') || 100)));
          sendJson(res, 200, store.getAuditLog(limit));
          return;
        }
        if (method === 'GET' && pathname === '/api/v1/audit/verify') {
          sendJson(res, 200, store.verifyAudit());
          return;
        }

        sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', message: `${method} ${pathname} is not defined.` });
        return;
      } catch (err) {
        sendJson(res, err.statusCode || 500, {
          error: 'INTERNAL_ERROR',
          message: err.message || 'Unexpected server error'
        });
        return;
      }
    }

    // Serve Dashboard Static UI
    if (method === 'GET' && serveStatic(res, pathname)) {
      return;
    }

    sendJson(res, 404, { error: 'NOT_FOUND', message: 'Resource not found' });
  });

  return { server, store };
}

// Direct CLI startup
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 4310);
  const { server, store } = createApp();
  server.listen(port, '127.0.0.1', () => {
    console.log(`[AgentGate] Server running at http://127.0.0.1:${port}`);
    console.log(`[AgentGate] Workspace: ${store.state.workspace.name}`);
  });
}
