import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { EnvGuardStore } from './store.js';
import { seedDemoData } from './seed.js';
import { authenticateRequest, authorizeScope, createRateLimiter, validateWebhookUrl } from './security.js';
import { dispatchSecurityEvent } from './webhook-dispatcher.js';
import { parseDotenv, scanSecrets } from './env-parser.js';
import {
  buildAuditCsv,
  buildComplianceReportHtml,
  buildForensicBundle,
  buildPrometheusMetrics,
  buildRotationCsv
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
  '.ico': 'image/x-icon'
};

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || '127.0.0.1';
}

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
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...extraHeaders
  });
  res.end(text);
}

async function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload exceeds limit');
        err.status = 413;
        reject(err);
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
        const err = new Error('Invalid JSON body');
        err.status = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filePath) {
  const normalized = path.normalize(filePath);
  if (!normalized.startsWith(PUBLIC_DIR) || !fs.existsSync(normalized) || fs.statSync(normalized).isDirectory()) {
    return false;
  }
  const ext = path.extname(normalized);
  const content = fs.readFileSync(normalized);
  res.writeHead(200, {
    'content-type': MIME_TYPES[ext] || 'application/octet-stream',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY'
  });
  res.end(content);
  return true;
}

export function createEnvGuardServer(options = {}) {
  const adminApiKey = options.adminApiKey || process.env.ENVGUARD_ADMIN_KEY || 'envguard-demo-admin-key';
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.resolve(__dirname, '..', 'data', 'envguard-store.json');
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks || process.env.ENVGUARD_ALLOW_PRIVATE_WEBHOOKS === 'true');
  const shouldSeed = options.seed !== false;

  const store = new EnvGuardStore({
    dataFile,
    masterKey: options.masterKey || process.env.ENVGUARD_MASTER_KEY || null,
    persist: options.persist !== false
  });

  if (shouldSeed && store.isEmpty()) {
    seedDemoData(store);
  }

  const shareRateLimiter = createRateLimiter({
    windowMs: options.rateLimitWindowMs || 60_000,
    max: options.shareRateLimitMax || 40
  });

  const emitEvent = (eventType, data) => {
    // Fire and track asynchronously without blocking API latency unnecessarily,
    // except we also expose lastDispatchPromise for deterministic integration testing.
    const p = dispatchSecurityEvent(store, eventType, data).catch(() => []);
    server._pendingWebhooks.add(p);
    p.finally(() => server._pendingWebhooks.delete(p));
    return p;
  };

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const ip = getClientIp(req);

    try {
      // ---- PUBLIC & HEALTH ENDPOINTS ----
      if (method === 'GET' && pathname === '/api/health') {
        const audit = store.verifyAudit();
        return sendJson(res, 200, {
          status: 'ok',
          service: 'EnvGuard',
          version: '1.0.0',
          kekVersion: store.state.keyring.activeKekVersion,
          auditChainValid: audit.valid,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, buildPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Public Ephemeral Share Portal UI routes
      if (method === 'GET' && (pathname === '/share' || pathname.startsWith('/share/'))) {
        serveStaticFile(res, path.join(PUBLIC_DIR, 'share.html'));
        return;
      }

      // Public Ephemeral Share API (Zero-Leakage Meta + Claim/Burn)
      const pubShareMetaMatch = pathname.match(/^\/api\/public\/shares\/([^/]+)\/meta$/);
      if (method === 'GET' && pubShareMetaMatch) {
        const rl = shareRateLimiter(`meta:${ip}`);
        if (!rl.allowed) return sendJson(res, 429, { error: 'Too many requests', retryAfterSec: rl.retryAfterSec });
        const meta = store.getShareMeta(decodeURIComponent(pubShareMetaMatch[1]));
        return sendJson(res, 200, meta);
      }

      const pubShareClaimMatch = pathname.match(/^\/api\/public\/shares\/([^/]+)\/claim$/);
      if (method === 'POST' && pubShareClaimMatch) {
        const rl = shareRateLimiter(`claim:${ip}`);
        if (!rl.allowed) return sendJson(res, 429, { error: 'Too many attempts', retryAfterSec: rl.retryAfterSec });
        const body = await readJsonBody(req);
        const shareId = decodeURIComponent(pubShareClaimMatch[1]);
        const result = store.claimShare(shareId, {
          passphrase: body.passphrase || '',
          ip,
          userAgent: req.headers['user-agent'] || ''
        });
        if (result.burnedNow) {
          emitEvent('share.burned', { shareId, title: result.title, reason: 'MAX_VIEWS_REACHED' });
        }
        return sendJson(res, 200, result);
      }

      // ---- STATIC ASSETS & STUDIO UI ----
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        const target = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolvedPath = path.join(PUBLIC_DIR, target);
        if (serveStaticFile(res, resolvedPath)) return;
        return sendJson(res, 404, { error: 'Not found' });
      }

      // ---- AUTHENTICATED API ROUTES ----
      const auth = authenticateRequest(req, adminApiKey, store);
      if (!auth.authenticated) {
        return sendJson(res, 401, { error: auth.error || 'Unauthorized' });
      }

      const requirePerm = (opts) => {
        const check = authorizeScope(auth, opts);
        if (!check.allowed) {
          const err = new Error(check.reason || 'Forbidden');
          err.status = 403;
          throw err;
        }
      };

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, store.getOverview());
      }

      // Keyring
      if (method === 'GET' && pathname === '/api/keyring') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, store.getKeyringSummary());
      }

      if (method === 'POST' && pathname === '/api/keyring/rotate') {
        requirePerm({ permission: 'admin' });
        const body = await readJsonBody(req);
        const resRot = store.rotateMasterKey(body.newMasterKey || '', auth.actor, ip);
        emitEvent('master_key.rotated', resRot);
        return sendJson(res, 200, resRot);
      }

      // Projects collection
      if (method === 'GET' && pathname === '/api/projects') {
        if (auth.role === 'admin') {
          return sendJson(res, 200, { projects: store.listProjects() });
        }
        const allowedId = auth.tokenRecord?.projectId;
        const projects = store.listProjects().filter((p) => allowedId === '*' || p.id === allowedId || p.slug === allowedId);
        return sendJson(res, 200, { projects });
      }

      if (method === 'POST' && pathname === '/api/projects') {
        requirePerm({ permission: 'admin' });
        const body = await readJsonBody(req);
        const created = store.createProject(body, auth.actor, ip);
        return sendJson(res, 201, created);
      }

      // Project detail & delete
      const projMatch = pathname.match(/^\/api\/projects\/([^/]+)$/);
      if (projMatch) {
        const projRef = decodeURIComponent(projMatch[1]);
        const proj = store._findProject(projRef);
        if (method === 'GET') {
          requirePerm({ projectId: proj.id, permission: 'read' });
          return sendJson(res, 200, store.getProject(proj.id));
        }
        if (method === 'DELETE') {
          requirePerm({ permission: 'admin' });
          return sendJson(res, 200, store.deleteProject(proj.id, auth.actor, ip));
        }
      }

      // Add environment
      const addEnvMatch = pathname.match(/^\/api\/projects\/([^/]+)\/environments$/);
      if (method === 'POST' && addEnvMatch) {
        requirePerm({ permission: 'admin' });
        const body = await readJsonBody(req);
        return sendJson(res, 201, store.addEnvironment(decodeURIComponent(addEnvMatch[1]), body.name, auth.actor, ip));
      }

      // List secrets in an environment
      const secretsListMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/secrets$/);
      if (method === 'GET' && secretsListMatch) {
        const proj = store._findProject(decodeURIComponent(secretsListMatch[1]));
        const env = decodeURIComponent(secretsListMatch[2]);
        requirePerm({ projectId: proj.id, env, permission: 'read' });
        const reveal = reqUrl.searchParams.get('reveal') === 'true';
        return sendJson(res, 200, store.listSecrets(proj.id, env, { reveal, actor: auth.actor, ip }));
      }

      // Upsert or delete single secret
      const secretKeyMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/secrets\/([^/]+)$/);
      if (secretKeyMatch) {
        const proj = store._findProject(decodeURIComponent(secretKeyMatch[1]));
        const env = decodeURIComponent(secretKeyMatch[2]);
        const key = decodeURIComponent(secretKeyMatch[3]);

        if (method === 'PUT') {
          requirePerm({ projectId: proj.id, env, permission: 'write' });
          const body = await readJsonBody(req);
          const result = store.upsertSecret(proj.id, env, key, body, auth.actor, ip);
          emitEvent('secret.updated', { projectId: proj.id, projectSlug: proj.slug, env, key, version: result.version });
          return sendJson(res, result.created ? 201 : 200, result);
        }
        if (method === 'DELETE') {
          requirePerm({ projectId: proj.id, env, permission: 'write' });
          const result = store.deleteSecret(proj.id, env, key, auth.actor, ip);
          emitEvent('secret.deleted', { projectId: proj.id, projectSlug: proj.slug, env, key });
          return sendJson(res, 200, result);
        }
      }

      // Reveal single secret (explicit audited reveal)
      const revealMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/secrets\/([^/]+)\/reveal$/);
      if (method === 'POST' && revealMatch) {
        const proj = store._findProject(decodeURIComponent(revealMatch[1]));
        const env = decodeURIComponent(revealMatch[2]);
        const key = decodeURIComponent(revealMatch[3]);
        requirePerm({ projectId: proj.id, env, permission: 'read' });
        return sendJson(res, 200, store.revealSecret(proj.id, env, key, auth.actor, ip));
      }

      // Secret version history
      const historyMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/secrets\/([^/]+)\/history$/);
      if (method === 'GET' && historyMatch) {
        const proj = store._findProject(decodeURIComponent(historyMatch[1]));
        const env = decodeURIComponent(historyMatch[2]);
        const key = decodeURIComponent(historyMatch[3]);
        requirePerm({ projectId: proj.id, env, permission: 'read' });
        return sendJson(res, 200, store.getSecretHistory(proj.id, env, key));
      }

      // Secret rollback
      const rollbackMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/secrets\/([^/]+)\/rollback$/);
      if (method === 'POST' && rollbackMatch) {
        const proj = store._findProject(decodeURIComponent(rollbackMatch[1]));
        const env = decodeURIComponent(rollbackMatch[2]);
        const key = decodeURIComponent(rollbackMatch[3]);
        requirePerm({ projectId: proj.id, env, permission: 'write' });
        const body = await readJsonBody(req);
        const result = store.rollbackSecret(proj.id, env, key, body.version, auth.actor, ip);
        emitEvent('secret.rolled_back', { projectId: proj.id, env, key, restoredFromVersion: body.version, newVersion: result.version });
        return sendJson(res, 200, result);
      }

      // Bulk .env import
      const importMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/import$/);
      if (method === 'POST' && importMatch) {
        const proj = store._findProject(decodeURIComponent(importMatch[1]));
        const env = decodeURIComponent(importMatch[2]);
        requirePerm({ projectId: proj.id, env, permission: 'write' });
        const body = await readJsonBody(req);
        const result = store.importDotenv(proj.id, env, body.content || '', {
          overwrite: body.overwrite !== false,
          actor: auth.actor,
          ip
        });
        if (result.scan.counts.CRITICAL > 0) {
          emitEvent('leak.detected', { projectId: proj.id, env, criticalFindings: result.scan.counts.CRITICAL });
        }
        return sendJson(res, 200, result);
      }

      // Multi-format export / pull
      const exportMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/export$/);
      if (method === 'GET' && exportMatch) {
        const proj = store._findProject(decodeURIComponent(exportMatch[1]));
        const env = decodeURIComponent(exportMatch[2]);
        requirePerm({ projectId: proj.id, env, permission: 'read' });
        const format = reqUrl.searchParams.get('format') || 'dotenv';
        const resolve = reqUrl.searchParams.get('resolve') !== 'false';
        const rawMode = reqUrl.searchParams.get('raw') === 'true';
        const exported = store.exportEnv(proj.id, env, { format, resolve, actor: auth.actor, ip });
        emitEvent('secret.pulled', { projectId: proj.id, projectSlug: proj.slug, env, actor: auth.actor, keyCount: exported.keyCount });
        if (rawMode) {
          return sendText(res, 200, exported.content, format === 'json' ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8');
        }
        return sendJson(res, 200, exported);
      }

      // Snapshots
      const snapCreateMatch = pathname.match(/^\/api\/projects\/([^/]+)\/snapshots$/);
      if (method === 'POST' && snapCreateMatch) {
        const proj = store._findProject(decodeURIComponent(snapCreateMatch[1]));
        const body = await readJsonBody(req);
        requirePerm({ projectId: proj.id, env: body.env, permission: 'write' });
        return sendJson(res, 201, store.createSnapshot(proj.id, body.env, body, auth.actor, ip));
      }

      const snapRestoreMatch = pathname.match(/^\/api\/projects\/([^/]+)\/snapshots\/([^/]+)\/restore$/);
      if (method === 'POST' && snapRestoreMatch) {
        const proj = store._findProject(decodeURIComponent(snapRestoreMatch[1]));
        requirePerm({ projectId: proj.id, permission: 'write' });
        return sendJson(res, 200, store.restoreSnapshot(proj.id, decodeURIComponent(snapRestoreMatch[2]), auth.actor, ip));
      }

      // Cross-environment Drift Diff
      const diffMatch = pathname.match(/^\/api\/projects\/([^/]+)\/diff$/);
      if (method === 'GET' && diffMatch) {
        const proj = store._findProject(decodeURIComponent(diffMatch[1]));
        const source = reqUrl.searchParams.get('source') || 'development';
        const target = reqUrl.searchParams.get('target') || 'production';
        const mode = reqUrl.searchParams.get('mode') || 'safe';
        requirePerm({ projectId: proj.id, env: source, permission: 'diff' });
        requirePerm({ projectId: proj.id, env: target, permission: 'diff' });
        if (mode === 'reveal' && auth.role !== 'admin') {
          requirePerm({ projectId: proj.id, env: target, permission: 'read' });
        }
        return sendJson(res, 200, store.diffEnvironments(proj.id, source, target, {
          reveal: mode === 'reveal',
          actor: auth.actor,
          ip
        }));
      }

      // 1-Click Drift Sync Missing Keys
      const syncMatch = pathname.match(/^\/api\/projects\/([^/]+)\/diff\/sync$/);
      if (method === 'POST' && syncMatch) {
        const proj = store._findProject(decodeURIComponent(syncMatch[1]));
        const body = await readJsonBody(req);
        requirePerm({ projectId: proj.id, env: body.source, permission: 'read' });
        requirePerm({ projectId: proj.id, env: body.target, permission: 'write' });
        return sendJson(res, 200, store.syncMissingKeys(proj.id, body.source, body.target, body.keys || null, auth.actor, ip));
      }

      // Schema Contract & Validation
      const schemaMatch = pathname.match(/^\/api\/projects\/([^/]+)\/schema$/);
      if (schemaMatch) {
        const proj = store._findProject(decodeURIComponent(schemaMatch[1]));
        if (method === 'GET') {
          requirePerm({ projectId: proj.id, permission: 'read' });
          return sendJson(res, 200, { projectId: proj.id, schema: proj.schema || [] });
        }
        if (method === 'PUT') {
          requirePerm({ permission: 'admin' });
          const body = await readJsonBody(req);
          return sendJson(res, 200, store.updateSchema(proj.id, body.rules || [], auth.actor, ip));
        }
      }

      const validateMatch = pathname.match(/^\/api\/projects\/([^/]+)\/envs\/([^/]+)\/validate$/);
      if (method === 'POST' && validateMatch) {
        const proj = store._findProject(decodeURIComponent(validateMatch[1]));
        const env = decodeURIComponent(validateMatch[2]);
        requirePerm({ projectId: proj.id, env, permission: 'read' });
        return sendJson(res, 200, store.validateEnvSchema(proj.id, env));
      }

      // Leak & Hygiene Scanner (arbitrary raw .env text OR existing project/env)
      if (method === 'POST' && pathname === '/api/scanner/scan') {
        const body = await readJsonBody(req);
        if (body.projectId && body.env) {
          const proj = store._findProject(body.projectId);
          requirePerm({ projectId: proj.id, env: body.env, permission: 'read' });
          return sendJson(res, 200, store.scanProjectEnv(proj.id, body.env));
        }
        const parsed = parseDotenv(body.content || '');
        const scan = scanSecrets(parsed.entries, { envName: body.envName || '' });
        return sendJson(res, 200, { warnings: parsed.warnings, ...scan });
      }

      // Rotation Radar
      if (method === 'GET' && pathname === '/api/rotation-radar') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, store.getRotationRadar());
      }

      // Service Tokens
      if (method === 'GET' && pathname === '/api/tokens') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, { tokens: store.listTokens() });
      }

      if (method === 'POST' && pathname === '/api/tokens') {
        requirePerm({ permission: 'admin' });
        const body = await readJsonBody(req);
        return sendJson(res, 201, store.createToken(body, auth.actor, ip));
      }

      const tokDelMatch = pathname.match(/^\/api\/tokens\/([^/]+)$/);
      if (method === 'DELETE' && tokDelMatch) {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, store.revokeToken(decodeURIComponent(tokDelMatch[1]), auth.actor, ip));
      }

      // Ephemeral Shares (Authenticated management)
      if (method === 'GET' && pathname === '/api/shares') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, { shares: store.listShares() });
      }

      if (method === 'POST' && pathname === '/api/shares') {
        requirePerm({ permission: 'share' });
        const body = await readJsonBody(req);
        const created = store.createShare(body, auth.actor, ip);
        emitEvent('share.created', { shareId: created.id, title: created.title, maxViews: created.maxViews });
        return sendJson(res, 201, { ...created, sharePath: `/share/${created.id}` });
      }

      const shareDelMatch = pathname.match(/^\/api\/shares\/([^/]+)$/);
      if (method === 'DELETE' && shareDelMatch) {
        requirePerm({ permission: 'admin' });
        const burned = store.burnShare(decodeURIComponent(shareDelMatch[1]), 'MANUAL_BURN', auth.actor, ip);
        emitEvent('share.burned', { shareId: burned.id, reason: 'MANUAL_BURN' });
        return sendJson(res, 200, burned);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, { webhooks: store.listWebhooks() });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm({ permission: 'admin' });
        const body = await readJsonBody(req);
        const urlCheck = validateWebhookUrl(body.url, { allowPrivate: allowPrivateWebhooks });
        if (!urlCheck.ok) {
          return sendJson(res, 400, { error: urlCheck.reason, code: 'SSRF_BLOCKED' });
        }
        return sendJson(res, 201, store.createWebhook({ ...body, url: urlCheck.url }, auth.actor, ip));
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, store.deleteWebhook(decodeURIComponent(whDelMatch[1]), auth.actor, ip));
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, { deliveries: store.listWebhookDeliveries() });
      }

      // Audit Ledger
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm({ permission: 'admin' });
        const limit = Math.min(500, Math.max(1, Number(reqUrl.searchParams.get('limit') || 100)));
        const entries = store.state.auditLog.slice(-limit).reverse();
        return sendJson(res, 200, { total: store.state.auditLog.length, entries, verification: store.verifyAudit() });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, store.verifyAudit());
      }

      // Commercial Compliance Exports
      if (method === 'GET' && pathname === '/api/reports/compliance.html') {
        requirePerm({ permission: 'admin' });
        return sendText(res, 200, buildComplianceReportHtml(store), 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/reports/audit.csv') {
        requirePerm({ permission: 'admin' });
        return sendText(res, 200, buildAuditCsv(store.state.auditLog), 'text/csv; charset=utf-8', {
          'content-disposition': 'attachment; filename="envguard-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/reports/rotation.csv') {
        requirePerm({ permission: 'admin' });
        return sendText(res, 200, buildRotationCsv(store.getRotationRadar()), 'text/csv; charset=utf-8', {
          'content-disposition': 'attachment; filename="envguard-rotation-compliance.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/reports/forensic.json') {
        requirePerm({ permission: 'admin' });
        return sendJson(res, 200, buildForensicBundle(store), {
          'content-disposition': 'attachment; filename="envguard-forensic-bundle.json"'
        });
      }

      return sendJson(res, 404, { error: 'Endpoint not found' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || undefined
      });
    }
  });

  server._pendingWebhooks = new Set();
  server.store = store;
  server.adminApiKey = adminApiKey;
  server.flushWebhooks = async () => {
    await Promise.allSettled(Array.from(server._pendingWebhooks));
  };

  return server;
}

// Run standalone if invoked directly
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
  const port = Number(process.env.PORT || 4700);
  const host = process.env.HOST || '127.0.0.1';
  const server = createEnvGuardServer();
  server.listen(port, host, () => {
    console.log(`EnvGuard Zero-Knowledge .env Vault running at http://${host}:${port}`);
    console.log(`Admin API Key: ${server.adminApiKey}`);
  });
}
