import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { AtomicJsonStore } from './store.js';
import { SseHub } from './sse-hub.js';
import { createInitialState } from './seed.js';
import {
  appendAudit,
  decryptSecret,
  encryptSecret,
  generateApiToken,
  generateId,
  maskSecret,
  sha256Hex,
  timingSafeEqualStr,
  TOKEN_ROLES,
  validateOutboundUrl,
  verifyAuditChain
} from './security.js';
import {
  createTemplateVersion,
  escapeHtml,
  publishTemplateVersion,
  renderChannelContent
} from './template-engine.js';
import {
  applyOneClickUnsubscribe,
  createPreferencePortalUrl,
  sanitizeSubscriberForPortal,
  validateSubscriberPortalToken
} from './preference-engine.js';
import {
  bulkReplayDlq,
  cancelByKey,
  computeAnalytics,
  flushDigestBatch,
  replayDelivery,
  tickScheduler,
  triggerNotification
} from './orchestrator.js';
import {
  exportAnalyticsReportHtml,
  exportDeliveriesCsvBuffer,
  exportForensicBundle,
  exportPrometheusMetrics
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendHtml(res, statusCode, html) {
  res.writeHead(statusCode, {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(html);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8') {
  res.writeHead(statusCode, { 'Content-Type': contentType });
  res.end(text);
}

function readRawBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readBody(req) {
  const raw = await readRawBody(req);
  if (!raw.trim()) return {};
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(raw);
    const out = {};
    for (const [k, v] of params.entries()) out[k] = v;
    return out;
  }
  try {
    return JSON.parse(raw);
  } catch {
    const err = new Error('Invalid JSON request body');
    err.statusCode = 400;
    throw err;
  }
}

function sanitizeProviderForApi(p) {
  return {
    id: p.id,
    name: p.name,
    channel: p.channel,
    mode: p.mode || p.type || 'sandbox',
    priority: p.priority ?? 100,
    enabled: p.enabled !== false,
    endpointUrl: p.endpointUrl || '',
    simulateFailure: Boolean(p.simulateFailure),
    hasSecret: Boolean(p.secretEncrypted || p.signingSecret),
    hasSecondarySecret: Boolean(p.secondarySecretEncrypted),
    hasApiKey: Boolean(p.apiKeyEncrypted),
    secretHint: p.secretHint || (p.secretEncrypted ? 'aes256gcm:encrypted' : ''),
    circuitBreaker: p.circuitBreaker || { state: 'closed', consecutiveFailures: 0, threshold: 3, cooldownMs: 30000 },
    stats: p.stats || { sent: 0, failed: 0, failovers: 0 },
    lastError: p.lastError || null,
    lastSuccessAt: p.lastSuccessAt || null,
    lastFailureAt: p.lastFailureAt || null,
    createdAt: p.createdAt
  };
}

function sanitizeTokenForApi(t) {
  return {
    id: t.id,
    name: t.name,
    role: t.role,
    tokenPrefix: t.tokenPrefix,
    tenantId: t.tenantId || null,
    workflowAllowlist: t.workflowAllowlist || [],
    subscriberId: t.subscriberId || null,
    createdAt: t.createdAt,
    revokedAt: t.revokedAt || null
  };
}

export function createNotifyForgeServer(options = {}) {
  const port = Number(options.port ?? process.env.PORT ?? process.env.NOTIFYFORGE_PORT ?? 4016);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.resolve(__dirname, '..', 'data', 'notifyforge-state.json');
  const masterSecret = options.masterSecret || process.env.NOTIFYFORGE_MASTER_SECRET || 'notifyforge-master-secret-v1';
  const signingSecret = options.signingSecret || process.env.NOTIFYFORGE_SIGNING_SECRET || 'notifyforge-signing-secret-v1';
  const allowPrivateUrls = Boolean(options.allowPrivateUrls ?? (process.env.NOTIFYFORGE_ALLOW_PRIVATE_URLS === 'true'));
  const schedulerIntervalMs = Number(options.schedulerIntervalMs ?? 5000);
  const retryBaseDelayMs = Number(options.retryBaseDelayMs ?? 15000);

  const store = new AtomicJsonStore(dataFile, () => createInitialState(masterSecret));
  const state = store.load();
  const sseHub = new SseHub();

  const runtimeOptions = {
    allowPrivateUrls,
    signingSecret,
    masterSecret,
    baseUrl: options.baseUrl || `http://${host}:${port}`,
    retryBaseDelayMs,
    httpTimeoutMs: Number(options.httpTimeoutMs ?? 5000)
  };

  function authenticate(req, urlObj) {
    let rawToken = '';
    const authHeader = req.headers.authorization || '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      rawToken = authHeader.slice(7).trim();
    } else if (req.headers['x-api-key']) {
      rawToken = String(req.headers['x-api-key']).trim();
    } else if (urlObj.searchParams.get('apiKey')) {
      rawToken = String(urlObj.searchParams.get('apiKey')).trim();
    }
    if (!rawToken) return null;
    const hash = sha256Hex(rawToken);
    const matched = (state.tokens || []).find((t) => !t.revokedAt && timingSafeEqualStr(t.tokenHash, hash));
    return matched || null;
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      const err = new Error('Unauthorized: missing or invalid API token');
      err.statusCode = 401;
      throw err;
    }
    if (!allowedRoles.includes(auth.role)) {
      const err = new Error(`Forbidden: role '${auth.role}' lacks permission for this action`);
      err.statusCode = 403;
      throw err;
    }
  }

  function serveStatic(res, relPath) {
    const safeRel = relPath === '/' ? 'index.html' : relPath.replace(/^\/+/, '');
    const fullPath = path.resolve(PUBLIC_DIR, safeRel);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
      return false;
    }
    const ext = path.extname(fullPath).toLowerCase();
    const content = fs.readFileSync(fullPath);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache'
    });
    res.end(content);
    return true;
  }

  const server = http.createServer(async (req, res) => {
    // Update baseUrl dynamically if bound on ephemeral port 0
    if (server.address() && typeof server.address() === 'object' && !options.baseUrl) {
      runtimeOptions.baseUrl = `http://${host}:${server.address().port}`;
    }

    const urlObj = new URL(req.url || '/', runtimeOptions.baseUrl);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');

    try {
      // Public health endpoint
      if (method === 'GET' && pathname === '/health') {
        const analytics = computeAnalytics(state);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'notifyforge',
          version: '1.0.0',
          uptimeSec: Math.round(process.uptime()),
          deliveries: analytics.summary.totalDeliveries,
          dlq: analytics.summary.dlq,
          pendingDigests: analytics.summary.pendingDigests
        });
      }

      // Prometheus metrics (admin or observer)
      if (method === 'GET' && pathname === '/metrics') {
        const auth = authenticate(req, urlObj);
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
        return sendText(res, 200, exportPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Static pages
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        if (serveStatic(res, 'index.html')) return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        if (serveStatic(res, 'portal.html')) return;
      }
      if (method === 'GET' && /^\/(styles\.css|app\.js|portal\.js)$/.test(pathname)) {
        if (serveStatic(res, pathname)) return;
      }

      // RFC 8058 One-Click Unsubscribe
      if (pathname === '/unsubscribe') {
        const token = urlObj.searchParams.get('token') || '';
        const check = validateSubscriberPortalToken(token, signingSecret, state, 'unsubscribe');
        if (!check.valid) {
          if (method === 'POST') return sendJson(res, 401, { error: check.reason });
          return sendHtml(res, 401, `<!doctype html><html><body style="font-family:sans-serif;padding:40px"><h2>Unsubscribe Link Invalid or Expired</h2><p>Reason: ${escapeHtml(check.reason)}</p></body></html>`);
        }

        if (method === 'GET') {
          // Safe confirmation page: never mutate state on GET so email link scanners cannot auto-unsubscribe users
          const topicLabel = check.payload.topicKey ? `topic "${check.payload.topicKey}"` : 'all email notifications';
          return sendHtml(
            res,
            200,
            `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Unsubscribe — NotifyForge</title><style>body{font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:32px;max-width:440px;width:90%}button{background:#ef4444;color:#fff;border:none;border-radius:8px;padding:12px 20px;font-weight:600;cursor:pointer;width:100%;margin-top:16px}</style></head><body><div class="card"><h2>Confirm Unsubscribe</h2><p>Subscriber: <strong>${escapeHtml(check.subscriber.name || check.subscriber.subscriberId)}</strong></p><p>You are about to unsubscribe from <strong>${escapeHtml(topicLabel)}</strong> on email.</p><form method="POST" action="/unsubscribe?token=${encodeURIComponent(token)}"><input type="hidden" name="List-Unsubscribe" value="One-Click" /><button type="submit">Confirm One-Click Unsubscribe</button></form></div></body></html>`
          );
        }

        if (method === 'POST') {
          await readBody(req);
          const prefs = applyOneClickUnsubscribe(check.subscriber, check.payload.topicKey || null, 'email');
          appendAudit(state, {
            actor: `subscriber:${check.subscriber.subscriberId}`,
            action: 'subscriber.rfc8058_unsubscribe',
            resourceType: 'subscriber',
            resourceId: check.subscriber.subscriberId,
            tenantId: check.subscriber.tenantId || 'default',
            details: { topicKey: check.payload.topicKey || null, channel: 'email' }
          });
          store.save();
          return sendJson(res, 200, {
            ok: true,
            rfc8058: true,
            subscriberId: check.subscriber.subscriberId,
            topicKey: check.payload.topicKey || null,
            channel: 'email',
            preferences: prefs
          });
        }
      }

      // Zero-Leakage Signed Subscriber Preference & In-App Inbox Portal API (/api/portal/*)
      if (pathname.startsWith('/api/portal/')) {
        const token = urlObj.searchParams.get('token') || req.headers['x-portal-token'] || '';
        const check = validateSubscriberPortalToken(token, signingSecret, state, 'portal');
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Invalid or revoked portal token', reason: check.reason });
        }
        const sub = check.subscriber;

        if (method === 'GET' && pathname === '/api/portal/me') {
          return sendJson(res, 200, sanitizeSubscriberForPortal(sub, state.topics));
        }

        if (method === 'PATCH' && pathname === '/api/portal/preferences') {
          const body = await readBody(req);
          if (!sub.preferences) sub.preferences = { globalMute: false, channels: {}, topics: {}, quietHours: { enabled: false } };
          if (typeof body.globalMute === 'boolean') sub.preferences.globalMute = body.globalMute;
          if (body.channels && typeof body.channels === 'object') {
            sub.preferences.channels = { ...(sub.preferences.channels || {}), ...body.channels };
          }
          if (body.topics && typeof body.topics === 'object') {
            sub.preferences.topics = { ...(sub.preferences.topics || {}), ...body.topics };
          }
          if (body.quietHours && typeof body.quietHours === 'object') {
            sub.preferences.quietHours = { ...(sub.preferences.quietHours || {}), ...body.quietHours };
          }
          if (typeof body.timezone === 'string' && body.timezone.trim()) sub.timezone = body.timezone.trim();
          if (typeof body.locale === 'string' && body.locale.trim()) sub.locale = body.locale.trim();
          sub.updatedAt = new Date().toISOString();
          appendAudit(state, {
            actor: `portal:${sub.subscriberId}`,
            action: 'preferences.updated',
            resourceType: 'subscriber',
            resourceId: sub.subscriberId,
            tenantId: sub.tenantId || 'default',
            details: { globalMute: sub.preferences.globalMute, timezone: sub.timezone }
          });
          store.save();
          return sendJson(res, 200, sanitizeSubscriberForPortal(sub, state.topics));
        }

        if (method === 'GET' && pathname === '/api/portal/inbox') {
          const items = (state.inbox || []).filter((m) => m.subscriberId === sub.subscriberId && !m.archived);
          const unreadCount = items.filter((m) => !m.read).length;
          return sendJson(res, 200, { subscriberId: sub.subscriberId, unreadCount, items });
        }

        if (method === 'POST' && pathname === '/api/portal/inbox/read-all') {
          const nowIso = new Date().toISOString();
          let updated = 0;
          for (const m of state.inbox || []) {
            if (m.subscriberId === sub.subscriberId && !m.read) {
              m.read = true;
              m.readAt = nowIso;
              updated += 1;
            }
          }
          store.save();
          sseHub.emitInbox(sub.subscriberId, 'read_all', { updated });
          return sendJson(res, 200, { ok: true, updated });
        }

        const portalReadMatch = /^\/api\/portal\/inbox\/([^/]+)\/read$/.exec(pathname);
        if (method === 'POST' && portalReadMatch) {
          const msgId = decodeURIComponent(portalReadMatch[1]);
          const msg = (state.inbox || []).find((m) => m.id === msgId && m.subscriberId === sub.subscriberId);
          if (!msg) return sendJson(res, 404, { error: 'Inbox message not found' });
          msg.read = true;
          msg.readAt = new Date().toISOString();
          store.save();
          sseHub.emitInbox(sub.subscriberId, 'read', { id: msg.id });
          return sendJson(res, 200, { ok: true, message: msg });
        }

        return sendJson(res, 404, { error: 'Portal route not found' });
      }

      // Live Subscriber In-App Inbox SSE Stream (accepts either signed portal token or subscriber/admin API key)
      if (method === 'GET' && pathname === '/api/inbox/stream') {
        const portalToken = urlObj.searchParams.get('token');
        if (portalToken) {
          const check = validateSubscriberPortalToken(portalToken, signingSecret, state, 'portal');
          if (!check.valid) return sendJson(res, 401, { error: check.reason });
          sseHub.addInboxClient(check.subscriber.subscriberId, res);
          return;
        }
        const auth = authenticate(req, urlObj);
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SUBSCRIBER]);
        const targetSubId = urlObj.searchParams.get('subscriberId') || auth.subscriberId;
        if (!targetSubId) return sendJson(res, 400, { error: 'subscriberId is required' });
        if (auth.role === TOKEN_ROLES.SUBSCRIBER && auth.subscriberId && auth.subscriberId !== targetSubId) {
          return sendJson(res, 403, { error: 'Forbidden: subscriber token pinned to another subscriberId' });
        }
        sseHub.addInboxClient(targetSubId, res);
        return;
      }

      // Authenticated API routes
      if (pathname.startsWith('/api/')) {
        const auth = authenticate(req, urlObj);
        if (!auth) {
          return sendJson(res, 401, { error: 'Unauthorized: provide Bearer token or X-API-Key' });
        }
        const actor = `${auth.role}:${auth.name}`;

        if (method === 'GET' && pathname === '/api/auth/me') {
          return sendJson(res, 200, sanitizeTokenForApi(auth));
        }

        if (method === 'GET' && pathname === '/api/stream') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          sseHub.addAdminClient(res);
          return;
        }

        if (method === 'GET' && pathname === '/api/analytics') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER, TOKEN_ROLES.TRIGGER]);
          return sendJson(res, 200, computeAnalytics(state));
        }

        // Topics
        if (method === 'GET' && pathname === '/api/topics') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER, TOKEN_ROLES.TRIGGER]);
          return sendJson(res, 200, { topics: state.topics });
        }
        if (method === 'POST' && pathname === '/api/topics') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readBody(req);
          if (!body.key || !body.name) return sendJson(res, 400, { error: 'key and name are required' });
          if (state.topics.some((t) => t.key === body.key)) return sendJson(res, 409, { error: 'Topic key already exists' });
          const topic = {
            key: String(body.key).trim(),
            name: String(body.name).trim(),
            description: String(body.description || ''),
            critical: Boolean(body.critical),
            channels: Array.isArray(body.channels) && body.channels.length ? body.channels : ['in_app', 'email']
          };
          state.topics.push(topic);
          appendAudit(state, { actor, action: 'topic.created', resourceType: 'topic', resourceId: topic.key });
          store.save();
          return sendJson(res, 201, { topic });
        }

        // Workflows
        if (method === 'GET' && pathname === '/api/workflows') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER, TOKEN_ROLES.TRIGGER]);
          return sendJson(res, 200, { workflows: state.workflows });
        }
        if (method === 'POST' && pathname === '/api/workflows') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readBody(req);
          if (!body.key || !body.name || !body.templateKey) {
            return sendJson(res, 400, { error: 'key, name, and templateKey are required' });
          }
          if (state.workflows.some((w) => w.key === body.key)) {
            return sendJson(res, 409, { error: `Workflow '${body.key}' already exists` });
          }
          const now = new Date().toISOString();
          const wf = {
            key: String(body.key).trim(),
            name: String(body.name).trim(),
            topicKey: body.topicKey || body.key,
            templateKey: body.templateKey,
            channels: Array.isArray(body.channels) && body.channels.length ? body.channels : ['in_app', 'email'],
            critical: Boolean(body.critical),
            enabled: body.enabled !== false,
            maxRetries: Number(body.maxRetries ?? 3),
            digest: body.digest || { enabled: false },
            delay: body.delay || { delaySec: 0 },
            throttle: body.throttle || { limit: 0, windowSec: 60 },
            tenantId: body.tenantId || 'default',
            createdAt: now,
            updatedAt: now
          };
          state.workflows.push(wf);
          appendAudit(state, { actor, action: 'workflow.created', resourceType: 'workflow', resourceId: wf.key });
          store.save();
          return sendJson(res, 201, { workflow: wf });
        }
        const wfMatch = /^\/api\/workflows\/([^/]+)$/.exec(pathname);
        if (wfMatch) {
          const wfKey = decodeURIComponent(wfMatch[1]);
          const wf = state.workflows.find((w) => w.key === wfKey);
          if (!wf) return sendJson(res, 404, { error: 'Workflow not found' });
          if (method === 'PATCH') {
            requireRole(auth, [TOKEN_ROLES.ADMIN]);
            const body = await readBody(req);
            if (body.name !== undefined) wf.name = body.name;
            if (body.enabled !== undefined) wf.enabled = Boolean(body.enabled);
            if (body.critical !== undefined) wf.critical = Boolean(body.critical);
            if (Array.isArray(body.channels)) wf.channels = body.channels;
            if (body.templateKey !== undefined) wf.templateKey = body.templateKey;
            if (body.digest !== undefined) wf.digest = body.digest;
            if (body.delay !== undefined) wf.delay = body.delay;
            if (body.throttle !== undefined) wf.throttle = body.throttle;
            if (body.maxRetries !== undefined) wf.maxRetries = Number(body.maxRetries);
            wf.updatedAt = new Date().toISOString();
            appendAudit(state, { actor, action: 'workflow.updated', resourceType: 'workflow', resourceId: wf.key, details: { enabled: wf.enabled } });
            store.save();
            return sendJson(res, 200, { workflow: wf });
          }
          if (method === 'DELETE') {
            requireRole(auth, [TOKEN_ROLES.ADMIN]);
            state.workflows = state.workflows.filter((w) => w.key !== wfKey);
            appendAudit(state, { actor, action: 'workflow.deleted', resourceType: 'workflow', resourceId: wfKey });
            store.save();
            return sendJson(res, 200, { deleted: true, key: wfKey });
          }
        }

        // Templates + Versioning + Live Preview
        if (method === 'GET' && pathname === '/api/templates') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, { templates: state.templates });
        }
        if (method === 'POST' && pathname === '/api/templates') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readBody(req);
          if (!body.key || !body.name || !body.locales) {
            return sendJson(res, 400, { error: 'key, name, and locales are required' });
          }
          if (state.templates.some((t) => t.key === body.key)) {
            return sendJson(res, 409, { error: `Template '${body.key}' already exists` });
          }
          const now = new Date().toISOString();
          const tpl = {
            key: String(body.key).trim(),
            name: String(body.name).trim(),
            topicKey: body.topicKey || 'general',
            defaultLocale: body.defaultLocale || 'en',
            activeVersion: null,
            draftVersion: null,
            versions: [],
            createdAt: now,
            updatedAt: now
          };
          createTemplateVersion(tpl, {
            locales: body.locales,
            notes: body.notes || 'Initial version',
            actor,
            publish: body.publish !== false
          });
          state.templates.push(tpl);
          appendAudit(state, { actor, action: 'template.created', resourceType: 'template', resourceId: tpl.key });
          store.save();
          return sendJson(res, 201, { template: tpl });
        }

        const tplVerMatch = /^\/api\/templates\/([^/]+)\/versions$/.exec(pathname);
        if (method === 'POST' && tplVerMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const tplKey = decodeURIComponent(tplVerMatch[1]);
          const tpl = state.templates.find((t) => t.key === tplKey);
          if (!tpl) return sendJson(res, 404, { error: 'Template not found' });
          const body = await readBody(req);
          if (!body.locales) return sendJson(res, 400, { error: 'locales object is required' });
          const ver = createTemplateVersion(tpl, {
            locales: body.locales,
            notes: body.notes || '',
            actor,
            publish: Boolean(body.publish)
          });
          appendAudit(state, { actor, action: 'template.version_created', resourceType: 'template', resourceId: tpl.key, details: { version: ver.version, publish: Boolean(body.publish) } });
          store.save();
          return sendJson(res, 201, { template: tpl, version: ver });
        }

        const tplPubMatch = /^\/api\/templates\/([^/]+)\/publish$/.exec(pathname);
        if (method === 'POST' && tplPubMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const tplKey = decodeURIComponent(tplPubMatch[1]);
          const tpl = state.templates.find((t) => t.key === tplKey);
          if (!tpl) return sendJson(res, 404, { error: 'Template not found' });
          const body = await readBody(req);
          const targetVer = body.version ?? tpl.draftVersion;
          if (!targetVer) return sendJson(res, 400, { error: 'version is required' });
          const published = publishTemplateVersion(tpl, targetVer);
          appendAudit(state, { actor, action: 'template.version_published', resourceType: 'template', resourceId: tpl.key, details: { version: published.version } });
          store.save();
          return sendJson(res, 200, { template: tpl, published });
        }

        const tplPrevMatch = /^\/api\/templates\/([^/]+)\/preview$/.exec(pathname);
        if (method === 'POST' && tplPrevMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          const tplKey = decodeURIComponent(tplPrevMatch[1]);
          const tpl = state.templates.find((t) => t.key === tplKey);
          if (!tpl) return sendJson(res, 404, { error: 'Template not found' });
          const body = await readBody(req);
          const channel = body.channel || 'email';
          const locale = body.locale || tpl.defaultLocale || 'en';
          const result = renderChannelContent(tpl, channel, body.payload || {}, locale, Boolean(body.useDraft));
          return sendJson(res, 200, result);
        }

        // Subscribers, Preferences, Portal Links, Token Revocation & In-App Inbox
        if (method === 'GET' && pathname === '/api/subscribers') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, { subscribers: state.subscribers });
        }
        if (method === 'POST' && pathname === '/api/subscribers') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.TRIGGER]);
          const body = await readBody(req);
          if (!body.subscriberId) return sendJson(res, 400, { error: 'subscriberId is required' });
          const now = new Date().toISOString();
          let sub = state.subscribers.find((s) => s.subscriberId === body.subscriberId);
          const isNew = !sub;
          if (!sub) {
            sub = {
              subscriberId: String(body.subscriberId).trim(),
              tenantId: body.tenantId || auth.tenantId || 'default',
              name: body.name || body.subscriberId,
              email: body.email || '',
              phone: body.phone || '',
              slackWebhookUrl: body.slackWebhookUrl || '',
              discordWebhookUrl: body.discordWebhookUrl || '',
              webhookUrl: body.webhookUrl || '',
              locale: body.locale || 'en',
              timezone: body.timezone || 'UTC',
              tokenVersion: 1,
              attributes: body.attributes || {},
              preferences: body.preferences || {
                globalMute: false,
                channels: { in_app: true, email: true, slack: true, discord: true, webhook: true, sms: true },
                topics: {},
                quietHours: { enabled: false, start: '22:00', end: '07:00', mode: 'defer', days: [0, 1, 2, 3, 4, 5, 6] }
              },
              createdAt: now,
              updatedAt: now
            };
            state.subscribers.push(sub);
          } else {
            if (body.name !== undefined) sub.name = body.name;
            if (body.email !== undefined) sub.email = body.email;
            if (body.phone !== undefined) sub.phone = body.phone;
            if (body.slackWebhookUrl !== undefined) sub.slackWebhookUrl = body.slackWebhookUrl;
            if (body.discordWebhookUrl !== undefined) sub.discordWebhookUrl = body.discordWebhookUrl;
            if (body.webhookUrl !== undefined) sub.webhookUrl = body.webhookUrl;
            if (body.locale !== undefined) sub.locale = body.locale;
            if (body.timezone !== undefined) sub.timezone = body.timezone;
            if (body.attributes !== undefined) sub.attributes = { ...(sub.attributes || {}), ...body.attributes };
            if (body.preferences !== undefined) sub.preferences = { ...(sub.preferences || {}), ...body.preferences };
            sub.updatedAt = now;
          }
          appendAudit(state, { actor, action: isNew ? 'subscriber.created' : 'subscriber.updated', resourceType: 'subscriber', resourceId: sub.subscriberId });
          store.save();
          return sendJson(res, isNew ? 201 : 200, { subscriber: sub });
        }

        const subPrefMatch = /^\/api\/subscribers\/([^/]+)\/preferences$/.exec(pathname);
        if (subPrefMatch) {
          const subId = decodeURIComponent(subPrefMatch[1]);
          if (auth.role === TOKEN_ROLES.SUBSCRIBER && auth.subscriberId && auth.subscriberId !== subId) {
            return sendJson(res, 403, { error: 'Forbidden: cannot access another subscriber preferences' });
          }
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SUBSCRIBER, TOKEN_ROLES.OBSERVER]);
          const sub = state.subscribers.find((s) => s.subscriberId === subId);
          if (!sub) return sendJson(res, 404, { error: 'Subscriber not found' });
          if (method === 'GET') {
            return sendJson(res, 200, { subscriberId: sub.subscriberId, timezone: sub.timezone, locale: sub.locale, preferences: sub.preferences });
          }
          if (method === 'PATCH') {
            requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SUBSCRIBER]);
            const body = await readBody(req);
            if (!sub.preferences) sub.preferences = { globalMute: false, channels: {}, topics: {}, quietHours: { enabled: false } };
            if (typeof body.globalMute === 'boolean') sub.preferences.globalMute = body.globalMute;
            if (body.channels && typeof body.channels === 'object') {
              sub.preferences.channels = { ...(sub.preferences.channels || {}), ...body.channels };
            }
            if (body.topics && typeof body.topics === 'object') {
              sub.preferences.topics = { ...(sub.preferences.topics || {}), ...body.topics };
            }
            if (body.quietHours && typeof body.quietHours === 'object') {
              sub.preferences.quietHours = { ...(sub.preferences.quietHours || {}), ...body.quietHours };
            }
            if (typeof body.timezone === 'string') sub.timezone = body.timezone;
            if (typeof body.locale === 'string') sub.locale = body.locale;
            sub.updatedAt = new Date().toISOString();
            appendAudit(state, { actor, action: 'preferences.updated', resourceType: 'subscriber', resourceId: sub.subscriberId });
            store.save();
            return sendJson(res, 200, { subscriber: sub });
          }
        }

        const subPortalMatch = /^\/api\/subscribers\/([^/]+)\/portal-link$/.exec(pathname);
        if (method === 'POST' && subPortalMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.TRIGGER]);
          const subId = decodeURIComponent(subPortalMatch[1]);
          const sub = state.subscribers.find((s) => s.subscriberId === subId);
          if (!sub) return sendJson(res, 404, { error: 'Subscriber not found' });
          const body = await readBody(req);
          const ttlSec = Math.max(60, Number(body.ttlSec) || 86400 * 7);
          const link = createPreferencePortalUrl({ baseUrl: runtimeOptions.baseUrl, subscriber: sub, signingSecret, ttlSec });
          return sendJson(res, 200, { subscriberId: sub.subscriberId, ...link, ttlSec });
        }

        const subRevokeMatch = /^\/api\/subscribers\/([^/]+)\/revoke-tokens$/.exec(pathname);
        if (method === 'POST' && subRevokeMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const subId = decodeURIComponent(subRevokeMatch[1]);
          const sub = state.subscribers.find((s) => s.subscriberId === subId);
          if (!sub) return sendJson(res, 404, { error: 'Subscriber not found' });
          sub.tokenVersion = (sub.tokenVersion || 1) + 1;
          sub.updatedAt = new Date().toISOString();
          appendAudit(state, { actor, action: 'subscriber.tokens_revoked', resourceType: 'subscriber', resourceId: sub.subscriberId, details: { tokenVersion: sub.tokenVersion } });
          store.save();
          return sendJson(res, 200, { ok: true, subscriberId: sub.subscriberId, tokenVersion: sub.tokenVersion });
        }

        const subInboxMatch = /^\/api\/subscribers\/([^/]+)\/inbox$/.exec(pathname);
        if (method === 'GET' && subInboxMatch) {
          const subId = decodeURIComponent(subInboxMatch[1]);
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SUBSCRIBER, TOKEN_ROLES.OBSERVER]);
          if (auth.role === TOKEN_ROLES.SUBSCRIBER && auth.subscriberId && auth.subscriberId !== subId) {
            return sendJson(res, 403, { error: 'Forbidden: subscriber token pinned to another subscriber' });
          }
          const items = (state.inbox || []).filter((m) => m.subscriberId === subId && !m.archived);
          return sendJson(res, 200, { subscriberId: subId, unreadCount: items.filter((m) => !m.read).length, items });
        }

        const subReadAllMatch = /^\/api\/subscribers\/([^/]+)\/inbox\/read-all$/.exec(pathname);
        if (method === 'POST' && subReadAllMatch) {
          const subId = decodeURIComponent(subReadAllMatch[1]);
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SUBSCRIBER]);
          if (auth.role === TOKEN_ROLES.SUBSCRIBER && auth.subscriberId && auth.subscriberId !== subId) {
            return sendJson(res, 403, { error: 'Forbidden: cross-subscriber inbox mutation blocked' });
          }
          const nowIso = new Date().toISOString();
          let updated = 0;
          for (const m of state.inbox || []) {
            if (m.subscriberId === subId && !m.read) {
              m.read = true;
              m.readAt = nowIso;
              updated += 1;
            }
          }
          store.save();
          sseHub.emitInbox(subId, 'read_all', { updated });
          return sendJson(res, 200, { ok: true, updated });
        }

        const subMsgActionMatch = /^\/api\/subscribers\/([^/]+)\/inbox\/([^/]+)\/(read|archive)$/.exec(pathname);
        if (method === 'POST' && subMsgActionMatch) {
          const subId = decodeURIComponent(subMsgActionMatch[1]);
          const msgId = decodeURIComponent(subMsgActionMatch[2]);
          const act = subMsgActionMatch[3];
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.SUBSCRIBER]);
          if (auth.role === TOKEN_ROLES.SUBSCRIBER && auth.subscriberId && auth.subscriberId !== subId) {
            return sendJson(res, 403, { error: 'Forbidden: cross-subscriber inbox mutation blocked' });
          }
          const msg = (state.inbox || []).find((m) => m.id === msgId && m.subscriberId === subId);
          if (!msg) return sendJson(res, 404, { error: 'Message not found' });
          if (act === 'read') {
            msg.read = true;
            msg.readAt = new Date().toISOString();
          } else {
            msg.archived = true;
          }
          store.save();
          sseHub.emitInbox(subId, act, { id: msg.id });
          return sendJson(res, 200, { ok: true, message: msg });
        }

        // Providers + Failover + Circuit Breaker + Secret Rotation
        if (method === 'GET' && pathname === '/api/providers') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, { providers: (state.providers || []).map(sanitizeProviderForApi) });
        }
        if (method === 'POST' && pathname === '/api/providers') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readBody(req);
          if (!body.name || !body.channel) return sendJson(res, 400, { error: 'name and channel are required' });
          const mode = body.mode === 'http' ? 'http' : 'sandbox';
          if (mode === 'http' && body.endpointUrl) {
            const urlCheck = await validateOutboundUrl(body.endpointUrl, { allowPrivate: allowPrivateUrls, resolveDns: false });
            if (!urlCheck.ok) {
              return sendJson(res, 400, { error: `SSRF guard blocked endpointUrl: ${urlCheck.reason}`, code: 'SSRF_BLOCKED' });
            }
          }
          const id = body.id || generateId('prv');
          const provider = {
            id,
            name: String(body.name).trim(),
            channel: String(body.channel).trim(),
            mode,
            priority: Number(body.priority ?? 10),
            enabled: body.enabled !== false,
            endpointUrl: body.endpointUrl || '',
            simulateFailure: Boolean(body.simulateFailure),
            secretEncrypted: body.signingSecret ? encryptSecret(body.signingSecret, masterSecret, `provider:${id}`) : null,
            secondarySecretEncrypted: null,
            apiKeyEncrypted: body.apiKey ? encryptSecret(body.apiKey, masterSecret, `provider:${id}:key`) : null,
            secretHint: body.signingSecret ? maskSecret(body.signingSecret) : '',
            circuitBreaker: {
              state: 'closed',
              consecutiveFailures: 0,
              openUntilMs: null,
              threshold: Number(body.circuitThreshold ?? 3),
              cooldownMs: Number(body.circuitCooldownMs ?? 30000)
            },
            stats: { sent: 0, failed: 0, failovers: 0 },
            createdAt: new Date().toISOString()
          };
          state.providers.push(provider);
          appendAudit(state, { actor, action: 'provider.created', resourceType: 'provider', resourceId: provider.id, details: { channel: provider.channel, mode: provider.mode } });
          store.save();
          return sendJson(res, 201, { provider: sanitizeProviderForApi(provider) });
        }

        const prvMatch = /^\/api\/providers\/([^/]+)$/.exec(pathname);
        if (prvMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const prvId = decodeURIComponent(prvMatch[1]);
          const prv = state.providers.find((p) => p.id === prvId);
          if (!prv) return sendJson(res, 404, { error: 'Provider not found' });
          if (method === 'PATCH') {
            const body = await readBody(req);
            if (body.endpointUrl !== undefined && (body.mode === 'http' || prv.mode === 'http') && body.endpointUrl) {
              const urlCheck = await validateOutboundUrl(body.endpointUrl, { allowPrivate: allowPrivateUrls, resolveDns: false });
              if (!urlCheck.ok) {
                return sendJson(res, 400, { error: `SSRF guard blocked endpointUrl: ${urlCheck.reason}`, code: 'SSRF_BLOCKED' });
              }
            }
            if (body.name !== undefined) prv.name = body.name;
            if (body.mode !== undefined) prv.mode = body.mode;
            if (body.priority !== undefined) prv.priority = Number(body.priority);
            if (body.enabled !== undefined) prv.enabled = Boolean(body.enabled);
            if (body.endpointUrl !== undefined) prv.endpointUrl = body.endpointUrl;
            if (body.simulateFailure !== undefined) prv.simulateFailure = Boolean(body.simulateFailure);
            if (body.signingSecret) {
              prv.secretEncrypted = encryptSecret(body.signingSecret, masterSecret, `provider:${prv.id}`);
              prv.secretHint = maskSecret(body.signingSecret);
            }
            if (body.apiKey) {
              prv.apiKeyEncrypted = encryptSecret(body.apiKey, masterSecret, `provider:${prv.id}:key`);
            }
            appendAudit(state, { actor, action: 'provider.updated', resourceType: 'provider', resourceId: prv.id });
            store.save();
            return sendJson(res, 200, { provider: sanitizeProviderForApi(prv) });
          }
          if (method === 'DELETE') {
            state.providers = state.providers.filter((p) => p.id !== prvId);
            appendAudit(state, { actor, action: 'provider.deleted', resourceType: 'provider', resourceId: prvId });
            store.save();
            return sendJson(res, 200, { deleted: true, id: prvId });
          }
        }

        const prvResetMatch = /^\/api\/providers\/([^/]+)\/reset-circuit$/.exec(pathname);
        if (method === 'POST' && prvResetMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const prv = state.providers.find((p) => p.id === decodeURIComponent(prvResetMatch[1]));
          if (!prv) return sendJson(res, 404, { error: 'Provider not found' });
          prv.circuitBreaker = {
            ...(prv.circuitBreaker || { threshold: 3, cooldownMs: 30000 }),
            state: 'closed',
            consecutiveFailures: 0,
            openUntilMs: null
          };
          appendAudit(state, { actor, action: 'provider.circuit_reset', resourceType: 'provider', resourceId: prv.id });
          store.save();
          return sendJson(res, 200, { provider: sanitizeProviderForApi(prv) });
        }

        const prvRotateMatch = /^\/api\/providers\/([^/]+)\/rotate-secret$/.exec(pathname);
        if (method === 'POST' && prvRotateMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const prv = state.providers.find((p) => p.id === decodeURIComponent(prvRotateMatch[1]));
          if (!prv) return sendJson(res, 404, { error: 'Provider not found' });
          const body = await readBody(req);
          const newSecret = body.newSecret || `nf_whsec_${generateId('rot')}`;
          // Preserve previous primary as secondary re-encrypted under its dedicated AAD
          if (prv.secretEncrypted) {
            const oldPlain = decryptSecret(prv.secretEncrypted, masterSecret, `provider:${prv.id}`);
            prv.secondarySecretEncrypted = encryptSecret(oldPlain, masterSecret, `provider:${prv.id}:sec`);
          }
          prv.secretEncrypted = encryptSecret(newSecret, masterSecret, `provider:${prv.id}`);
          prv.secretHint = maskSecret(newSecret);
          appendAudit(state, { actor, action: 'provider.secret_rotated', resourceType: 'provider', resourceId: prv.id });
          store.save();
          return sendJson(res, 200, { provider: sanitizeProviderForApi(prv), newSecret });
        }

        // Trigger, Cancel & Scheduler Tick
        if (method === 'POST' && pathname === '/api/trigger') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.TRIGGER]);
          const body = await readBody(req);
          if (
            auth.role === TOKEN_ROLES.TRIGGER &&
            Array.isArray(auth.workflowAllowlist) &&
            auth.workflowAllowlist.length > 0 &&
            !auth.workflowAllowlist.includes(body.workflowKey)
          ) {
            return sendJson(res, 403, { error: `Token is not authorized for workflow '${body.workflowKey}'` });
          }
          const nowMs = body.simulatedNowMs ? Number(body.simulatedNowMs) : Date.now();
          const result = await triggerNotification(state, body, { sseHub, runtimeOptions, actor, nowMs });
          store.save();
          return sendJson(res, result.deduplicated ? 200 : 202, result);
        }

        if (method === 'POST' && pathname === '/api/cancel') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.TRIGGER]);
          const body = await readBody(req);
          const resCancel = cancelByKey(state, body.cancellationKey, { actor });
          store.save();
          return sendJson(res, 200, resCancel);
        }

        if (method === 'POST' && pathname === '/api/scheduler/tick') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readBody(req);
          const nowMs = body.simulatedNowMs ? Number(body.simulatedNowMs) : Date.now();
          const result = await tickScheduler(state, { sseHub, runtimeOptions, nowMs });
          store.save();
          return sendJson(res, 200, result);
        }

        // Digests
        if (method === 'GET' && pathname === '/api/digests') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, { digests: state.digests, scheduledNotifications: state.scheduledNotifications });
        }
        const digFlushMatch = /^\/api\/digests\/([^/]+)\/flush$/.exec(pathname);
        if (method === 'POST' && digFlushMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const batch = state.digests.find((d) => d.id === decodeURIComponent(digFlushMatch[1]));
          if (!batch) return sendJson(res, 404, { error: 'Digest batch not found' });
          const resFlush = await flushDigestBatch(state, batch, { sseHub, runtimeOptions, actor });
          store.save();
          return sendJson(res, 200, resFlush);
        }

        // Deliveries & DLQ Replay
        if (method === 'GET' && pathname === '/api/deliveries') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          const statusFilter = urlObj.searchParams.get('status');
          const channelFilter = urlObj.searchParams.get('channel');
          const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit')) || 100));
          let list = state.deliveries || [];
          if (statusFilter) list = list.filter((d) => d.status === statusFilter);
          if (channelFilter) list = list.filter((d) => d.channel === channelFilter);
          return sendJson(res, 200, { total: list.length, deliveries: list.slice(0, limit) });
        }

        const dlvReplayMatch = /^\/api\/deliveries\/([^/]+)\/replay$/.exec(pathname);
        if (method === 'POST' && dlvReplayMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const resReplay = await replayDelivery(state, decodeURIComponent(dlvReplayMatch[1]), { sseHub, runtimeOptions, actor });
          store.save();
          return sendJson(res, 200, resReplay);
        }

        if (method === 'POST' && pathname === '/api/dlq/replay') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readBody(req);
          const resBulk = await bulkReplayDlq(state, body, { sseHub, runtimeOptions, actor });
          store.save();
          return sendJson(res, 200, resBulk);
        }

        // Sandbox Sink Inspector
        if (method === 'GET' && pathname === '/api/sandbox') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, { items: state.sandboxSink || [] });
        }
        if (method === 'DELETE' && pathname === '/api/sandbox') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          state.sandboxSink = [];
          store.save();
          return sendJson(res, 200, { cleared: true });
        }

        // Scoped RBAC API Tokens
        if (method === 'GET' && pathname === '/api/tokens') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          return sendJson(res, 200, { tokens: (state.tokens || []).map(sanitizeTokenForApi) });
        }
        if (method === 'POST' && pathname === '/api/tokens') {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const body = await readBody(req);
          const role = Object.values(TOKEN_ROLES).includes(body.role) ? body.role : TOKEN_ROLES.TRIGGER;
          const generated = generateApiToken(role);
          const record = {
            id: generateId('tok'),
            name: body.name || `${role}-token`,
            role,
            tokenHash: generated.tokenHash,
            tokenPrefix: generated.tokenPrefix,
            tenantId: body.tenantId || 'default',
            workflowAllowlist: Array.isArray(body.workflowAllowlist) ? body.workflowAllowlist : [],
            subscriberId: body.subscriberId || null,
            createdAt: new Date().toISOString(),
            revokedAt: null
          };
          state.tokens.push(record);
          appendAudit(state, { actor, action: 'token.created', resourceType: 'token', resourceId: record.id, details: { role } });
          store.save();
          return sendJson(res, 201, { token: generated.token, record: sanitizeTokenForApi(record) });
        }
        const tokDelMatch = /^\/api\/tokens\/([^/]+)$/.exec(pathname);
        if (method === 'DELETE' && tokDelMatch) {
          requireRole(auth, [TOKEN_ROLES.ADMIN]);
          const tok = state.tokens.find((t) => t.id === decodeURIComponent(tokDelMatch[1]));
          if (!tok) return sendJson(res, 404, { error: 'Token not found' });
          tok.revokedAt = new Date().toISOString();
          appendAudit(state, { actor, action: 'token.revoked', resourceType: 'token', resourceId: tok.id });
          store.save();
          return sendJson(res, 200, { revoked: true, id: tok.id });
        }

        // Audit Chain & Commercial Exports
        if (method === 'GET' && pathname === '/api/audit') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit')) || 100));
          return sendJson(res, 200, {
            verification: verifyAuditChain(state.auditLogs),
            logs: [...(state.auditLogs || [])].reverse().slice(0, limit)
          });
        }
        if (method === 'GET' && pathname === '/api/audit/verify') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, verifyAuditChain(state.auditLogs));
        }
        if (method === 'GET' && pathname === '/api/exports/deliveries.csv') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          const buf = exportDeliveriesCsvBuffer(state);
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': 'attachment; filename="notifyforge-deliveries.csv"',
            'Content-Length': buf.length
          });
          res.end(buf);
          return;
        }
        if (method === 'GET' && pathname === '/api/exports/report.html') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendHtml(res, 200, exportAnalyticsReportHtml(state));
        }
        if (method === 'GET' && pathname === '/api/exports/forensic.json') {
          requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.OBSERVER]);
          return sendJson(res, 200, exportForensicBundle(state));
        }

        return sendJson(res, 404, { error: `API route not found: ${method} ${pathname}` });
      }

      return sendJson(res, 404, { error: 'Not Found' });
    } catch (err) {
      const code = err.statusCode || 500;
      return sendJson(res, code, { error: err.message || 'Internal Server Error', code: err.code || undefined });
    }
  });

  let schedulerTimer = null;

  function start() {
    return new Promise((resolve) => {
      server.listen(port, host, () => {
        const addr = server.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : port;
        if (!options.baseUrl) {
          runtimeOptions.baseUrl = `http://${host}:${actualPort}`;
        }
        if (schedulerIntervalMs > 0) {
          schedulerTimer = setInterval(() => {
            tickScheduler(state, { sseHub, runtimeOptions })
              .then((res) => {
                if (res.flushedDigests || res.executedScheduled || res.releasedDeferred || res.retriedDeliveries) {
                  store.save();
                }
              })
              .catch(() => {});
          }, schedulerIntervalMs);
          if (typeof schedulerTimer.unref === 'function') {
            schedulerTimer.unref();
          }
        }
        resolve({ port: actualPort, host, baseUrl: runtimeOptions.baseUrl });
      });
    });
  }

  function stop() {
    return new Promise((resolve) => {
      if (schedulerTimer) {
        clearInterval(schedulerTimer);
        schedulerTimer = null;
      }
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      server.close(() => resolve());
    });
  }

  return { server, state, store, sseHub, runtimeOptions, start, stop };
}

// Run standalone if invoked directly
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const instance = createNotifyForgeServer();
  instance.start().then(({ baseUrl }) => {
    console.log(`[NotifyForge] Running on ${baseUrl}`);
    console.log(`[NotifyForge] Operations Studio: ${baseUrl}/`);
    console.log(`[NotifyForge] Default Admin Key: ${process.env.NOTIFYFORGE_ADMIN_KEY || 'nf_adm_demo_master_key_2026'}`);
  });
}
