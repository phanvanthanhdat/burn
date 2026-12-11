import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AuditLedgerStore } from './store.js';
import { SseHub } from './sse-hub.js';
import { verifyInclusionProof } from './merkle-chain.js';
import { redactPii } from './pii-redactor.js';
import { dispatchSiemStreams } from './siem-streamer.js';
import { runRetentionSweep } from './retention-engine.js';
import {
  authenticateRequest,
  authorizeAccess,
  createRateLimiter,
  signPortalToken,
  verifyPortalToken,
  validateWebhookUrl
} from './security.js';
import {
  renderPrometheusMetrics,
  exportEventsCsv,
  exportEventsNdjson,
  exportSoc2ReportHtml,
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

async function readRequestBody(req, maxBytes = 512 * 1024) {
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
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function parseJsonBody(req) {
  const raw = await readRequestBody(req);
  if (!raw || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    throw new Error('INVALID_JSON');
  }
}

function maskSiemStream(s, revealSecret = false) {
  return {
    ...s,
    secret: revealSecret ? s.secret : `${String(s.secret || '').slice(0, 10)}••••••••`,
    previousSecret: s.previousSecret ? (revealSecret ? s.previousSecret : '•••••••• (grace)') : null
  };
}

function serveStaticFile(res, relFile, { allowIframe = false } = {}) {
  const fullPath = path.resolve(PUBLIC_DIR, relFile);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Not found' });
  }
  const ext = path.extname(fullPath);
  const content = fs.readFileSync(fullPath);
  const headers = {
    'content-type': MIME_TYPES[ext] || 'application/octet-stream',
    'x-content-type-options': 'nosniff'
  };
  if (allowIframe) {
    res.removeHeader('x-frame-options');
  }
  res.writeHead(200, headers);
  res.end(content);
}

export function createServer(options = {}) {
  const port = options.port ?? Number(process.env.PORT || 4100);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const adminApiKey = options.adminApiKey || process.env.AUDITLEDGER_API_KEY || 'al_admin_dev_key_2026';
  const dataFile = options.dataFile ?? path.resolve(__dirname, '../data/auditledger-state.json');
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks ?? (process.env.AUDITLEDGER_ALLOW_PRIVATE_WEBHOOKS === 'true'));
  const seed = options.seed !== false;

  const store = new AuditLedgerStore(dataFile, { seed });
  const sseHub = new SseHub();
  const rateLimit = createRateLimiter({ windowMs: 60_000, max: options.rateLimitMax ?? 1000 });
  const startedAt = Date.now();

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'SAMEORIGIN');

    try {
      // ---- 1. HEALTH & PROMETHEUS METRICS ----
      if (method === 'GET' && pathname === '/health') {
        const metrics = store.computeOverviewMetrics('*');
        return sendJson(res, 200, {
          ok: true,
          service: 'auditledger',
          version: '1.0.0',
          uptimeSec: Math.round((Date.now() - startedAt) / 1000),
          tenants: metrics.totalTenants,
          events: metrics.totalEvents,
          allChainsValid: metrics.allChainsValid
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8', {
          'cache-control': 'no-cache'
        });
      }

      // ---- 2. STATIC UI & EMBEDDABLE CUSTOMER PORTAL ----
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html', { allowIframe: true });
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // ---- 3. ZERO-LEAKAGE EMBEDDABLE CUSTOMER PORTAL API (/api/portal/*) ----
      if (pathname.startsWith('/api/portal/')) {
        const clientIp = req.socket?.remoteAddress || 'unknown';
        const rl = rateLimit(`portal:${clientIp}`);
        if (!rl.allowed) {
          return sendJson(res, 429, { error: 'Rate limit exceeded', retryAfterSec: rl.retryAfterSec });
        }

        const portalToken = String(req.headers['x-portal-token'] || reqUrl.searchParams.get('token') || '').trim();
        const session = verifyPortalToken(portalToken, store.getPortalSigningSecret());
        if (!session.valid) {
          return sendJson(res, 401, { error: session.error });
        }

        const tenant = store.findTenantById(session.tenantId);
        if (!tenant) {
          return sendJson(res, 404, { error: 'Tenant not found' });
        }

        if (method === 'GET' && pathname === '/api/portal/events') {
          // Strict tenant isolation: ignore any tenantId query param from caller
          const result = store.queryEvents({
            tenantId: tenant.id,
            action: reqUrl.searchParams.get('action') || null,
            category: reqUrl.searchParams.get('category') || null,
            severity: reqUrl.searchParams.get('severity') || null,
            outcome: reqUrl.searchParams.get('outcome') || null,
            actor: reqUrl.searchParams.get('actor') || null,
            q: reqUrl.searchParams.get('q') || null,
            limit: reqUrl.searchParams.get('limit') || 100,
            offset: reqUrl.searchParams.get('offset') || 0
          });
          const verification = store.verifyTenant(tenant.id);
          return sendJson(res, 200, {
            tenant: {
              id: tenant.id,
              name: tenant.name,
              brandingName: session.brandingName || tenant.brandingName,
              brandingAccent: tenant.brandingAccent,
              retentionDays: tenant.retentionDays
            },
            session: {
              expiresAt: session.expiresAt,
              allowExport: session.allowExport
            },
            verification,
            ...result
          });
        }

        if (method === 'GET' && pathname === '/api/portal/verify') {
          return sendJson(res, 200, store.verifyTenant(tenant.id));
        }

        const portalProofMatch = pathname.match(/^\/api\/portal\/events\/([^/]+)\/proof$/);
        if (method === 'GET' && portalProofMatch) {
          const eventId = decodeURIComponent(portalProofMatch[1]);
          const ev = store.findEventById(eventId);
          // Zero cross-tenant leakage: return 404 even if event exists in another tenant
          if (!ev || ev.tenantId !== tenant.id) {
            return sendJson(res, 404, { error: 'Event not found in tenant ledger' });
          }
          const proof = store.getEventInclusionProof(ev.id);
          return sendJson(res, 200, {
            proof,
            verification: verifyInclusionProof(proof)
          });
        }

        if (method === 'GET' && pathname === '/api/portal/export.csv') {
          if (!session.allowExport) return sendJson(res, 403, { error: 'Export disabled for this portal session' });
          const { events } = store.queryEvents({ tenantId: tenant.id, limit: 500 });
          const csv = exportEventsCsv(events);
          return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
            'content-disposition': `attachment; filename="auditledger-${tenant.id}.csv"`
          });
        }

        if (method === 'GET' && pathname === '/api/portal/export.ndjson') {
          if (!session.allowExport) return sendJson(res, 403, { error: 'Export disabled for this portal session' });
          const format = reqUrl.searchParams.get('format') === 'cef' ? 'cef' : 'json';
          const { events } = store.queryEvents({ tenantId: tenant.id, limit: 500 });
          const body = exportEventsNdjson(events, { format });
          return sendText(res, 200, body, format === 'cef' ? 'text/plain; charset=utf-8' : 'application/x-ndjson; charset=utf-8', {
            'content-disposition': `attachment; filename="auditledger-${tenant.id}.${format === 'cef' ? 'cef' : 'ndjson'}"`
          });
        }

        return sendJson(res, 404, { error: `Unknown portal route: ${method} ${pathname}` });
      }

      // ---- 4. AUTHENTICATED CONTROL PLANE & INGESTION API (/api/*) ----
      if (pathname.startsWith('/api/')) {
        const auth = authenticateRequest(req, adminApiKey, store, reqUrl);
        if (!auth.authenticated) {
          return sendJson(res, 401, { error: auth.error });
        }

        const requireScope = (scope, tenantId = null) => {
          const check = authorizeAccess(auth, { scope, tenantId });
          if (!check.allowed) {
            sendJson(res, 403, { error: check.reason });
            return false;
          }
          return true;
        };

        const resolveTenantFilter = (requested) => {
          if (auth.tenantId && auth.tenantId !== '*') return auth.tenantId;
          return requested || null;
        };

        // SSE Live Stream
        if (method === 'GET' && pathname === '/api/stream') {
          if (!requireScope('read')) return;
          sseHub.subscribe(res, { tenantId: auth.tenantId || '*' });
          return;
        }

        // Overview KPIs
        if (method === 'GET' && pathname === '/api/overview') {
          if (!requireScope('read')) return;
          const scopeTenant = auth.tenantId || '*';
          const metrics = store.computeOverviewMetrics(scopeTenant);
          const recent = store.queryEvents({ tenantId: scopeTenant, limit: 15 }).events;
          const checkpoints = store.listCheckpoints(scopeTenant).slice(0, 8);
          return sendJson(res, 200, {
            metrics,
            recentEvents: recent,
            recentCheckpoints: checkpoints,
            sseClients: sseHub.size()
          });
        }

        // Tenants
        if (method === 'GET' && pathname === '/api/tenants') {
          if (!requireScope('read')) return;
          const list = store.listTenants().filter((t) => auth.tenantId === '*' || t.id === auth.tenantId);
          return sendJson(res, 200, { tenants: list });
        }
        if (method === 'POST' && pathname === '/api/tenants') {
          if (!requireScope('manage')) return;
          const body = await parseJsonBody(req);
          try {
            const tenant = store.createTenant(body);
            sseHub.broadcast('tenant.created', { tenant }, tenant.id);
            return sendJson(res, 201, { tenant });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }

        const tenantMatch = pathname.match(/^\/api\/tenants\/([^/]+)(?:\/(portal-session))?$/);
        if (tenantMatch) {
          const tid = decodeURIComponent(tenantMatch[1]);
          const sub = tenantMatch[2] || null;
          const existing = store.findTenantById(tid);
          if (!existing) return sendJson(res, 404, { error: 'Tenant not found' });

          if (method === 'PATCH' && !sub) {
            if (!requireScope('manage', tid)) return;
            const body = await parseJsonBody(req);
            const updated = store.updateTenant(tid, body);
            return sendJson(res, 200, { tenant: updated });
          }

          if (method === 'POST' && sub === 'portal-session') {
            if (!requireScope('manage', tid)) return;
            const body = await parseJsonBody(req);
            const signed = signPortalToken({
              tenantId: existing.id,
              ttlSec: body.ttlSec ?? 3600,
              allowExport: body.allowExport !== false,
              brandingName: body.brandingName || existing.brandingName
            }, store.getPortalSigningSecret());
            const origin = `http://${req.headers.host || `${host}:${port}`}`;
            const portalPath = `/portal?token=${encodeURIComponent(signed.token)}`;
            return sendJson(res, 201, {
              tenantId: existing.id,
              token: signed.token,
              expiresAt: signed.expiresAt,
              portalPath,
              portalUrl: `${origin}${portalPath}`
            });
          }
        }

        // Audit Events Ingestion & Query
        if (method === 'POST' && pathname === '/api/events') {
          const body = await parseJsonBody(req);
          const tid = String(body.tenantId || '').trim();
          if (!requireScope('ingest', tid || null)) return;
          try {
            const { event, deduplicated } = store.appendEvent(body);
            let siemDeliveries = [];
            if (!deduplicated) {
              sseHub.broadcast('audit.event', { event }, event.tenantId);
              siemDeliveries = await dispatchSiemStreams(store, 'audit.event', event, { allowPrivate: allowPrivateWebhooks });
            }
            return sendJson(res, deduplicated ? 200 : 201, {
              event,
              deduplicated,
              siemDeliveriesCount: siemDeliveries.length
            });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }

        if (method === 'POST' && pathname === '/api/events/batch') {
          const body = await parseJsonBody(req);
          const items = Array.isArray(body.events) ? body.events : [];
          if (items.length === 0 || items.length > 100) {
            return sendJson(res, 400, { error: 'events array must contain between 1 and 100 items' });
          }
          for (const item of items) {
            if (!requireScope('ingest', item?.tenantId || null)) return;
          }
          const created = [];
          let deduplicatedCount = 0;
          try {
            for (const item of items) {
              const { event, deduplicated } = store.appendEvent(item, { skipSave: true });
              if (deduplicated) deduplicatedCount += 1;
              else created.push(event);
            }
            store.save();
            for (const ev of created) {
              sseHub.broadcast('audit.event', { event: ev }, ev.tenantId);
              await dispatchSiemStreams(store, 'audit.event', ev, { allowPrivate: allowPrivateWebhooks });
            }
            return sendJson(res, 201, {
              ingested: created.length,
              deduplicated: deduplicatedCount,
              events: created
            });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }

        if (method === 'GET' && pathname === '/api/events') {
          if (!requireScope('read')) return;
          const reqTenant = reqUrl.searchParams.get('tenantId') || null;
          if (reqTenant && !requireScope('read', reqTenant)) return;
          const result = store.queryEvents({
            tenantId: resolveTenantFilter(reqTenant),
            action: reqUrl.searchParams.get('action') || null,
            category: reqUrl.searchParams.get('category') || null,
            severity: reqUrl.searchParams.get('severity') || null,
            outcome: reqUrl.searchParams.get('outcome') || null,
            actor: reqUrl.searchParams.get('actor') || null,
            targetId: reqUrl.searchParams.get('targetId') || null,
            from: reqUrl.searchParams.get('from') || null,
            to: reqUrl.searchParams.get('to') || null,
            q: reqUrl.searchParams.get('q') || null,
            limit: reqUrl.searchParams.get('limit') || 100,
            offset: reqUrl.searchParams.get('offset') || 0
          });
          return sendJson(res, 200, result);
        }

        const eventMatch = pathname.match(/^\/api\/events\/([^/]+)(?:\/(proof))?$/);
        if (method === 'GET' && eventMatch) {
          const eventId = decodeURIComponent(eventMatch[1]);
          const sub = eventMatch[2] || null;
          const ev = store.findEventById(eventId);
          if (!ev) return sendJson(res, 404, { error: 'Event not found' });
          if (!requireScope('read', ev.tenantId)) return;

          if (sub === 'proof') {
            const proof = store.getEventInclusionProof(ev.id);
            return sendJson(res, 200, {
              proof,
              verification: verifyInclusionProof(proof)
            });
          }
          return sendJson(res, 200, { event: ev });
        }

        // Verify any Merkle Inclusion Proof
        if (method === 'POST' && pathname === '/api/proofs/verify') {
          if (!requireScope('read')) return;
          const body = await parseJsonBody(req);
          const bundle = body.proof && typeof body.proof === 'object' && !Array.isArray(body.proof) ? body.proof : body;
          return sendJson(res, 200, verifyInclusionProof(bundle));
        }

        // Merkle Checkpoints & Chain Verification
        if (method === 'GET' && pathname === '/api/checkpoints') {
          if (!requireScope('read')) return;
          const reqTenant = reqUrl.searchParams.get('tenantId') || null;
          if (reqTenant && !requireScope('read', reqTenant)) return;
          return sendJson(res, 200, { checkpoints: store.listCheckpoints(resolveTenantFilter(reqTenant)) });
        }
        if (method === 'POST' && pathname === '/api/checkpoints') {
          const body = await parseJsonBody(req);
          const tid = String(body.tenantId || '').trim();
          if (!tid) return sendJson(res, 400, { error: 'tenantId is required' });
          if (!requireScope('manage', tid)) return;
          try {
            const cp = store.createCheckpoint(tid, auth.actor);
            sseHub.broadcast('checkpoint.created', { checkpoint: cp }, tid);
            return sendJson(res, 201, { checkpoint: cp });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }

        if (method === 'GET' && pathname === '/api/verify') {
          if (!requireScope('read')) return;
          const reqTenant = reqUrl.searchParams.get('tenantId') || null;
          if (reqTenant) {
            if (!requireScope('read', reqTenant)) return;
            const resVerify = store.verifyTenant(reqTenant);
            if (!resVerify) return sendJson(res, 404, { error: 'Tenant not found' });
            return sendJson(res, 200, resVerify);
          }
          const tenants = store.listTenants().filter((t) => auth.tenantId === '*' || t.id === auth.tenantId);
          const results = tenants.map((t) => store.verifyTenant(t.id));
          return sendJson(res, 200, {
            allValid: results.every((r) => r.valid),
            tenants: results
          });
        }

        // PII Redaction Rules & Live Preview
        if (method === 'POST' && pathname === '/api/pii-rules/preview') {
          if (!requireScope('read')) return;
          const body = await parseJsonBody(req);
          const rules = store.listPiiRules(body.tenantId || '*');
          const preview = redactPii(body.payload ?? {}, rules);
          return sendJson(res, 200, preview);
        }
        if (method === 'GET' && pathname === '/api/pii-rules') {
          if (!requireScope('read')) return;
          return sendJson(res, 200, { rules: store.listPiiRules(resolveTenantFilter(reqUrl.searchParams.get('tenantId'))) });
        }
        if (method === 'POST' && pathname === '/api/pii-rules') {
          if (!requireScope('manage')) return;
          const body = await parseJsonBody(req);
          try {
            const rule = store.createPiiRule(body);
            return sendJson(res, 201, { rule });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        const piiMatch = pathname.match(/^\/api\/pii-rules\/([^/]+)$/);
        if (piiMatch) {
          if (!requireScope('manage')) return;
          const id = decodeURIComponent(piiMatch[1]);
          if (method === 'PATCH') {
            const body = await parseJsonBody(req);
            const updated = store.updatePiiRule(id, body);
            if (!updated) return sendJson(res, 404, { error: 'PII rule not found' });
            return sendJson(res, 200, { rule: updated });
          }
          if (method === 'DELETE') {
            const ok = store.deletePiiRule(id);
            if (!ok) return sendJson(res, 404, { error: 'PII rule not found' });
            return sendJson(res, 200, { ok: true, deletedId: id });
          }
        }

        // Legal Holds & Retention Sweep
        if (method === 'GET' && pathname === '/api/legal-holds') {
          if (!requireScope('read')) return;
          return sendJson(res, 200, {
            legalHolds: store.listLegalHolds({ tenantId: resolveTenantFilter(reqUrl.searchParams.get('tenantId')) })
          });
        }
        if (method === 'POST' && pathname === '/api/legal-holds') {
          const body = await parseJsonBody(req);
          if (!requireScope('manage', body.tenantId || null)) return;
          try {
            const hold = store.createLegalHold(body, auth.actor);
            return sendJson(res, 201, { legalHold: hold });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        const holdMatch = pathname.match(/^\/api\/legal-holds\/([^/]+)(?:\/(release))?$/);
        if (holdMatch) {
          if (!requireScope('manage')) return;
          const id = decodeURIComponent(holdMatch[1]);
          const action = holdMatch[2] || null;
          if (method === 'POST' && action === 'release') {
            const released = store.releaseLegalHold(id, auth.actor);
            if (!released) return sendJson(res, 404, { error: 'Legal hold not found' });
            return sendJson(res, 200, { legalHold: released });
          }
          if (method === 'DELETE' && !action) {
            const ok = store.deleteLegalHold(id);
            if (!ok) return sendJson(res, 404, { error: 'Legal hold not found' });
            return sendJson(res, 200, { ok: true, deletedId: id });
          }
        }

        if (method === 'POST' && pathname === '/api/retention/sweep') {
          const body = await parseJsonBody(req);
          if (!requireScope('manage', body.tenantId || null)) return;
          const report = runRetentionSweep(store, {
            tenantId: resolveTenantFilter(body.tenantId || null),
            dryRun: body.dryRun !== false,
            nowIso: body.nowIso || null,
            actor: auth.actor
          });
          return sendJson(res, 200, { ok: true, report });
        }

        // SIEM Streams & Deliveries
        if (method === 'GET' && pathname === '/api/siem/deliveries') {
          if (!requireScope('read')) return;
          return sendJson(res, 200, { deliveries: store.listSiemDeliveries(80) });
        }
        if (method === 'GET' && pathname === '/api/siem/streams') {
          if (!requireScope('admin')) return;
          return sendJson(res, 200, { streams: store.listSiemStreams().map((s) => maskSiemStream(s, false)) });
        }
        if (method === 'POST' && pathname === '/api/siem/streams') {
          if (!requireScope('admin')) return;
          const body = await parseJsonBody(req);
          const urlCheck = validateWebhookUrl(body.url, { allowPrivate: allowPrivateWebhooks });
          if (!urlCheck.ok) {
            return sendJson(res, 400, { error: `SSRF Guard rejected SIEM URL: ${urlCheck.reason}` });
          }
          try {
            const created = store.createSiemStream({ ...body, url: urlCheck.url });
            return sendJson(res, 201, { stream: maskSiemStream(created, true) });
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        const siemMatch = pathname.match(/^\/api\/siem\/streams\/([^/]+)(?:\/(rotate-secret|test))?$/);
        if (siemMatch) {
          if (!requireScope('admin')) return;
          const id = decodeURIComponent(siemMatch[1]);
          const action = siemMatch[2] || null;
          const existing = store.findSiemStreamById(id);
          if (!existing) return sendJson(res, 404, { error: 'SIEM stream not found' });

          if (method === 'PATCH' && !action) {
            const body = await parseJsonBody(req);
            const updated = store.updateSiemStream(id, body);
            return sendJson(res, 200, { stream: maskSiemStream(updated, false) });
          }
          if (method === 'DELETE' && !action) {
            store.deleteSiemStream(id);
            return sendJson(res, 200, { ok: true, deletedId: id });
          }
          if (method === 'POST' && action === 'rotate-secret') {
            const body = await parseJsonBody(req);
            const rotated = store.rotateSiemSecret(id, body.graceHours ?? 24);
            return sendJson(res, 200, { stream: maskSiemStream(rotated, true) });
          }
          if (method === 'POST' && action === 'test') {
            const sample = store.queryEvents({ tenantId: existing.tenantId === '*' ? null : existing.tenantId, limit: 1 }).events[0] || null;
            const deliveries = await dispatchSiemStreams(store, 'siem.test', sample, {
              allowPrivate: allowPrivateWebhooks,
              streamIds: [id]
            });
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
          const body = await parseJsonBody(req);
          try {
            const issued = store.createToken(body);
            return sendJson(res, 201, issued);
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        const tokRevoke = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
        if (tokRevoke && method === 'POST') {
          if (!requireScope('admin')) return;
          const revoked = store.revokeToken(decodeURIComponent(tokRevoke[1]));
          if (!revoked) return sendJson(res, 404, { error: 'Token not found' });
          return sendJson(res, 200, { token: revoked });
        }

        // Exports
        if (method === 'GET' && pathname === '/api/export/events.csv') {
          const reqTenant = reqUrl.searchParams.get('tenantId') || null;
          if (!requireScope('export', reqTenant)) return;
          const { events } = store.queryEvents({ tenantId: resolveTenantFilter(reqTenant), limit: 500 });
          return sendText(res, 200, exportEventsCsv(events), 'text/csv; charset=utf-8', {
            'content-disposition': 'attachment; filename="auditledger-events.csv"'
          });
        }
        if (method === 'GET' && pathname === '/api/export/events.ndjson') {
          const reqTenant = reqUrl.searchParams.get('tenantId') || null;
          if (!requireScope('export', reqTenant)) return;
          const format = reqUrl.searchParams.get('format') === 'cef' ? 'cef' : 'json';
          const { events } = store.queryEvents({ tenantId: resolveTenantFilter(reqTenant), limit: 500 });
          return sendText(
            res,
            200,
            exportEventsNdjson(events, { format }),
            format === 'cef' ? 'text/plain; charset=utf-8' : 'application/x-ndjson; charset=utf-8',
            { 'content-disposition': `attachment; filename="auditledger-events.${format === 'cef' ? 'cef' : 'ndjson'}"` }
          );
        }
        if (method === 'GET' && pathname === '/api/export/soc2-report.html') {
          const reqTenant = reqUrl.searchParams.get('tenantId') || null;
          if (!requireScope('export', reqTenant)) return;
          const html = exportSoc2ReportHtml(store, resolveTenantFilter(reqTenant));
          return sendText(res, 200, html, 'text/html; charset=utf-8');
        }
        if (method === 'GET' && pathname === '/api/export/forensic-bundle') {
          if (!requireScope('admin')) return;
          const reqTenant = reqUrl.searchParams.get('tenantId') || null;
          const bundle = exportForensicBundle(store, reqTenant);
          return sendJson(res, 200, bundle, {
            'content-disposition': 'attachment; filename="auditledger-forensic-bundle.json"'
          });
        }

        return sendJson(res, 404, { error: `Unknown API route: ${method} ${pathname}` });
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      if (err?.message === 'PAYLOAD_TOO_LARGE') {
        return sendJson(res, 413, { error: 'Request payload exceeds 512KB limit' });
      }
      if (err?.message === 'INVALID_JSON') {
        return sendJson(res, 400, { error: 'Malformed JSON body' });
      }
      return sendJson(res, 500, { error: 'Internal server error', detail: err?.message });
    }
  });

  return {
    server,
    store,
    sseHub,
    adminApiKey,
    start() {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    stop() {
      sseHub.closeAll();
      return new Promise((resolve) => {
        server.close(() => resolve());
      });
    }
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
  const instance = createServer();
  instance.start().then(({ url }) => {
    console.log(`[AuditLedger] Server listening on ${url}`);
    console.log(`[AuditLedger] Security Operations Studio: ${url}/`);
    console.log(`[AuditLedger] Embeddable Customer Portal: ${url}/portal?token=<signed_token>`);
    console.log(`[AuditLedger] Prometheus Metrics: ${url}/metrics`);
  });
}
