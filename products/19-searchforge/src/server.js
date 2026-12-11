import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { AtomicJsonStore } from './store.js';
import { SseHub } from './sse-hub.js';
import { SearchEngine } from './search-engine.js';
import { AnalyticsEngine } from './analytics-engine.js';
import { WebhookEngine } from './webhook-engine.js';
import { buildSeedState } from './seed.js';
import {
  sha256Hex,
  randomId,
  timingSafeEqualStr,
  generateApiKey,
  issueSecuredSearchToken,
  verifySecuredSearchToken,
  RateLimiter,
  appendAuditEntry,
  verifyAuditChain
} from './security.js';
import {
  exportAnalyticsCsv,
  exportIndexDocumentsCsv,
  exportExecutiveReportHtml,
  exportPrometheusMetrics,
  exportForensicBundle
} from './exporters.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function readJsonBody(req, maxBytes = 5 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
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
        const err = new Error('Invalid JSON request body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

export function createSearchForgeServer(options = {}) {
  const adminToken = options.adminToken || process.env.SEARCHFORGE_ADMIN_TOKEN || 'sf_adm_demo_admin_token_2026';
  const demoPublicKey = options.demoPublicKey || process.env.SEARCHFORGE_DEMO_PUBLIC_KEY || 'sf_pub_demo_public_search_key_2026';
  const masterSecret = options.masterSecret || process.env.SEARCHFORGE_MASTER_SECRET || 'searchforge-master-kek-2026';
  const portalSecret = options.portalSecret || process.env.SEARCHFORGE_PORTAL_SECRET || 'searchforge-portal-hmac-2026';
  const allowPrivateWebhooks = options.allowPrivateWebhooks ?? (process.env.SEARCHFORGE_ALLOW_PRIVATE_WEBHOOKS === 'true');
  const dataFile = options.dataFile || process.env.SEARCHFORGE_DATA_FILE || path.resolve(__dirname, '../data/searchforge-state.json');

  const store = new AtomicJsonStore(dataFile);
  let state = store.exists() ? store.load() : buildSeedState({ demoPublicKeyRaw: demoPublicKey });
  if (!store.exists()) store.save(state);

  const searchEngine = new SearchEngine(state);
  const analyticsEngine = new AnalyticsEngine(state);
  const webhookEngine = new WebhookEngine(state, { masterSecret, allowPrivate: allowPrivateWebhooks });
  const rateLimiter = new RateLimiter();
  const sseHub = new SseHub();

  const persist = () => {
    store.save(state);
  };

  function audit(actor, action, resource, details = {}) {
    return appendAuditEntry(state.auditLog, { actor, action, resource, details });
  }

  function extractToken(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
    const xKey = req.headers['x-api-key'] || req.headers['x-searchforge-key'];
    if (xKey) return String(xKey).trim();
    const qKey = urlObj.searchParams.get('apiKey') || urlObj.searchParams.get('token');
    return qKey ? qKey.trim() : '';
  }

  function authenticate(req, urlObj) {
    const raw = extractToken(req, urlObj);
    if (!raw) return null;

    if (timingSafeEqualStr(raw, adminToken)) {
      return {
        id: 'master_admin',
        actor: 'admin:master',
        role: 'admin',
        allowedIndices: ['*'],
        restrictFilter: '',
        rateLimitPerMin: 10000
      };
    }

    // Check signed multi-tenant secured search token (`sfp1.`)
    if (raw.startsWith('sfp1.')) {
      const check = verifySecuredSearchToken(raw, portalSecret, state.revokedJtis || []);
      if (!check.valid) {
        const err = new Error(`Portal token invalid: ${check.reason}`);
        err.statusCode = 401;
        err.code = check.reason;
        throw err;
      }
      return {
        id: check.claims.jti,
        actor: `portal:${check.claims.tenantId || check.claims.jti}`,
        role: 'portal',
        allowedIndices: check.claims.allowedIndices,
        restrictFilter: check.claims.restrictFilter || '',
        tenantId: check.claims.tenantId,
        claims: check.claims,
        rateLimitPerMin: 180
      };
    }

    // Check scoped API keys
    const hash = sha256Hex(raw);
    const keyRec = (state.apiKeys || []).find((k) => timingSafeEqualStr(k.keyHash, hash));
    if (!keyRec) return null;
    if (keyRec.revoked) {
      const err = new Error('API key has been revoked');
      err.statusCode = 401;
      err.code = 'KEY_REVOKED';
      throw err;
    }
    return {
      id: keyRec.id,
      actor: `${keyRec.role}:${keyRec.id}`,
      role: keyRec.role,
      allowedIndices: keyRec.allowedIndices || [],
      restrictFilter: keyRec.restrictFilter || '',
      rateLimitPerMin: keyRec.rateLimitPerMin || 120
    };
  }

  function requireAuth(req, urlObj, allowedRoles = ['admin'], indexName = null) {
    const principal = authenticate(req, urlObj);
    if (!principal) {
      const err = new Error('Authentication required');
      err.statusCode = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (!allowedRoles.includes(principal.role)) {
      const err = new Error(`Role '${principal.role}' is not authorized for this action`);
      err.statusCode = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
    if (indexName && principal.role !== 'admin') {
      const allowed = principal.allowedIndices || [];
      if (!allowed.includes('*') && !allowed.includes(indexName)) {
        const err = new Error(`Key is not authorized to access index '${indexName}'`);
        err.statusCode = 403;
        err.code = 'INDEX_SCOPE_FORBIDDEN';
        throw err;
      }
    }
    // Enforce per-key rate limit for non-admin tokens
    if (principal.role !== 'admin') {
      const rl = rateLimiter.consume(principal.id, principal.rateLimitPerMin);
      if (!rl.allowed) {
        const err = new Error('Rate limit exceeded for API key');
        err.statusCode = 429;
        err.code = 'RATE_LIMIT_EXCEEDED';
        err.headers = {
          'Retry-After': String(rl.retryAfterSec),
          'X-RateLimit-Limit': String(rl.limit),
          'X-RateLimit-Remaining': '0'
        };
        throw err;
      }
      principal.rateLimit = rl;
    }
    return principal;
  }

  function serveStatic(res, filePath) {
    if (!fs.existsSync(filePath)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
    const ext = path.extname(filePath);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache'
    });
    fs.createReadStream(filePath).pipe(res);
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method || 'GET';

    // CORS headers for embeddable search widget & frontend public keys
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, X-SearchForge-Key');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // --- Static UI Routes ---
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/styles.css', '/widget.js'].includes(pathname)) {
        return serveStatic(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }

      // --- Embeddable 1-Line Search Widget Script: GET /widget/:index.js ---
      const widgetMatch = pathname.match(/^\/widget\/([a-z0-9_-]+)\.js$/);
      if (method === 'GET' && widgetMatch) {
        const indexName = widgetMatch[1];
        searchEngine.getIndex(indexName); // validate index exists
        const widgetSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const origin = `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host || '127.0.0.1:3019'}`;
        const banner = `/* SearchForge Embeddable Widget for index "${indexName}" */\nwindow.__SEARCHFORGE_WIDGET_DEFAULTS__ = ${JSON.stringify({ index: indexName, baseUrl: origin })};\n`;
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'public, max-age=60'
        });
        res.end(banner + widgetSrc);
        return;
      }

      // --- Health & Prometheus Metrics ---
      if (method === 'GET' && pathname === '/api/health') {
        const indices = searchEngine.listIndices();
        const auditCheck = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'SearchForge',
          version: '1.0.0',
          indicesCount: indices.length,
          totalDocuments: indices.reduce((s, i) => s + i.documentCount, 0),
          auditChainValid: auditCheck.valid,
          ts: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const indices = searchEngine.listIndices();
        const analytics = analyticsEngine.getSummary();
        const text = exportPrometheusMetrics({ indices, analytics, state });
        res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
        res.end(text);
        return;
      }

      // --- Live SSE Telemetry Stream ---
      if (method === 'GET' && pathname === '/api/stream') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        sseHub.subscribe(req, res);
        return;
      }

      // --- Indices Management ---
      if (method === 'GET' && pathname === '/api/indices') {
        const principal = requireAuth(req, urlObj, ['admin', 'indexer', 'observer', 'public']);
        let list = searchEngine.listIndices();
        if (principal.role !== 'admin' && !principal.allowedIndices.includes('*')) {
          list = list.filter((i) => principal.allowedIndices.includes(i.name));
        }
        return sendJson(res, 200, { indices: list });
      }

      if (method === 'POST' && pathname === '/api/indices') {
        const principal = requireAuth(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const created = searchEngine.createIndex(body);
        audit(principal.actor, 'index.created', `index:${created.name}`, { description: created.description });
        persist();
        sseHub.broadcast('index.updated', { index: created.name, action: 'created' });
        await webhookEngine.dispatch('index.updated', { index: created.name, action: 'created' });
        return sendJson(res, 201, { index: created });
      }

      // Match /api/indices/:name/...
      const idxBaseMatch = pathname.match(/^\/api\/indices\/([a-z0-9_-]+)(\/.*)?$/);
      if (idxBaseMatch) {
        const indexName = idxBaseMatch[1];
        const subPath = idxBaseMatch[2] || '';

        if (method === 'GET' && subPath === '') {
          requireAuth(req, urlObj, ['admin', 'indexer', 'observer', 'public'], indexName);
          return sendJson(res, 200, { index: searchEngine.getIndexSummary(indexName) });
        }

        if (method === 'DELETE' && subPath === '') {
          const principal = requireAuth(req, urlObj, ['admin'], indexName);
          const result = searchEngine.deleteIndex(indexName);
          audit(principal.actor, 'index.deleted', `index:${indexName}`);
          persist();
          sseHub.broadcast('index.updated', { index: indexName, action: 'deleted' });
          return sendJson(res, 200, result);
        }

        if (method === 'PATCH' && subPath === '/settings') {
          const principal = requireAuth(req, urlObj, ['admin'], indexName);
          const body = await readJsonBody(req);
          const updated = searchEngine.updateSettings(indexName, body);
          audit(principal.actor, 'index.settings_updated', `index:${indexName}`, { keys: Object.keys(body) });
          persist();
          return sendJson(res, 200, { index: updated });
        }

        // --- Documents CRUD & Batch Upsert ---
        if (method === 'GET' && subPath === '/documents') {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer', 'observer'], indexName);
          const rec = searchEngine.getIndex(indexName);
          const limit = Math.max(1, Math.min(200, Number(urlObj.searchParams.get('limit')) || 50));
          const offset = Math.max(0, Number(urlObj.searchParams.get('offset')) || 0);
          const allDocs = Object.values(rec.documents);
          const strip = principal.role !== 'admin';
          const slice = allDocs.slice(offset, offset + limit).map((d) =>
            strip ? searchEngine.projectDocument(rec, d) : d
          );
          return sendJson(res, 200, { index: indexName, total: allDocs.length, documents: slice });
        }

        if (method === 'POST' && subPath === '/documents') {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
          const body = await readJsonBody(req);
          const docs = Array.isArray(body) ? body : (Array.isArray(body.documents) ? body.documents : [body]);
          const result = searchEngine.upsertDocuments(indexName, docs, { primaryKey: body.primaryKey || 'objectID' });
          audit(principal.actor, 'documents.upserted', `index:${indexName}`, { count: result.upserted });
          persist();
          sseHub.broadcast('index.updated', { index: indexName, action: 'upsert', count: result.upserted });
          await webhookEngine.dispatch('index.updated', { index: indexName, action: 'upsert', count: result.upserted });
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && subPath === '/documents/delete-by-filter') {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
          const body = await readJsonBody(req);
          const result = searchEngine.deleteByFilter(indexName, body.filter);
          audit(principal.actor, 'documents.deleted_by_filter', `index:${indexName}`, { filter: body.filter, count: result.deletedCount });
          persist();
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && subPath === '/clear') {
          const principal = requireAuth(req, urlObj, ['admin'], indexName);
          const result = searchEngine.clearIndex(indexName);
          audit(principal.actor, 'index.cleared', `index:${indexName}`, result);
          persist();
          return sendJson(res, 200, result);
        }

        const docMatch = subPath.match(/^\/documents\/([^/]+)$/);
        if (docMatch) {
          const docId = decodeURIComponent(docMatch[1]);
          if (method === 'GET') {
            const principal = requireAuth(req, urlObj, ['admin', 'indexer', 'observer', 'public'], indexName);
            const doc = searchEngine.getDocument(indexName, docId, { stripUnretrievable: principal.role !== 'admin' });
            return sendJson(res, 200, { document: doc });
          }
          if (method === 'PATCH') {
            const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
            const body = await readJsonBody(req);
            const doc = searchEngine.patchDocument(indexName, docId, body);
            audit(principal.actor, 'document.patched', `index:${indexName}/${docId}`);
            persist();
            return sendJson(res, 200, { document: doc });
          }
          if (method === 'DELETE') {
            const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
            const result = searchEngine.deleteDocument(indexName, docId);
            audit(principal.actor, 'document.deleted', `index:${indexName}/${docId}`);
            persist();
            return sendJson(res, 200, result);
          }
        }

        // --- Full-Text BM25F Search Endpoint (POST or GET) ---
        if ((method === 'POST' || method === 'GET') && subPath === '/search') {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer', 'observer', 'public', 'portal'], indexName);
          const params = method === 'POST'
            ? await readJsonBody(req)
            : {
                q: urlObj.searchParams.get('q') || '',
                filter: urlObj.searchParams.get('filter') || '',
                page: Number(urlObj.searchParams.get('page')) || 0,
                hitsPerPage: Number(urlObj.searchParams.get('hitsPerPage')) || 20,
                facets: urlObj.searchParams.get('facets') ? urlObj.searchParams.get('facets').split(',') : [],
                sort: urlObj.searchParams.get('sort') ? urlObj.searchParams.get('sort').split(',') : [],
                explain: urlObj.searchParams.get('explain') === 'true'
              };

          const result = searchEngine.search(indexName, params, {
            restrictFilter: principal.restrictFilter || '',
            allowExplain: principal.role === 'admin' || principal.role === 'observer'
          });

          if (params.analytics !== false) {
            analyticsEngine.recordQuery({
              queryId: result.queryId,
              index: indexName,
              query: result.query,
              nbHits: result.nbHits,
              processingTimeMs: result.processingTimeMs,
              appliedRules: result.appliedRules.map((r) => (typeof r === 'string' ? r : r.id)),
              userToken: params.userToken || principal.actor,
              source: params.source || (principal.role === 'portal' ? 'portal' : 'api')
            });
            persist();
            sseHub.broadcast('search.query', {
              index: indexName,
              query: result.query,
              nbHits: result.nbHits,
              processingTimeMs: result.processingTimeMs,
              zeroResult: Boolean(result.query && result.nbHits === 0)
            });
          }

          const rlHeaders = principal.rateLimit
            ? {
                'X-RateLimit-Limit': String(principal.rateLimit.limit),
                'X-RateLimit-Remaining': String(principal.rateLimit.remaining)
              }
            : {};
          return sendJson(res, 200, result, rlHeaders);
        }

        // --- Instant Autocomplete / Suggest Endpoint ---
        if ((method === 'GET' || method === 'POST') && subPath === '/suggest') {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer', 'observer', 'public', 'portal'], indexName);
          const body = method === 'POST' ? await readJsonBody(req) : {};
          const q = method === 'POST' ? (body.q || '') : (urlObj.searchParams.get('q') || '');
          const limit = method === 'POST' ? (body.limit || 8) : (Number(urlObj.searchParams.get('limit')) || 8);
          const popular = analyticsEngine.getPopularQueries(indexName, 20);
          const result = searchEngine.suggest(indexName, { q, limit, recentPopularQueries: popular }, {
            restrictFilter: principal.restrictFilter || '',
            allowExplain: false
          });
          return sendJson(res, 200, result);
        }

        // --- Synonyms CRUD ---
        if (method === 'GET' && subPath === '/synonyms') {
          requireAuth(req, urlObj, ['admin', 'indexer', 'observer'], indexName);
          return sendJson(res, 200, { index: indexName, synonyms: searchEngine.listSynonyms(indexName) });
        }
        if (method === 'POST' && subPath === '/synonyms') {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
          const body = await readJsonBody(req);
          const syn = searchEngine.upsertSynonym(indexName, body);
          audit(principal.actor, 'synonym.upserted', `index:${indexName}/${syn.id}`, { type: syn.type, synonyms: syn.synonyms });
          persist();
          return sendJson(res, 201, { synonym: syn });
        }
        const synMatch = subPath.match(/^\/synonyms\/([^/]+)$/);
        if (method === 'DELETE' && synMatch) {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
          const result = searchEngine.deleteSynonym(indexName, decodeURIComponent(synMatch[1]));
          audit(principal.actor, 'synonym.deleted', `index:${indexName}/${result.id}`);
          persist();
          return sendJson(res, 200, result);
        }

        // --- Merchandising Query Rules CRUD ---
        if (method === 'GET' && subPath === '/rules') {
          requireAuth(req, urlObj, ['admin', 'indexer', 'observer'], indexName);
          return sendJson(res, 200, { index: indexName, rules: searchEngine.listRules(indexName) });
        }
        if (method === 'POST' && subPath === '/rules') {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
          const body = await readJsonBody(req);
          const rule = searchEngine.upsertRule(indexName, body);
          audit(principal.actor, 'rule.upserted', `index:${indexName}/${rule.id}`, { name: rule.name, condition: rule.condition });
          persist();
          await webhookEngine.dispatch('rule.updated', { index: indexName, ruleId: rule.id, name: rule.name });
          return sendJson(res, 201, { rule });
        }
        const ruleMatch = subPath.match(/^\/rules\/([^/]+)$/);
        if (method === 'DELETE' && ruleMatch) {
          const principal = requireAuth(req, urlObj, ['admin', 'indexer'], indexName);
          const result = searchEngine.deleteRule(indexName, decodeURIComponent(ruleMatch[1]));
          audit(principal.actor, 'rule.deleted', `index:${indexName}/${result.id}`);
          persist();
          return sendJson(res, 200, result);
        }

        // --- Index Catalog CSV Export ---
        if (method === 'GET' && subPath === '/export/csv') {
          requireAuth(req, urlObj, ['admin', 'observer'], indexName);
          const rec = searchEngine.getIndex(indexName);
          const buf = exportIndexDocumentsCsv(rec);
          res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': `attachment; filename="searchforge-${indexName}-catalog.csv"`
          });
          res.end(buf);
          return;
        }
      }

      // --- Multi-Index Federated Search: POST /api/multi-search ---
      if (method === 'POST' && pathname === '/api/multi-search') {
        const principal = requireAuth(req, urlObj, ['admin', 'indexer', 'observer', 'public', 'portal']);
        const body = await readJsonBody(req);
        const queries = Array.isArray(body.queries) ? body.queries : [];
        if (queries.length === 0 || queries.length > 10) {
          return sendJson(res, 400, { error: 'Provide between 1 and 10 queries in queries[]' });
        }
        const results = [];
        for (const item of queries) {
          const idx = item.index;
          if (principal.role !== 'admin' && !principal.allowedIndices.includes('*') && !principal.allowedIndices.includes(idx)) {
            return sendJson(res, 403, { error: `Not authorized for index '${idx}'`, code: 'INDEX_SCOPE_FORBIDDEN' });
          }
          const r = searchEngine.search(idx, item, {
            restrictFilter: principal.restrictFilter || '',
            allowExplain: principal.role === 'admin' || principal.role === 'observer'
          });
          if (item.analytics !== false) {
            analyticsEngine.recordQuery({
              queryId: r.queryId,
              index: idx,
              query: r.query,
              nbHits: r.nbHits,
              processingTimeMs: r.processingTimeMs,
              appliedRules: r.appliedRules.map((x) => (typeof x === 'string' ? x : x.id)),
              userToken: item.userToken || principal.actor,
              source: 'multi-search'
            });
          }
          results.push(r);
        }
        persist();
        return sendJson(res, 200, { results });
      }

      // --- Search Analytics & Click/Conversion Events ---
      if (method === 'POST' && pathname === '/api/events') {
        const principal = requireAuth(req, urlObj, ['admin', 'indexer', 'public', 'portal']);
        const body = await readJsonBody(req);
        const ev = analyticsEngine.recordEvent({
          ...body,
          userToken: body.userToken || principal.actor
        });
        persist();
        sseHub.broadcast('search.event', { type: ev.type, index: ev.index, objectID: ev.objectID });
        return sendJson(res, 201, { event: ev });
      }

      if (method === 'GET' && pathname === '/api/analytics/summary') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        const index = urlObj.searchParams.get('index') || null;
        return sendJson(res, 200, { analytics: analyticsEngine.getSummary(index) });
      }

      if (method === 'GET' && pathname === '/api/analytics/zero-results') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        const index = urlObj.searchParams.get('index') || null;
        return sendJson(res, 200, { zeroResultQueries: analyticsEngine.getZeroResultQueries(index, 50) });
      }

      // --- Scoped API Keys Management ---
      if (method === 'GET' && pathname === '/api/keys') {
        requireAuth(req, urlObj, ['admin']);
        return sendJson(res, 200, {
          keys: (state.apiKeys || []).map((k) => ({
            id: k.id,
            label: k.label,
            role: k.role,
            keyPrefix: k.keyPrefix,
            allowedIndices: k.allowedIndices,
            restrictFilter: k.restrictFilter,
            rateLimitPerMin: k.rateLimitPerMin,
            revoked: k.revoked,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const principal = requireAuth(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const role = ['admin', 'indexer', 'public', 'observer'].includes(body.role) ? body.role : 'public';
        const generated = generateApiKey(role);
        const rec = {
          id: randomId('key', 6),
          label: String(body.label || `${role} key`).trim(),
          role,
          keyHash: generated.keyHash,
          keyPrefix: generated.keyPrefix,
          allowedIndices: Array.isArray(body.allowedIndices) && body.allowedIndices.length > 0 ? body.allowedIndices : ['*'],
          restrictFilter: body.restrictFilter ? String(body.restrictFilter).trim() : '',
          rateLimitPerMin: Math.max(1, Number(body.rateLimitPerMin) || 120),
          revoked: false,
          createdAt: new Date().toISOString()
        };
        state.apiKeys.push(rec);
        audit(principal.actor, 'apikey.created', `key:${rec.id}`, { role, allowedIndices: rec.allowedIndices, restrictFilter: rec.restrictFilter });
        persist();
        return sendJson(res, 201, {
          key: {
            id: rec.id,
            label: rec.label,
            role: rec.role,
            keyPrefix: rec.keyPrefix,
            allowedIndices: rec.allowedIndices,
            restrictFilter: rec.restrictFilter,
            rateLimitPerMin: rec.rateLimitPerMin,
            revoked: rec.revoked,
            createdAt: rec.createdAt
          },
          rawKey: generated.rawKey
        });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/keys\/([^/]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        const principal = requireAuth(req, urlObj, ['admin']);
        const keyId = decodeURIComponent(keyRevokeMatch[1]);
        const rec = state.apiKeys.find((k) => k.id === keyId);
        if (!rec) return sendJson(res, 404, { error: 'API key not found' });
        rec.revoked = true;
        audit(principal.actor, 'apikey.revoked', `key:${keyId}`);
        persist();
        await webhookEngine.dispatch('key.revoked', { keyId });
        return sendJson(res, 200, { revoked: true, id: keyId });
      }

      // --- Zero-Leakage Signed Multi-Tenant Secured Search Portal ---
      if (method === 'POST' && pathname === '/api/portal/tokens') {
        const principal = requireAuth(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const allowedIndices = Array.isArray(body.allowedIndices) && body.allowedIndices.length > 0
          ? body.allowedIndices
          : ['docs'];
        const issued = issueSecuredSearchToken(
          {
            tenantId: body.tenantId || null,
            allowedIndices,
            restrictFilter: body.restrictFilter || (body.tenantId ? `tenantId = "${body.tenantId}"` : ''),
            label: body.label || 'Tenant Search Portal'
          },
          portalSecret,
          body.ttlSeconds || 3600
        );
        audit(principal.actor, 'portal_token.issued', `jti:${issued.claims.jti}`, {
          tenantId: issued.claims.tenantId,
          allowedIndices
        });
        persist();
        return sendJson(res, 201, {
          token: issued.token,
          claims: issued.claims,
          portalUrl: `/portal?token=${encodeURIComponent(issued.token)}`
        });
      }

      if (method === 'POST' && pathname === '/api/portal/tokens/revoke') {
        const principal = requireAuth(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti is required' });
        if (!state.revokedJtis.includes(jti)) state.revokedJtis.push(jti);
        audit(principal.actor, 'portal_token.revoked', `jti:${jti}`);
        persist();
        return sendJson(res, 200, { revoked: true, jti });
      }

      if (method === 'GET' && pathname === '/api/portal/session') {
        const principal = requireAuth(req, urlObj, ['portal']);
        return sendJson(res, 200, {
          session: {
            label: principal.claims.label,
            tenantId: principal.claims.tenantId,
            allowedIndices: principal.claims.allowedIndices,
            expiresAt: new Date(principal.claims.exp * 1000).toISOString()
          }
        });
      }

      if (method === 'POST' && pathname === '/api/portal/search') {
        const principal = requireAuth(req, urlObj, ['portal']);
        const body = await readJsonBody(req);
        const indexName = body.index || principal.allowedIndices[0];
        if (!principal.allowedIndices.includes('*') && !principal.allowedIndices.includes(indexName)) {
          return sendJson(res, 403, { error: `Portal token is not scoped to index '${indexName}'`, code: 'INDEX_SCOPE_FORBIDDEN' });
        }
        const result = searchEngine.search(indexName, body, {
          restrictFilter: principal.restrictFilter || '',
          allowExplain: false
        });
        analyticsEngine.recordQuery({
          queryId: result.queryId,
          index: indexName,
          query: result.query,
          nbHits: result.nbHits,
          processingTimeMs: result.processingTimeMs,
          appliedRules: result.appliedRules,
          userToken: principal.actor,
          source: 'portal'
        });
        persist();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/portal/events') {
        const principal = requireAuth(req, urlObj, ['portal']);
        const body = await readJsonBody(req);
        const ev = analyticsEngine.recordEvent({
          ...body,
          userToken: principal.actor
        });
        persist();
        return sendJson(res, 201, { event: ev });
      }

      // --- Webhooks (SSRF-Guarded + Dual-Secret Rotation) ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        return sendJson(res, 200, {
          webhooks: webhookEngine.listWebhooks(),
          deliveries: webhookEngine.listDeliveries(30)
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const principal = requireAuth(req, urlObj, ['admin']);
        const body = await readJsonBody(req);
        const created = webhookEngine.createWebhook(body);
        audit(principal.actor, 'webhook.created', `whk:${created.id}`, { url: created.url, events: created.events });
        persist();
        return sendJson(res, 201, { webhook: created });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const principal = requireAuth(req, urlObj, ['admin']);
        const id = decodeURIComponent(whRotateMatch[1]);
        const rotated = webhookEngine.rotateSecret(id);
        audit(principal.actor, 'webhook.secret_rotated', `whk:${id}`);
        persist();
        return sendJson(res, 200, { webhook: rotated });
      }

      const whDeleteMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDeleteMatch) {
        const principal = requireAuth(req, urlObj, ['admin']);
        const id = decodeURIComponent(whDeleteMatch[1]);
        const result = webhookEngine.deleteWebhook(id);
        audit(principal.actor, 'webhook.deleted', `whk:${id}`);
        persist();
        return sendJson(res, 200, result);
      }

      // --- Compliance Exports & Audit Chain ---
      if (method === 'GET' && pathname === '/api/exports/analytics.csv') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        const index = urlObj.searchParams.get('index');
        const queries = index
          ? state.analytics.queries.filter((q) => q.index === index)
          : state.analytics.queries;
        const buf = exportAnalyticsCsv(queries);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="searchforge-analytics.csv"'
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/report.html') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        const html = exportExecutiveReportHtml({
          indices: searchEngine.listIndices(),
          analytics: analyticsEngine.getSummary(),
          auditCheck: verifyAuditChain(state.auditLog || [])
        });
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/forensic') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        const bundle = exportForensicBundle({
          indices: searchEngine.listIndices(),
          analytics: analyticsEngine.getSummary(),
          state
        });
        return sendJson(res, 200, bundle);
      }

      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, urlObj, ['admin', 'observer']);
        const verification = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          verification,
          entries: (state.auditLog || []).slice(-100).reverse()
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.statusCode || 500;
      sendJson(
        res,
        status,
        { error: err.message || 'Internal Server Error', code: err.code || undefined },
        err.headers || {}
      );
    }
  }

  const server = http.createServer(handleRequest);

  return {
    server,
    state,
    searchEngine,
    analyticsEngine,
    webhookEngine,
    store,
    sseHub,
    listen(port = Number(process.env.PORT) || 3019, host = process.env.HOST || '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    }
  };
}

// Start standalone server if run directly
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const app = createSearchForgeServer();
  app.listen().then(({ url }) => {
    console.log(`[SearchForge] Commercial Search Engine Studio running at ${url}`);
    console.log(`[SearchForge] Demo Admin Key: ${process.env.SEARCHFORGE_ADMIN_TOKEN || 'sf_adm_demo_admin_token_2026'}`);
  });
}
