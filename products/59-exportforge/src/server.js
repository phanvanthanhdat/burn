'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const {
  ROLES,
  randomId,
  sha256Hex,
  sanitizeObject,
  normalizeSlug,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  generateApiKey,
  actorLabel,
} = require('./security');
const { ExportForgeStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { lintBlueprint, createBlueprint, updateBlueprint } = require('./blueprint-engine');
const {
  ingestDatasetRows,
  issueDownloadLink,
  runExport,
  downloadExportByToken,
  revokeDownloadLink,
  evaluateExportGate,
} = require('./export-engine');
const { createSchedule, toggleSchedulePause, tickSchedules } = require('./schedule-engine');
const { requestWaiver, decideWaiver, revokeWaiver } = require('./waiver-engine');
const {
  storeVaultArtifact,
  summarizeArtifact,
  decryptVaultArtifact,
  rotateVaultKey,
  shredVaultArtifact,
} = require('./vault-engine');
const { runRadarSweep } = require('./radar-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  deliverSingleWebhook,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportRunsCsv,
  exportLinksCsv,
  exportAuditCsv,
  buildGovernancePackHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join('; ');

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch (_) {
        const err = new Error('Invalid JSON payload');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': CSP_HEADER,
    ...extraHeaders,
  });
  res.end(body);
}

function sendStatic(res, filePath, { relaxFrame = false } = {}) {
  if (!fs.existsSync(filePath)) {
    return sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(filePath).toLowerCase();
  const content = fs.readFileSync(filePath);
  const headers = {
    'Content-Type': STATIC_MIME[ext] || 'application/octet-stream',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': CSP_HEADER,
    'Cache-Control': 'no-store',
  };
  if (!relaxFrame) {
    headers['X-Frame-Options'] = 'DENY';
  }
  res.writeHead(200, headers);
  res.end(content);
}

function createExportForgeServer({
  filePath = null,
  seedDemo = true,
  allowLocalWebhooks = false,
} = {}) {
  const store = new ExportForgeStore({ filePath });
  const sseHub = new SseHub();
  let seedInfo = { alreadySeeded: true };
  if (seedDemo && !store.loadedFromDisk) {
    seedInfo = seedDemoWorkspace(store);
  }

  function authenticateApiKey(req) {
    const authHeader = String(req.headers.authorization || '');
    const xKey = String(req.headers['x-api-key'] || '');
    let raw = '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      raw = authHeader.slice(7).trim();
    } else if (xKey) {
      raw = xKey.trim();
    } else {
      const parsed = new URL(req.url, 'http://127.0.0.1');
      raw = String(parsed.searchParams.get('apiKey') || '').trim();
    }
    if (!raw) return null;
    const hash = sha256Hex(raw);
    const keyRec = store.state.apiKeys.find((k) => k.keyHash === hash && !k.revoked);
    if (!keyRec) return null;
    return {
      keyId: keyRec.id,
      name: keyRec.name,
      role: keyRec.role,
      tenantScope: keyRec.tenantScope || null,
      blueprintScope: keyRec.blueprintScope || null,
      actorId: String(req.headers['x-actor-id'] || keyRec.name || keyRec.role),
    };
  }

  function requireAuth(req, allowedRoles = ROLES) {
    const actor = authenticateApiKey(req);
    if (!actor) {
      const err = new Error('Valid API key required');
      err.statusCode = 401;
      err.code = 'INVALID_API_KEY';
      throw err;
    }
    if (allowedRoles && !allowedRoles.includes(actor.role)) {
      const err = new Error(`Role "${actor.role}" is not authorized for this action`);
      err.statusCode = 403;
      err.code = 'RBAC_FORBIDDEN';
      throw err;
    }
    return actor;
  }

  function enforceKeyScope(actor, { tenantId = null, blueprintId = null } = {}) {
    if (actor.tenantScope && tenantId && actor.tenantScope !== tenantId) {
      const err = new Error(`API key is scoped to tenant "${actor.tenantScope}" and cannot access "${tenantId}"`);
      err.statusCode = 403;
      err.code = 'KEY_SCOPE_FORBIDDEN';
      throw err;
    }
    if (actor.blueprintScope && blueprintId && actor.blueprintScope !== blueprintId) {
      const err = new Error(`API key is scoped to blueprint "${actor.blueprintScope}" and cannot access "${blueprintId}"`);
      err.statusCode = 403;
      err.code = 'KEY_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function authenticatePortal(req, expectedSlug) {
    const authHeader = String(req.headers.authorization || '');
    const token = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : String(req.headers['x-portal-token'] || '').trim();
    const revokedSet = new Set(store.state.revokedJtis || []);
    const result = verifyPortalToken(token, store.state.portalSecret, revokedSet);
    if (!result.valid) {
      const err = new Error(result.code || 'Invalid portal token');
      err.statusCode = 401;
      err.code = result.code || 'INVALID_PORTAL_TOKEN';
      throw err;
    }
    if (expectedSlug && result.claims.slug !== expectedSlug) {
      const err = new Error('Portal token scope mismatch');
      err.statusCode = 403;
      err.code = 'PORTAL_SCOPE_MISMATCH';
      throw err;
    }
    const portal = store.state.portals.find((p) => p.id === result.claims.portalId && p.active);
    if (!portal) {
      const err = new Error('Portal is disabled or not found');
      err.statusCode = 404;
      err.code = 'PORTAL_NOT_FOUND';
      throw err;
    }
    return { portal, claims: result.claims };
  }

  function publicSummary() {
    const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
    const audit = store.verifyAuditChain();
    return {
      product: 'ExportForge',
      version: '1.0.0',
      workspaceName: store.state.workspaceName,
      postureScore: latestPosture ? latestPosture.payload.postureScore : 100,
      blueprintsCount: store.state.blueprints.length,
      runsCount: store.state.exportRuns.length,
      activeSchedulesCount: store.state.schedules.filter((s) => !s.paused).length,
      auditChainValid: audit.valid,
      workspaceFrozen: Boolean(store.state.workspaceFreeze.frozen),
    };
  }

  function sanitizeRunForPortal(run, links) {
    const runLinks = links
      .filter((l) => l.runId === run.id && l.tenantId === run.tenantId)
      .map((l) => ({
        id: l.id,
        token: l.token,
        filename: l.filename,
        status: l.status,
        downloadCount: l.downloadCount,
        maxDownloads: l.maxDownloads,
        watermarkTag: l.watermarkTag,
        expiresAt: l.expiresAt,
      }));
    return {
      id: run.id,
      exportNumber: run.exportNumber,
      blueprintId: run.blueprintId,
      blueprintName: run.blueprintName,
      format: run.format,
      rowCount: run.rowCount,
      sizeBytes: run.sizeBytes,
      payloadSha256: run.payloadSha256,
      maskedColumns: run.maskedColumns,
      watermarkTag: run.watermarkTag,
      createdAt: run.createdAt,
      certId: run.certificate ? run.certificate.certId : null,
      downloadLinks: runLinks,
    };
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // --- Public Unauthenticated Routes ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { ok: true, service: 'exportforge', version: '1.0.0', timestamp: new Date().toISOString() });
      }
      if (method === 'GET' && pathname === '/api/public/summary') {
        return sendJson(res, 200, publicSummary());
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return sendStatic(res, path.join(PUBLIC_DIR, 'widget.js'), { relaxFrame: true });
      }
      if (method === 'GET' && pathname === '/metrics') {
        res.writeHead(200, {
          'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(buildPrometheusMetrics(store));
      }

      // Static UI assets
      if (method === 'GET' && pathname === '/') {
        return sendStatic(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/app.js' || pathname === '/styles.css' || pathname === '/portal.js')) {
        return sendStatic(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }
      if (method === 'GET' && /^\/portal\/[a-z0-9-_]+$/i.test(pathname)) {
        return sendStatic(res, path.join(PUBLIC_DIR, 'portal.html'));
      }

      // --- Expiring Burn-After-N Download Endpoint (Token-Authorized) ---
      const dlMatch = pathname.match(/^\/api\/downloads\/([a-zA-Z0-9_-]+)$/);
      if (method === 'GET' && dlMatch) {
        const token = dlMatch[1];
        const remoteIp = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '127.0.0.1';
        const result = downloadExportByToken(store, token, { remoteIp });
        sseHub.broadcast('download.consumed', {
          linkId: result.link.id,
          runId: result.run.id,
          tenantId: result.link.tenantId,
          downloadCount: result.link.downloadCount,
        });
        emitWebhookEvent(store, 'download.consumed', {
          linkId: result.link.id,
          runId: result.run.id,
          tenantId: result.link.tenantId,
          watermarkTag: result.link.watermarkTag,
          downloadCount: result.link.downloadCount,
        }).catch(() => {});

        res.writeHead(200, {
          'Content-Type': result.contentType,
          'Content-Disposition': `attachment; filename="${result.filename}"`,
          'X-Content-Type-Options': 'nosniff',
          'X-ExportForge-Watermark': result.link.watermarkTag,
          'X-ExportForge-SHA256': result.run.payloadSha256,
          'X-ExportForge-Cert-Id': result.run.certificate ? result.run.certificate.certId : '',
          'Cache-Control': 'no-store',
        });
        return res.end(result.buffer);
      }

      // --- Zero-Leakage Customer Download Portal Public Auth & Scoped API ---
      const portalAuthMatch = pathname.match(/^\/api\/portal\/([a-z0-9-_]+)\/auth$/i);
      if (method === 'POST' && portalAuthMatch) {
        const slug = normalizeSlug(portalAuthMatch[1]);
        const portal = store.state.portals.find((p) => p.slug === slug && p.active);
        if (!portal) {
          return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        }
        const body = await readBody(req);
        if (!verifyPin(body.pin, portal.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal PIN', code: 'INVALID_PORTAL_PIN' });
        }
        const signed = signPortalToken(
          { portalId: portal.id, slug: portal.slug, tenantId: portal.tenantId },
          store.state.portalSecret
        );
        store.appendAudit({
          action: 'portal.authenticated',
          actor: `portal:${portal.slug}`,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { tenantId: portal.tenantId, jti: signed.jti },
        });
        store.save();
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.jti,
          expiresAt: new Date(signed.exp * 1000).toISOString(),
          portal: { id: portal.id, slug: portal.slug, title: portal.title, tenantId: portal.tenantId },
        });
      }

      const portalDataMatch = pathname.match(/^\/api\/portal\/([a-z0-9-_]+)\/data$/i);
      if (method === 'GET' && portalDataMatch) {
        const slug = normalizeSlug(portalDataMatch[1]);
        const { portal } = authenticatePortal(req, slug);
        const allowedSet = new Set(portal.allowedBlueprintIds || []);
        const blueprints = store.state.blueprints
          .filter((b) => b.status === 'active' && (allowedSet.size === 0 || allowedSet.has(b.id)))
          .map((b) => ({
            id: b.id,
            name: b.name,
            description: b.description,
            allowedFormats: b.allowedFormats,
            allowPortalSelfServe: b.allowPortalSelfServe,
            maskedFieldCount: b.columns.filter((c) => c.maskStrategy !== 'none').length,
          }));
        const runs = store.state.exportRuns
          .filter((r) => r.tenantId === portal.tenantId && !r.unmaskedPii && (allowedSet.size === 0 || allowedSet.has(r.blueprintId)))
          .map((r) => sanitizeRunForPortal(r, store.state.downloadLinks));
        return sendJson(res, 200, {
          portal: {
            id: portal.id,
            slug: portal.slug,
            title: portal.title,
            tenantId: portal.tenantId,
            allowSelfServeExport: portal.allowSelfServeExport,
          },
          blueprints,
          runs,
        });
      }

      const portalRunMatch = pathname.match(/^\/api\/portal\/([a-z0-9-_]+)\/export$/i);
      if (method === 'POST' && portalRunMatch) {
        const slug = normalizeSlug(portalRunMatch[1]);
        const { portal } = authenticatePortal(req, slug);
        if (!portal.allowSelfServeExport) {
          return sendJson(res, 403, { error: 'Self-serve export disabled on this portal', code: 'PORTAL_SELF_SERVE_DISABLED' });
        }
        const body = await readBody(req);
        const allowedSet = new Set(portal.allowedBlueprintIds || []);
        if (allowedSet.size > 0 && !allowedSet.has(body.blueprintId)) {
          return sendJson(res, 403, { error: 'Blueprint not permitted on this customer portal', code: 'PORTAL_BLUEPRINT_FORBIDDEN' });
        }
        const bp = store.state.blueprints.find((b) => b.id === body.blueprintId);
        if (!bp || !bp.allowPortalSelfServe) {
          return sendJson(res, 403, { error: 'Blueprint does not permit portal self-serve', code: 'PORTAL_BLUEPRINT_FORBIDDEN' });
        }
        // Portal self-serve ALWAYS enforces masked PII (unmaskedPii: false)
        const result = runExport(store, {
          blueprintId: bp.id,
          tenantId: portal.tenantId,
          format: body.format || bp.allowedFormats[0] || 'csv',
          unmaskedPii: false,
          issueLink: true,
          recipientEmail: String(body.recipientEmail || ''),
          actor: `portal:${portal.slug}`,
        });
        sseHub.broadcast('export.completed', { runId: result.run.id, tenantId: portal.tenantId, via: 'portal' });
        return sendJson(res, 201, {
          run: sanitizeRunForPortal(result.run, [result.downloadLink].filter(Boolean)),
          downloadToken: result.downloadLink ? result.downloadLink.token : null,
        });
      }

      // --- Authenticated SSE Stream ---
      if (method === 'GET' && pathname === '/api/stream') {
        const actor = requireAuth(req, ROLES);
        return sseHub.subscribe(req, res, { role: actor.role, tenantScope: actor.tenantScope });
      }

      // --- Executive Summary ---
      if (method === 'GET' && pathname === '/api/summary') {
        const actor = requireAuth(req, ROLES);
        const scopedRuns = actor.tenantScope
          ? store.state.exportRuns.filter((r) => r.tenantId === actor.tenantScope)
          : store.state.exportRuns;
        const scopedLinks = actor.tenantScope
          ? store.state.downloadLinks.filter((l) => l.tenantId === actor.tenantScope)
          : store.state.downloadLinks;
        const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
        return sendJson(res, 200, {
          ...publicSummary(),
          runsCount: scopedRuns.length,
          activeLinksCount: scopedLinks.filter((l) => l.status === 'active').length,
          totalDownloads: scopedLinks.reduce((s, l) => s + (l.downloadCount || 0), 0),
          pendingWaiversCount: store.state.waivers.filter((w) => w.status === 'pending').length,
          activeWaiversCount: store.state.waivers.filter((w) => w.status === 'approved').length,
          vaultArtifactsCount: store.state.vaultArtifacts.filter((v) => !v.shredded).length,
          portalsCount: store.state.portals.filter((p) => p.active).length,
          latestPostureCert: latestPosture,
          workspaceFreeze: store.state.workspaceFreeze,
          tenantFreezes: store.state.tenantFreezes,
        });
      }

      // --- Certificate Offline/Online Verification ---
      if (method === 'POST' && pathname === '/api/certs/verify') {
        requireAuth(req, ROLES);
        const body = await readBody(req);
        const cert = body.certificate || body;
        const result = verifyCertificateWithJwks(cert, store.getJwks());
        return sendJson(res, result.valid ? 200 : 422, result);
      }

      // --- Blueprints & Zero-Eval Linter ---
      if (method === 'POST' && pathname === '/api/blueprints/lint') {
        requireAuth(req, ['admin', 'data_steward', 'analyst', 'app_runtime']);
        const body = await readBody(req);
        const lint = lintBlueprint(body);
        return sendJson(res, lint.valid ? 200 : 409, lint);
      }

      if (method === 'GET' && pathname === '/api/blueprints') {
        const actor = requireAuth(req, ROLES);
        const list = actor.blueprintScope
          ? store.state.blueprints.filter((b) => b.id === actor.blueprintScope)
          : store.state.blueprints;
        return sendJson(res, 200, { blueprints: list });
      }

      if (method === 'POST' && pathname === '/api/blueprints') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst']);
        const body = await readBody(req);
        const bp = createBlueprint(store, body, actor);
        sseHub.broadcast('blueprint.created', { blueprintId: bp.id, version: bp.version });
        return sendJson(res, 201, { blueprint: bp });
      }

      const bpMatch = pathname.match(/^\/api\/blueprints\/([a-zA-Z0-9._-]+)$/);
      if (bpMatch && method === 'GET') {
        const actor = requireAuth(req, ROLES);
        enforceKeyScope(actor, { blueprintId: bpMatch[1] });
        const bp = store.state.blueprints.find((b) => b.id === bpMatch[1]);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        return sendJson(res, 200, { blueprint: bp });
      }

      if (bpMatch && method === 'PATCH') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst']);
        enforceKeyScope(actor, { blueprintId: bpMatch[1] });
        const body = await readBody(req);
        const bp = updateBlueprint(store, bpMatch[1], body, actor);
        sseHub.broadcast('blueprint.updated', { blueprintId: bp.id, version: bp.version });
        return sendJson(res, 200, { blueprint: bp });
      }

      // --- Datasets Ingestion ---
      if (method === 'GET' && pathname === '/api/datasets') {
        const actor = requireAuth(req, ROLES);
        const datasets = Object.entries(store.state.datasets).map(([key, rows]) => {
          const visible = actor.tenantScope ? rows.filter((r) => r.tenantId === actor.tenantScope) : rows;
          const tenants = Array.from(new Set(visible.map((r) => r.tenantId)));
          return { datasetKey: key, rowCount: visible.length, tenants };
        });
        return sendJson(res, 200, { datasets });
      }

      const dsRowsMatch = pathname.match(/^\/api\/datasets\/([a-zA-Z0-9._-]+)\/rows$/);
      if (dsRowsMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'analyst', 'publisher', 'app_runtime']);
        const body = await readBody(req);
        if (actor.tenantScope && Array.isArray(body.rows)) {
          for (const r of body.rows) {
            enforceKeyScope(actor, { tenantId: r && r.tenantId });
          }
        }
        const resIngest = ingestDatasetRows(store, dsRowsMatch[1], body.rows, {
          mode: body.mode || 'append',
          actor,
        });
        return sendJson(res, 201, resIngest);
      }

      // --- Export Execution & Runs ---
      if (method === 'GET' && pathname === '/api/exports/runs') {
        const actor = requireAuth(req, ROLES);
        let runs = store.state.exportRuns;
        if (actor.tenantScope) runs = runs.filter((r) => r.tenantId === actor.tenantScope);
        if (actor.blueprintScope) runs = runs.filter((r) => r.blueprintId === actor.blueprintScope);
        const tenantFilter = parsedUrl.searchParams.get('tenantId');
        if (tenantFilter) runs = runs.filter((r) => r.tenantId === tenantFilter);
        const out = runs.map((r) => (actor.role === 'observer' ? { ...r, internalNotes: '[MASKED]' } : r));
        return sendJson(res, 200, { runs: out });
      }

      if (method === 'POST' && pathname === '/api/exports/run') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'publisher', 'app_runtime']);
        const body = await readBody(req);
        enforceKeyScope(actor, { tenantId: body.tenantId, blueprintId: body.blueprintId });
        const result = runExport(store, {
          blueprintId: body.blueprintId,
          tenantId: body.tenantId,
          format: body.format || 'csv',
          filters: body.filters || [],
          sort: body.sort || null,
          unmaskedPii: Boolean(body.unmaskedPii),
          idempotencyKey: body.idempotencyKey || null,
          notes: body.notes || '',
          issueLink: body.issueLink !== false,
          ttlHours: body.ttlHours !== undefined ? body.ttlHours : null,
          maxDownloads: body.maxDownloads !== undefined ? body.maxDownloads : null,
          recipientEmail: body.recipientEmail || '',
          actor,
        });
        if (!result.deduplicated) {
          sseHub.broadcast('export.completed', {
            runId: result.run.id,
            exportNumber: result.run.exportNumber,
            blueprintId: result.run.blueprintId,
            tenantId: result.run.tenantId,
            format: result.run.format,
          });
          emitWebhookEvent(store, 'export.completed', {
            runId: result.run.id,
            exportNumber: result.run.exportNumber,
            blueprintId: result.run.blueprintId,
            tenantId: result.run.tenantId,
            rowCount: result.run.rowCount,
            unmaskedPii: result.run.unmaskedPii,
          }).catch(() => {});
        }
        return sendJson(res, result.deduplicated ? 200 : 201, result);
      }

      // --- Download Links Management ---
      if (method === 'GET' && pathname === '/api/downloads') {
        const actor = requireAuth(req, ROLES);
        let links = store.state.downloadLinks;
        if (actor.tenantScope) links = links.filter((l) => l.tenantId === actor.tenantScope);
        if (actor.blueprintScope) links = links.filter((l) => l.blueprintId === actor.blueprintScope);
        return sendJson(res, 200, { downloadLinks: links });
      }

      const issueLinkMatch = pathname.match(/^\/api\/exports\/runs\/([a-zA-Z0-9_-]+)\/links$/);
      if (issueLinkMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'publisher']);
        const run = store.state.exportRuns.find((r) => r.id === issueLinkMatch[1]);
        if (!run) return sendJson(res, 404, { error: 'Export run not found', code: 'EXPORT_RUN_NOT_FOUND' });
        enforceKeyScope(actor, { tenantId: run.tenantId, blueprintId: run.blueprintId });
        const body = await readBody(req);
        const link = issueDownloadLink(store, run, {
          ttlHours: body.ttlHours,
          maxDownloads: body.maxDownloads,
          recipientEmail: body.recipientEmail || '',
          actor,
        });
        return sendJson(res, 201, { downloadLink: link });
      }

      const revokeLinkMatch = pathname.match(/^\/api\/downloads\/([a-zA-Z0-9_-]+)\/revoke$/);
      if (revokeLinkMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'publisher']);
        const existing = store.state.downloadLinks.find(
          (l) => l.id === revokeLinkMatch[1] || l.token === revokeLinkMatch[1]
        );
        if (existing) enforceKeyScope(actor, { tenantId: existing.tenantId, blueprintId: existing.blueprintId });
        const body = await readBody(req);
        const link = revokeDownloadLink(store, revokeLinkMatch[1], { reason: body.reason, actor });
        return sendJson(res, 200, { downloadLink: link });
      }

      // --- Schedules ---
      if (method === 'GET' && pathname === '/api/schedules') {
        const actor = requireAuth(req, ROLES);
        let schedules = store.state.schedules;
        if (actor.tenantScope) schedules = schedules.filter((s) => s.tenantId === actor.tenantScope);
        if (actor.blueprintScope) schedules = schedules.filter((s) => s.blueprintId === actor.blueprintScope);
        return sendJson(res, 200, { schedules });
      }

      if (method === 'POST' && pathname === '/api/schedules') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'publisher']);
        const body = await readBody(req);
        enforceKeyScope(actor, { tenantId: body.tenantId, blueprintId: body.blueprintId });
        const schedule = createSchedule(store, { ...body, actor });
        return sendJson(res, 201, { schedule });
      }

      const pauseSchMatch = pathname.match(/^\/api\/schedules\/([a-zA-Z0-9_-]+)\/pause$/);
      if (pauseSchMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'publisher']);
        const body = await readBody(req);
        const schedule = toggleSchedulePause(store, pauseSchMatch[1], { paused: body.paused !== false, actor });
        return sendJson(res, 200, { schedule });
      }

      if (method === 'POST' && pathname === '/api/schedules/tick') {
        const actor = requireAuth(req, ['admin', 'publisher', 'app_runtime']);
        const body = await readBody(req);
        const result = tickSchedules(store, {
          nowIso: body.nowIso || null,
          forceScheduleId: body.forceScheduleId || null,
          actor,
        });
        for (const ex of result.executed) {
          sseHub.broadcast('schedule.delivered', { scheduleId: ex.scheduleId, runId: ex.runId });
          emitWebhookEvent(store, 'schedule.delivered', ex).catch(() => {});
        }
        return sendJson(res, 200, result);
      }

      // --- Dual-Control SoD PII & Row-Limit Waivers ---
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, ROLES);
        let waivers = store.state.waivers;
        if (actor.tenantScope) waivers = waivers.filter((w) => w.tenantId === actor.tenantScope);
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'publisher']);
        const body = await readBody(req);
        enforceKeyScope(actor, { tenantId: body.tenantId, blueprintId: body.blueprintId });
        const waiver = requestWaiver(store, { ...body, actor });
        sseHub.broadcast('waiver.requested', { waiverId: waiver.id, tenantId: waiver.tenantId, kind: waiver.kind });
        return sendJson(res, 201, { waiver });
      }

      const decideWaiverMatch = pathname.match(/^\/api\/waivers\/([a-zA-Z0-9_-]+)\/decide$/);
      if (decideWaiverMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const body = await readBody(req);
        const waiver = decideWaiver(store, decideWaiverMatch[1], {
          decision: body.decision,
          notes: body.notes,
          actor,
        });
        sseHub.broadcast(`waiver.${waiver.status}`, { waiverId: waiver.id, tenantId: waiver.tenantId });
        return sendJson(res, 200, { waiver });
      }

      const revokeWaiverMatch = pathname.match(/^\/api\/waivers\/([a-zA-Z0-9_-]+)\/revoke$/);
      if (revokeWaiverMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const body = await readBody(req);
        const waiver = revokeWaiver(store, revokeWaiverMatch[1], { reason: body.reason, actor });
        return sendJson(res, 200, { waiver });
      }

      // --- Export Compliance Gate & Freeze Controls ---
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'publisher', 'app_runtime', 'observer']);
        const body = await readBody(req);
        enforceKeyScope(actor, { tenantId: body.tenantId, blueprintId: body.blueprintId });
        const gate = evaluateExportGate(store, body);
        const strict = parsedUrl.searchParams.get('strict') === '1' || body.strict === true;
        if (strict && !gate.allowed) {
          const isFrozen = gate.blockers.some((b) => b.code === 'WORKSPACE_FROZEN' || b.code === 'TENANT_FROZEN');
          return sendJson(res, isFrozen ? 423 : 409, { ...gate, code: isFrozen ? 'EXPORT_FROZEN' : 'EXPORT_GATE_BLOCKED' });
        }
        return sendJson(res, 200, gate);
      }

      if (method === 'POST' && pathname === '/api/freeze/workspace') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const body = await readBody(req);
        store.state.workspaceFreeze = {
          frozen: Boolean(body.frozen),
          reason: String(body.reason || '').trim(),
          updatedAt: new Date().toISOString(),
          updatedBy: actorLabel(actor),
        };
        store.appendAudit({
          action: store.state.workspaceFreeze.frozen ? 'workspace.frozen' : 'workspace.unfrozen',
          actor,
          resourceType: 'workspace',
          resourceId: 'global',
          details: { reason: store.state.workspaceFreeze.reason },
        });
        store.save();
        return sendJson(res, 200, { workspaceFreeze: store.state.workspaceFreeze });
      }

      const tenantFreezeMatch = pathname.match(/^\/api\/freeze\/tenants\/([a-zA-Z0-9._-]+)$/);
      if (tenantFreezeMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const tenantId = tenantFreezeMatch[1];
        const body = await readBody(req);
        store.state.tenantFreezes[tenantId] = {
          frozen: Boolean(body.frozen),
          reason: String(body.reason || '').trim(),
          updatedAt: new Date().toISOString(),
          updatedBy: actorLabel(actor),
        };
        store.appendAudit({
          action: body.frozen ? 'tenant.frozen' : 'tenant.unfrozen',
          actor,
          resourceType: 'tenant',
          resourceId: tenantId,
          details: { reason: store.state.tenantFreezes[tenantId].reason },
        });
        store.save();
        return sendJson(res, 200, { tenantId, freeze: store.state.tenantFreezes[tenantId] });
      }

      // --- Radar Sweep ---
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'publisher']);
        const body = await readBody(req);
        const result = runRadarSweep(store, { nowIso: body.nowIso || null, actor });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/radar/alerts') {
        requireAuth(req, ROLES);
        return sendJson(res, 200, { alerts: store.state.alerts });
      }

      // --- AES-256-GCM AAD Vault ---
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst', 'observer']);
        let list = store.state.vaultArtifacts;
        if (actor.tenantScope) list = list.filter((a) => a.tenantId === actor.tenantScope);
        return sendJson(res, 200, {
          activeKekVersion: store.state.vaultKeys.activeVersion,
          artifacts: list.map(summarizeArtifact),
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst']);
        const body = await readBody(req);
        enforceKeyScope(actor, { tenantId: body.tenantId, blueprintId: body.blueprintId });
        const artifact = storeVaultArtifact(store, {
          title: body.title,
          kind: body.kind || 'compliance_evidence',
          tenantId: body.tenantId || 'workspace',
          blueprintId: body.blueprintId || null,
          contentType: body.contentType || 'text/plain; charset=utf-8',
          content: body.content || '',
          actor,
        });
        return sendJson(res, 201, { artifact });
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([a-zA-Z0-9_-]+)\/decrypt$/);
      if (vaultDecryptMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const body = await readBody(req);
        const result = decryptVaultArtifact(store, vaultDecryptMatch[1], { reason: body.reason, actor });
        return sendJson(res, 200, { artifact: result.artifact, content: result.content });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([a-zA-Z0-9_-]+)\/shred$/);
      if (vaultShredMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const body = await readBody(req);
        const artifact = shredVaultArtifact(store, vaultShredMatch[1], { reason: body.reason, actor });
        return sendJson(res, 200, { artifact });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        const actor = requireAuth(req, ['admin']);
        const result = rotateVaultKey(store, actor);
        return sendJson(res, 200, result);
      }

      // --- Customer Portals Management ---
      if (method === 'GET' && pathname === '/api/portals') {
        const actor = requireAuth(req, ROLES);
        let portals = store.state.portals;
        if (actor.tenantScope) portals = portals.filter((p) => p.tenantId === actor.tenantScope);
        return sendJson(res, 200, {
          portals: portals.map((p) => ({
            id: p.id,
            slug: p.slug,
            tenantId: p.tenantId,
            title: p.title,
            allowedBlueprintIds: p.allowedBlueprintIds,
            allowSelfServeExport: p.allowSelfServeExport,
            active: p.active,
            createdAt: p.createdAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const actor = requireAuth(req, ['admin', 'data_steward', 'analyst']);
        const body = await readBody(req);
        const slug = normalizeSlug(body.slug || `${body.tenantId}-reports`);
        if (!slug || !body.tenantId || !body.pin || String(body.pin).length < 4) {
          return sendJson(res, 400, { error: 'slug, tenantId, and PIN (>= 4 chars) are required', code: 'INVALID_PORTAL_SPEC' });
        }
        if (store.state.portals.some((p) => p.slug === slug)) {
          return sendJson(res, 409, { error: 'Portal slug already exists', code: 'DUPLICATE_PORTAL_SLUG' });
        }
        const portal = {
          id: randomId('prt', 6),
          slug,
          tenantId: String(body.tenantId).trim(),
          title: String(body.title || `${body.tenantId} Report Portal`).trim(),
          pinHash: hashPin(body.pin),
          allowedBlueprintIds: Array.isArray(body.allowedBlueprintIds) ? body.allowedBlueprintIds.map(String) : [],
          allowSelfServeExport: body.allowSelfServeExport !== false,
          active: true,
          createdAt: new Date().toISOString(),
          createdBy: actorLabel(actor),
        };
        store.state.portals.push(portal);
        store.appendAudit({
          action: 'portal.created',
          actor,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { slug: portal.slug, tenantId: portal.tenantId },
        });
        store.save();
        return sendJson(res, 201, {
          portal: {
            id: portal.id,
            slug: portal.slug,
            tenantId: portal.tenantId,
            title: portal.title,
            allowedBlueprintIds: portal.allowedBlueprintIds,
            allowSelfServeExport: portal.allowSelfServeExport,
            active: portal.active,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portals/tokens/revoke') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const body = await readBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        if (!store.state.revokedJtis.includes(body.jti)) {
          store.state.revokedJtis.push(String(body.jti));
        }
        store.appendAudit({
          action: 'portal.token_revoked',
          actor,
          resourceType: 'portal_token',
          resourceId: String(body.jti),
          details: {},
        });
        store.save();
        return sendJson(res, 200, { revoked: true, jti: String(body.jti) });
      }

      // --- Signing Keys Rotation ---
      if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
        const actor = requireAuth(req, ['admin']);
        const result = store.rotateSigningKey(actor);
        return sendJson(res, 200, result);
      }

      // --- Webhooks ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, ['admin', 'data_steward', 'analyst', 'observer']);
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            format: w.format,
            active: w.active,
            rotatedAt: w.rotatedAt,
            createdAt: w.createdAt,
          })),
          deliveries: store.state.webhookDeliveries.slice(-50).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const body = await readBody(req);
        const hook = registerWebhook(store, {
          name: body.name,
          url: body.url,
          events: body.events,
          format: body.format,
          allowLocalhost: Boolean(allowLocalWebhooks && body.allowLocalhost),
          actor,
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)\/rotate-secret$/);
      if (whRotateMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin']);
        const rotated = rotateWebhookSecret(store, whRotateMatch[1], actor);
        return sendJson(res, 200, rotated);
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)\/test$/);
      if (whTestMatch && method === 'POST') {
        requireAuth(req, ['admin', 'data_steward']);
        const hook = store.state.webhooks.find((w) => w.id === whTestMatch[1]);
        if (!hook) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const delivery = await deliverSingleWebhook(store, hook, 'webhook.test', {
          workspaceName: store.state.workspaceName,
          message: 'ExportForge webhook verification ping',
        });
        return sendJson(res, 200, { delivery });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([a-zA-Z0-9_-]+)\/replay$/);
      if (whReplayMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin', 'data_steward']);
        const delivery = await replayDelivery(store, whReplayMatch[1], actor);
        return sendJson(res, 200, { delivery });
      }

      // --- API Keys RBAC Management ---
      if (method === 'GET' && pathname === '/api/keys') {
        requireAuth(req, ['admin']);
        return sendJson(res, 200, {
          keys: store.state.apiKeys.map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            keyPrefix: k.keyPrefix,
            tenantScope: k.tenantScope,
            blueprintScope: k.blueprintScope,
            revoked: k.revoked,
            createdAt: k.createdAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const actor = requireAuth(req, ['admin']);
        const body = await readBody(req);
        if (!ROLES.includes(body.role)) {
          return sendJson(res, 400, { error: `Invalid role. Allowed: ${ROLES.join(', ')}`, code: 'INVALID_ROLE' });
        }
        const gen = generateApiKey(body.role);
        const rec = {
          id: randomId('key', 6),
          name: String(body.name || `${body.role} key`).trim(),
          role: body.role,
          keyHash: gen.keyHash,
          keyPrefix: gen.keyPrefix,
          tenantScope: body.tenantScope ? String(body.tenantScope).trim() : null,
          blueprintScope: body.blueprintScope ? String(body.blueprintScope).trim() : null,
          revoked: false,
          createdAt: new Date().toISOString(),
          createdBy: actorLabel(actor),
        };
        store.state.apiKeys.push(rec);
        store.appendAudit({
          action: 'api_key.created',
          actor,
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { role: rec.role, tenantScope: rec.tenantScope, blueprintScope: rec.blueprintScope },
        });
        store.save();
        return sendJson(res, 201, {
          key: {
            id: rec.id,
            name: rec.name,
            role: rec.role,
            keyPrefix: rec.keyPrefix,
            tenantScope: rec.tenantScope,
            blueprintScope: rec.blueprintScope,
            rawKey: gen.rawKey,
          },
        });
      }

      const revokeKeyMatch = pathname.match(/^\/api\/keys\/([a-zA-Z0-9_-]+)\/revoke$/);
      if (revokeKeyMatch && method === 'POST') {
        const actor = requireAuth(req, ['admin']);
        const rec = store.state.apiKeys.find((k) => k.id === revokeKeyMatch[1]);
        if (!rec) return sendJson(res, 404, { error: 'API key not found', code: 'API_KEY_NOT_FOUND' });
        rec.revoked = true;
        rec.revokedAt = new Date().toISOString();
        store.appendAudit({
          action: 'api_key.revoked',
          actor,
          resourceType: 'api_key',
          resourceId: rec.id,
          details: {},
        });
        store.save();
        return sendJson(res, 200, { revoked: true, id: rec.id });
      }

      // --- Tamper-Evident Audit Log ---
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, ['admin', 'data_steward', 'observer']);
        return sendJson(res, 200, {
          verification: store.verifyAuditChain(),
          entries: store.state.auditLog.slice(-100).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(req, ROLES);
        return sendJson(res, 200, store.verifyAuditChain());
      }

      // --- Governance Exports (Raw UTF-8 BOM CSVs, A4 HTML, Forensic JSON) ---
      if (method === 'GET' && pathname === '/api/exports/runs.csv') {
        requireAuth(req, ROLES);
        const csvBuf = exportRunsCsv(store);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="exportforge-runs.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(csvBuf);
      }

      if (method === 'GET' && pathname === '/api/exports/links.csv') {
        requireAuth(req, ROLES);
        const csvBuf = exportLinksCsv(store);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="exportforge-links.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(csvBuf);
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireAuth(req, ['admin', 'data_steward', 'observer']);
        const csvBuf = exportAuditCsv(store);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="exportforge-audit.csv"',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(csvBuf);
      }

      if (method === 'GET' && pathname === '/api/exports/governance-pack.html') {
        requireAuth(req, ROLES);
        const html = buildGovernancePackHtml(store);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
        });
        return res.end(html);
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireAuth(req, ['admin', 'data_steward']);
        return sendJson(res, 200, buildForensicBundle(store));
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  }

  const server = http.createServer(handleRequest);
  server.on('close', () => sseHub.closeAll());

  return {
    server,
    store,
    sseHub,
    seedInfo,
    listen(port = Number(process.env.PORT || 4059), host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({
            host: addr.address,
            port: addr.port,
            baseUrl: `http://${addr.address}:${addr.port}`,
            seedInfo,
          });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const dataPath = process.env.EXPORTFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'exportforge-state.json');
  const instance = createExportForgeServer({ filePath: dataPath, seedDemo: true });
  instance.listen().then(({ baseUrl, seedInfo }) => {
    console.log(`[ExportForge] Listening at ${baseUrl}`);
    if (seedInfo && seedInfo.demoKeys) {
      console.log(`[ExportForge] Demo Admin API Key: ${seedInfo.demoKeys.admin}`);
      console.log(`[ExportForge] Demo Portal: ${baseUrl}/portal/${seedInfo.demoPortalSlug} (PIN: ${seedInfo.demoPortalPin})`);
    }
  });
}

module.exports = { createExportForgeServer };
