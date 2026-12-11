'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const {
  randomId,
  sanitizeObject,
  normalizeSlug,
  exportPublicJwks,
  verifyEd25519Certificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  generateApiKey,
  authenticateApiKey,
  checkKeyScope,
  checkRole,
} = require('./security');
const { ImportForgeStore } = require('./store');
const {
  lintBlueprint,
  createBlueprint,
  updateBlueprint,
  exportBlueprintJsonSchema,
  exportBlueprintCsvTemplate,
} = require('./blueprint-engine');
const { autoMapHeaders, parseImportPayload } = require('./parser-mapper');
const {
  createImportSession,
  updateSessionMapping,
  patchSessionRows,
  evaluateImportGate,
  commitImportSession,
  rollbackCommit,
  summarizeSession,
} = require('./commit-engine');
const { requestWaiver, decideWaiver } = require('./waiver-engine');
const {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  shredVaultArtifact,
  summarizeArtifact,
} = require('./vault-engine');
const { computeWorkspacePosture, issuePostureCertificate, runRadarSweep } = require('./radar-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  replayDelivery,
  summarizeWebhook,
} = require('./webhook-engine');
const {
  exportSessionsCsv,
  exportQuarantineCsv,
  exportCommitsCsv,
  renderGovernancePackHtml,
  renderPrometheusMetrics,
} = require('./exporters');
const { SseHub } = require('./sse-hub');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 8 * 1024 * 1024;

const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
].join('; ');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function applySecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, status, data) {
  applySecurityHeaders(res, false);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  applySecurityHeaders(res, contentType.startsWith('text/html'));
  const buf = Buffer.isBuffer(text) ? text : Buffer.from(String(text), 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload too large'), { status: 413, code: 'PAYLOAD_TOO_LARGE' }));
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
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  if (urlObj.searchParams.get('apiKey')) return urlObj.searchParams.get('apiKey').trim();
  return null;
}

function extractPortalToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer IFCP1.')) return auth.slice(7).trim();
  if (req.headers['x-portal-token']) return String(req.headers['x-portal-token']).trim();
  return null;
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    return sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(fullPath).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(fullPath);
  applySecurityHeaders(res, ext === '.html');
  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
  });
  res.end(buf);
}

function createApp(options = {}) {
  const store = options.store || new ImportForgeStore({ filePath: options.dataFile || null });
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.IMPORTFORGE_ALLOW_LOCALHOST_WEBHOOKS === '1');
  const sseHub = new SseHub();
  const seedInfo = options.seed !== false ? seedDemoWorkspace(store) : { seeded: false };

  function requireAuth(req, res, urlObj, allowedRoles) {
    const rawKey = extractApiKey(req, urlObj);
    const actor = authenticateApiKey(rawKey, store.state.apiKeys);
    if (!actor) {
      sendJson(res, 401, { error: 'Valid API key required', code: 'INVALID_API_KEY' });
      return null;
    }
    if (allowedRoles && !checkRole(actor, allowedRoles)) {
      sendJson(res, 403, { error: `Role "${actor.role}" is not permitted for this operation`, code: 'ROLE_FORBIDDEN' });
      return null;
    }
    return actor;
  }

  function requireScope(res, actor, blueprint) {
    const sc = checkKeyScope(actor, blueprint);
    if (!sc.allowed) {
      sendJson(res, 403, { error: sc.reason, code: sc.code });
      return false;
    }
    return true;
  }

  function resolvePortalAuth(req, res, slug) {
    const share = (store.state.portalShares || []).find((p) => p.slug === slug && p.active);
    if (!share) {
      sendJson(res, 404, { error: 'Customer import portal not found', code: 'PORTAL_NOT_FOUND' });
      return null;
    }
    const token = extractPortalToken(req);
    const verified = verifyPortalToken(store.state.portalSecret, token, store.state.revokedJtis);
    if (!verified.valid) {
      sendJson(res, 401, { error: verified.reason, code: verified.code });
      return null;
    }
    if (verified.claims.slug !== slug || verified.claims.customerId !== share.customerId) {
      sendJson(res, 403, { error: 'Portal token scope mismatch', code: 'PORTAL_SCOPE_FORBIDDEN' });
      return null;
    }
    return { share, claims: verified.claims };
  }

  async function handler(req, res) {
    const urlObj = new URL(req.url, 'http://127.0.0.1');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static routes & Public Discovery (Zero Auth)
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js');
      if (method === 'GET' && /^\/portal\/[a-z0-9_-]+$/i.test(pathname)) return serveStaticFile(res, 'portal.html');

      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'importforge',
          version: '1.0.0',
          workspace: store.state.workspace.slug,
          frozen: Boolean(store.state.workspace.frozen),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, exportPublicJwks(store.state.signingKeys));
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        const posture = computeWorkspacePosture(store);
        return sendJson(res, 200, {
          workspaceName: store.state.workspace.name,
          postureScore: posture.postureScore,
          grade: posture.grade,
          blueprintCount: posture.blueprintCount,
          activeCommitCount: posture.activeCommitCount,
          totalCommittedRows: posture.totalCommittedRows,
          frozen: posture.workspaceFrozen,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', renderPrometheusMetrics(store));
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyEd25519Certificate(body.certificate || body.token, exportPublicJwks(store.state.signingKeys));
        return sendJson(res, 200, result);
      }

      // Public Zero-Leakage Customer Import Portal API
      const portalMetaMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/meta$/i);
      if (method === 'GET' && portalMetaMatch) {
        const share = (store.state.portalShares || []).find((p) => p.slug === portalMetaMatch[1] && p.active);
        if (!share) return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        return sendJson(res, 200, {
          slug: share.slug,
          customerName: share.customerName,
          workspaceName: store.state.workspace.name,
          requiresPin: true,
        });
      }

      const portalUnlockMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/unlock$/i);
      if (method === 'POST' && portalUnlockMatch) {
        const share = (store.state.portalShares || []).find((p) => p.slug === portalUnlockMatch[1] && p.active);
        if (!share) return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        const body = await readJsonBody(req);
        if (!verifyPin(body.pin, share.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal access PIN', code: 'INVALID_PIN' });
        }
        const issued = issuePortalToken(store.state.portalSecret, {
          slug: share.slug,
          portalId: share.id,
          customerId: share.customerId,
          customerName: share.customerName,
          allowedBlueprints: share.allowedBlueprints,
        }, 3600);
        store.appendAudit({
          action: 'portal.unlocked',
          actor: `portal:${share.slug}`,
          resourceType: 'portal',
          resourceId: share.id,
          details: { jti: issued.jti, customerId: share.customerId },
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          customerName: share.customerName,
        });
      }

      const portalDataMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/overview$/i);
      if (method === 'GET' && portalDataMatch) {
        const pAuth = resolvePortalAuth(req, res, portalDataMatch[1]);
        if (!pAuth) return;
        const { share } = pAuth;
        const allowedBps = (store.state.blueprints || [])
          .filter((b) => share.allowedBlueprints.includes(b.blueprintKey))
          .map((b) => ({
            blueprintKey: b.blueprintKey,
            name: b.name,
            description: b.description,
            version: b.version,
            maxErrorRatePct: b.maxErrorRatePct,
            allowPartialCommit: b.allowPartialCommit,
            columns: b.columns.map((c) => ({
              key: c.key,
              label: c.label,
              type: c.type,
              required: c.required,
              enumValues: c.enumValues,
            })),
          }));

        const sessions = (store.state.sessions || [])
          .filter((s) => s.customerId === share.customerId && share.allowedBlueprints.includes(s.blueprintKey))
          .map((s) => ({
            ...summarizeSession(s, { customerSafe: true }),
            quarantineRows: s.quarantineRows.map((q) => ({
              rowNumber: q.rowNumber,
              raw: q.raw,
              errors: q.errors,
            })),
          }));

        const commits = (store.state.commits || [])
          .filter((c) => c.customerId === share.customerId && share.allowedBlueprints.includes(c.blueprintKey))
          .map((c) => ({
            id: c.id,
            sessionId: c.sessionId,
            blueprintKey: c.blueprintKey,
            status: c.status,
            committedRowCount: c.committedRowCount,
            quarantinedRowCount: c.quarantinedRowCount,
            committedAt: c.committedAt,
            rolledBackAt: c.rolledBackAt,
            certificate: c.certificate,
          }));

        return sendJson(res, 200, {
          slug: share.slug,
          customerName: share.customerName,
          blueprints: allowedBps,
          sessions,
          commits,
        });
      }

      const portalUploadMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/upload$/i);
      if (method === 'POST' && portalUploadMatch) {
        const pAuth = resolvePortalAuth(req, res, portalUploadMatch[1]);
        if (!pAuth) return;
        const { share } = pAuth;
        const body = await readJsonBody(req);
        if (!share.allowedBlueprints.includes(body.blueprintKey)) {
          return sendJson(res, 403, { error: 'Blueprint not permitted for this customer portal', code: 'PORTAL_BLUEPRINT_FORBIDDEN' });
        }
        const created = createImportSession(store, {
          blueprintKey: body.blueprintKey,
          customerId: share.customerId,
          customerName: share.customerName,
          sourceFilename: body.sourceFilename || 'customer-upload.csv',
          format: body.format || 'auto',
          content: body.content,
          rows: body.rows,
          mapping: body.mapping,
          notes: body.notes || 'Uploaded via Customer Import Portal',
        }, `portal:${share.slug}`);
        if (!created.ok) return sendJson(res, created.status, created);
        sseHub.broadcast('session.uploaded', { sessionId: created.session.id, blueprintKey: created.session.blueprintKey });
        return sendJson(res, 201, {
          session: summarizeSession(created.session, { customerSafe: true }),
          quarantineRows: created.session.quarantineRows,
        });
      }

      const portalPatchMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/sessions\/([a-z0-9_]+)\/patch$/i);
      if (method === 'POST' && portalPatchMatch) {
        const pAuth = resolvePortalAuth(req, res, portalPatchMatch[1]);
        if (!pAuth) return;
        const { share } = pAuth;
        const session = store.state.sessions.find((s) => s.id === portalPatchMatch[2] && s.customerId === share.customerId);
        if (!session) return sendJson(res, 404, { error: 'Session not found', code: 'SESSION_NOT_FOUND' });
        const body = await readJsonBody(req);
        const patched = patchSessionRows(store, session.id, body.patches, `portal:${share.slug}`);
        if (!patched.ok) return sendJson(res, patched.status, patched);
        return sendJson(res, 200, {
          appliedCount: patched.appliedCount,
          session: summarizeSession(patched.session, { customerSafe: true }),
          quarantineRows: patched.session.quarantineRows,
        });
      }

      const portalCommitMatch = pathname.match(/^\/api\/portal\/([a-z0-9_-]+)\/sessions\/([a-z0-9_]+)\/commit$/i);
      if (method === 'POST' && portalCommitMatch) {
        const pAuth = resolvePortalAuth(req, res, portalCommitMatch[1]);
        if (!pAuth) return;
        const { share } = pAuth;
        const session = store.state.sessions.find((s) => s.id === portalCommitMatch[2] && s.customerId === share.customerId);
        if (!session) return sendJson(res, 404, { error: 'Session not found', code: 'SESSION_NOT_FOUND' });
        const body = await readJsonBody(req);
        const resCommit = commitImportSession(store, session.id, { idempotencyKey: body.idempotencyKey }, `portal:${share.slug}`);
        if (!resCommit.ok) return sendJson(res, resCommit.status, resCommit);
        sseHub.broadcast('import.committed', { commitId: resCommit.commit.id, blueprintKey: session.blueprintKey });
        await dispatchWebhookEvent(store, 'import.committed', {
          commitId: resCommit.commit.id,
          sessionId: session.id,
          blueprintKey: session.blueprintKey,
          customerId: session.customerId,
          committedRowCount: resCommit.commit.committedRowCount,
        }, { allowLocalhost: allowLocalhostWebhooks });
        return sendJson(res, 200, {
          commitId: resCommit.commit.id,
          status: resCommit.commit.status,
          committedRowCount: resCommit.commit.committedRowCount,
          quarantinedRowCount: resCommit.commit.quarantinedRowCount,
          certificate: resCommit.certificate,
        });
      }

      // Live SSE Stream (Authenticated)
      if (method === 'GET' && pathname === '/api/stream') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        return sseHub.subscribe(req, res);
      }

      // Overview & Workspace Controls
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const posture = computeWorkspacePosture(store);
        return sendJson(res, 200, {
          workspace: store.state.workspace,
          posture,
          auditIntegrity: store.verifyAuditChain(),
          recentAlerts: (store.state.radarAlerts || []).slice(-10),
          recentCommits: (store.state.commits || []).slice(-10).map((c) => ({
            id: c.id,
            sessionId: c.sessionId,
            blueprintKey: c.blueprintKey,
            customerName: c.customerName,
            status: c.status,
            committedRowCount: c.committedRowCount,
            quarantinedRowCount: c.quarantinedRowCount,
            committedAt: c.committedAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/workspace/freeze') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'data_governance']);
        if (!actor) return;
        const body = await readJsonBody(req);
        store.state.workspace.frozen = Boolean(body.frozen);
        store.state.workspace.freezeReason = body.frozen ? String(body.reason || 'Emergency import freeze') : null;
        store.state.workspace.frozenAt = body.frozen ? new Date().toISOString() : null;
        store.state.workspace.frozenBy = body.frozen ? actor.label : null;
        store.appendAudit({
          action: body.frozen ? 'workspace.frozen' : 'workspace.unfrozen',
          actor,
          resourceType: 'workspace',
          resourceId: store.state.workspace.slug,
          details: { reason: store.state.workspace.freezeReason },
        });
        sseHub.broadcast('workspace.freeze', { frozen: store.state.workspace.frozen });
        return sendJson(res, 200, { workspace: store.state.workspace });
      }

      // Blueprints CRUD, Linter, Freeze, JSON Schema, CSV Template
      if (method === 'POST' && pathname === '/api/blueprints/lint') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'observer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const lint = lintBlueprint(body);
        return sendJson(res, 200, lint);
      }

      if (method === 'GET' && pathname === '/api/blueprints') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const list = (store.state.blueprints || []).filter((b) => checkKeyScope(actor, b).allowed);
        return sendJson(res, 200, { blueprints: list });
      }

      if (method === 'POST' && pathname === '/api/blueprints') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!requireScope(res, actor, { domain: String(body.domain || 'general').toLowerCase(), blueprintKey: body.blueprintKey })) return;
        const created = createBlueprint(store, body, actor);
        if (!created.ok) return sendJson(res, created.status, created);
        return sendJson(res, 201, { blueprint: created.blueprint, lint: created.lint });
      }

      const bpSchemaMatch = pathname.match(/^\/api\/blueprints\/([a-z0-9_.-]+)\/json-schema$/i);
      if (method === 'GET' && bpSchemaMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const bp = store.state.blueprints.find((b) => b.blueprintKey === bpSchemaMatch[1]);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        if (!requireScope(res, actor, bp)) return;
        return sendJson(res, 200, exportBlueprintJsonSchema(bp));
      }

      const bpTemplateMatch = pathname.match(/^\/api\/blueprints\/([a-z0-9_.-]+)\/template\.csv$/i);
      if (method === 'GET' && bpTemplateMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const bp = store.state.blueprints.find((b) => b.blueprintKey === bpTemplateMatch[1]);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        if (!requireScope(res, actor, bp)) return;
        return sendText(res, 200, 'text/csv; charset=utf-8', exportBlueprintCsvTemplate(bp), {
          'Content-Disposition': `attachment; filename="${bp.blueprintKey}-template.csv"`,
        });
      }

      const bpFreezeMatch = pathname.match(/^\/api\/blueprints\/([a-z0-9_.-]+)\/freeze$/i);
      if (method === 'POST' && bpFreezeMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'data_governance']);
        if (!actor) return;
        const bp = store.state.blueprints.find((b) => b.blueprintKey === bpFreezeMatch[1]);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        if (!requireScope(res, actor, bp)) return;
        const body = await readJsonBody(req);
        bp.frozen = Boolean(body.frozen);
        bp.freezeReason = body.frozen ? String(body.reason || 'Blueprint freeze active') : null;
        store.appendAudit({
          action: bp.frozen ? 'blueprint.frozen' : 'blueprint.unfrozen',
          actor,
          resourceType: 'blueprint',
          resourceId: bp.blueprintKey,
          details: { reason: bp.freezeReason },
        });
        return sendJson(res, 200, { blueprint: bp });
      }

      const bpSingleMatch = pathname.match(/^\/api\/blueprints\/([a-z0-9_.-]+)$/i);
      if (method === 'GET' && bpSingleMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const bp = store.state.blueprints.find((b) => b.blueprintKey === bpSingleMatch[1]);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        if (!requireScope(res, actor, bp)) return;
        return sendJson(res, 200, { blueprint: bp });
      }

      if (method === 'PATCH' && bpSingleMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer']);
        if (!actor) return;
        const bp = store.state.blueprints.find((b) => b.blueprintKey === bpSingleMatch[1]);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        if (!requireScope(res, actor, bp)) return;
        const body = await readJsonBody(req);
        const updated = updateBlueprint(store, bp.blueprintKey, body, actor);
        if (!updated.ok) return sendJson(res, updated.status, updated);
        return sendJson(res, 200, { blueprint: updated.blueprint, lint: updated.lint });
      }

      // Fuzzy Column Auto-Map Preview
      if (method === 'POST' && pathname === '/api/mapper/preview') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'app_runtime', 'observer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const bp = store.state.blueprints.find((b) => b.blueprintKey === body.blueprintKey);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        if (!requireScope(res, actor, bp)) return;
        let headers = Array.isArray(body.headers) ? body.headers : [];
        let sampleRows = Array.isArray(body.sampleRows) ? body.sampleRows : [];
        if (body.content || body.rows) {
          const parsed = parseImportPayload({ format: body.format || 'auto', content: body.content, rows: body.rows });
          headers = parsed.headers;
          sampleRows = parsed.rows.slice(0, 20);
        }
        const preview = autoMapHeaders(bp, headers, sampleRows);
        return sendJson(res, 200, { blueprintKey: bp.blueprintKey, headers, ...preview });
      }

      // Import Sessions CRUD, Remap, Quarantine Patch, Quarantine CSV, Commit
      if (method === 'GET' && pathname === '/api/sessions') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const list = (store.state.sessions || [])
          .filter((s) => checkKeyScope(actor, { domain: s.domain, blueprintKey: s.blueprintKey }).allowed)
          .map((s) => summarizeSession(s));
        return sendJson(res, 200, { sessions: list });
      }

      if (method === 'POST' && pathname === '/api/sessions') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'app_runtime']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const bp = store.state.blueprints.find((b) => b.blueprintKey === body.blueprintKey);
        if (!bp) return sendJson(res, 404, { error: 'Blueprint not found', code: 'BLUEPRINT_NOT_FOUND' });
        if (!requireScope(res, actor, bp)) return;
        const created = createImportSession(store, body, actor);
        if (!created.ok) return sendJson(res, created.status, created);
        sseHub.broadcast('session.uploaded', {
          sessionId: created.session.id,
          blueprintKey: created.session.blueprintKey,
          validCount: created.session.validCount,
          quarantineCount: created.session.quarantineCount,
        });
        return sendJson(res, 201, {
          session: summarizeSession(created.session),
          validRowsPreview: created.session.validRows.slice(0, 20),
          quarantineRows: created.session.quarantineRows,
        });
      }

      const sessSingleMatch = pathname.match(/^\/api\/sessions\/([a-z0-9_]+)$/i);
      if (method === 'GET' && sessSingleMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const s = store.state.sessions.find((x) => x.id === sessSingleMatch[1]);
        if (!s) return sendJson(res, 404, { error: 'Session not found', code: 'SESSION_NOT_FOUND' });
        if (!requireScope(res, actor, { domain: s.domain, blueprintKey: s.blueprintKey })) return;
        return sendJson(res, 200, {
          session: summarizeSession(s),
          validRows: s.validRows,
          quarantineRows: s.quarantineRows,
        });
      }

      const sessMapMatch = pathname.match(/^\/api\/sessions\/([a-z0-9_]+)\/mapping$/i);
      if (method === 'PATCH' && sessMapMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops']);
        if (!actor) return;
        const s = store.state.sessions.find((x) => x.id === sessMapMatch[1]);
        if (!s) return sendJson(res, 404, { error: 'Session not found', code: 'SESSION_NOT_FOUND' });
        if (!requireScope(res, actor, { domain: s.domain, blueprintKey: s.blueprintKey })) return;
        const body = await readJsonBody(req);
        const updated = updateSessionMapping(store, s.id, body.mapping, actor);
        if (!updated.ok) return sendJson(res, updated.status, updated);
        return sendJson(res, 200, {
          session: summarizeSession(updated.session),
          quarantineRows: updated.session.quarantineRows,
        });
      }

      const sessPatchMatch = pathname.match(/^\/api\/sessions\/([a-z0-9_]+)\/quarantine\/patch$/i);
      if (method === 'POST' && sessPatchMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops']);
        if (!actor) return;
        const s = store.state.sessions.find((x) => x.id === sessPatchMatch[1]);
        if (!s) return sendJson(res, 404, { error: 'Session not found', code: 'SESSION_NOT_FOUND' });
        if (!requireScope(res, actor, { domain: s.domain, blueprintKey: s.blueprintKey })) return;
        const body = await readJsonBody(req);
        const patched = patchSessionRows(store, s.id, body.patches, actor);
        if (!patched.ok) return sendJson(res, patched.status, patched);
        sseHub.broadcast('session.validated', {
          sessionId: patched.session.id,
          validCount: patched.session.validCount,
          quarantineCount: patched.session.quarantineCount,
        });
        return sendJson(res, 200, {
          appliedCount: patched.appliedCount,
          session: summarizeSession(patched.session),
          quarantineRows: patched.session.quarantineRows,
        });
      }

      const sessQuarCsvMatch = pathname.match(/^\/api\/sessions\/([a-z0-9_]+)\/quarantine\.csv$/i);
      if (method === 'GET' && sessQuarCsvMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'observer']);
        if (!actor) return;
        const s = store.state.sessions.find((x) => x.id === sessQuarCsvMatch[1]);
        if (!s) return sendJson(res, 404, { error: 'Session not found', code: 'SESSION_NOT_FOUND' });
        if (!requireScope(res, actor, { domain: s.domain, blueprintKey: s.blueprintKey })) return;
        return sendText(res, 200, 'text/csv; charset=utf-8', exportQuarantineCsv(s), {
          'Content-Disposition': `attachment; filename="${s.id}-quarantine.csv"`,
        });
      }

      const sessCommitMatch = pathname.match(/^\/api\/sessions\/([a-z0-9_]+)\/commit$/i);
      if (method === 'POST' && sessCommitMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'app_runtime']);
        if (!actor) return;
        const s = store.state.sessions.find((x) => x.id === sessCommitMatch[1]);
        if (!s) return sendJson(res, 404, { error: 'Session not found', code: 'SESSION_NOT_FOUND' });
        if (!requireScope(res, actor, { domain: s.domain, blueprintKey: s.blueprintKey })) return;
        const body = await readJsonBody(req);
        const resCommit = commitImportSession(store, s.id, body, actor);
        if (!resCommit.ok) return sendJson(res, resCommit.status, resCommit);
        if (!resCommit.deduplicated) {
          sseHub.broadcast('import.committed', {
            commitId: resCommit.commit.id,
            sessionId: s.id,
            blueprintKey: s.blueprintKey,
            committedRowCount: resCommit.commit.committedRowCount,
          });
          await dispatchWebhookEvent(store, 'import.committed', {
            commitId: resCommit.commit.id,
            sessionId: s.id,
            blueprintKey: s.blueprintKey,
            customerId: s.customerId,
            committedRowCount: resCommit.commit.committedRowCount,
            quarantinedRowCount: resCommit.commit.quarantinedRowCount,
            commitManifestSha256: resCommit.commit.commitManifestSha256,
          }, { allowLocalhost: allowLocalhostWebhooks });
        }
        return sendJson(res, 200, {
          deduplicated: resCommit.deduplicated,
          commit: resCommit.commit,
          certificate: resCommit.certificate,
        });
      }

      // Commits & Atomic Rollbacks
      if (method === 'GET' && pathname === '/api/commits') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const commits = (store.state.commits || []).filter((c) => checkKeyScope(actor, { domain: c.domain, blueprintKey: c.blueprintKey }).allowed);
        return sendJson(res, 200, { commits, rollbacks: store.state.rollbacks || [] });
      }

      const rollbackMatch = pathname.match(/^\/api\/commits\/([a-z0-9_]+)\/rollback$/i);
      if (method === 'POST' && rollbackMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'data_governance']);
        if (!actor) return;
        const commit = store.state.commits.find((c) => c.id === rollbackMatch[1]);
        if (!commit) return sendJson(res, 404, { error: 'Commit not found', code: 'COMMIT_NOT_FOUND' });
        if (!requireScope(res, actor, { domain: commit.domain, blueprintKey: commit.blueprintKey })) return;
        const body = await readJsonBody(req);
        const rb = rollbackCommit(store, commit.id, body.reason, actor);
        if (!rb.ok) return sendJson(res, rb.status, rb);
        sseHub.broadcast('import.rolled_back', { rollbackId: rb.rollback.id, commitId: commit.id });
        await dispatchWebhookEvent(store, 'import.rolled_back', {
          rollbackId: rb.rollback.id,
          commitId: commit.id,
          blueprintKey: commit.blueprintKey,
          revertedRowCount: rb.rollback.revertedRowCount,
          revertedRecordIds: rb.rollback.revertedRecordIds,
          reason: rb.rollback.reason,
        }, { allowLocalhost: allowLocalhostWebhooks });
        return sendJson(res, 200, { rollback: rb.rollback, certificate: rb.certificate });
      }

      // CI/CD & Runtime Import Gate
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'app_runtime', 'observer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const gate = evaluateImportGate(store, {
          sessionId: body.sessionId,
          blueprintKey: body.blueprintKey,
          strictZeroQuarantine: Boolean(body.strictZeroQuarantine),
        });
        return sendJson(res, gate.httpStatus, gate);
      }

      // Dual-Control SoD Governance Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'observer']);
        if (!actor) return;
        return sendJson(res, 200, { waivers: store.state.waivers || [] });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = requestWaiver(store, body, actor);
        if (!created.ok) return sendJson(res, created.status, created);
        return sendJson(res, 201, { waiver: created.waiver });
      }

      const waiverDecideMatch = pathname.match(/^\/api\/waivers\/([a-z0-9_]+)\/(approve|reject)$/i);
      if (method === 'POST' && waiverDecideMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'data_governance']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const decision = waiverDecideMatch[2].toLowerCase() === 'approve' ? 'approved' : 'rejected';
        const decided = decideWaiver(store, waiverDecideMatch[1], decision, body.notes, actor);
        if (!decided.ok) return sendJson(res, decided.status, decided);
        sseHub.broadcast(`waiver.${decision}`, { waiverId: decided.waiver.id, sessionId: decided.waiver.sessionId });
        return sendJson(res, 200, { waiver: decided.waiver });
      }

      // Radar Sweep & Posture Cert
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'data_governance']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const swept = runRadarSweep(store, body, actor);
        sseHub.broadcast('radar.sweep', { postureScore: swept.posture.postureScore, newAlerts: swept.newAlerts.length });
        return sendJson(res, 200, swept);
      }

      if (method === 'POST' && pathname === '/api/posture/certify') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'data_governance']);
        if (!actor) return;
        const resCert = issuePostureCertificate(store, actor);
        return sendJson(res, 200, resCert);
      }

      // AES-256-GCM Staging PII Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'data_governance', 'observer']);
        if (!actor) return;
        return sendJson(res, 200, {
          activeKekId: store.state.vault.activeKekId,
          kekCount: Object.keys(store.state.vault.keks || {}).length,
          artifacts: (store.state.vault.artifacts || []).map(summarizeArtifact),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'data_governance']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const stored = storeVaultArtifact(store, body, actor);
        return sendJson(res, 201, stored);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([a-z0-9_]+)\/decrypt$/i);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'data_governance']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const dec = decryptVaultArtifact(store, vaultDecryptMatch[1], body.reason, actor);
        if (!dec.ok) return sendJson(res, dec.status, dec);
        return sendJson(res, 200, dec);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([a-z0-9_]+)\/shred$/i);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'data_governance']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const shredded = shredVaultArtifact(store, vaultShredMatch[1], body.reason, actor);
        if (!shredded.ok) return sendJson(res, shredded.status, shredded);
        return sendJson(res, 200, shredded);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const rot = rotateVaultKek(store, actor);
        return sendJson(res, 200, rot);
      }

      // Portals Management & JTI Revocation
      if (method === 'GET' && pathname === '/api/portals') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'onboarding_ops', 'data_governance', 'observer']);
        if (!actor) return;
        const portals = (store.state.portalShares || []).map((p) => ({
          id: p.id,
          slug: p.slug,
          customerId: p.customerId,
          customerName: p.customerName,
          allowedBlueprints: p.allowedBlueprints,
          active: p.active,
          createdAt: p.createdAt,
        }));
        return sendJson(res, 200, { portals, revokedJtiCount: (store.state.revokedJtis || []).length });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'onboarding_ops']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const slug = normalizeSlug(body.slug || body.customerName || '');
        if (!slug) return sendJson(res, 400, { error: 'Valid portal slug is required', code: 'INVALID_SLUG' });
        if (store.state.portalShares.some((p) => p.slug === slug)) {
          return sendJson(res, 409, { error: `Portal slug "${slug}" already exists`, code: 'PORTAL_EXISTS' });
        }
        const pin = String(body.pin || '').trim();
        if (pin.length < 4) return sendJson(res, 400, { error: 'PIN (>= 4 chars) is required', code: 'INVALID_PIN' });
        const portal = {
          id: randomId('prt', 8),
          slug,
          customerId: String(body.customerId || `cust_${slug}`),
          customerName: String(body.customerName || slug),
          allowedBlueprints: Array.isArray(body.allowedBlueprints) ? body.allowedBlueprints.map(String) : [],
          pinHash: hashPin(pin),
          active: true,
          createdAt: new Date().toISOString(),
          createdBy: actor.label,
        };
        store.state.portalShares.push(portal);
        store.appendAudit({
          action: 'portal.created',
          actor,
          resourceType: 'portal',
          resourceId: portal.id,
          details: { slug: portal.slug, customerId: portal.customerId },
        });
        return sendJson(res, 201, {
          portal: {
            id: portal.id,
            slug: portal.slug,
            customerId: portal.customerId,
            customerName: portal.customerName,
            allowedBlueprints: portal.allowedBlueprints,
            active: portal.active,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portals/revoke-jti') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'onboarding_ops', 'data_governance']);
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
        if (!store.state.revokedJtis.includes(body.jti)) {
          store.state.revokedJtis.push(String(body.jti));
        }
        store.appendAudit({
          action: 'portal.token_revoked',
          actor,
          resourceType: 'portal_token',
          resourceId: String(body.jti),
          details: { reason: String(body.reason || 'manual revocation') },
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // Signing Keys Rotation & Certificates
      if (method === 'POST' && pathname === '/api/keys/signing/rotate') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const nextKey = store.rotateSigningKey(actor);
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: exportPublicJwks(store.state.signingKeys) });
      }

      if (method === 'GET' && pathname === '/api/certificates') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'observer']);
        if (!actor) return;
        return sendJson(res, 200, { certificates: store.state.certificates || [] });
      }

      // API Keys CRUD & Revocation
      if (method === 'GET' && pathname === '/api/keys') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const keys = (store.state.apiKeys || []).map(({ keyHash, ...safe }) => safe);
        return sendJson(res, 200, { keys });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const body = await readJsonBody(req);
        let generated;
        try {
          generated = generateApiKey(body.role, body.label, {
            allowedDomains: body.allowedDomains,
            allowedBlueprints: body.allowedBlueprints,
            createdBy: actor.label,
          });
        } catch (err) {
          return sendJson(res, 400, { error: err.message, code: 'INVALID_ROLE' });
        }
        store.state.apiKeys.push(generated.record);
        store.appendAudit({
          action: 'api_key.created',
          actor,
          resourceType: 'api_key',
          resourceId: generated.record.id,
          details: { role: generated.record.role, label: generated.record.label },
        });
        const { keyHash, ...safeRecord } = generated.record;
        return sendJson(res, 201, { rawKey: generated.rawKey, key: safeRecord });
      }

      const revokeKeyMatch = pathname.match(/^\/api\/keys\/([a-z0-9_]+)\/revoke$/i);
      if (method === 'POST' && revokeKeyMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin']);
        if (!actor) return;
        const rec = store.state.apiKeys.find((k) => k.id === revokeKeyMatch[1]);
        if (!rec) return sendJson(res, 404, { error: 'API key not found', code: 'KEY_NOT_FOUND' });
        rec.revoked = true;
        rec.revokedAt = new Date().toISOString();
        store.appendAudit({
          action: 'api_key.revoked',
          actor,
          resourceType: 'api_key',
          resourceId: rec.id,
          details: { role: rec.role },
        });
        return sendJson(res, 200, { revoked: true, id: rec.id });
      }

      // Webhooks Management
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'data_governance', 'observer']);
        if (!actor) return;
        return sendJson(res, 200, {
          webhooks: (store.state.webhooks || []).map(summarizeWebhook),
          deliveries: (store.state.webhookDeliveries || []).slice(-30),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer']);
        if (!actor) return;
        const body = await readJsonBody(req);
        const reg = registerWebhook(store, body, actor, { allowLocalhost: allowLocalhostWebhooks });
        if (!reg.ok) return sendJson(res, reg.status, reg);
        return sendJson(res, 201, {
          webhook: summarizeWebhook(reg.webhook),
          secret: reg.webhook.secret,
        });
      }

      const hookRotateMatch = pathname.match(/^\/api\/webhooks\/([a-z0-9_]+)\/rotate-secret$/i);
      if (method === 'POST' && hookRotateMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer']);
        if (!actor) return;
        const rot = rotateWebhookSecret(store, hookRotateMatch[1], actor);
        if (!rot.ok) return sendJson(res, rot.status, rot);
        return sendJson(res, 200, {
          webhook: summarizeWebhook(rot.webhook),
          secret: rot.webhook.secret,
        });
      }

      const hookReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([a-z0-9_]+)\/replay$/i);
      if (method === 'POST' && hookReplayMatch) {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer']);
        if (!actor) return;
        const rep = await replayDelivery(store, hookReplayMatch[1], actor, { allowLocalhost: allowLocalhostWebhooks });
        if (!rep.ok) return sendJson(res, rep.status, rep);
        return sendJson(res, 200, { delivery: rep.delivery });
      }

      // Audit Log & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'data_governance', 'observer']);
        if (!actor) return;
        return sendJson(res, 200, {
          integrity: store.verifyAuditChain(),
          entries: (store.state.auditLog || []).slice(-100),
        });
      }

      if (method === 'GET' && pathname === '/api/exports/sessions.csv') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'observer']);
        if (!actor) return;
        return sendText(res, 200, 'text/csv; charset=utf-8', exportSessionsCsv(store), {
          'Content-Disposition': 'attachment; filename="importforge-sessions.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/commits.csv') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'onboarding_ops', 'data_governance', 'observer']);
        if (!actor) return;
        return sendText(res, 200, 'text/csv; charset=utf-8', exportCommitsCsv(store), {
          'Content-Disposition': 'attachment; filename="importforge-commits.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/governance-pack.html') {
        const actor = requireAuth(req, res, urlObj, ['admin', 'import_engineer', 'data_governance', 'observer']);
        if (!actor) return;
        return sendText(res, 200, 'text/html; charset=utf-8', renderGovernancePackHtml(store));
      }

      return sendJson(res, 404, { error: 'Route not found', code: 'ROUTE_NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, { error: err.message || 'Internal server error', code: err.code || 'INTERNAL_ERROR' });
    }
  }

  const server = http.createServer((req, res) => {
    handler(req, res);
  });

  function closeServer() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, seedInfo, closeServer };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4057);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.IMPORTFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'importforge-state.json');
  const app = createApp({ dataFile, seed: true });
  app.server.listen(port, host, () => {
    console.log(`ImportForge listening on http://${host}:${port}`);
    if (app.seedInfo?.seeded) {
      console.log(`Demo Admin Key: ${app.seedInfo.demoKeys.admin}`);
      console.log(`Demo Customer Portal: http://${host}:${port}/portal/${app.seedInfo.demoPortalSlug} (PIN: ${app.seedInfo.demoPortalPin})`);
    }
  });
}

module.exports = { createApp, STRICT_CSP };
