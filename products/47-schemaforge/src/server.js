'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { SchemaStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  buildJwks,
  verifyEd25519Certificate,
  sanitizeObject
} = require('./security');
const { diffContracts, lintContract, normalizeSpecInput } = require('./schema-engine');
const {
  getApiBySlug,
  registerApi,
  computeConsumerBlastRadius,
  runContractDiff,
  publishApiVersion,
  requestBreakingWaiver,
  decideBreakingWaiver,
  registerConsumer,
  createDeprecationSchedule,
  updateConsumerMigrationStatus,
  decommissionDeprecation,
  evaluateCiGate,
  createPartnerPortal,
  revokePartnerPortal,
  verifyPartnerPortalAccess
} = require('./governance-engine');
const {
  computeWorkspacePosture,
  issuePostureCertificate,
  runGovernanceSweep
} = require('./radar-engine');
const {
  storeVaultDocument,
  revealVaultDocument,
  rotateVaultKey
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent
} = require('./webhook-engine');
const {
  exportApisCsv,
  exportDiffsCsv,
  exportSunsetsCsv,
  exportConsumersCsv,
  exportNginxSunsetConfig,
  exportDiffMarkdown,
  exportExecutiveHtml
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8'
};

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'"
].join('; ');

function setSecurityHeaders(res, { isWidget = false } = {}) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', CSP_HEADER);
  } else {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(text);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 2MB safety limit');
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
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

async function readJsonBody(req) {
  const raw = await readRawBody(req);
  if (!raw || !raw.trim()) return {};
  try {
    return sanitizeObject(JSON.parse(raw));
  } catch {
    const err = new Error('Malformed JSON request body');
    err.status = 400;
    err.code = 'INVALID_JSON';
    throw err;
  }
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  if (urlObj && urlObj.searchParams.get('apiKey')) {
    return urlObj.searchParams.get('apiKey').trim();
  }
  return '';
}

function requireRole(auth, allowedRoles) {
  if (!auth) {
    const err = new Error('Authentication required (provide x-api-key or Authorization: Bearer <key>)');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(auth.role)) {
    const err = new Error(`Role "${auth.role}" is not permitted for this action. Required: ${allowedRoles.join(', ')}`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function serveStaticFile(res, filePath, { isWidget = false } = {}) {
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(path.resolve(PUBLIC_DIR))) {
    sendJson(res, 403, { error: 'Forbidden path', code: 'PATH_TRAVERSAL_BLOCKED' });
    return;
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(resolved).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const body = fs.readFileSync(resolved);
  setSecurityHeaders(res, { isWidget });
  res.writeHead(200, {
    'Content-Type': mime,
    'Cache-Control': 'no-cache'
  });
  res.end(body);
}

function createSchemaForgeServer(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'schemaforge-state.json');
  const allowLocalTestWebhooks = Boolean(options.allowLocalTestWebhooks || process.env.ALLOW_LOCAL_TEST_WEBHOOKS === '1');
  const store = options.store || new SchemaStore(dataFile);
  const sseHub = new SseHub();

  let seedInfo = null;
  if (options.seedDemo !== false && store.state.apis.length === 0) {
    seedInfo = seedDemoWorkspace(store);
  }

  const ALL_ROLES = ['admin', 'api_architect', 'service_engineer', 'release_manager', 'auditor', 'observer'];
  const WRITE_ROLES = ['admin', 'api_architect', 'service_engineer'];
  const ARCH_ROLES = ['admin', 'api_architect'];
  const REL_ROLES = ['admin', 'api_architect', 'release_manager'];
  const VAULT_READ_ROLES = ['admin', 'api_architect', 'auditor'];

  async function handler(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Public static routes & well-known endpoints
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'SchemaForge',
          version: '1.0.0',
          workspaceId: store.state.workspace.id,
          apis: store.state.apis.length
        });
      }

      if (method === 'GET' && (pathname === '/.well-known/jwks.json' || pathname === '/api/jwks')) {
        return sendJson(res, 200, buildJwks(store.state.signingKeys.keys));
      }

      if (method === 'GET' && pathname === '/api/widget/summary') {
        const posture = computeWorkspacePosture(store);
        setSecurityHeaders(res, { isWidget: true });
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end(JSON.stringify({
          workspaceName: posture.workspaceName,
          postureScore: posture.postureScore,
          postureGrade: posture.postureGrade,
          totalApis: posture.totalApis,
          activeDeprecations: posture.activeDeprecations,
          overdueSunsets: posture.overdueSunsets,
          avgLintScore: posture.avgLintScore,
          evaluatedAt: posture.evaluatedAt
        }));
      }

      if (method === 'GET' && pathname === '/') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'widget.js'), { isWidget: true });
      }
      if (method === 'GET' && /^\/(styles\.css|app\.js|portal\.js)$/.test(pathname)) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }

      // Public Zero-Leakage Partner Portal verification & migration acknowledgement
      const portalVerifyMatch = /^\/api\/portal\/([^/]+)\/verify$/.exec(pathname);
      if (method === 'POST' && portalVerifyMatch) {
        const token = decodeURIComponent(portalVerifyMatch[1]);
        const body = await readJsonBody(req);
        const view = verifyPartnerPortalAccess(store, token, body.pin);
        return sendJson(res, 200, view);
      }

      const portalAckMatch = /^\/api\/portal\/([^/]+)\/acknowledge$/.exec(pathname);
      if (method === 'POST' && portalAckMatch) {
        const token = decodeURIComponent(portalAckMatch[1]);
        const body = await readJsonBody(req);
        const view = verifyPartnerPortalAccess(store, token, body.pin);
        const portal = store.state.portals.find((p) => p.id === view.portalId);
        const depId = String(body.deprecationId || '');
        const allowed = view.deprecations.some((d) => d.deprecationId === depId);
        if (!allowed) {
          return sendJson(res, 404, { error: 'Deprecation not scoped to this partner portal', code: 'PORTAL_DEPRECATION_NOT_FOUND' });
        }
        const status = ['IN_PROGRESS', 'VERIFIED_MIGRATED'].includes(String(body.status || '').toUpperCase())
          ? String(body.status).toUpperCase()
          : 'VERIFIED_MIGRATED';
        updateConsumerMigrationStatus(
          store,
          depId,
          portal.consumerId,
          { status, notes: String(body.notes || 'Partner portal self-attestation') },
          `partner:${portal.consumerName}`
        );
        sseHub.broadcast('migration.updated', { deprecationId: depId, consumerId: portal.consumerId, status });
        await dispatchWebhookEvent(store, 'consumer.migration_updated', {
          deprecationId: depId,
          consumerId: portal.consumerId,
          consumerName: portal.consumerName,
          status
        }, { allowLocalTestWebhooks });
        const refreshed = verifyPartnerPortalAccess(store, token, body.pin);
        return sendJson(res, 200, { acknowledged: true, portal: refreshed });
      }

      // Offline/public certificate verification helper
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = body.jwks || buildJwks(store.state.signingKeys.keys);
        const result = verifyEd25519Certificate(body.token, jwks, body.expectedType || null);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // Authenticated API routes
      const rawKey = extractApiKey(req, urlObj);
      const auth = store.authenticateApiKey(rawKey);
      const actorEmail = (req.headers['x-actor-email'] ? String(req.headers['x-actor-email']) : null) ||
        (auth ? `${auth.role}@workspace` : 'anonymous');

      // SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        requireRole(auth, ALL_ROLES);
        sseHub.addClient(res);
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        requireRole(auth, ALL_ROLES);
        const posture = computeWorkspacePosture(store);
        return sendJson(res, 200, {
          posture,
          workspace: {
            id: store.state.workspace.id,
            name: store.state.workspace.name,
            minLintScore: store.state.workspace.minLintScore,
            minEnterpriseNoticeDays: store.state.workspace.minEnterpriseNoticeDays,
            minStandardNoticeDays: store.state.workspace.minStandardNoticeDays,
            enforceSemverMajorOnBreaking: store.state.workspace.enforceSemverMajorOnBreaking
          },
          auditIntegrity: store.verifyAuditChain(),
          recentDiffs: store.state.diffs.slice(-5).reverse(),
          pendingWaivers: store.state.waivers.filter((w) => w.status === 'PENDING')
        });
      }

      // APIs Catalog
      if (method === 'GET' && pathname === '/api/apis') {
        requireRole(auth, ALL_ROLES);
        const apis = store.state.apis.map((api) => ({
          ...api,
          versionCount: store.state.versions.filter((v) => v.apiSlug === api.slug).length,
          consumerCount: store.state.consumers.filter((c) => c.apiSlug === api.slug).length,
          activeDeprecations: store.state.deprecations.filter((d) => d.apiSlug === api.slug && d.status === 'ACTIVE').length
        }));
        return sendJson(res, 200, { apis });
      }

      if (method === 'POST' && pathname === '/api/apis') {
        requireRole(auth, WRITE_ROLES);
        const body = await readJsonBody(req);
        const result = registerApi(store, body, actorEmail);
        sseHub.broadcast('api.registered', { slug: result.api.slug });
        return sendJson(res, 201, result);
      }

      const apiVersionsMatch = /^\/api\/apis\/([^/]+)\/versions$/.exec(pathname);
      if (apiVersionsMatch) {
        const slug = decodeURIComponent(apiVersionsMatch[1]);
        if (method === 'GET') {
          requireRole(auth, ALL_ROLES);
          const api = getApiBySlug(store, slug);
          if (!api) return sendJson(res, 404, { error: `API "${slug}" not found`, code: 'API_NOT_FOUND' });
          const versions = store.state.versions.filter((v) => v.apiSlug === api.slug);
          return sendJson(res, 200, { api, versions });
        }
        if (method === 'POST') {
          requireRole(auth, WRITE_ROLES);
          const body = await readJsonBody(req);
          const result = publishApiVersion(store, slug, body, { actorEmail, actorRole: auth.role });
          sseHub.broadcast('contract.published', { apiSlug: slug, version: result.version.version, certId: result.certificate.certId });
          await dispatchWebhookEvent(store, 'contract.version_published', {
            apiSlug: slug,
            version: result.version.version,
            certId: result.certificate.certId,
            breakingCount: result.version.diffSummary ? result.version.diffSummary.breakingCount : 0
          }, { allowLocalTestWebhooks });
          return sendJson(res, 201, result);
        }
      }

      const apiDiffMatch = /^\/api\/apis\/([^/]+)\/diff$/.exec(pathname);
      if (method === 'POST' && apiDiffMatch) {
        requireRole(auth, WRITE_ROLES);
        const slug = decodeURIComponent(apiDiffMatch[1]);
        const body = await readJsonBody(req);
        const diff = runContractDiff(store, slug, body, actorEmail);
        sseHub.broadcast('contract.diffed', { id: diff.id, apiSlug: slug, breakingCount: diff.breakingCount });
        if (diff.breakingCount > 0) {
          await dispatchWebhookEvent(store, 'contract.breaking_detected', {
            diffId: diff.id,
            apiSlug: slug,
            breakingCount: diff.breakingCount,
            arrAtRiskUsd: diff.blastRadius.totalArrAtRiskUsd
          }, { allowLocalTestWebhooks });
        }
        return sendJson(res, 201, { diff, markdown: exportDiffMarkdown(diff) });
      }

      // Standalone ad-hoc AST diff + lint endpoint
      if (method === 'POST' && pathname === '/api/diff/adhoc') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        if (!body.baseSpec || !body.targetSpec) {
          return sendJson(res, 400, { error: 'Both baseSpec and targetSpec are required', code: 'SPEC_REQUIRED' });
        }
        const diff = diffContracts(body.baseSpec, body.targetSpec, {
          baseVersion: body.baseVersion || null,
          targetVersion: body.targetVersion || null
        });
        return sendJson(res, 200, { diff, markdown: exportDiffMarkdown({ ...diff, apiSlug: body.apiSlug || 'adhoc' }) });
      }

      if (method === 'POST' && pathname === '/api/lint') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        const norm = normalizeSpecInput(body.spec);
        const lint = lintContract(norm);
        return sendJson(res, 200, {
          format: norm.format,
          canonicalFingerprint: norm.canonicalFingerprint,
          endpointCount: norm.endpointCount,
          lint
        });
      }

      if (method === 'GET' && pathname === '/api/diffs') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { diffs: store.state.diffs.slice().reverse() });
      }

      const diffMdMatch = /^\/api\/diffs\/([^/]+)\/markdown$/.exec(pathname);
      if (method === 'GET' && diffMdMatch) {
        requireRole(auth, ALL_ROLES);
        const diff = store.state.diffs.find((d) => d.id === diffMdMatch[1]);
        if (!diff) return sendJson(res, 404, { error: 'Diff not found', code: 'DIFF_NOT_FOUND' });
        return sendText(res, 200, exportDiffMarkdown(diff), 'text/markdown; charset=utf-8');
      }

      // Breaking-Change Waivers (Dual-Control SoD)
      if (method === 'GET' && pathname === '/api/waivers') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { waivers: store.state.waivers.slice().reverse() });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requireRole(auth, WRITE_ROLES);
        const body = await readJsonBody(req);
        const waiver = requestBreakingWaiver(store, body, actorEmail);
        sseHub.broadcast('waiver.requested', { id: waiver.id, apiSlug: waiver.apiSlug });
        return sendJson(res, 201, { waiver });
      }
      const waiverDecideMatch = /^\/api\/waivers\/([^/]+)\/decide$/.exec(pathname);
      if (method === 'POST' && waiverDecideMatch) {
        requireRole(auth, ARCH_ROLES);
        const body = await readJsonBody(req);
        const result = decideBreakingWaiver(store, waiverDecideMatch[1], body, { actorEmail, actorRole: auth.role });
        sseHub.broadcast('waiver.decided', { id: result.waiver.id, status: result.waiver.status });
        await dispatchWebhookEvent(store, `waiver.${result.waiver.status.toLowerCase()}`, {
          waiverId: result.waiver.id,
          apiSlug: result.waiver.apiSlug,
          targetVersion: result.waiver.targetVersion,
          certId: result.waiver.certId
        }, { allowLocalTestWebhooks });
        return sendJson(res, 200, result);
      }

      // Consumers & Blast-Radius Matrix
      if (method === 'GET' && pathname === '/api/consumers') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { consumers: store.state.consumers });
      }
      if (method === 'POST' && pathname === '/api/consumers') {
        requireRole(auth, WRITE_ROLES);
        const body = await readJsonBody(req);
        const consumer = registerConsumer(store, body, actorEmail);
        sseHub.broadcast('consumer.registered', { id: consumer.id, apiSlug: consumer.apiSlug });
        return sendJson(res, 201, { consumer });
      }
      if (method === 'POST' && pathname === '/api/consumers/blast-radius') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        const blastRadius = computeConsumerBlastRadius(store, body.apiSlug, body.endpoints || []);
        return sendJson(res, 200, { blastRadius });
      }

      // RFC 8594 Deprecations & Sunset Radar
      if (method === 'GET' && pathname === '/api/deprecations') {
        requireRole(auth, ALL_ROLES);
        const apiFilter = urlObj.searchParams.get('apiSlug');
        const list = apiFilter
          ? store.state.deprecations.filter((d) => d.apiSlug === apiFilter)
          : store.state.deprecations;
        return sendJson(res, 200, { deprecations: list });
      }
      if (method === 'POST' && pathname === '/api/deprecations') {
        requireRole(auth, ARCH_ROLES);
        const body = await readJsonBody(req);
        const deprecation = createDeprecationSchedule(store, body, { actorEmail, actorRole: auth.role });
        sseHub.broadcast('deprecation.scheduled', { id: deprecation.id, apiSlug: deprecation.apiSlug, sunsetDate: deprecation.sunsetDate });
        return sendJson(res, 201, { deprecation });
      }

      const depHeadersMatch = /^\/api\/deprecations\/([^/]+)\/headers$/.exec(pathname);
      if (method === 'GET' && depHeadersMatch) {
        requireRole(auth, ALL_ROLES);
        const dep = store.state.deprecations.find((d) => d.id === depHeadersMatch[1]);
        if (!dep) return sendJson(res, 404, { error: 'Deprecation not found', code: 'DEPRECATION_NOT_FOUND' });
        return sendJson(res, 200, {
          deprecationId: dep.id,
          apiSlug: dep.apiSlug,
          endpoint: dep.endpoint,
          headers: dep.rfc8594Headers
        });
      }

      const depMigMatch = /^\/api\/deprecations\/([^/]+)\/migrations\/([^/]+)$/.exec(pathname);
      if (method === 'POST' && depMigMatch) {
        requireRole(auth, REL_ROLES);
        const body = await readJsonBody(req);
        const deprecation = updateConsumerMigrationStatus(store, depMigMatch[1], depMigMatch[2], body, actorEmail);
        sseHub.broadcast('migration.updated', { deprecationId: depMigMatch[1], consumerId: depMigMatch[2] });
        return sendJson(res, 200, { deprecation });
      }

      const depDecommMatch = /^\/api\/deprecations\/([^/]+)\/decommission$/.exec(pathname);
      if (method === 'POST' && depDecommMatch) {
        requireRole(auth, ARCH_ROLES);
        const body = await readJsonBody(req);
        const result = decommissionDeprecation(store, depDecommMatch[1], body, { actorEmail, actorRole: auth.role });
        sseHub.broadcast('deprecation.decommissioned', { id: result.deprecation.id, certId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      // CI/CD Gate Evaluation
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        requireRole(auth, ALL_ROLES);
        const body = await readJsonBody(req);
        const result = evaluateCiGate(store, body);
        return sendJson(res, 200, result);
      }

      // Radar Sweep
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRole(auth, REL_ROLES);
        const body = await readJsonBody(req);
        const result = await runGovernanceSweep(store, {
          force: Boolean(body.force),
          actorEmail,
          allowLocalTestWebhooks
        });
        sseHub.broadcast('radar.swept', { alertsEmitted: result.alertsEmitted });
        return sendJson(res, 200, result);
      }

      // AES-256-GCM Encrypted Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requireRole(auth, ALL_ROLES);
        const docs = store.state.vaultDocuments.map((d) => ({
          id: d.id,
          apiSlug: d.apiSlug,
          title: d.title,
          docType: d.docType,
          classification: d.classification,
          keyId: d.keyId,
          plaintextSha256: d.plaintextSha256,
          byteLength: d.byteLength,
          uploadedBy: d.uploadedBy,
          createdAt: d.createdAt,
          rewrappedAt: d.rewrappedAt || null
        }));
        return sendJson(res, 200, { activeKeyId: store.state.vaultKeys.activeKeyId, documents: docs });
      }
      if (method === 'POST' && pathname === '/api/vault/documents') {
        requireRole(auth, WRITE_ROLES);
        const body = await readJsonBody(req);
        const doc = storeVaultDocument(store, body, actorEmail);
        return sendJson(res, 201, { document: doc });
      }
      const vaultRevealMatch = /^\/api\/vault\/documents\/([^/]+)\/reveal$/.exec(pathname);
      if (method === 'POST' && vaultRevealMatch) {
        requireRole(auth, VAULT_READ_ROLES);
        const body = await readJsonBody(req);
        const revealed = revealVaultDocument(store, vaultRevealMatch[1], { actorEmail, reason: body.reason });
        return sendJson(res, 200, revealed);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        requireRole(auth, ['admin']);
        const rotated = rotateVaultKey(store, actorEmail);
        return sendJson(res, 200, rotated);
      }

      // Partner Migration Portals (SFPP1)
      if (method === 'GET' && pathname === '/api/portals') {
        requireRole(auth, ALL_ROLES);
        const portals = store.state.portals.map((p) => ({
          id: p.id,
          consumerId: p.consumerId,
          consumerName: p.consumerName,
          apiSlug: p.apiSlug,
          jti: p.jti,
          revoked: p.revoked,
          expiresAt: p.expiresAt,
          portalUrl: `/portal?token=${encodeURIComponent(p.token)}`,
          createdAt: p.createdAt
        }));
        return sendJson(res, 200, { portals });
      }
      if (method === 'POST' && pathname === '/api/portals') {
        requireRole(auth, ARCH_ROLES);
        const body = await readJsonBody(req);
        const portal = createPartnerPortal(store, body, actorEmail);
        return sendJson(res, 201, { portal });
      }
      const portalRevokeMatch = /^\/api\/portals\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && portalRevokeMatch) {
        requireRole(auth, ARCH_ROLES);
        const revoked = revokePartnerPortal(store, portalRevokeMatch[1], actorEmail);
        return sendJson(res, 200, revoked);
      }

      // Certificates & JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, { certificates: store.state.certificates.slice().reverse() });
      }
      if (method === 'POST' && pathname === '/api/certificates/posture') {
        requireRole(auth, REL_ROLES);
        const result = issuePostureCertificate(store, actorEmail);
        return sendJson(res, 201, result);
      }
      if (method === 'POST' && pathname === '/api/jwks/rotate') {
        requireRole(auth, ['admin']);
        const nextKey = store.rotateSigningKey(actorEmail);
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: buildJwks(store.state.signingKeys.keys) });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, ALL_ROLES);
        const hooks = store.state.webhooks.map((w) => ({
          id: w.id,
          name: w.name,
          url: w.url,
          events: w.events,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          createdAt: w.createdAt,
          rotatedAt: w.rotatedAt || null
        }));
        return sendJson(res, 200, {
          webhooks: hooks,
          recentDeliveries: store.state.webhookDeliveries.slice(-20).reverse()
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const hook = registerWebhook(store, body, { allowLocalTestWebhooks, actorEmail });
        return sendJson(res, 201, { webhook: hook });
      }
      const whRotateMatch = /^\/api\/webhooks\/([^/]+)\/rotate$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        requireRole(auth, ['admin']);
        const rotated = rotateWebhookSecret(store, whRotateMatch[1], actorEmail);
        return sendJson(res, 200, rotated);
      }
      const whTestMatch = /^\/api\/webhooks\/([^/]+)\/test$/.exec(pathname);
      if (method === 'POST' && whTestMatch) {
        requireRole(auth, ['admin']);
        const deliveries = await dispatchWebhookEvent(
          store,
          'schemaforge.webhook.test',
          { message: 'SchemaForge signed webhook delivery test', testedBy: actorEmail },
          { allowLocalTestWebhooks, targetWebhookId: whTestMatch[1] }
        );
        return sendJson(res, 200, { deliveries });
      }

      // API Keys
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        const keys = store.state.apiKeys.map((k) => ({
          id: k.id,
          label: k.label,
          role: k.role,
          prefix: k.prefix,
          active: k.active,
          createdBy: k.createdBy,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { keys });
      }
      if (method === 'POST' && pathname === '/api/keys') {
        requireRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const created = store.registerApiKey({
          label: body.label,
          role: body.role || 'service_engineer',
          createdBy: actorEmail
        });
        return sendJson(res, 201, {
          key: {
            id: created.record.id,
            label: created.record.label,
            role: created.record.role,
            prefix: created.record.prefix
          },
          rawKey: created.rawKey
        });
      }

      // Audit Log
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, ALL_ROLES);
        const limit = Math.max(1, Math.min(200, Number(urlObj.searchParams.get('limit') || 50)));
        return sendJson(res, 200, {
          total: store.state.auditLog.length,
          entries: store.state.auditLog.slice(-limit).reverse()
        });
      }
      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRole(auth, ALL_ROLES);
        return sendJson(res, 200, store.verifyAuditChain());
      }

      // Exports
      if (method === 'GET' && pathname === '/api/exports/apis.csv') {
        requireRole(auth, ALL_ROLES);
        return sendText(res, 200, exportApisCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="schemaforge-apis.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/diffs.csv') {
        requireRole(auth, ALL_ROLES);
        return sendText(res, 200, exportDiffsCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="schemaforge-diffs.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/sunsets.csv') {
        requireRole(auth, ALL_ROLES);
        return sendText(res, 200, exportSunsetsCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="schemaforge-sunsets.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/consumers.csv') {
        requireRole(auth, ALL_ROLES);
        return sendText(res, 200, exportConsumersCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="schemaforge-consumers.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/nginx-sunset.conf') {
        requireRole(auth, ALL_ROLES);
        const apiSlug = urlObj.searchParams.get('apiSlug') || null;
        return sendText(res, 200, exportNginxSunsetConfig(store, apiSlug), 'text/plain; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="schemaforge-rfc8594-sunset.conf"'
        });
      }
      if (method === 'GET' && pathname === '/api/exports/executive-report.html') {
        requireRole(auth, ALL_ROLES);
        return sendText(res, 200, exportExecutiveHtml(store), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'ROUTE_NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined
      });
    }
  }

  const server = http.createServer(handler);
  server.store = store;
  server.sseHub = sseHub;
  server.seedInfo = seedInfo;

  const origClose = server.close.bind(server);
  server.close = (cb) => {
    sseHub.closeAll();
    return origClose(cb);
  };

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4747);
  const host = process.env.HOST || '127.0.0.1';
  const server = createSchemaForgeServer();
  server.listen(port, host, () => {
    console.log(`SchemaForge listening on http://${host}:${port}`);
    if (server.seedInfo && server.seedInfo.seeded) {
      console.log('Demo Admin Key:', server.seedInfo.demoKeys.admin);
      console.log('Demo Architect Key:', server.seedInfo.demoKeys.architect);
      console.log('Demo Partner Portal:', server.seedInfo.demoPortal.url, '(PIN: 2026)');
    }
  });
}

module.exports = { createSchemaForgeServer };
