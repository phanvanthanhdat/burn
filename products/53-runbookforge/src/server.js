'use strict';

const fs = require('fs');
const http = require('http');
const path = require('path');
const {
  randomId,
  sanitizeObject,
  normalizeSlug,
  hashPin,
  verifyPin,
  signPortalToken,
  verifyPortalToken,
  verifyCertificateWithJwks,
} = require('./security');
const { RunbookForgeStore, normalizeActor } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  lintRunbookDefinition,
  registerService,
  createRunbook,
  updateRunbookVersion,
  publishRunbook,
  verifyRunbookFreshness,
  diffRunbookVersions,
} = require('./runbook-engine');
const {
  startExecution,
  requestStepApproval,
  decideStepApproval,
  executeStep,
  completeExecution,
  abortExecution,
} = require('./execution-engine');
const {
  computeFreshnessRadar,
  runFreshnessSweep,
  issuePostureCertificate,
} = require('./radar-engine');
const { evaluateReadinessGate } = require('./gate-engine');
const {
  storeVaultDocument,
  summarizeVaultDocument,
  decryptVaultDocument,
  rotateVaultKek,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  deliverToWebhook,
  dispatchEventWebhooks,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportRunbooksCsv,
  exportExecutionsCsv,
  exportExecutionPostmortemMarkdown,
  exportAuditPackHtml,
  exportPrometheusMetrics,
} = require('./exporters');
const { seedDemoData } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  setSecurityHeaders(res, false);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  setSecurityHeaders(res, contentType.startsWith('text/html'));
  res.writeHead(statusCode, {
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
        const err = new Error('Request payload exceeds 1 MiB limit');
        err.statusCode = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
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
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Invalid JSON payload');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractApiToken(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  if (urlObj && urlObj.searchParams.get('api_key')) {
    return urlObj.searchParams.get('api_key').trim();
  }
  return null;
}

function extractPortalToken(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-portal-token']) {
    return String(req.headers['x-portal-token']).trim();
  }
  if (urlObj && urlObj.searchParams.get('token')) {
    return urlObj.searchParams.get('token').trim();
  }
  return null;
}

function requireRole(authCtx, allowedRoles) {
  if (!authCtx) {
    const err = new Error('Authentication required');
    err.statusCode = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(authCtx.role)) {
    const err = new Error(`Role '${authCtx.role}' is not permitted for this operation`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function enforceKeyScope(authCtx, { environment = null, serviceSlug = null, serviceId = null } = {}) {
  if (!authCtx) return;
  if (
    environment &&
    Array.isArray(authCtx.allowedEnvironments) &&
    authCtx.allowedEnvironments.length > 0 &&
    !authCtx.allowedEnvironments.includes(String(environment).toLowerCase())
  ) {
    const err = new Error(`API key scope does not permit environment '${environment}'`);
    err.statusCode = 403;
    err.code = 'SCOPE_ENVIRONMENT_FORBIDDEN';
    throw err;
  }
  if (
    (serviceSlug || serviceId) &&
    Array.isArray(authCtx.allowedServices) &&
    authCtx.allowedServices.length > 0
  ) {
    const candidates = [serviceSlug, serviceId].filter(Boolean).map((v) => String(v).toLowerCase());
    const allowed = candidates.some((c) => authCtx.allowedServices.includes(c));
    if (!allowed) {
      const err = new Error(`API key scope does not permit service '${serviceSlug || serviceId}'`);
      err.statusCode = 403;
      err.code = 'SCOPE_SERVICE_FORBIDDEN';
      throw err;
    }
  }
}

function resolveActorHeader(req, authCtx) {
  const explicit = req.headers['x-actor-email'] || req.headers['x-actor'];
  if (explicit && String(explicit).trim()) {
    return String(explicit).trim();
  }
  return authCtx ? authCtx.name : 'system';
}

function createApp(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new RunbookForgeStore(dataFile, { workspaceName: options.workspaceName });
  const sseHub = new SseHub();
  let seededKeys = {};

  if (options.seedDemo !== false && store.state.services.length === 0) {
    const seeded = seedDemoData(store);
    seededKeys = seeded.keys || {};
  }

  const webhookOpts = { allowLocalhost: allowLocalhostWebhooks };

  function emitEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    dispatchEventWebhooks(store, eventName, payload, webhookOpts).catch(() => {});
  }

  function serveStatic(res, filePath) {
    const resolved = path.resolve(PUBLIC_DIR, filePath);
    if (!resolved.startsWith(path.resolve(PUBLIC_DIR))) {
      return sendJson(res, 403, { error: 'Forbidden' });
    }
    if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
      return sendJson(res, 404, { error: 'Static asset not found' });
    }
    const ext = path.extname(resolved).toLowerCase();
    const mime = STATIC_MIME[ext] || 'application/octet-stream';
    const content = fs.readFileSync(resolved);
    if (ext === '.js' && path.basename(resolved) === 'widget.js') {
      return sendText(res, 200, mime, content, {
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'public, max-age=300',
      });
    }
    return sendText(res, 200, mime, content, { 'Cache-Control': 'no-cache' });
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Static UI & Portal routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html' || /^\/portal\/[a-z0-9-]+$/i.test(pathname))) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public / Unauthenticated operational & cryptographic discovery endpoints
      if (method === 'GET' && pathname === '/api/health') {
        const auditCheck = store.verifyAuditChain();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'RunbookForge',
          version: '1.0.0',
          workspace: store.state.workspace.slug,
          activeKid: store.state.signingKeys.activeKid,
          auditChainValid: auditCheck.valid,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/api/public/readiness') {
        const radar = computeFreshnessRadar(store);
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          organizationName: store.state.workspace.organizationName,
          complianceFrameworks: store.state.workspace.complianceFrameworks,
          readinessScore: radar.readinessScore,
          grade: radar.grade,
          freshPct: radar.freshPct,
          publishedRunbooks: radar.publishedRunbooks,
          completedExecutionsCount: radar.completedExecutionsCount,
          avgExecutionDurationSec: radar.avgExecutionDurationSec,
          auditChainValid: store.verifyAuditChain().valid,
          evaluatedAt: radar.evaluatedAt,
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', exportPrometheusMetrics(store));
      }

      // Demo bootstrap key endpoint (only when seeded in-memory demo mode is active)
      if (method === 'GET' && pathname === '/api/demo/bootstrap' && options.allowDemoBootstrap !== false) {
        return sendJson(res, 200, {
          demoMode: Boolean(seededKeys.admin),
          workspaceName: store.state.workspace.name,
          adminKey: seededKeys.admin || null,
          sreLeadKey: seededKeys.sre_lead || null,
          operatorKey: seededKeys.operator || null,
          portalSlug: 'vanguard-soc2-audit',
        });
      }

      // Zero-Leakage PIN-gated Stakeholder / Auditor Portal endpoints
      const portalVerifyMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/verify$/i);
      if (method === 'POST' && portalVerifyMatch) {
        const slug = normalizeSlug(portalVerifyMatch[1]);
        const portal = store.state.portals.find((p) => p.slug === slug && p.active);
        if (!portal) {
          return sendJson(res, 404, { error: 'Portal not found or inactive', code: 'PORTAL_NOT_FOUND' });
        }
        const body = await readJsonBody(req);
        if (!verifyPin(body.pin, portal.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid portal PIN', code: 'INVALID_PORTAL_PIN' });
        }
        const issued = signPortalToken(
          { portalId: portal.id, slug: portal.slug, recipientOrg: portal.recipientOrg },
          store.state.workspace.portalSigningSecret,
          3600
        );
        store.appendAudit('portal.session_issued', portal.recipientOrg, {
          portalId: portal.id,
          slug: portal.slug,
          jti: issued.jti,
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          portal: {
            slug: portal.slug,
            title: portal.title,
            recipientOrg: portal.recipientOrg,
          },
        });
      }

      const portalSummaryMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/summary$/i);
      if (method === 'GET' && portalSummaryMatch) {
        const slug = normalizeSlug(portalSummaryMatch[1]);
        const portal = store.state.portals.find((p) => p.slug === slug && p.active);
        if (!portal) {
          return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        }
        const tok = extractPortalToken(req, urlObj);
        const verified = verifyPortalToken(tok, store.state.workspace.portalSigningSecret, store.state.revokedJtis);
        if (!verified.valid || verified.claims.slug !== portal.slug) {
          return sendJson(res, 401, { error: verified.reason || 'Unauthorized portal session', code: verified.code || 'UNAUTHORIZED' });
        }

        const allowedSet = new Set(portal.allowedServiceIds || []);
        const services = store.state.services
          .filter((s) => allowedSet.size === 0 || allowedSet.has(s.id))
          .map((s) => ({ id: s.id, slug: s.slug, name: s.name, tier: s.tier, rtoMinutes: s.rtoMinutes }));

        const runbooks = store.state.runbooks
          .filter((r) => r.status === 'published' && (allowedSet.size === 0 || allowedSet.has(r.serviceId)))
          .map((r) => ({
            id: r.id,
            slug: r.slug,
            title: r.title,
            serviceName: r.serviceName,
            category: r.category,
            currentVersion: r.currentVersion,
            currentVersionSha256: r.currentVersionSha256,
            lastVerifiedAt: r.lastVerifiedAt,
            nextReviewDueAt: r.nextReviewDueAt,
            safetyScore: r.lint ? r.lint.safetyScore : 100,
          }));

        const executions = portal.includeExecutions
          ? store.state.executions
              .filter((e) => allowedSet.size === 0 || allowedSet.has(e.serviceId))
              .map((e) => ({
                id: e.id,
                incidentId: e.incidentId,
                incidentTitle: e.incidentTitle,
                runbookSlug: e.runbookSlug,
                runbookVersion: e.runbookVersion,
                runbookVersionSha256: e.runbookVersionSha256,
                serviceName: e.serviceName,
                environment: e.environment,
                severity: e.severity,
                status: e.status,
                totalDurationSec: e.totalDurationSec,
                rollbackTriggered: e.rollbackTriggered,
                startedAt: e.startedAt,
                completedAt: e.completedAt,
                certificateId: e.certificateId,
              }))
          : [];

        const execCertIds = new Set(executions.map((e) => e.certificateId).filter(Boolean));
        const certificates = portal.includeCertificates
          ? store.state.certificates.filter(
              (c) => c.type === 'RFPS1' || execCertIds.has(c.certId)
            )
          : [];

        // Zero-leakage: NEVER return API keys, webhook secrets, vault keys, or un-scoped services
        return sendJson(res, 200, {
          portal: {
            slug: portal.slug,
            title: portal.title,
            recipientOrg: portal.recipientOrg,
          },
          organizationName: store.state.workspace.organizationName,
          complianceFrameworks: store.state.workspace.complianceFrameworks,
          auditChain: store.verifyAuditChain(),
          jwks: store.getJwks(),
          services,
          runbooks,
          executions,
          certificates,
        });
      }

      // Offline/online certificate verification endpoint (publicly verifiable)
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const cert = body.certificate || body;
        const result = verifyCertificateWithJwks(cert, store.getJwks());
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // All remaining /api/* routes require API key authentication
      if (!pathname.startsWith('/api/')) {
        return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
      }

      const rawToken = extractApiToken(req, urlObj);
      const authCtx = store.authenticateApiKey(rawToken);
      if (!authCtx) {
        return sendJson(res, 401, { error: 'Valid API key required', code: 'UNAUTHORIZED' });
      }
      const actor = resolveActorHeader(req, authCtx);

      // SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        sseHub.addClient(res, { role: authCtx.role, actor });
        return;
      }

      // Overview & Radar
      if (method === 'GET' && pathname === '/api/overview') {
        const radar = computeFreshnessRadar(store);
        return sendJson(res, 200, {
          workspace: {
            id: store.state.workspace.id,
            slug: store.state.workspace.slug,
            name: store.state.workspace.name,
            organizationName: store.state.workspace.organizationName,
            complianceFrameworks: store.state.workspace.complianceFrameworks,
            globalExecutionFreeze: store.state.workspace.globalExecutionFreeze,
            globalExecutionFreezeReason: store.state.workspace.globalExecutionFreezeReason,
            defaultReviewCadenceDays: store.state.workspace.defaultReviewCadenceDays,
          },
          radar,
          auditChain: store.verifyAuditChain(),
          activeKid: store.state.signingKeys.activeKid,
          lastSweepAt: store.state.sweepState.lastSweepAt,
          counts: {
            services: store.state.services.length,
            runbooks: store.state.runbooks.length,
            executions: store.state.executions.length,
            approvals: store.state.approvals.length,
            vaultDocuments: store.state.vaultDocuments.length,
            portals: store.state.portals.length,
            certificates: store.state.certificates.length,
            webhooks: store.state.webhooks.length,
          },
        });
      }

      if (method === 'GET' && pathname === '/api/radar') {
        return sendJson(res, 200, computeFreshnessRadar(store));
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        const result = runFreshnessSweep(store, {
          cooldownMinutes: body.cooldownMinutes,
          actor,
        });
        emitEvent('sweep.completed', result);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/posture/certificate') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'auditor']);
        const result = issuePostureCertificate(store, actor);
        emitEvent('posture.certificate_issued', { certId: result.certificate.certId, score: result.radar.readinessScore });
        return sendJson(res, 201, result);
      }

      // Workspace Global Execution Freeze Toggle (Kill-Switch)
      if (method === 'POST' && pathname === '/api/workspace/freeze') {
        requireRole(authCtx, ['admin', 'incident_commander']);
        const body = await readJsonBody(req);
        const active = Boolean(body.active);
        store.state.workspace.globalExecutionFreeze = active;
        store.state.workspace.globalExecutionFreezeReason = active
          ? String(body.reason || 'Emergency operational freeze').trim()
          : null;
        store.state.workspace.globalExecutionFreezeUpdatedAt = new Date().toISOString();
        store.appendAudit(active ? 'workspace.freeze_enabled' : 'workspace.freeze_disabled', actor, {
          reason: store.state.workspace.globalExecutionFreezeReason,
        });
        store.save();
        emitEvent('workspace.freeze_updated', {
          active,
          reason: store.state.workspace.globalExecutionFreezeReason,
        });
        return sendJson(res, 200, {
          globalExecutionFreeze: store.state.workspace.globalExecutionFreeze,
          globalExecutionFreezeReason: store.state.workspace.globalExecutionFreezeReason,
          updatedAt: store.state.workspace.globalExecutionFreezeUpdatedAt,
        });
      }

      // Services
      if (method === 'GET' && pathname === '/api/services') {
        return sendJson(res, 200, { services: store.state.services });
      }

      if (method === 'POST' && pathname === '/api/services') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        const svc = registerService(store, body, actor);
        emitEvent('service.registered', { serviceId: svc.id, slug: svc.slug, tier: svc.tier });
        return sendJson(res, 201, { service: svc });
      }

      // Runbooks
      if (method === 'GET' && pathname === '/api/runbooks') {
        const serviceFilter = urlObj.searchParams.get('service');
        const statusFilter = urlObj.searchParams.get('status');
        let list = store.state.runbooks;
        if (serviceFilter) {
          list = list.filter((r) => r.serviceId === serviceFilter || r.serviceSlug === serviceFilter);
        }
        if (statusFilter) {
          list = list.filter((r) => r.status === statusFilter);
        }
        return sendJson(res, 200, { runbooks: list });
      }

      if (method === 'POST' && pathname === '/api/runbooks/lint') {
        const body = await readJsonBody(req);
        const lint = lintRunbookDefinition(body);
        return sendJson(res, 200, lint);
      }

      if (method === 'POST' && pathname === '/api/runbooks') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        const rb = createRunbook(store, body, actor);
        emitEvent('runbook.created', { runbookId: rb.id, slug: rb.slug, status: rb.status });
        return sendJson(res, 201, { runbook: rb });
      }

      const rbDetailMatch = pathname.match(/^\/api\/runbooks\/([a-z0-9_-]+)$/i);
      if (method === 'GET' && rbDetailMatch) {
        const key = rbDetailMatch[1];
        const rb = store.state.runbooks.find((r) => r.id === key || r.slug === key);
        if (!rb) return sendJson(res, 404, { error: 'Runbook not found', code: 'RUNBOOK_NOT_FOUND' });
        return sendJson(res, 200, { runbook: rb });
      }

      if (method === 'PUT' && rbDetailMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        const rb = updateRunbookVersion(store, rbDetailMatch[1], body, actor);
        emitEvent('runbook.version_created', { runbookId: rb.id, version: rb.currentVersion, versionSha256: rb.currentVersionSha256 });
        return sendJson(res, 200, { runbook: rb });
      }

      const rbPublishMatch = pathname.match(/^\/api\/runbooks\/([a-z0-9_-]+)\/publish$/i);
      if (method === 'POST' && rbPublishMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const rb = publishRunbook(store, rbPublishMatch[1], actor);
        emitEvent('runbook.published', { runbookId: rb.id, slug: rb.slug, version: rb.currentVersion });
        return sendJson(res, 200, { runbook: rb });
      }

      const rbVerifyMatch = pathname.match(/^\/api\/runbooks\/([a-z0-9_-]+)\/verify$/i);
      if (method === 'POST' && rbVerifyMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'operator']);
        const body = await readJsonBody(req);
        const result = verifyRunbookFreshness(store, rbVerifyMatch[1], body, actor);
        emitEvent('runbook.freshness_verified', { runbookId: result.runbook.id, certId: result.certificate.certId });
        return sendJson(res, 201, result);
      }

      const rbDiffMatch = pathname.match(/^\/api\/runbooks\/([a-z0-9_-]+)\/diff$/i);
      if (method === 'GET' && rbDiffMatch) {
        const fromV = urlObj.searchParams.get('from') || '1';
        const toV = urlObj.searchParams.get('to') || '2';
        const diff = diffRunbookVersions(store, rbDiffMatch[1], fromV, toV);
        return sendJson(res, 200, diff);
      }

      // Executions & Break-Glass Approvals
      if (method === 'GET' && pathname === '/api/executions') {
        const statusFilter = urlObj.searchParams.get('status');
        let list = store.state.executions;
        if (statusFilter) list = list.filter((e) => e.status === statusFilter);
        return sendJson(res, 200, { executions: list });
      }

      if (method === 'POST' && pathname === '/api/executions') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'operator']);
        const body = await readJsonBody(req);
        const rb = store.state.runbooks.find((r) => r.id === body.runbookId || r.slug === body.runbookId);
        if (rb) {
          enforceKeyScope(authCtx, {
            environment: body.environment || rb.environments[0],
            serviceSlug: rb.serviceSlug,
            serviceId: rb.serviceId,
          });
        }
        const execution = startExecution(store, body, actor, authCtx.role);
        emitEvent('execution.started', {
          executionId: execution.id,
          incidentId: execution.incidentId,
          runbookSlug: execution.runbookSlug,
          environment: execution.environment,
        });
        return sendJson(res, 201, { execution });
      }

      const execDetailMatch = pathname.match(/^\/api\/executions\/([a-z0-9_-]+)$/i);
      if (method === 'GET' && execDetailMatch) {
        const exec = store.state.executions.find((e) => e.id === execDetailMatch[1]);
        if (!exec) return sendJson(res, 404, { error: 'Execution not found', code: 'EXECUTION_NOT_FOUND' });
        return sendJson(res, 200, { execution: exec });
      }

      const execReqApprovalMatch = pathname.match(/^\/api\/executions\/([a-z0-9_-]+)\/steps\/([a-z0-9_-]+)\/request-approval$/i);
      if (method === 'POST' && execReqApprovalMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'operator']);
        const body = await readJsonBody(req);
        const approval = requestStepApproval(store, execReqApprovalMatch[1], execReqApprovalMatch[2], body, actor);
        emitEvent('approval.requested', {
          approvalId: approval.id,
          executionId: approval.executionId,
          stepId: approval.stepId,
          requester: approval.requester,
        });
        return sendJson(res, 201, { approval });
      }

      const execStepRunMatch = pathname.match(/^\/api\/executions\/([a-z0-9_-]+)\/steps\/([a-z0-9_-]+)\/execute$/i);
      if (method === 'POST' && execStepRunMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'operator']);
        const execTarget = store.state.executions.find((e) => e.id === execStepRunMatch[1]);
        if (execTarget) {
          enforceKeyScope(authCtx, {
            environment: execTarget.environment,
            serviceSlug: execTarget.serviceSlug,
            serviceId: execTarget.serviceId,
          });
        }
        const body = await readJsonBody(req);
        const result = executeStep(store, execStepRunMatch[1], execStepRunMatch[2], body, actor);
        emitEvent('step.executed', {
          executionId: result.execution.id,
          stepId: result.step.stepId,
          status: result.step.status,
        });
        return sendJson(res, 200, result);
      }

      const execCompleteMatch = pathname.match(/^\/api\/executions\/([a-z0-9_-]+)\/complete$/i);
      if (method === 'POST' && execCompleteMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'operator']);
        const body = await readJsonBody(req);
        const result = completeExecution(store, execCompleteMatch[1], body, actor);
        emitEvent('execution.completed', {
          executionId: result.execution.id,
          outcome: result.execution.status,
          certId: result.certificate.certId,
        });
        return sendJson(res, 200, result);
      }

      const execAbortMatch = pathname.match(/^\/api\/executions\/([a-z0-9_-]+)\/abort$/i);
      if (method === 'POST' && execAbortMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'operator']);
        const body = await readJsonBody(req);
        const result = abortExecution(store, execAbortMatch[1], body, actor);
        emitEvent('execution.aborted', {
          executionId: result.execution.id,
          certId: result.certificate.certId,
        });
        return sendJson(res, 200, result);
      }

      const execPostmortemMatch = pathname.match(/^\/api\/executions\/([a-z0-9_-]+)\/postmortem\.md$/i);
      if (method === 'GET' && execPostmortemMatch) {
        const md = exportExecutionPostmortemMarkdown(store, execPostmortemMatch[1]);
        if (!md) return sendJson(res, 404, { error: 'Execution not found', code: 'EXECUTION_NOT_FOUND' });
        return sendText(res, 200, 'text/markdown; charset=utf-8', md, {
          'Content-Disposition': `attachment; filename="postmortem-${execPostmortemMatch[1]}.md"`,
        });
      }

      // Approvals
      if (method === 'GET' && pathname === '/api/approvals') {
        const statusFilter = urlObj.searchParams.get('status');
        let list = store.state.approvals;
        if (statusFilter) list = list.filter((a) => a.status === statusFilter);
        return sendJson(res, 200, { approvals: list });
      }

      const aprDecideMatch = pathname.match(/^\/api\/approvals\/([a-z0-9_-]+)\/decide$/i);
      if (method === 'POST' && aprDecideMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        const result = decideStepApproval(store, aprDecideMatch[1], body.decision, body, actor, authCtx.role);
        emitEvent(`approval.${result.approval.status}`, {
          approvalId: result.approval.id,
          executionId: result.approval.executionId,
          certId: result.certificate ? result.certificate.certId : null,
        });
        return sendJson(res, 200, result);
      }

      // CI/CD Production Change Readiness Gate
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const body = await readJsonBody(req);
        const evaluation = evaluateReadinessGate(store, body, actor);
        emitEvent('gate.evaluated', {
          gateId: evaluation.id,
          serviceSlug: evaluation.serviceSlug,
          decision: evaluation.decision,
        });
        return sendJson(res, evaluation.statusCode, evaluation);
      }

      if (method === 'GET' && pathname === '/api/gate/history') {
        return sendJson(res, 200, { evaluations: store.state.gateEvaluations });
      }

      // Certificates & Ed25519 JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        return sendJson(res, 200, {
          activeKid: store.state.signingKeys.activeKid,
          certificates: store.state.certificates,
        });
      }

      if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
        requireRole(authCtx, ['admin']);
        const rotated = store.rotateSigningKey(actor);
        emitEvent('signing_key.rotated', { activeKid: rotated.activeKid });
        return sendJson(res, 200, rotated);
      }

      // Encrypted Post-Incident RCA Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        return sendJson(res, 200, {
          activeKeyId: store.state.vaultKeys.activeKeyId,
          documents: store.state.vaultDocuments.map(summarizeVaultDocument),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'operator']);
        const body = await readJsonBody(req);
        const doc = storeVaultDocument(store, body, actor);
        return sendJson(res, 201, { document: doc });
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/documents\/([a-z0-9_-]+)\/decrypt$/i);
      if (method === 'GET' && vaultDecryptMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead', 'auditor']);
        const version = urlObj.searchParams.get('version');
        const decrypted = decryptVaultDocument(store, vaultDecryptMatch[1], { version, actor });
        return sendJson(res, 200, { document: decrypted });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRole(authCtx, ['admin']);
        const rotated = rotateVaultKek(store, actor);
        return sendJson(res, 200, rotated);
      }

      // Zero-Leakage Stakeholder / Auditor Portals Management
      if (method === 'GET' && pathname === '/api/portals') {
        return sendJson(res, 200, {
          portals: store.state.portals.map((p) => ({
            id: p.id,
            slug: p.slug,
            title: p.title,
            recipientOrg: p.recipientOrg,
            allowedServiceIds: p.allowedServiceIds,
            includeExecutions: p.includeExecutions,
            includeCertificates: p.includeCertificates,
            active: p.active,
            createdBy: p.createdBy,
            createdAt: p.createdAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        const title = String(body.title || '').trim();
        const slug = normalizeSlug(body.slug || title);
        const pin = String(body.pin || '').trim();
        if (!title || !slug || pin.length < 4) {
          return sendJson(res, 400, { error: 'Portal title, slug, and PIN (min 4 chars) are required', code: 'INVALID_PORTAL' });
        }
        if (store.state.portals.some((p) => p.slug === slug)) {
          return sendJson(res, 409, { error: `Portal slug '${slug}' already exists`, code: 'PORTAL_EXISTS' });
        }
        const portal = {
          id: randomId('prtl_', 8),
          slug,
          title,
          recipientOrg: String(body.recipientOrg || 'External Auditor').trim(),
          pinHash: hashPin(pin),
          allowedServiceIds: Array.isArray(body.allowedServiceIds) ? body.allowedServiceIds : [],
          includeExecutions: body.includeExecutions !== false,
          includeCertificates: body.includeCertificates !== false,
          active: true,
          createdBy: normalizeActor(actor),
          createdAt: new Date().toISOString(),
        };
        store.state.portals.unshift(portal);
        store.appendAudit('portal.created', actor, { portalId: portal.id, slug: portal.slug });
        store.save();
        return sendJson(res, 201, {
          portal: {
            id: portal.id,
            slug: portal.slug,
            title: portal.title,
            recipientOrg: portal.recipientOrg,
            allowedServiceIds: portal.allowedServiceIds,
            active: portal.active,
            createdAt: portal.createdAt,
          },
        });
      }

      if (method === 'POST' && pathname === '/api/portals/revoke-token') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti is required', code: 'INVALID_JTI' });
        store.revokeJti(body.jti, actor, body.reason || 'admin_revocation');
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            format: w.format,
            events: w.events,
            active: w.active,
            hasPreviousSecret: Boolean(w.previousSecret),
            previousSecretExpiresAt: w.previousSecretExpiresAt,
            createdAt: w.createdAt,
          })),
          deliveries: store.state.webhookDeliveries.slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const body = await readJsonBody(req);
        const wh = registerWebhook(store, body, actor, webhookOpts);
        return sendJson(res, 201, { webhook: wh });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([a-z0-9_-]+)\/rotate-secret$/i);
      if (method === 'POST' && whRotateMatch) {
        requireRole(authCtx, ['admin', 'sre_lead']);
        const body = await readJsonBody(req);
        const wh = rotateWebhookSecret(store, whRotateMatch[1], {
          graceHours: body.graceHours,
          actor,
        });
        return sendJson(res, 200, { webhook: wh });
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([a-z0-9_-]+)\/test$/i);
      if (method === 'POST' && whTestMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const wh = store.state.webhooks.find((w) => w.id === whTestMatch[1]);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const delivery = await deliverToWebhook(
          store,
          wh,
          'webhook.test',
          { message: 'RunbookForge webhook connectivity check', triggeredBy: actor },
          webhookOpts
        );
        return sendJson(res, 200, { delivery });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([a-z0-9_-]+)\/replay$/i);
      if (method === 'POST' && whReplayMatch) {
        requireRole(authCtx, ['admin', 'incident_commander', 'sre_lead']);
        const delivery = await replayDelivery(store, whReplayMatch[1], webhookOpts);
        return sendJson(res, 200, { delivery });
      }

      // RBAC API Keys
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(authCtx, ['admin', 'auditor']);
        return sendJson(res, 200, {
          keys: store.state.apiKeys.map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            prefix: k.prefix,
            allowedEnvironments: k.allowedEnvironments,
            allowedServices: k.allowedServices,
            active: k.active,
            createdBy: k.createdBy,
            createdAt: k.createdAt,
            revokedAt: k.revokedAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/keys') {
        requireRole(authCtx, ['admin']);
        const body = await readJsonBody(req);
        const created = store.createApiKey({
          name: body.name,
          role: body.role || 'observer',
          allowedEnvironments: body.allowedEnvironments,
          allowedServices: body.allowedServices,
          createdBy: actor,
        });
        return sendJson(res, 201, { key: created });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/keys\/([a-z0-9_-]+)\/revoke$/i);
      if (method === 'POST' && keyRevokeMatch) {
        requireRole(authCtx, ['admin']);
        const revoked = store.revokeApiKey(keyRevokeMatch[1], actor);
        if (!revoked) return sendJson(res, 404, { error: 'API key not found', code: 'KEY_NOT_FOUND' });
        return sendJson(res, 200, { revoked: true, keyId: revoked.id });
      }

      // Exports (BOM CSV + A4 HTML Audit Pack)
      if (method === 'GET' && pathname === '/api/exports/runbooks.csv') {
        const csv = exportRunbooksCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="runbookforge-runbooks.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/executions.csv') {
        const csv = exportExecutionsCsv(store);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="runbookforge-executions.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const html = exportAuditPackHtml(store);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      // Audit Ledger
      if (method === 'GET' && pathname === '/api/audit') {
        const limit = Math.max(1, Math.min(200, Number(urlObj.searchParams.get('limit')) || 100));
        const chain = store.verifyAuditChain();
        return sendJson(res, 200, {
          chain,
          entries: store.state.auditLog.slice(-limit).reverse(),
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, store.verifyAuditChain());
      }

      return sendJson(res, 404, { error: `Unknown endpoint: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  return {
    server,
    store,
    sseHub,
    seededKeys,
    close: () =>
      new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      }),
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 4053;
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.RUNBOOKFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'runbookforge.json');
  const app = createApp({ dataFile, allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === '1' });
  app.server.listen(port, host, () => {
    console.log(`RunbookForge v1.0.0 running at http://${host}:${port}`);
    if (app.seededKeys.admin) {
      console.log(`Demo Admin API Key: ${app.seededKeys.admin}`);
      console.log(`Demo Auditor Portal: http://${host}:${port}/portal/vanguard-soc2-audit (PIN: 8842)`);
    }
  });
}

module.exports = { createApp };
