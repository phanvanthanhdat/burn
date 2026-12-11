'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const {
  sanitizeObject,
  verifyCertificateWithJwks,
} = require('./security');
const { EvidenceForgeStore } = require('./store');
const {
  FRAMEWORK_CATALOG,
  lintAssertionRules,
  createControl,
  updateControlRules,
  createAuditWindow,
  buildFrameworkCrosswalk,
} = require('./framework-engine');
const { executeControlTest, submitManualEvidence } = require('./test-engine');
const {
  createPbcRequest,
  submitPbcEvidence,
  reviewPbcRequest,
  requestControlException,
  decideControlException,
} = require('./pbc-engine');
const {
  buildComplianceRadar,
  analyzeAuditWindowCoverage,
  runComplianceSweep,
  issueAuditWindowReadinessCertificate,
  issueWorkspacePostureCertificate,
} = require('./radar-engine');
const { evaluateComplianceGate } = require('./gate-engine');
const {
  createVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  createAuditorPortal,
  unlockAuditorPortal,
  verifyAuditorPortalAccess,
  buildAuditorPortalView,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  deliverToWebhook,
  dispatchEventWebhooks,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportControlsCsv,
  exportTestRunsCsv,
  exportPbcCsv,
  exportAuditLogCsv,
  exportAuditPackHtml,
  exportPrometheusMetrics,
} = require('./exporters');
const { SseHub } = require('./sse-hub');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, statusCode, payload) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  setSecurityHeaders(res, contentType.startsWith('text/html'));
  const buf = Buffer.from(String(text), 'utf8');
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
      if (chunks.length === 0) return resolve({});
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Malformed JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const headerKey = req.headers['x-api-key'];
  if (typeof headerKey === 'string' && headerKey.trim()) return headerKey.trim();
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  const qKey = urlObj.searchParams.get('apiKey');
  if (qKey && qKey.trim()) return qKey.trim();
  return null;
}

function extractPortalToken(req, urlObj) {
  const header = req.headers['x-portal-token'];
  if (typeof header === 'string' && header.trim()) return header.trim();
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  const q = urlObj.searchParams.get('token');
  if (q && q.trim()) return q.trim();
  return null;
}

function requireRole(actor, allowedRoles) {
  if (!actor) {
    const err = new Error('Authentication required');
    err.statusCode = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(actor.role)) {
    const err = new Error(`Role '${actor.role}' is not permitted for this operation`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function assertFrameworkScope(actor, frameworks = []) {
  if (!actor || !Array.isArray(actor.allowedFrameworks) || actor.allowedFrameworks.length === 0) {
    return;
  }
  const list = (Array.isArray(frameworks) ? frameworks : [frameworks])
    .filter(Boolean)
    .map((f) => String(f).toUpperCase());
  if (list.length === 0) return;
  const permitted = list.some((f) => actor.allowedFrameworks.includes(f));
  if (!permitted) {
    const err = new Error(`API key scope does not permit access to framework(s): ${list.join(', ')}`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN_FRAMEWORK_SCOPE';
    throw err;
  }
}

function assertControlScope(actor, control) {
  if (!actor || !control) return;
  const fws = (control.frameworkMappings || []).map((m) => m.framework);
  assertFrameworkScope(actor, fws);
  if (Array.isArray(actor.allowedDomains) && actor.allowedDomains.length > 0) {
    if (!actor.allowedDomains.includes(String(control.domain || '').toUpperCase())) {
      const err = new Error(`API key scope does not permit access to control domain '${control.domain}'`);
      err.statusCode = 403;
      err.code = 'FORBIDDEN_DOMAIN_SCOPE';
      throw err;
    }
  }
}

function sanitizeControlForList(control) {
  return { ...control };
}

function sanitizeVaultMeta(v) {
  return {
    id: v.id,
    title: v.title,
    artifactType: v.artifactType,
    classification: v.classification,
    controlId: v.controlId,
    controlCode: v.controlCode,
    frameworks: v.frameworks,
    version: v.version,
    keyId: v.keyId,
    contentSha256: v.contentSha256,
    byteSize: v.byteSize,
    createdBy: v.createdBy,
    createdAt: v.createdAt,
    updatedAt: v.updatedAt,
  };
}

function sanitizePortalMeta(p) {
  return {
    id: p.id,
    slug: p.slug,
    name: p.name,
    auditorFirm: p.auditorFirm,
    auditorEmail: p.auditorEmail,
    allowedFrameworks: p.allowedFrameworks,
    auditWindowId: p.auditWindowId,
    allowPbcSubmission: p.allowPbcSubmission,
    active: p.active,
    expiresAt: p.expiresAt,
    createdBy: p.createdBy,
    createdAt: p.createdAt,
  };
}

function sanitizeWebhookMeta(w) {
  return {
    id: w.id,
    name: w.name,
    url: w.url,
    format: w.format,
    events: w.events,
    active: w.active,
    secretPrefix: w.secret ? `${w.secret.slice(0, 12)}...` : null,
    hasPreviousSecret: Boolean(w.previousSecret && w.previousSecretExpiresAt && Date.parse(w.previousSecretExpiresAt) > Date.now()),
    previousSecretExpiresAt: w.previousSecretExpiresAt,
    createdBy: w.createdBy,
    createdAt: w.createdAt,
    updatedAt: w.updatedAt,
  };
}

function sanitizeApiKeyMeta(k) {
  return {
    id: k.id,
    name: k.name,
    role: k.role,
    prefix: k.prefix,
    allowedFrameworks: k.allowedFrameworks,
    allowedDomains: k.allowedDomains,
    active: k.active,
    createdBy: k.createdBy,
    createdAt: k.createdAt,
    revokedAt: k.revokedAt,
  };
}

function serveStaticFile(res, relPath) {
  const cleanRel = relPath.replace(/^\/+/, '');
  const fullPath = path.resolve(PUBLIC_DIR, cleanRel);
  if (!fullPath.startsWith(path.resolve(PUBLIC_DIR))) {
    return sendJson(res, 403, { error: 'FORBIDDEN_PATH' });
  }
  if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    return sendJson(res, 404, { error: 'NOT_FOUND' });
  }
  const ext = path.extname(fullPath).toLowerCase();
  const mime = STATIC_MIME[ext] || 'application/octet-stream';
  const content = fs.readFileSync(fullPath);
  setSecurityHeaders(res, ext === '.html');
  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': content.length,
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=60',
  });
  res.end(content);
}

function createEvidenceForgeServer(opts = {}) {
  const store = opts.store || new EvidenceForgeStore(opts.dataFile || null, { workspaceName: opts.workspaceName });
  const seedInfo = opts.seed !== false ? seedDemoWorkspace(store) : null;
  const sseHub = new SseHub();
  const allowLocalhostWebhooks = Boolean(opts.allowLocalhostWebhooks);

  async function emitDomainEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    try {
      await dispatchEventWebhooks(store, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
    } catch {
      // webhook errors are already recorded in delivery log
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // Public infrastructure & static routes
      if (method === 'GET' && pathname === '/health') {
        const chain = store.verifyAuditChain();
        return sendJson(res, 200, {
          status: 'ok',
          service: 'EvidenceForge',
          version: '1.0.0',
          workspace: store.state.workspace.slug,
          controls: store.state.controls.length,
          auditChainValid: chain.valid,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        const radar = buildComplianceRadar(store);
        return sendJson(res, 200, {
          organizationName: store.state.workspace.organizationName,
          workspaceName: store.state.workspace.name,
          overallReadinessScore: radar.overallReadinessScore,
          totalControls: radar.totalControls,
          passingControls: radar.passingControls,
          waivedControls: radar.waivedControls,
          frameworks: radar.frameworks.map((f) => ({
            framework: f.framework,
            name: f.name,
            readinessScore: f.readinessScore,
            passing: f.counts.passing,
            total: f.counts.total,
          })),
          activeKid: store.state.signingKeys.activeKid,
          generatedAt: radar.generatedAt,
        });
      }

      if (method === 'POST' && pathname === '/api/public/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.certificate || body, store.getJwks());
        return sendJson(res, 200, result);
      }

      // Public Zero-Leakage Auditor Portal routes
      const portalUnlockMatch = pathname.match(/^\/api\/public\/portals\/([a-z0-9-]+)\/unlock$/);
      if (method === 'POST' && portalUnlockMatch) {
        const body = await readJsonBody(req);
        const unlocked = unlockAuditorPortal(store, portalUnlockMatch[1], body.pin, body.ttlSeconds);
        return sendJson(res, 200, unlocked);
      }

      const portalViewMatch = pathname.match(/^\/api\/public\/portals\/([a-z0-9-]+)\/view$/);
      if (method === 'GET' && portalViewMatch) {
        const token = extractPortalToken(req, urlObj);
        const { portal } = verifyAuditorPortalAccess(store, portalViewMatch[1], token);
        return sendJson(res, 200, buildAuditorPortalView(store, portal));
      }

      const portalPbcCreateMatch = pathname.match(/^\/api\/public\/portals\/([a-z0-9-]+)\/pbc$/);
      if (method === 'POST' && portalPbcCreateMatch) {
        const token = extractPortalToken(req, urlObj);
        const { portal, claims } = verifyAuditorPortalAccess(store, portalPbcCreateMatch[1], token);
        if (!portal.allowPbcSubmission) {
          return sendJson(res, 403, { error: 'PORTAL_PBC_SUBMISSION_DISABLED', message: 'This auditor portal is read-only' });
        }
        const body = await readJsonBody(req);
        const reqFw = String(body.framework || portal.allowedFrameworks[0] || 'SOC2').toUpperCase();
        if (!portal.allowedFrameworks.includes(reqFw)) {
          return sendJson(res, 403, { error: 'PORTAL_FRAMEWORK_OUT_OF_SCOPE', message: `Framework ${reqFw} is outside this portal scope` });
        }
        const pbc = createPbcRequest(
          store,
          {
            ...body,
            framework: reqFw,
            auditWindowId: portal.auditWindowId || body.auditWindowId,
          },
          claims.auditorEmail || portal.auditorEmail
        );
        await emitDomainEvent('pbc.created', { pbcId: pbc.id, pbcCode: pbc.pbcCode, framework: pbc.framework, source: 'auditor_portal' });
        return sendJson(res, 201, { pbc });
      }

      const portalPbcReviewMatch = pathname.match(/^\/api\/public\/portals\/([a-z0-9-]+)\/pbc\/([a-zA-Z0-9_-]+)\/review$/);
      if (method === 'POST' && portalPbcReviewMatch) {
        const token = extractPortalToken(req, urlObj);
        const { portal, claims } = verifyAuditorPortalAccess(store, portalPbcReviewMatch[1], token);
        const targetPbc = store.state.pbcRequests.find(
          (p) => p.id === portalPbcReviewMatch[2] || p.pbcCode === portalPbcReviewMatch[2]
        );
        if (!targetPbc || !portal.allowedFrameworks.includes(targetPbc.framework)) {
          return sendJson(res, 404, { error: 'PBC_NOT_FOUND', message: 'PBC request not found in portal scope' });
        }
        const body = await readJsonBody(req);
        const result = reviewPbcRequest(store, targetPbc.id, body, claims.auditorEmail || portal.auditorEmail);
        await emitDomainEvent('pbc.reviewed', {
          pbcId: result.pbc.id,
          pbcCode: result.pbc.pbcCode,
          status: result.pbc.status,
          certId: result.certificate ? result.certificate.certId : null,
        });
        return sendJson(res, 200, result);
      }

      // Static UI routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && pathname.startsWith('/portal/')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/widget.js', '/styles.css', '/portal.html'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Bootstrap demo endpoint for Command Studio UI (local operator ergonomics only when explicitly allowed)
      if (method === 'GET' && pathname === '/api/bootstrap' && seedInfo && opts.exposeDemoBootstrap !== false) {
        return sendJson(res, 200, {
          workspace: {
            id: store.state.workspace.id,
            name: store.state.workspace.name,
            organizationName: store.state.workspace.organizationName,
          },
          demoApiKey: seedInfo.keys.admin.token,
          demoPortalSlug: seedInfo.demoPortalSlug,
          demoPortalPin: seedInfo.demoPortalPin,
        });
      }

      // All remaining /api/* routes require valid RBAC API Key
      if (pathname.startsWith('/api/')) {
        const rawKey = extractApiKey(req, urlObj);
        const actor = store.authenticateApiKey(rawKey);
        if (!actor) {
          return sendJson(res, 401, {
            error: 'UNAUTHORIZED',
            message: 'Missing or invalid EvidenceForge API key (X-API-Key or Authorization: Bearer)',
          });
        }

        // SSE live stream
        if (method === 'GET' && pathname === '/api/stream') {
          sseHub.addClient(res, { actorId: actor.id, role: actor.role });
          return;
        }

        // Workspace overview & settings
        if (method === 'GET' && pathname === '/api/workspace') {
          return sendJson(res, 200, {
            workspace: {
              id: store.state.workspace.id,
              slug: store.state.workspace.slug,
              name: store.state.workspace.name,
              organizationName: store.state.workspace.organizationName,
              enabledFrameworks: store.state.workspace.enabledFrameworks,
              defaultEvidenceWarningDays: store.state.workspace.defaultEvidenceWarningDays,
              maxExceptionDays: store.state.workspace.maxExceptionDays,
              defaultMinReadinessScore: store.state.workspace.defaultMinReadinessScore,
              globalAuditFreeze: store.state.workspace.globalAuditFreeze,
              globalAuditFreezeReason: store.state.workspace.globalAuditFreezeReason,
              globalAuditFreezeUpdatedAt: store.state.workspace.globalAuditFreezeUpdatedAt,
              createdAt: store.state.workspace.createdAt,
            },
            actor,
            activeKid: store.state.signingKeys.activeKid,
            activeVaultKeyId: store.state.vaultKeys.activeKeyId,
            auditChain: store.verifyAuditChain(),
          });
        }

        if (method === 'POST' && pathname === '/api/workspace/freeze') {
          requireRole(actor, ['admin', 'compliance_lead']);
          const body = await readJsonBody(req);
          const enabled = Boolean(body.enabled);
          store.state.workspace.globalAuditFreeze = enabled;
          store.state.workspace.globalAuditFreezeReason = enabled
            ? String(body.reason || 'Audit fieldwork evidence freeze active').trim()
            : null;
          store.state.workspace.globalAuditFreezeUpdatedAt = new Date().toISOString();
          store.appendAudit('workspace.freeze_updated', actor, {
            enabled,
            reason: store.state.workspace.globalAuditFreezeReason,
          });
          store.save();
          await emitDomainEvent('workspace.freeze_updated', {
            enabled,
            reason: store.state.workspace.globalAuditFreezeReason,
          });
          return sendJson(res, 200, {
            globalAuditFreeze: store.state.workspace.globalAuditFreeze,
            globalAuditFreezeReason: store.state.workspace.globalAuditFreezeReason,
          });
        }

        // Frameworks & Crosswalk
        if (method === 'GET' && pathname === '/api/frameworks') {
          let crosswalk = buildFrameworkCrosswalk(store);
          if (actor.allowedFrameworks) {
            crosswalk = crosswalk.filter((f) => actor.allowedFrameworks.includes(f.code));
          }
          return sendJson(res, 200, { frameworks: crosswalk, catalog: FRAMEWORK_CATALOG });
        }

        // Audit Windows
        if (method === 'GET' && pathname === '/api/audit-windows') {
          let windows = store.state.auditWindows;
          if (actor.allowedFrameworks) {
            windows = windows.filter((w) => actor.allowedFrameworks.includes(w.framework));
          }
          return sendJson(res, 200, { auditWindows: windows });
        }

        if (method === 'POST' && pathname === '/api/audit-windows') {
          requireRole(actor, ['admin', 'compliance_lead']);
          const body = await readJsonBody(req);
          assertFrameworkScope(actor, [body.framework]);
          const win = createAuditWindow(store, body, actor);
          await emitDomainEvent('audit_window.created', { windowId: win.id, name: win.name, framework: win.framework });
          return sendJson(res, 201, { auditWindow: win });
        }

        const winCoverageMatch = pathname.match(/^\/api\/audit-windows\/([a-zA-Z0-9_-]+)\/coverage$/);
        if (method === 'GET' && winCoverageMatch) {
          const analysis = analyzeAuditWindowCoverage(store, winCoverageMatch[1]);
          assertFrameworkScope(actor, [analysis.window.framework]);
          return sendJson(res, 200, analysis);
        }

        const winCertMatch = pathname.match(/^\/api\/audit-windows\/([a-zA-Z0-9_-]+)\/readiness-certificate$/);
        if (method === 'POST' && winCertMatch) {
          requireRole(actor, ['admin', 'compliance_lead']);
          const win = store.state.auditWindows.find((w) => w.id === winCertMatch[1]);
          if (win) assertFrameworkScope(actor, [win.framework]);
          const result = issueAuditWindowReadinessCertificate(store, winCertMatch[1], actor);
          await emitDomainEvent('certificate.audit_readiness_issued', {
            certId: result.certificate.certId,
            windowId: result.analysis.window.id,
            framework: result.analysis.window.framework,
          });
          return sendJson(res, 201, result);
        }

        // Controls & Rules Linting
        if (method === 'POST' && pathname === '/api/controls/lint-rules') {
          const body = await readJsonBody(req);
          const lint = lintAssertionRules(body.assertionRules || body.rules || []);
          return sendJson(res, 200, lint);
        }

        if (method === 'GET' && pathname === '/api/controls') {
          const fwFilter = urlObj.searchParams.get('framework');
          const statusFilter = urlObj.searchParams.get('status');
          let controls = store.state.controls.filter((c) => c.active !== false);
          if (actor.allowedFrameworks) {
            controls = controls.filter((c) => c.frameworkMappings.some((m) => actor.allowedFrameworks.includes(m.framework)));
          }
          if (actor.allowedDomains) {
            controls = controls.filter((c) => actor.allowedDomains.includes(String(c.domain || '').toUpperCase()));
          }
          if (fwFilter) {
            const fwUpper = fwFilter.toUpperCase();
            controls = controls.filter((c) => c.frameworkMappings.some((m) => m.framework === fwUpper));
          }
          if (statusFilter) {
            controls = controls.filter((c) => c.status === statusFilter.toLowerCase());
          }
          return sendJson(res, 200, { controls: controls.map(sanitizeControlForList) });
        }

        if (method === 'POST' && pathname === '/api/controls') {
          requireRole(actor, ['admin', 'compliance_lead']);
          const body = await readJsonBody(req);
          if (Array.isArray(body.frameworkMappings)) {
            assertFrameworkScope(actor, body.frameworkMappings.map((m) => m.framework));
          }
          const control = createControl(store, body, actor);
          await emitDomainEvent('control.created', { controlId: control.id, controlCode: control.controlCode });
          return sendJson(res, 201, { control });
        }

        const ctrlTestMatch = pathname.match(/^\/api\/controls\/([a-zA-Z0-9_-]+)\/test$/);
        if (method === 'POST' && ctrlTestMatch) {
          requireRole(actor, ['admin', 'compliance_lead', 'control_owner', 'security_reviewer']);
          const ctrl = store.state.controls.find((c) => c.id === ctrlTestMatch[1] || c.controlCode === ctrlTestMatch[1]);
          if (ctrl) assertControlScope(actor, ctrl);
          const body = await readJsonBody(req);
          const result = executeControlTest(store, ctrlTestMatch[1], body, actor);
          await emitDomainEvent(result.run.status === 'pass' ? 'control_test.passed' : 'control_test.failed', {
            runId: result.run.id,
            controlId: result.control.id,
            controlCode: result.control.controlCode,
            status: result.run.status,
            failingEntities: result.run.failingEntities,
            certId: result.certificate.certId,
          });
          return sendJson(res, 201, result);
        }

        const ctrlEvidenceMatch = pathname.match(/^\/api\/controls\/([a-zA-Z0-9_-]+)\/evidence$/);
        if (method === 'POST' && ctrlEvidenceMatch) {
          requireRole(actor, ['admin', 'compliance_lead', 'control_owner']);
          const ctrl = store.state.controls.find((c) => c.id === ctrlEvidenceMatch[1] || c.controlCode === ctrlEvidenceMatch[1]);
          if (ctrl) assertControlScope(actor, ctrl);
          const body = await readJsonBody(req);
          const result = submitManualEvidence(store, ctrlEvidenceMatch[1], body, actor);
          await emitDomainEvent('evidence.submitted', {
            evidenceId: result.evidence.id,
            controlCode: result.control.controlCode,
            contentSha256: result.evidence.contentSha256,
          });
          return sendJson(res, 201, result);
        }

        const ctrlSingleMatch = pathname.match(/^\/api\/controls\/([a-zA-Z0-9_-]+)$/);
        if (method === 'GET' && ctrlSingleMatch) {
          const ctrl = store.state.controls.find((c) => c.id === ctrlSingleMatch[1] || c.controlCode === ctrlSingleMatch[1]);
          if (!ctrl) return sendJson(res, 404, { error: 'CONTROL_NOT_FOUND', message: 'Control not found' });
          assertControlScope(actor, ctrl);
          const runs = store.state.testRuns.filter((r) => r.controlId === ctrl.id).slice(0, 20);
          const evidence = store.state.evidenceItems.filter((e) => e.controlId === ctrl.id).slice(0, 20);
          const exceptions = store.state.exceptions.filter((ex) => ex.controlId === ctrl.id);
          return sendJson(res, 200, { control: ctrl, testRuns: runs, evidenceItems: evidence, exceptions });
        }

        if (method === 'PATCH' && ctrlSingleMatch) {
          requireRole(actor, ['admin', 'compliance_lead']);
          const ctrl = store.state.controls.find((c) => c.id === ctrlSingleMatch[1] || c.controlCode === ctrlSingleMatch[1]);
          if (ctrl) assertControlScope(actor, ctrl);
          const body = await readJsonBody(req);
          const updated = updateControlRules(store, ctrlSingleMatch[1], body, actor);
          await emitDomainEvent('control.updated', { controlId: updated.id, controlCode: updated.controlCode, version: updated.version });
          return sendJson(res, 200, { control: updated });
        }

        // Test runs & evidence lists
        if (method === 'GET' && pathname === '/api/test-runs') {
          const controlId = urlObj.searchParams.get('controlId');
          let runs = store.state.testRuns;
          if (controlId) runs = runs.filter((r) => r.controlId === controlId || r.controlCode === controlId);
          return sendJson(res, 200, { testRuns: runs.slice(0, 100) });
        }

        if (method === 'GET' && pathname === '/api/evidence') {
          const controlId = urlObj.searchParams.get('controlId');
          let items = store.state.evidenceItems;
          if (controlId) items = items.filter((e) => e.controlId === controlId || e.controlCode === controlId);
          return sendJson(res, 200, { evidenceItems: items.slice(0, 100) });
        }

        // Auditor PBC Request Room
        if (method === 'GET' && pathname === '/api/pbc') {
          const fw = urlObj.searchParams.get('framework');
          const status = urlObj.searchParams.get('status');
          let pbcs = store.state.pbcRequests;
          if (actor.allowedFrameworks) {
            pbcs = pbcs.filter((p) => actor.allowedFrameworks.includes(p.framework));
          }
          if (fw) pbcs = pbcs.filter((p) => p.framework === fw.toUpperCase());
          if (status) pbcs = pbcs.filter((p) => p.status === status.toLowerCase());
          return sendJson(res, 200, { pbcRequests: pbcs });
        }

        if (method === 'POST' && pathname === '/api/pbc') {
          requireRole(actor, ['admin', 'compliance_lead', 'auditor']);
          const body = await readJsonBody(req);
          if (body.framework) assertFrameworkScope(actor, [body.framework]);
          const pbc = createPbcRequest(store, body, actor);
          await emitDomainEvent('pbc.created', { pbcId: pbc.id, pbcCode: pbc.pbcCode, framework: pbc.framework });
          return sendJson(res, 201, { pbc });
        }

        const pbcSubmitMatch = pathname.match(/^\/api\/pbc\/([a-zA-Z0-9_-]+)\/submit$/);
        if (method === 'POST' && pbcSubmitMatch) {
          requireRole(actor, ['admin', 'compliance_lead', 'control_owner']);
          const body = await readJsonBody(req);
          const pbc = submitPbcEvidence(store, pbcSubmitMatch[1], body, actor);
          await emitDomainEvent('pbc.submitted', { pbcId: pbc.id, pbcCode: pbc.pbcCode, evidenceBundleSha256: pbc.evidenceBundleSha256 });
          return sendJson(res, 200, { pbc });
        }

        const pbcReviewMatch = pathname.match(/^\/api\/pbc\/([a-zA-Z0-9_-]+)\/review$/);
        if (method === 'POST' && pbcReviewMatch) {
          requireRole(actor, ['admin', 'compliance_lead', 'security_reviewer', 'auditor']);
          const body = await readJsonBody(req);
          const result = reviewPbcRequest(store, pbcReviewMatch[1], body, actor);
          await emitDomainEvent('pbc.reviewed', {
            pbcId: result.pbc.id,
            pbcCode: result.pbc.pbcCode,
            status: result.pbc.status,
            certId: result.certificate ? result.certificate.certId : null,
          });
          return sendJson(res, 200, result);
        }

        // Dual-Control Exceptions / Compensating Control Waivers
        if (method === 'GET' && pathname === '/api/exceptions') {
          return sendJson(res, 200, { exceptions: store.state.exceptions });
        }

        if (method === 'POST' && pathname === '/api/exceptions') {
          requireRole(actor, ['admin', 'compliance_lead', 'control_owner']);
          const body = await readJsonBody(req);
          const ex = requestControlException(store, body, actor);
          await emitDomainEvent('exception.requested', { exceptionId: ex.id, controlCode: ex.controlCode });
          return sendJson(res, 201, { exception: ex });
        }

        const excDecideMatch = pathname.match(/^\/api\/exceptions\/([a-zA-Z0-9_-]+)\/decide$/);
        if (method === 'POST' && excDecideMatch) {
          requireRole(actor, ['admin', 'compliance_lead', 'security_reviewer']);
          const body = await readJsonBody(req);
          const result = decideControlException(store, excDecideMatch[1], body, actor, actor.role);
          await emitDomainEvent('exception.decided', {
            exceptionId: result.exception.id,
            controlCode: result.exception.controlCode,
            status: result.exception.status,
            certId: result.certificate ? result.certificate.certId : null,
          });
          return sendJson(res, 200, result);
        }

        // Radar, Sweep, Posture Certificate & Compliance Gate
        if (method === 'GET' && pathname === '/api/radar') {
          const radar = buildComplianceRadar(store);
          if (actor.allowedFrameworks) {
            radar.frameworks = radar.frameworks.filter((f) => actor.allowedFrameworks.includes(f.framework));
          }
          return sendJson(res, 200, radar);
        }

        if (method === 'POST' && pathname === '/api/radar/sweep') {
          requireRole(actor, ['admin', 'compliance_lead', 'security_reviewer']);
          const result = runComplianceSweep(store, actor);
          for (const ev of result.eventsToEmit) {
            await emitDomainEvent(ev.event, ev.payload);
          }
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && pathname === '/api/certificates/posture') {
          requireRole(actor, ['admin', 'compliance_lead']);
          const result = issueWorkspacePostureCertificate(store, actor);
          await emitDomainEvent('certificate.posture_issued', {
            certId: result.certificate.certId,
            overallReadinessScore: result.radar.overallReadinessScore,
          });
          return sendJson(res, 201, result);
        }

        if (method === 'GET' && pathname === '/api/certificates') {
          const typeFilter = urlObj.searchParams.get('type');
          let certs = store.state.certificates;
          if (typeFilter) certs = certs.filter((c) => c.type === typeFilter.toUpperCase());
          return sendJson(res, 200, { certificates: certs.slice(0, 100) });
        }

        if (method === 'POST' && pathname === '/api/gates/evaluate') {
          requireRole(actor, ['admin', 'compliance_lead', 'control_owner', 'security_reviewer', 'auditor', 'observer']);
          const body = await readJsonBody(req);
          if (body.framework) assertFrameworkScope(actor, [body.framework]);
          const evaluation = evaluateComplianceGate(store, body, actor);
          await emitDomainEvent('compliance_gate.evaluated', {
            gateId: evaluation.id,
            framework: evaluation.framework,
            decision: evaluation.decision,
            readinessScore: evaluation.readinessScore,
          });
          const statusCode = evaluation.decision === 'ALLOW' || body.soft === true ? 200 : 409;
          return sendJson(res, statusCode, {
            error: evaluation.decision === 'BLOCK' ? 'COMPLIANCE_GATE_BLOCKED' : undefined,
            evaluation,
          });
        }

        if (method === 'GET' && pathname === '/api/gates') {
          return sendJson(res, 200, { evaluations: store.state.gateEvaluations.slice(0, 50) });
        }

        // AES-256-GCM AAD-Bound Evidence Vault
        if (method === 'GET' && pathname === '/api/vault') {
          let docs = store.state.vaultArtifacts;
          if (actor.role === 'auditor') {
            docs = docs.filter((v) => v.classification === 'auditor_shareable');
          }
          if (actor.allowedFrameworks) {
            docs = docs.filter((v) => v.frameworks.some((f) => actor.allowedFrameworks.includes(f)));
          }
          return sendJson(res, 200, {
            activeKeyId: store.state.vaultKeys.activeKeyId,
            artifacts: docs.map(sanitizeVaultMeta),
          });
        }

        if (method === 'POST' && pathname === '/api/vault') {
          requireRole(actor, ['admin', 'compliance_lead', 'control_owner']);
          const body = await readJsonBody(req);
          const artifact = createVaultArtifact(store, body, actor);
          await emitDomainEvent('vault_artifact.created', { artifactId: artifact.id, classification: artifact.classification });
          return sendJson(res, 201, { artifact });
        }

        if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
          requireRole(actor, ['admin']);
          const result = rotateVaultKek(store, actor);
          await emitDomainEvent('vault_kek.rotated', result);
          return sendJson(res, 200, result);
        }

        const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([a-zA-Z0-9_-]+)\/decrypt$/);
        if (method === 'POST' && vaultDecryptMatch) {
          requireRole(actor, ['admin', 'compliance_lead', 'security_reviewer']);
          const decrypted = decryptVaultArtifact(store, vaultDecryptMatch[1], actor);
          return sendJson(res, 200, { artifact: decrypted });
        }

        // External Auditor Portals Management
        if (method === 'GET' && pathname === '/api/portals') {
          requireRole(actor, ['admin', 'compliance_lead', 'security_reviewer']);
          return sendJson(res, 200, { portals: store.state.portals.map(sanitizePortalMeta) });
        }

        if (method === 'POST' && pathname === '/api/portals') {
          requireRole(actor, ['admin', 'compliance_lead']);
          const body = await readJsonBody(req);
          const portal = createAuditorPortal(store, body, actor);
          await emitDomainEvent('auditor_portal.created', { portalId: portal.id, slug: portal.slug });
          return sendJson(res, 201, { portal });
        }

        if (method === 'POST' && pathname === '/api/portals/revoke-token') {
          requireRole(actor, ['admin', 'compliance_lead']);
          const body = await readJsonBody(req);
          if (!body.jti) return sendJson(res, 400, { error: 'MISSING_JTI', message: 'jti is required' });
          store.revokeJti(body.jti, actor, body.reason || 'admin_revocation');
          return sendJson(res, 200, { revoked: true, jti: body.jti });
        }

        // Webhooks
        if (method === 'GET' && pathname === '/api/webhooks') {
          requireRole(actor, ['admin', 'compliance_lead', 'security_reviewer']);
          return sendJson(res, 200, {
            webhooks: store.state.webhooks.map(sanitizeWebhookMeta),
            deliveries: store.state.webhookDeliveries.slice(0, 50),
          });
        }

        if (method === 'POST' && pathname === '/api/webhooks') {
          requireRole(actor, ['admin', 'compliance_lead']);
          const body = await readJsonBody(req);
          const webhook = registerWebhook(store, body, actor, { allowLocalhost: allowLocalhostWebhooks });
          return sendJson(res, 201, { webhook });
        }

        const whRotateMatch = pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)\/rotate-secret$/);
        if (method === 'POST' && whRotateMatch) {
          requireRole(actor, ['admin', 'compliance_lead']);
          const body = await readJsonBody(req);
          const webhook = rotateWebhookSecret(store, whRotateMatch[1], { graceHours: body.graceHours, actor });
          return sendJson(res, 200, { webhook });
        }

        const whTestMatch = pathname.match(/^\/api\/webhooks\/([a-zA-Z0-9_-]+)\/test$/);
        if (method === 'POST' && whTestMatch) {
          requireRole(actor, ['admin', 'compliance_lead']);
          const wh = store.state.webhooks.find((w) => w.id === whTestMatch[1]);
          if (!wh) return sendJson(res, 404, { error: 'WEBHOOK_NOT_FOUND', message: 'Webhook not found' });
          const delivery = await deliverToWebhook(
            store,
            wh,
            'webhook.test',
            { message: 'EvidenceForge webhook test ping', workspace: store.state.workspace.slug },
            { allowLocalhost: allowLocalhostWebhooks }
          );
          return sendJson(res, 200, { delivery });
        }

        const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([a-zA-Z0-9_-]+)\/replay$/);
        if (method === 'POST' && whReplayMatch) {
          requireRole(actor, ['admin', 'compliance_lead']);
          const delivery = await replayDelivery(store, whReplayMatch[1], { allowLocalhost: allowLocalhostWebhooks });
          return sendJson(res, 200, { delivery });
        }

        // API Keys & Ed25519 Signing Key Rotation
        if (method === 'GET' && pathname === '/api/api-keys') {
          requireRole(actor, ['admin']);
          return sendJson(res, 200, { apiKeys: store.state.apiKeys.map(sanitizeApiKeyMeta) });
        }

        if (method === 'POST' && pathname === '/api/api-keys') {
          requireRole(actor, ['admin']);
          const body = await readJsonBody(req);
          const created = store.createApiKey({
            name: body.name,
            role: body.role || 'observer',
            allowedFrameworks: body.allowedFrameworks || null,
            allowedDomains: body.allowedDomains || null,
            createdBy: actor,
          });
          return sendJson(res, 201, { apiKey: created });
        }

        const keyRevokeMatch = pathname.match(/^\/api\/api-keys\/([a-zA-Z0-9_-]+)\/revoke$/);
        if (method === 'POST' && keyRevokeMatch) {
          requireRole(actor, ['admin']);
          const revoked = store.revokeApiKey(keyRevokeMatch[1], actor);
          if (!revoked) return sendJson(res, 404, { error: 'API_KEY_NOT_FOUND', message: 'API key not found' });
          return sendJson(res, 200, { apiKey: sanitizeApiKeyMeta(revoked) });
        }

        if (method === 'POST' && pathname === '/api/signing-keys/rotate') {
          requireRole(actor, ['admin']);
          const rotated = store.rotateSigningKey(actor);
          await emitDomainEvent('signing_key.rotated', { activeKid: rotated.activeKid });
          return sendJson(res, 200, rotated);
        }

        // Audit Log & Chain Integrity
        if (method === 'GET' && pathname === '/api/audit-log') {
          const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit')) || 50));
          const entries = store.state.auditLog.slice(-limit).reverse();
          return sendJson(res, 200, {
            chain: store.verifyAuditChain(),
            entries,
          });
        }

        if (method === 'GET' && pathname === '/api/audit-log/verify') {
          return sendJson(res, 200, store.verifyAuditChain());
        }

        // Exports (UTF-8 BOM CSV & Printable A4 Audit Pack HTML)
        if (method === 'GET' && pathname === '/api/exports/controls.csv') {
          return sendText(res, 200, exportControlsCsv(store), 'text/csv; charset=utf-8', {
            'Content-Disposition': 'attachment; filename="evidenceforge-controls.csv"',
          });
        }

        if (method === 'GET' && pathname === '/api/exports/test-runs.csv') {
          return sendText(res, 200, exportTestRunsCsv(store), 'text/csv; charset=utf-8', {
            'Content-Disposition': 'attachment; filename="evidenceforge-test-runs.csv"',
          });
        }

        if (method === 'GET' && pathname === '/api/exports/pbc.csv') {
          return sendText(res, 200, exportPbcCsv(store), 'text/csv; charset=utf-8', {
            'Content-Disposition': 'attachment; filename="evidenceforge-pbc.csv"',
          });
        }

        if (method === 'GET' && pathname === '/api/exports/audit-log.csv') {
          return sendText(res, 200, exportAuditLogCsv(store), 'text/csv; charset=utf-8', {
            'Content-Disposition': 'attachment; filename="evidenceforge-audit-log.csv"',
          });
        }

        if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
          const fw = urlObj.searchParams.get('framework') || 'SOC2';
          const windowId = urlObj.searchParams.get('windowId') || null;
          assertFrameworkScope(actor, [fw]);
          return sendText(res, 200, exportAuditPackHtml(store, { framework: fw, windowId }), 'text/html; charset=utf-8');
        }

        return sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', message: `Unknown API route: ${method} ${pathname}` });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Not found: ${pathname}` });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.code || 'INTERNAL_ERROR',
        message: err.message || 'Internal server error',
        details: err.details || undefined,
      });
    }
  });

  const originalClose = server.close.bind(server);
  server.close = (cb) => {
    sseHub.closeAll();
    return originalClose(cb);
  };

  return {
    server,
    store,
    sseHub,
    seedInfo,
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 4054;
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.EVIDENCEFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'evidenceforge-state.json');
  const { server, seedInfo } = createEvidenceForgeServer({
    dataFile,
    allowLocalhostWebhooks: process.env.EVIDENCEFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true',
  });
  server.listen(port, host, () => {
    console.log(`EvidenceForge Continuous Compliance Studio listening at http://${host}:${port}`);
    if (seedInfo) {
      console.log(`  Demo Admin API Key : ${seedInfo.keys.admin.token}`);
      console.log(`  Demo Auditor Portal: http://${host}:${port}/portal/${seedInfo.demoPortalSlug} (PIN: ${seedInfo.demoPortalPin})`);
    }
  });
}

module.exports = {
  createEvidenceForgeServer,
  STRICT_CSP,
};
