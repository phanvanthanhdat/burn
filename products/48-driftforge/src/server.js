'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { DriftStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { seedDemoWorkspace } = require('./seed');
const {
  sanitizeObject,
  buildJwks,
  verifyEd25519Certificate,
  normalizeSlug
} = require('./security');
const { BUILTIN_POLICY_CATALOG, analyzeIaCPlan } = require('./iac-engine');
const {
  createError,
  registerEnvironment,
  getEnvironmentBySlug,
  setChangeFreeze,
  updateEnvironmentBaseline,
  createCustomPolicy,
  submitAndAnalyzePlan,
  evaluateCiPlanGate,
  approvePlanForApply,
  requestWaiver,
  reviewWaiver,
  ingestDriftScan,
  reconcileDrift,
  issueWorkspacePostureCertificate,
  createEnvironmentPortal,
  revokeEnvironmentPortal,
  authenticateAndBuildPortalView
} = require('./governance-engine');
const { computeWorkspacePosture, runDriftRadarSweep } = require('./radar-engine');
const {
  storeVaultDocument,
  retrieveVaultDocument,
  rotateVaultKey,
  listVaultDocumentsMetadata
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  deliverToWebhook,
  replayWebhookDelivery
} = require('./webhook-engine');
const {
  exportPlansCsv,
  exportDriftsCsv,
  exportWaiversCsv,
  exportAuditCsv,
  generateOpaRegoStarter,
  generateA4ComplianceReportHtml,
  generatePrometheusMetrics,
  generateForensicBundle
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 4 * 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const ROLE_LEVEL = {
  admin: 6,
  platform_architect: 5,
  security_reviewer: 4,
  devops_engineer: 3,
  auditor: 2,
  observer: 1
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', STRICT_CSP);
}

function sendJson(res, statusCode, payload) {
  setSecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body) {
  setSecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(createError('Request body exceeds 4MB limit', 413, 'PAYLOAD_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch {
        reject(createError('Invalid JSON request body', 400, 'INVALID_JSON'));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function extractApiKey(req, parsedUrl) {
  const headerKey = req.headers['x-api-key'];
  if (headerKey) return String(headerKey).trim();
  const auth = req.headers.authorization;
  if (auth && /^bearer\s+/i.test(auth)) {
    return auth.replace(/^bearer\s+/i, '').trim();
  }
  const qKey = parsedUrl.searchParams.get('apiKey');
  if (qKey) return String(qKey).trim();
  return null;
}

function extractActorEmail(req, authRecord, fallbackBodyEmail = null) {
  const hdr = req.headers['x-actor-email'];
  if (hdr && String(hdr).trim()) return String(hdr).trim().toLowerCase();
  if (fallbackBodyEmail && String(fallbackBodyEmail).trim()) return String(fallbackBodyEmail).trim().toLowerCase();
  return `${authRecord ? authRecord.role : 'user'}@driftforge.local`;
}

function assertRole(authRecord, allowedRoles) {
  if (!authRecord) {
    throw createError('Valid API key required (X-API-Key or Authorization: Bearer)', 401, 'UNAUTHORIZED');
  }
  if (!allowedRoles.includes(authRecord.role)) {
    throw createError(
      `Role "${authRecord.role}" is not permitted for this operation (requires: ${allowedRoles.join(', ')})`,
      403,
      'FORBIDDEN_ROLE'
    );
  }
}

function assertEnvAccess(authRecord, envSlug) {
  if (!authRecord || !envSlug) return;
  if (Array.isArray(authRecord.allowedEnvSlugs) && !authRecord.allowedEnvSlugs.includes(envSlug)) {
    throw createError(
      `API key is not scoped to environment "${envSlug}"`,
      403,
      'ENV_SCOPE_FORBIDDEN'
    );
  }
}

function filterByEnvScope(authRecord, items, slugKey = 'envSlug') {
  if (!authRecord || !Array.isArray(authRecord.allowedEnvSlugs)) return items;
  return items.filter((item) => authRecord.allowedEnvSlugs.includes(item[slugKey]));
}

function createDriftForgeServer(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLocalTestWebhooks = Boolean(options.allowLocalTestWebhooks);
  const autoSeed = options.seed !== false;

  const store = new DriftStore(dataFile);
  const sseHub = new SseHub();
  let seedInfo = null;
  if (autoSeed) {
    seedInfo = seedDemoWorkspace(store);
  }

  const webhookOpts = { allowLocalTestWebhooks };

  const emitEvent = async (eventName, data, envSlug = null) => {
    sseHub.broadcast(eventName, data, envSlug);
    await dispatchWebhookEvent(store, eventName, data, webhookOpts);
  };

  const server = http.createServer(async (req, res) => {
    const method = req.method || 'GET';
    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    try {
      // 1. Public health & JWKS & Metrics
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'driftforge',
          version: '1.0.0',
          environments: store.state.environments.length,
          activeKid: store.state.signingKeys.activeKid
        });
      }

      if (method === 'GET' && pathname === '/.well-known/driftforge-keys.json') {
        return sendJson(res, 200, buildJwks(store.state.signingKeys.keys));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', generatePrometheusMetrics(store));
      }

      // 2. Public Zero-Leakage Environment Portal Auth & View
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const view = authenticateAndBuildPortalView(store, {
          token: body.token,
          pin: body.pin
        });
        return sendJson(res, 200, { ok: true, portal: view });
      }

      // 3. Public 1-Line Shadow-DOM Infrastructure Posture Widget
      const widgetJsMatch = /^\/widget\/([a-z0-9-]+)\.js$/.exec(pathname);
      if (method === 'GET' && widgetJsMatch) {
        const envSlug = normalizeSlug(widgetJsMatch[1]);
        const env = store.state.environments.find((e) => e.slug === envSlug);
        if (!env) {
          return sendText(res, 404, 'application/javascript; charset=utf-8', '/* DriftForge environment not found */\n');
        }
        const widgetSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'widget.js'), 'utf8');
        const injected = `window.__DRIFTFORGE_WIDGET_ENV__ = ${JSON.stringify(env.slug)};\n${widgetSrc}`;
        return sendText(res, 200, 'application/javascript; charset=utf-8', injected);
      }

      const widgetDataMatch = /^\/api\/widget\/([a-z0-9-]+)$/.exec(pathname);
      if (method === 'GET' && widgetDataMatch) {
        const envSlug = normalizeSlug(widgetDataMatch[1]);
        const env = store.state.environments.find((e) => e.slug === envSlug);
        if (!env) {
          return sendJson(res, 404, { ok: false, code: 'ENV_NOT_FOUND', error: 'Environment not found' });
        }
        const openDrifts = store.state.drifts.filter((d) => d.envSlug === env.slug && d.status !== 'reconciled');
        const approvedPlans = store.state.plans.filter(
          (p) => p.envSlug === env.slug && (p.status === 'approved_for_apply' || p.status === 'gate_passed')
        );
        return sendJson(res, 200, {
          ok: true,
          widget: {
            envSlug: env.slug,
            envName: env.name,
            cloudProvider: env.cloudProvider,
            tier: env.tier,
            complianceFrameworks: env.complianceFrameworks,
            changeFreezeActive: env.changeFreezeActive,
            driftStatus: openDrifts.length === 0 ? 'clean' : 'drifted',
            openDriftsCount: openDrifts.length,
            approvedPlansCount: approvedPlans.length,
            lastDriftScanAt: env.lastDriftScanAt
          }
        });
      }

      // 4. Static UI Assets (Zero Inline Script/Style, Strict CSP)
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        const mapPath = pathname === '/' ? '/index.html' : (pathname === '/portal' ? '/portal.html' : pathname);
        const safeRel = path.normalize(mapPath).replace(/^(\.\.[/\\])+/, '');
        const fullPath = path.join(PUBLIC_DIR, safeRel);
        if (fullPath.startsWith(PUBLIC_DIR) && fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
          const ext = path.extname(fullPath).toLowerCase();
          const mime = STATIC_MIME[ext] || 'application/octet-stream';
          const content = fs.readFileSync(fullPath);
          setSecurityHeaders(res);
          res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'no-cache' });
          return res.end(content);
        }
        return sendJson(res, 404, { ok: false, code: 'NOT_FOUND', error: `Route ${pathname} not found` });
      }

      // 5. Authenticated Workspace API
      const rawApiKey = extractApiKey(req, parsedUrl);
      const auth = store.authenticateApiKey(rawApiKey);
      if (!auth) {
        return sendJson(res, 401, { ok: false, code: 'UNAUTHORIZED', error: 'Missing or invalid DriftForge API key' });
      }

      // SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        return sseHub.subscribe(req, res, { role: auth.role, allowedEnvSlugs: auth.allowedEnvSlugs });
      }

      // Workspace Overview & Posture
      if (method === 'GET' && pathname === '/api/overview') {
        const posture = computeWorkspacePosture(store);
        const scopedEnvs = filterByEnvScope(auth, store.state.environments, 'slug');
        const scopedPlans = filterByEnvScope(auth, store.state.plans, 'envSlug');
        const scopedDrifts = filterByEnvScope(auth, store.state.drifts, 'envSlug');
        return sendJson(res, 200, {
          ok: true,
          role: auth.role,
          allowedEnvSlugs: auth.allowedEnvSlugs,
          posture,
          recentPlans: scopedPlans.slice(-10).reverse().map((p) => ({
            id: p.id,
            envSlug: p.envSlug,
            branch: p.branch,
            status: p.status,
            riskScore: p.analysis.riskScore,
            grade: p.analysis.grade,
            criticalViolations: p.analysis.severityCounts.critical,
            createdAt: p.createdAt
          })),
          recentDrifts: scopedDrifts.slice(-10).reverse().map((d) => ({
            id: d.id,
            envSlug: d.envSlug,
            status: d.status,
            driftScore: d.driftScore,
            driftedCount: d.driftedItems.length,
            detectedAt: d.detectedAt
          })),
          environmentsCount: scopedEnvs.length,
          builtinPoliciesCount: BUILTIN_POLICY_CATALOG.length,
          customPoliciesCount: store.state.customPolicies.length
        });
      }

      // Built-in & Custom Policies
      if (method === 'GET' && pathname === '/api/policies') {
        return sendJson(res, 200, {
          ok: true,
          builtinPolicies: BUILTIN_POLICY_CATALOG,
          customPolicies: store.state.customPolicies
        });
      }

      if (method === 'POST' && pathname === '/api/policies') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const policy = createCustomPolicy(store, body, actor);
        return sendJson(res, 201, { ok: true, policy });
      }

      // Environments CRUD & Freeze & Baseline
      if (method === 'GET' && pathname === '/api/environments') {
        const envs = filterByEnvScope(auth, store.state.environments, 'slug');
        return sendJson(res, 200, { ok: true, environments: envs });
      }

      if (method === 'POST' && pathname === '/api/environments') {
        assertRole(auth, ['admin', 'platform_architect']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const env = registerEnvironment(store, body, actor);
        await emitEvent('environment.registered', { envSlug: env.slug, tier: env.tier }, env.slug);
        return sendJson(res, 201, { ok: true, environment: env });
      }

      const envFreezeMatch = /^\/api\/environments\/([a-z0-9-]+)\/freeze$/.exec(pathname);
      if (method === 'POST' && envFreezeMatch) {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer']);
        const envSlug = normalizeSlug(envFreezeMatch[1]);
        assertEnvAccess(auth, envSlug);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const env = setChangeFreeze(store, envSlug, body, actor);
        await emitEvent(
          env.changeFreezeActive ? 'environment.freeze_enabled' : 'environment.freeze_lifted',
          { envSlug: env.slug, changeFreezeActive: env.changeFreezeActive, freezeReason: env.freezeReason },
          env.slug
        );
        return sendJson(res, 200, { ok: true, environment: env });
      }

      const envBaselineMatch = /^\/api\/environments\/([a-z0-9-]+)\/baseline$/.exec(pathname);
      if (method === 'PUT' && envBaselineMatch) {
        assertRole(auth, ['admin', 'platform_architect', 'devops_engineer']);
        const envSlug = normalizeSlug(envBaselineMatch[1]);
        assertEnvAccess(auth, envSlug);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const env = updateEnvironmentBaseline(store, envSlug, body.desiredBaseline || body.resources, actor);
        return sendJson(res, 200, { ok: true, environment: env });
      }

      // Stateless Plan Analyze Preview
      if (method === 'POST' && pathname === '/api/plans/preview') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'devops_engineer', 'auditor']);
        const body = await readJsonBody(req);
        const envTier = body.envTier || 'tier0_prod';
        const analysis = analyzeIaCPlan(body.plan || body, {
          envTier,
          customPolicies: store.state.customPolicies
        });
        return sendJson(res, 200, { ok: true, analysis });
      }

      // Plans List & Submit
      if (method === 'GET' && pathname === '/api/plans') {
        const envFilter = parsedUrl.searchParams.get('envSlug');
        let list = filterByEnvScope(auth, store.state.plans, 'envSlug');
        if (envFilter) list = list.filter((p) => p.envSlug === normalizeSlug(envFilter));
        return sendJson(res, 200, { ok: true, plans: list.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/plans') {
        assertRole(auth, ['admin', 'platform_architect', 'devops_engineer', 'security_reviewer']);
        const body = await readJsonBody(req);
        const envSlug = normalizeSlug(body.envSlug);
        assertEnvAccess(auth, envSlug);
        const actor = extractActorEmail(req, auth, body.submittedBy);
        const plan = submitAndAnalyzePlan(store, {
          envSlug,
          plan: body.plan,
          gitCommit: body.gitCommit,
          prNumber: body.prNumber,
          branch: body.branch,
          submittedBy: actor
        });
        await emitEvent(
          plan.gate.blocked ? 'plan.blocked' : 'plan.analyzed',
          {
            planId: plan.id,
            envSlug: plan.envSlug,
            riskScore: plan.analysis.riskScore,
            decision: plan.gate.decision
          },
          plan.envSlug
        );
        return sendJson(res, 201, { ok: true, plan });
      }

      // CI/CD Pre-Apply Gate Evaluation
      if (method === 'POST' && pathname === '/api/ci/plan-gate') {
        assertRole(auth, ['admin', 'platform_architect', 'devops_engineer', 'security_reviewer']);
        const body = await readJsonBody(req);
        const envSlug = normalizeSlug(body.envSlug);
        assertEnvAccess(auth, envSlug);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const result = evaluateCiPlanGate(store, {
          envSlug,
          plan: body.plan,
          planId: body.planId,
          actor
        });
        return sendJson(res, 200, { ok: true, ...result });
      }

      // Approve Plan for Apply (issues DFPA1 or returns 409 PLAN_GATE_BLOCKED)
      const planApproveMatch = /^\/api\/plans\/([a-z0-9_]+)\/approve$/.exec(pathname);
      if (method === 'POST' && planApproveMatch) {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'devops_engineer']);
        const planId = planApproveMatch[1];
        const existing = store.state.plans.find((p) => p.id === planId);
        if (!existing) throw createError(`Plan "${planId}" not found`, 404, 'PLAN_NOT_FOUND');
        assertEnvAccess(auth, existing.envSlug);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const result = approvePlanForApply(store, planId, actor);
        await emitEvent(
          'plan.approved',
          { planId: result.plan.id, envSlug: result.plan.envSlug, certId: result.certificate.certId },
          result.plan.envSlug
        );
        return sendJson(res, 200, { ok: true, plan: result.plan, certificate: result.certificate });
      }

      // Dual-Control Waivers (SoD)
      if (method === 'GET' && pathname === '/api/waivers') {
        const list = filterByEnvScope(auth, store.state.waivers, 'envSlug');
        return sendJson(res, 200, { ok: true, waivers: list.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        assertRole(auth, ['admin', 'platform_architect', 'devops_engineer', 'security_reviewer']);
        const body = await readJsonBody(req);
        const planRecord = store.state.plans.find((p) => p.id === body.planId);
        if (!planRecord) throw createError(`Plan "${body.planId}" not found`, 404, 'PLAN_NOT_FOUND');
        assertEnvAccess(auth, planRecord.envSlug);
        const actor = extractActorEmail(req, auth, body.requestedBy);
        const waiver = requestWaiver(store, {
          planId: body.planId,
          justification: body.justification,
          rollbackPlan: body.rollbackPlan,
          ttlHours: body.ttlHours,
          requestedBy: actor
        });
        await emitEvent(
          'waiver.requested',
          { waiverId: waiver.id, planId: waiver.planId, envSlug: waiver.envSlug, requestedBy: waiver.requestedBy },
          waiver.envSlug
        );
        return sendJson(res, 201, { ok: true, waiver });
      }

      const waiverReviewMatch = /^\/api\/waivers\/([a-z0-9_]+)\/review$/.exec(pathname);
      if (method === 'POST' && waiverReviewMatch) {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer']);
        const waiverId = waiverReviewMatch[1];
        const existing = store.state.waivers.find((w) => w.id === waiverId);
        if (!existing) throw createError(`Waiver "${waiverId}" not found`, 404, 'WAIVER_NOT_FOUND');
        assertEnvAccess(auth, existing.envSlug);
        const body = await readJsonBody(req);
        const reviewerEmail = extractActorEmail(req, auth, body.reviewerEmail);
        const result = reviewWaiver(store, waiverId, {
          decision: body.decision,
          notes: body.notes,
          reviewerEmail
        });
        await emitEvent(
          result.waiver.status === 'approved' ? 'waiver.approved' : 'waiver.rejected',
          {
            waiverId: result.waiver.id,
            planId: result.waiver.planId,
            envSlug: result.waiver.envSlug,
            reviewedBy: result.waiver.reviewedBy,
            certId: result.certificate ? result.certificate.certId : null
          },
          result.waiver.envSlug
        );
        return sendJson(res, 200, { ok: true, waiver: result.waiver, certificate: result.certificate });
      }

      // Live Cloud Config Drift Scans & Reconciliation
      if (method === 'GET' && pathname === '/api/drifts') {
        const envFilter = parsedUrl.searchParams.get('envSlug');
        let list = filterByEnvScope(auth, store.state.drifts, 'envSlug');
        if (envFilter) list = list.filter((d) => d.envSlug === normalizeSlug(envFilter));
        return sendJson(res, 200, { ok: true, drifts: list.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/drifts/scan') {
        assertRole(auth, ['admin', 'platform_architect', 'devops_engineer', 'security_reviewer']);
        const body = await readJsonBody(req);
        const envSlug = normalizeSlug(body.envSlug);
        assertEnvAccess(auth, envSlug);
        const actor = extractActorEmail(req, auth, body.scannedBy);
        const drift = ingestDriftScan(store, {
          envSlug,
          liveSnapshot: body.liveSnapshot || body.resources,
          desiredSnapshot: body.desiredSnapshot || null,
          scannedBy: actor,
          detectedAt: body.detectedAt || null
        });
        if (drift.status !== 'reconciled') {
          await emitEvent(
            'drift.detected',
            { driftId: drift.id, envSlug: drift.envSlug, driftScore: drift.driftScore, criticalCount: drift.severityCounts.critical },
            drift.envSlug
          );
        }
        return sendJson(res, 201, { ok: true, drift });
      }

      const driftReconcileMatch = /^\/api\/drifts\/([a-z0-9_]+)\/reconcile$/.exec(pathname);
      if (method === 'POST' && driftReconcileMatch) {
        assertRole(auth, ['admin', 'platform_architect', 'devops_engineer', 'security_reviewer']);
        const driftId = driftReconcileMatch[1];
        const existing = store.state.drifts.find((d) => d.id === driftId);
        if (!existing) throw createError(`Drift "${driftId}" not found`, 404, 'DRIFT_NOT_FOUND');
        assertEnvAccess(auth, existing.envSlug);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const result = reconcileDrift(store, driftId, {
          action: body.action,
          commitSha: body.commitSha,
          notes: body.notes,
          actor
        });
        await emitEvent(
          'drift.reconciled',
          { driftId: result.drift.id, envSlug: result.drift.envSlug, certId: result.certificate.certId },
          result.drift.envSlug
        );
        return sendJson(res, 200, { ok: true, drift: result.drift, certificate: result.certificate });
      }

      // Radar Sweep
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'devops_engineer']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const sweep = runDriftRadarSweep(store, {
          force: Boolean(body.force),
          nowMs: body.nowMs ? Number(body.nowMs) : Date.now(),
          actor
        });
        if (sweep.alerts.length > 0) {
          await emitEvent('radar.alert', { alertsEmitted: sweep.alerts.length, alerts: sweep.alerts });
        }
        return sendJson(res, 200, { ok: true, sweep });
      }

      // Posture Certificate (DFPS1) & Certificates List & Verify & Signing Key Rotation
      if (method === 'POST' && pathname === '/api/certificates/posture') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const certificate = issueWorkspacePostureCertificate(store, actor);
        return sendJson(res, 201, { ok: true, certificate });
      }

      if (method === 'GET' && pathname === '/api/certificates') {
        return sendJson(res, 200, { ok: true, certificates: store.state.certificates.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = buildJwks(store.state.signingKeys.keys);
        const verification = verifyEd25519Certificate(body.token, jwks, body.expectedType || null);
        return sendJson(res, 200, { ok: true, verification });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-signing') {
        assertRole(auth, ['admin', 'platform_architect']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const nextKey = store.rotateSigningKey(actor);
        await emitEvent('key.rotated', { activeKid: nextKey.kid });
        return sendJson(res, 200, {
          ok: true,
          activeKid: nextKey.kid,
          jwks: buildJwks(store.state.signingKeys.keys)
        });
      }

      // AES-256-GCM State / Plan Artifact Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        const envFilter = parsedUrl.searchParams.get('envSlug');
        let docs = listVaultDocumentsMetadata(store, envFilter ? normalizeSlug(envFilter) : null);
        docs = filterByEnvScope(auth, docs, 'envSlug');
        return sendJson(res, 200, {
          ok: true,
          activeKeyId: store.state.vaultKeys.activeKeyId,
          documents: docs.reverse()
        });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        assertRole(auth, ['admin', 'platform_architect', 'devops_engineer', 'security_reviewer']);
        const body = await readJsonBody(req);
        const envSlug = normalizeSlug(body.envSlug);
        getEnvironmentBySlug(store, envSlug);
        assertEnvAccess(auth, envSlug);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const doc = storeVaultDocument(store, {
          envSlug,
          docType: body.docType || 'tfplan_json',
          title: body.title,
          content: body.content,
          metadata: body.metadata || {},
          uploadedBy: actor
        });
        return sendJson(res, 201, { ok: true, document: doc });
      }

      const vaultDocMatch = /^\/api\/vault\/documents\/([a-z0-9_]+)$/.exec(pathname);
      if (method === 'GET' && vaultDocMatch) {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        const meta = store.state.vaultDocuments.find((d) => d.id === vaultDocMatch[1]);
        if (!meta) throw createError('Vault document not found', 404, 'VAULT_DOC_NOT_FOUND');
        assertEnvAccess(auth, meta.envSlug);
        const actor = extractActorEmail(req, auth);
        const doc = retrieveVaultDocument(store, meta.id, { actor });
        return sendJson(res, 200, { ok: true, document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-key') {
        assertRole(auth, ['admin', 'platform_architect']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const rotated = rotateVaultKey(store, actor);
        await emitEvent('vault.rotated', rotated);
        return sendJson(res, 200, { ok: true, ...rotated });
      }

      // Environment Change Audit Portals (DFEP1 + Instant JTI Revocation)
      if (method === 'GET' && pathname === '/api/portals') {
        const list = filterByEnvScope(auth, store.state.portals, 'envSlug').map((p) => ({
          id: p.id,
          envSlug: p.envSlug,
          audienceName: p.audienceName,
          jti: p.jti,
          expiresAt: p.expiresAt,
          revoked: p.revoked,
          createdAt: p.createdAt
        }));
        return sendJson(res, 200, { ok: true, portals: list.reverse() });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer']);
        const body = await readJsonBody(req);
        const envSlug = normalizeSlug(body.envSlug);
        assertEnvAccess(auth, envSlug);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const created = createEnvironmentPortal(store, {
          envSlug,
          audienceName: body.audienceName,
          pin: body.pin,
          ttlDays: body.ttlDays,
          createdBy: actor
        });
        return sendJson(res, 201, { ok: true, ...created });
      }

      const portalRevokeMatch = /^\/api\/portals\/([a-z0-9_]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && portalRevokeMatch) {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer']);
        const existing = store.state.portals.find((p) => p.id === portalRevokeMatch[1]);
        if (!existing) throw createError('Portal not found', 404, 'PORTAL_NOT_FOUND');
        assertEnvAccess(auth, existing.envSlug);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const portal = revokeEnvironmentPortal(store, existing.id, actor);
        return sendJson(res, 200, { ok: true, portal: { id: portal.id, revoked: portal.revoked, jti: portal.jti } });
      }

      // Scoped RBAC API Keys
      if (method === 'GET' && pathname === '/api/api-keys') {
        assertRole(auth, ['admin', 'platform_architect']);
        const list = store.state.apiKeys.map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          allowedEnvSlugs: k.allowedEnvSlugs,
          revoked: k.revoked,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { ok: true, apiKeys: list });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        assertRole(auth, ['admin']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const created = store.createApiKey({
          name: body.name,
          role: body.role || 'devops_engineer',
          allowedEnvSlugs: body.allowedEnvSlugs || null,
          createdBy: actor
        });
        return sendJson(res, 201, {
          ok: true,
          apiKey: {
            id: created.record.id,
            name: created.record.name,
            role: created.record.role,
            prefix: created.record.prefix,
            allowedEnvSlugs: created.record.allowedEnvSlugs
          },
          rawKey: created.rawKey
        });
      }

      const keyRevokeMatch = /^\/api\/api-keys\/([a-z0-9_]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && keyRevokeMatch) {
        assertRole(auth, ['admin']);
        const actor = extractActorEmail(req, auth);
        const rec = store.revokeApiKey(keyRevokeMatch[1], actor);
        if (!rec) throw createError('API key not found', 404, 'API_KEY_NOT_FOUND');
        return sendJson(res, 200, { ok: true, revoked: true, id: rec.id });
      }

      // SSRF-Guarded Dual-Secret HMAC Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        const list = store.state.webhooks.map((w) => ({
          id: w.id,
          url: w.url,
          format: w.format,
          events: w.events,
          description: w.description,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          previousSecretExpiresAt: w.previousSecretExpiresAt,
          createdAt: w.createdAt
        }));
        return sendJson(res, 200, {
          ok: true,
          webhooks: list,
          deliveries: store.state.webhookDeliveries.slice(-30).reverse()
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        assertRole(auth, ['admin', 'platform_architect']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const webhook = registerWebhook(store, {
          url: body.url,
          events: body.events,
          format: body.format,
          description: body.description,
          allowLocalTestWebhooks,
          actor
        });
        return sendJson(res, 201, { ok: true, webhook });
      }

      const whRotateMatch = /^\/api\/webhooks\/([a-z0-9_]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        assertRole(auth, ['admin', 'platform_architect']);
        const body = await readJsonBody(req);
        const actor = extractActorEmail(req, auth, body.actorEmail);
        const webhook = rotateWebhookSecret(store, whRotateMatch[1], {
          graceHours: body.graceHours,
          actor
        });
        return sendJson(res, 200, { ok: true, webhook });
      }

      const whTestMatch = /^\/api\/webhooks\/([a-z0-9_]+)\/test$/.exec(pathname);
      if (method === 'POST' && whTestMatch) {
        assertRole(auth, ['admin', 'platform_architect']);
        const wh = store.state.webhooks.find((w) => w.id === whTestMatch[1]);
        if (!wh) throw createError('Webhook not found', 404, 'WEBHOOK_NOT_FOUND');
        const delivery = await deliverToWebhook(
          store,
          wh,
          'webhook.test',
          { message: 'DriftForge HMAC connectivity check', workspace: store.state.workspace.name },
          webhookOpts
        );
        return sendJson(res, 200, { ok: true, delivery });
      }

      const whReplayMatch = /^\/api\/webhooks\/deliveries\/([a-z0-9_]+)\/replay$/.exec(pathname);
      if (method === 'POST' && whReplayMatch) {
        assertRole(auth, ['admin', 'platform_architect']);
        const delivery = await replayWebhookDelivery(store, whReplayMatch[1], webhookOpts);
        return sendJson(res, 200, { ok: true, delivery });
      }

      // Exports: BOM CSVs, OPA Rego, Printable A4 SOC2 Pack, Forensic Bundle
      if (method === 'GET' && pathname === '/api/exports/plans.csv') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportPlansCsv(store));
      }
      if (method === 'GET' && pathname === '/api/exports/drifts.csv') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportDriftsCsv(store));
      }
      if (method === 'GET' && pathname === '/api/exports/waivers.csv') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportWaiversCsv(store));
      }
      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        return sendText(res, 200, 'text/csv; charset=utf-8', exportAuditCsv(store));
      }
      if (method === 'GET' && pathname === '/api/exports/policy.rego') {
        return sendText(res, 200, 'text/plain; charset=utf-8', generateOpaRegoStarter(store));
      }
      if (method === 'GET' && pathname === '/api/exports/compliance-pack.html') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        return sendText(res, 200, 'text/html; charset=utf-8', generateA4ComplianceReportHtml(store));
      }
      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        assertRole(auth, ['admin', 'platform_architect', 'auditor']);
        return sendJson(res, 200, generateForensicBundle(store));
      }

      // Tamper-Evident Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        assertRole(auth, ['admin', 'platform_architect', 'security_reviewer', 'auditor']);
        const limit = Math.min(200, Math.max(1, Number(parsedUrl.searchParams.get('limit')) || 80));
        return sendJson(res, 200, {
          ok: true,
          verification: store.verifyAuditChain(),
          entries: store.state.auditLog.slice(-limit).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, { ok: true, verification: store.verifyAuditChain() });
      }

      return sendJson(res, 404, { ok: false, code: 'ROUTE_NOT_FOUND', error: `Endpoint ${method} ${pathname} not found` });
    } catch (err) {
      const statusCode = err && err.statusCode ? err.statusCode : 500;
      const code = err && err.code ? err.code : 'INTERNAL_ERROR';
      const extra = {};
      if (err && err.gate) extra.gate = err.gate;
      if (err && err.planId) extra.planId = err.planId;
      if (err && err.planSha256) extra.planSha256 = err.planSha256;
      return sendJson(res, statusCode, {
        ok: false,
        code,
        error: err ? err.message : 'Unexpected server error',
        ...extra
      });
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub, seedInfo };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4848);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.DRIFTFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'driftforge-state.json');
  const { server, seedInfo } = createDriftForgeServer({ dataFile });

  server.listen(port, host, () => {
    console.log(`DriftForge Studio listening at http://${host}:${port}`);
    if (seedInfo && seedInfo.apiKeys) {
      console.log(`Bootstrap Admin Key: ${seedInfo.apiKeys.admin}`);
      console.log(`Demo Portal PIN (${seedInfo.demoPortal.envSlug}): ${seedInfo.demoPortal.pin}`);
    }
  });
}

module.exports = {
  createDriftForgeServer,
  ROLE_LEVEL
};
