'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const { QuotaForgeStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  sanitizeObject,
  verifyCertificateWithJwks,
} = require('./security');
const {
  createFeature,
  updateFeature,
  lintPlanSpec,
  createPlan,
  updatePlan,
  resolvePlanEffectiveEntitlements,
  createAddon,
  previewPlanMigration,
  executePlanMigration,
} = require('./catalog-engine');
const {
  createCustomer,
  updateCustomer,
  resolveTenantEntitlements,
  evaluateFeatureAccess,
  consumeUsage,
  resetCustomerUsage,
  allocateSeat,
  releaseSeat,
  issueEntitlementSnapshot,
} = require('./entitlement-engine');
const {
  requestOverride,
  approveOverride,
  rejectOverride,
  revokeOverride,
} = require('./override-engine');
const {
  computeQuotaRadar,
  issuePostureCertificate,
  runRadarSweep,
  evaluateEntitlementGate,
} = require('./radar-engine');
const {
  storeVaultArtifact,
  decryptVaultArtifact,
  rotateVaultKek,
  createCustomerPortal,
  authenticatePortalPin,
  verifyPortalRequest,
  revokePortalTokens,
  getPortalViewData,
  issuePortalSnapshotCertificate,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportEntitlementsCsv,
  exportOverridesCsv,
  exportEntitlementPackHtml,
  formatPrometheusMetrics,
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const STRICT_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'";

function applySecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (!isWidget) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, statusCode, body, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload too large');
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
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, fileName, isWidget = false) {
  const safePath = path.join(PUBLIC_DIR, path.basename(fileName));
  if (!fs.existsSync(safePath)) {
    return sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(safePath);
  const content = fs.readFileSync(safePath);
  applySecurityHeaders(res, isWidget);
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': content.length,
    'Cache-Control': 'no-cache',
  };
  if (isWidget) {
    headers['Access-Control-Allow-Origin'] = '*';
  }
  res.writeHead(200, headers);
  res.end(content);
}

function extractBearerToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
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
    const err = new Error(`Role "${actor.role}" is not permitted for this action`);
    err.statusCode = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function enforceTenantAndFeatureScope(actor, tenantId = null, featureKey = null) {
  if (tenantId && Array.isArray(actor.allowedTenants) && actor.allowedTenants.length > 0) {
    if (!actor.allowedTenants.includes(tenantId)) {
      const err = new Error(`API key is not scoped for tenant "${tenantId}"`);
      err.statusCode = 403;
      err.code = 'TENANT_SCOPE_FORBIDDEN';
      throw err;
    }
  }
  if (featureKey && Array.isArray(actor.allowedFeatures) && actor.allowedFeatures.length > 0) {
    if (!actor.allowedFeatures.includes(featureKey)) {
      const err = new Error(`API key is not scoped for feature "${featureKey}"`);
      err.statusCode = 403;
      err.code = 'FEATURE_SCOPE_FORBIDDEN';
      throw err;
    }
  }
}

function sanitizeCustomerForRole(cust, role) {
  if (role === 'observer' || role === 'runtime_app') {
    const { internalNotes, internalDealCostCents, ...safe } = cust;
    return safe;
  }
  return cust;
}

function createQuotaForgeServer(opts = {}) {
  const store = opts.store || new QuotaForgeStore(opts.dataFile || null, { workspaceName: opts.workspaceName });
  const sseHub = new SseHub();
  const allowLocalhostWebhooks = Boolean(opts.allowLocalhostWebhooks);
  let seededCredentials = null;

  if (opts.seedDemo !== false && store.state.features.length === 0) {
    seededCredentials = seedDemoWorkspace(store);
  }

  const dispatch = (eventName, payload) =>
    dispatchEvent(store, sseHub, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // --- 1. Public & Static Assets ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'QuotaForge',
          version: '1.0.0',
          workspace: store.state.workspace.slug,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks());
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, formatPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/public/summary') {
        const radar = computeQuotaRadar(store);
        return sendJson(res, 200, {
          product: 'QuotaForge',
          organizationName: store.state.workspace.organizationName,
          workspaceName: store.state.workspace.name,
          postureScore: radar.postureScore,
          planCount: radar.summary.totalPlans,
          featureCount: radar.summary.totalFeatures,
          globalEntitlementFreeze: radar.globalEntitlementFreeze,
          demoCredentials: opts.exposeDemoKeys && seededCredentials ? {
            adminKey: seededCredentials.adminKey,
            demoPortalSlug: seededCredentials.demoPortalSlug,
            demoPortalPin: seededCredentials.demoPortalPin,
          } : undefined,
        });
      }

      const publicWidgetMatch = pathname.match(/^\/api\/public\/widget\/([a-z0-9_-]+)$/);
      if (method === 'GET' && publicWidgetMatch) {
        const tenantId = decodeURIComponent(publicWidgetMatch[1]);
        const resolved = resolveTenantEntitlements(store, tenantId);
        const meters = Object.values(resolved.entitlements)
          .filter((e) => e.type !== 'boolean' && e.enabled)
          .slice(0, 4)
          .map((e) => ({
            featureKey: e.featureKey,
            featureName: e.featureName,
            used: e.used,
            limit: e.unlimited ? null : e.limit,
            unlimited: e.unlimited,
            utilizationPct: e.utilizationPct,
            unit: e.unit,
          }));
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          organizationName: store.state.workspace.organizationName,
          tenantId: resolved.tenantId,
          companyName: resolved.companyName,
          planName: resolved.planName,
          status: resolved.status,
          meters,
        });
      }

      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js', true);
      if (method === 'GET' && /^\/portal\/[a-z0-9-]+$/.test(pathname)) return serveStaticFile(res, 'portal.html');

      // --- 2. Zero-Leakage Customer Plan Inspector Portal API ---
      const portalAuthMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/auth$/);
      if (method === 'POST' && portalAuthMatch) {
        const body = await readJsonBody(req);
        const result = authenticatePortalPin(store, portalAuthMatch[1], body.pin);
        return sendJson(res, 200, result);
      }

      const portalSummaryMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/summary$/);
      if (method === 'GET' && portalSummaryMatch) {
        const token = extractBearerToken(req);
        const { portal } = verifyPortalRequest(store, portalSummaryMatch[1], token);
        return sendJson(res, 200, getPortalViewData(store, portal));
      }

      const portalSnapMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/snapshot$/);
      if (method === 'POST' && portalSnapMatch) {
        const token = extractBearerToken(req);
        const { portal } = verifyPortalRequest(store, portalSnapMatch[1], token);
        const cert = issuePortalSnapshotCertificate(store, portal);
        return sendJson(res, 201, { certificate: cert });
      }

      // --- 3. Authenticated API Routes ---
      if (!pathname.startsWith('/api/')) {
        return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
      }

      const rawKey = extractBearerToken(req) || parsedUrl.searchParams.get('apiKey');
      const actor = store.authenticateApiKey(rawKey);
      if (!actor) {
        return sendJson(res, 401, { error: 'Valid API key required', code: 'UNAUTHORIZED' });
      }

      // SSE Real-Time Entitlement Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const tenantFilter = parsedUrl.searchParams.get('tenantId') || null;
        if (tenantFilter) enforceTenantAndFeatureScope(actor, tenantFilter, null);
        sseHub.addClient(res, { actorId: actor.id, role: actor.role, tenantId: tenantFilter });
        return;
      }

      // Workspace & Radar
      if (method === 'GET' && pathname === '/api/workspace') {
        const { portalSigningSecret, ...safeWs } = store.state.workspace;
        return sendJson(res, 200, { workspace: safeWs, actor });
      }

      if (method === 'PATCH' && pathname === '/api/workspace') {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const ws = store.state.workspace;
        if (body.name !== undefined) ws.name = String(body.name).trim();
        if (body.organizationName !== undefined) ws.organizationName = String(body.organizationName).trim();
        if (body.defaultSoftWarnPct !== undefined) ws.defaultSoftWarnPct = Number(body.defaultSoftWarnPct);
        if (body.defaultOverrideWarningDays !== undefined) ws.defaultOverrideWarningDays = Number(body.defaultOverrideWarningDays);
        if (body.maxOverrideDays !== undefined) ws.maxOverrideDays = Number(body.maxOverrideDays);
        store.appendAudit('workspace.updated', actor, { name: ws.name });
        store.save();
        const { portalSigningSecret, ...safeWs } = ws;
        return sendJson(res, 200, { workspace: safeWs });
      }

      if (method === 'POST' && pathname === '/api/workspace/freeze') {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const frozen = Boolean(body.frozen);
        store.state.workspace.globalEntitlementFreeze = frozen;
        store.state.workspace.globalEntitlementFreezeReason = frozen
          ? String(body.reason || 'Emergency global entitlement freeze').trim()
          : null;
        store.state.workspace.globalEntitlementFreezeUpdatedAt = new Date().toISOString();
        store.appendAudit(frozen ? 'workspace.frozen' : 'workspace.unfrozen', actor, {
          reason: store.state.workspace.globalEntitlementFreezeReason,
        });
        store.save();
        await dispatch('workspace.freeze_changed', {
          frozen,
          reason: store.state.workspace.globalEntitlementFreezeReason,
        });
        return sendJson(res, 200, {
          globalEntitlementFreeze: frozen,
          reason: store.state.workspace.globalEntitlementFreezeReason,
        });
      }

      if (method === 'GET' && pathname === '/api/radar') {
        return sendJson(res, 200, computeQuotaRadar(store));
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRole(actor, ['admin', 'product_manager', 'revops', 'finance_approver']);
        const body = await readJsonBody(req);
        const result = await runRadarSweep(store, dispatch, {
          cooldownHours: body.cooldownHours,
          nowMs: body.nowMs,
        }, actor);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/posture/certificate') {
        requireRole(actor, ['admin', 'product_manager', 'finance_approver']);
        const cert = issuePostureCertificate(store, actor);
        return sendJson(res, 201, { certificate: cert });
      }

      // Features Catalog
      if (method === 'GET' && pathname === '/api/features') {
        let features = store.state.features;
        if (Array.isArray(actor.allowedFeatures)) {
          features = features.filter((f) => actor.allowedFeatures.includes(f.key));
        }
        return sendJson(res, 200, { features });
      }

      if (method === 'POST' && pathname === '/api/features') {
        requireRole(actor, ['admin', 'product_manager']);
        const body = await readJsonBody(req);
        const feature = createFeature(store, body, actor);
        await dispatch('feature.created', { key: feature.key, type: feature.type });
        return sendJson(res, 201, { feature });
      }

      const featKeyMatch = pathname.match(/^\/api\/features\/([a-z0-9_-]+)$/);
      if (method === 'PATCH' && featKeyMatch) {
        requireRole(actor, ['admin', 'product_manager']);
        const body = await readJsonBody(req);
        const feature = updateFeature(store, featKeyMatch[1], body, actor);
        await dispatch('entitlement.changed', { reason: 'feature_updated', featureKey: feature.key });
        return sendJson(res, 200, { feature });
      }

      // Plans & Add-Ons
      if (method === 'GET' && pathname === '/api/plans') {
        const plans = store.state.plans.map((p) => ({
          ...p,
          resolved: resolvePlanEffectiveEntitlements(store, p.key),
        }));
        return sendJson(res, 200, { plans });
      }

      if (method === 'POST' && pathname === '/api/plans/lint') {
        const body = await readJsonBody(req);
        const lint = lintPlanSpec(store, body);
        return sendJson(res, 200, lint);
      }

      if (method === 'POST' && pathname === '/api/plans') {
        requireRole(actor, ['admin', 'product_manager']);
        const body = await readJsonBody(req);
        const plan = createPlan(store, body, actor);
        await dispatch('plan.published', { planKey: plan.key, version: plan.version, matrixVersionSha256: plan.matrixVersionSha256 });
        return sendJson(res, 201, { plan });
      }

      const planPatchMatch = pathname.match(/^\/api\/plans\/([a-z0-9_-]+)$/);
      if (method === 'PATCH' && planPatchMatch) {
        requireRole(actor, ['admin', 'product_manager']);
        const body = await readJsonBody(req);
        const plan = updatePlan(store, planPatchMatch[1], body, actor);
        await dispatch('plan.published', { planKey: plan.key, version: plan.version, matrixVersionSha256: plan.matrixVersionSha256 });
        return sendJson(res, 200, { plan });
      }

      const migPreviewMatch = pathname.match(/^\/api\/plans\/([a-z0-9_-]+)\/migrate\/preview$/);
      if (method === 'POST' && migPreviewMatch) {
        requireRole(actor, ['admin', 'product_manager']);
        const body = await readJsonBody(req);
        const preview = previewPlanMigration(store, migPreviewMatch[1], body.toPlanKey);
        return sendJson(res, 200, preview);
      }

      const migExecMatch = pathname.match(/^\/api\/plans\/([a-z0-9_-]+)\/migrate\/execute$/);
      if (method === 'POST' && migExecMatch) {
        requireRole(actor, ['admin', 'product_manager']);
        const body = await readJsonBody(req);
        const result = executePlanMigration(store, migExecMatch[1], body.toPlanKey, {
          grandfatherOverLimit: body.grandfatherOverLimit,
        }, actor);
        await dispatch('plan.migrated', {
          migrationId: result.migration.id,
          fromPlanKey: migExecMatch[1],
          toPlanKey: body.toPlanKey,
          migratedCount: result.migration.migratedTenants.length,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/addons') {
        return sendJson(res, 200, { addons: store.state.addons });
      }

      if (method === 'POST' && pathname === '/api/addons') {
        requireRole(actor, ['admin', 'product_manager']);
        const body = await readJsonBody(req);
        const addon = createAddon(store, body, actor);
        return sendJson(res, 201, { addon });
      }

      // Customers, Seats & Usage
      if (method === 'GET' && pathname === '/api/customers') {
        let list = store.state.customers;
        if (Array.isArray(actor.allowedTenants)) {
          list = list.filter((c) => actor.allowedTenants.includes(c.tenantId));
        }
        return sendJson(res, 200, {
          customers: list.map((c) => sanitizeCustomerForRole(c, actor.role)),
        });
      }

      if (method === 'POST' && pathname === '/api/customers') {
        requireRole(actor, ['admin', 'product_manager', 'revops']);
        const body = await readJsonBody(req);
        const customer = createCustomer(store, body, actor);
        await dispatch('customer.created', { tenantId: customer.tenantId, planKey: customer.planKey });
        return sendJson(res, 201, { customer });
      }

      const custDetailMatch = pathname.match(/^\/api\/customers\/([a-z0-9_-]+)$/);
      if (custDetailMatch) {
        const tenantId = custDetailMatch[1];
        enforceTenantAndFeatureScope(actor, tenantId, null);
        if (method === 'GET') {
          const customer = store.state.customers.find((c) => c.tenantId === tenantId);
          if (!customer) return sendJson(res, 404, { error: 'Customer not found', code: 'CUSTOMER_NOT_FOUND' });
          const resolved = resolveTenantEntitlements(store, tenantId);
          return sendJson(res, 200, {
            customer: sanitizeCustomerForRole(customer, actor.role),
            entitlements: resolved,
          });
        }
        if (method === 'PATCH') {
          requireRole(actor, ['admin', 'product_manager', 'revops']);
          const body = await readJsonBody(req);
          const customer = updateCustomer(store, tenantId, body, actor);
          await dispatch('entitlement.changed', { tenantId, planKey: customer.planKey, reason: 'customer_updated' });
          return sendJson(res, 200, { customer });
        }
      }

      const custEntMatch = pathname.match(/^\/api\/customers\/([a-z0-9_-]+)\/entitlements$/);
      if (method === 'GET' && custEntMatch) {
        const tenantId = custEntMatch[1];
        enforceTenantAndFeatureScope(actor, tenantId, null);
        const resolved = resolveTenantEntitlements(store, tenantId);
        if (Array.isArray(actor.allowedFeatures)) {
          const filtered = {};
          for (const k of actor.allowedFeatures) {
            if (resolved.entitlements[k]) filtered[k] = resolved.entitlements[k];
          }
          resolved.entitlements = filtered;
        }
        return sendJson(res, 200, resolved);
      }

      const custSnapMatch = pathname.match(/^\/api\/customers\/([a-z0-9_-]+)\/snapshot$/);
      if (method === 'POST' && custSnapMatch) {
        requireRole(actor, ['admin', 'product_manager', 'revops', 'runtime_app']);
        const tenantId = custSnapMatch[1];
        enforceTenantAndFeatureScope(actor, tenantId, null);
        const body = await readJsonBody(req);
        const certificate = issueEntitlementSnapshot(store, tenantId, body.ttlSeconds, actor);
        return sendJson(res, 201, { certificate });
      }

      const custResetMatch = pathname.match(/^\/api\/customers\/([a-z0-9_-]+)\/reset-usage$/);
      if (method === 'POST' && custResetMatch) {
        requireRole(actor, ['admin', 'revops']);
        const tenantId = custResetMatch[1];
        enforceTenantAndFeatureScope(actor, tenantId, null);
        const body = await readJsonBody(req);
        const result = resetCustomerUsage(store, tenantId, body.featureKey || null, actor);
        await dispatch('entitlement.changed', { tenantId, reason: 'usage_reset', resetFeatures: result.resetFeatures });
        return sendJson(res, 200, result);
      }

      const custSeatsMatch = pathname.match(/^\/api\/customers\/([a-z0-9_-]+)\/seats$/);
      if (method === 'GET' && custSeatsMatch) {
        const tenantId = custSeatsMatch[1];
        enforceTenantAndFeatureScope(actor, tenantId, null);
        const seats = store.state.seatAssignments.filter((s) => s.tenantId === tenantId);
        return sendJson(res, 200, { seats });
      }

      const custSeatAllocMatch = pathname.match(/^\/api\/customers\/([a-z0-9_-]+)\/seats\/allocate$/);
      if (method === 'POST' && custSeatAllocMatch) {
        requireRole(actor, ['admin', 'revops', 'runtime_app']);
        const tenantId = custSeatAllocMatch[1];
        const body = await readJsonBody(req);
        enforceTenantAndFeatureScope(actor, tenantId, body.featureKey);
        const result = allocateSeat(store, tenantId, body, actor);
        if (!result.alreadyAssigned) {
          await dispatch('seat.allocated', { tenantId, featureKey: body.featureKey, userId: body.userId });
        }
        return sendJson(res, result.alreadyAssigned ? 200 : 201, result);
      }

      const custSeatReleaseMatch = pathname.match(/^\/api\/customers\/([a-z0-9_-]+)\/seats\/release$/);
      if (method === 'POST' && custSeatReleaseMatch) {
        requireRole(actor, ['admin', 'revops', 'runtime_app']);
        const tenantId = custSeatReleaseMatch[1];
        const body = await readJsonBody(req);
        enforceTenantAndFeatureScope(actor, tenantId, body.featureKey);
        const seat = releaseSeat(store, tenantId, body.featureKey, body.userId, actor);
        await dispatch('seat.released', { tenantId, featureKey: body.featureKey, userId: body.userId });
        return sendJson(res, 200, { released: true, seat });
      }

      // Real-Time Entitlement Check, Batch-Check, Consume & Gate
      if (method === 'POST' && pathname === '/api/entitlements/check') {
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim().toLowerCase();
        const featureKey = String(body.featureKey || '').trim().toLowerCase();
        enforceTenantAndFeatureScope(actor, tenantId, featureKey);
        const result = evaluateFeatureAccess(store, tenantId, featureKey, body.amount ?? 1);
        store.save();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/entitlements/batch-check') {
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim().toLowerCase();
        enforceTenantAndFeatureScope(actor, tenantId, null);
        const checks = Array.isArray(body.features) ? body.features : [];
        const results = {};
        for (const item of checks) {
          const fKey = typeof item === 'string' ? item : item?.featureKey;
          const amt = typeof item === 'object' && item?.amount !== undefined ? item.amount : 1;
          enforceTenantAndFeatureScope(actor, tenantId, fKey);
          results[fKey] = evaluateFeatureAccess(store, tenantId, fKey, amt);
        }
        store.save();
        return sendJson(res, 200, { tenantId, results });
      }

      if (method === 'POST' && pathname === '/api/entitlements/consume') {
        requireRole(actor, ['admin', 'revops', 'runtime_app']);
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim().toLowerCase();
        const featureKey = String(body.featureKey || '').trim().toLowerCase();
        enforceTenantAndFeatureScope(actor, tenantId, featureKey);
        const result = consumeUsage(store, body, actor);
        if (result.consumed && !result.idempotentReplay) {
          if (result.warningThresholdCrossed !== null) {
            await dispatch('quota.warning', {
              tenantId,
              featureKey,
              used: result.used,
              limit: result.entitlement.limit,
              thresholdPct: result.warningThresholdCrossed,
              decision: result.decision,
            });
          }
        } else if (!result.allowed) {
          await dispatch('quota.exceeded', {
            tenantId,
            featureKey,
            code: result.code,
            reason: result.reason,
          });
        }
        return sendJson(res, result.allowed ? 200 : result.httpStatus, result);
      }

      if (method === 'POST' && pathname === '/api/gates/evaluate') {
        requireRole(actor, ['admin', 'product_manager', 'revops', 'finance_approver', 'runtime_app']);
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim().toLowerCase();
        const featureKey = String(body.featureKey || '').trim().toLowerCase();
        enforceTenantAndFeatureScope(actor, tenantId, featureKey);
        const gate = evaluateEntitlementGate(store, body, actor);
        return sendJson(res, gate.allowed ? 200 : gate.httpStatus, gate);
      }

      // Enterprise Custom-Contract Overrides (Dual-Control SoD)
      if (method === 'GET' && pathname === '/api/overrides') {
        let overrides = store.state.overrides;
        if (Array.isArray(actor.allowedTenants)) {
          overrides = overrides.filter((o) => actor.allowedTenants.includes(o.tenantId));
        }
        return sendJson(res, 200, { overrides });
      }

      if (method === 'POST' && pathname === '/api/overrides') {
        requireRole(actor, ['admin', 'product_manager', 'revops']);
        const body = await readJsonBody(req);
        const override = requestOverride(store, body, actor);
        await dispatch('override.requested', {
          overrideId: override.id,
          tenantId: override.tenantId,
          contractRef: override.contractRef,
        });
        return sendJson(res, 201, { override });
      }

      const ovApproveMatch = pathname.match(/^\/api\/overrides\/([a-z0-9_-]+)\/approve$/);
      if (method === 'POST' && ovApproveMatch) {
        requireRole(actor, ['admin', 'finance_approver']);
        const body = await readJsonBody(req);
        const result = approveOverride(store, ovApproveMatch[1], body, actor);
        await dispatch('override.approved', {
          overrideId: result.override.id,
          tenantId: result.override.tenantId,
          contractRef: result.override.contractRef,
          certId: result.certificate.certId,
        });
        await dispatch('entitlement.changed', {
          tenantId: result.override.tenantId,
          reason: 'override_approved',
          overrideId: result.override.id,
        });
        return sendJson(res, 200, result);
      }

      const ovRejectMatch = pathname.match(/^\/api\/overrides\/([a-z0-9_-]+)\/reject$/);
      if (method === 'POST' && ovRejectMatch) {
        requireRole(actor, ['admin', 'finance_approver']);
        const body = await readJsonBody(req);
        const override = rejectOverride(store, ovRejectMatch[1], body, actor);
        return sendJson(res, 200, { override });
      }

      const ovRevokeMatch = pathname.match(/^\/api\/overrides\/([a-z0-9_-]+)\/revoke$/);
      if (method === 'POST' && ovRevokeMatch) {
        requireRole(actor, ['admin', 'finance_approver', 'revops']);
        const body = await readJsonBody(req);
        const override = revokeOverride(store, ovRevokeMatch[1], body, actor);
        await dispatch('entitlement.changed', {
          tenantId: override.tenantId,
          reason: 'override_revoked',
          overrideId: override.id,
        });
        return sendJson(res, 200, { override });
      }

      // AES-256-GCM Contract Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const artifacts = store.state.vaultArtifacts.map(({ envelope, ...meta }) => meta);
        return sendJson(res, 200, {
          activeKeyId: store.state.vaultKeys.activeKeyId,
          artifacts,
        });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        requireRole(actor, ['admin', 'revops', 'finance_approver']);
        const body = await readJsonBody(req);
        const artifact = storeVaultArtifact(store, body, actor);
        return sendJson(res, 201, { artifact });
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([a-z0-9_-]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requireRole(actor, ['admin', 'finance_approver']);
        const body = await readJsonBody(req);
        const decrypted = decryptVaultArtifact(store, vaultDecryptMatch[1], body.reason, actor);
        return sendJson(res, 200, { artifact: decrypted });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRole(actor, ['admin']);
        const result = rotateVaultKek(store, actor);
        return sendJson(res, 200, result);
      }

      // Customer Plan Inspector Portals
      if (method === 'GET' && pathname === '/api/portals') {
        const portals = store.state.portals.map(({ pinHash, issuedJtis, ...safe }) => ({
          ...safe,
          issuedTokenCount: (issuedJtis || []).length,
        }));
        return sendJson(res, 200, { portals });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        requireRole(actor, ['admin', 'revops']);
        const body = await readJsonBody(req);
        const portal = createCustomerPortal(store, body, actor);
        return sendJson(res, 201, { portal });
      }

      const portalRevokeMatch = pathname.match(/^\/api\/portals\/([a-z0-9_-]+)\/revoke-tokens$/);
      if (method === 'POST' && portalRevokeMatch) {
        requireRole(actor, ['admin', 'revops']);
        const result = revokePortalTokens(store, portalRevokeMatch[1], actor);
        return sendJson(res, 200, result);
      }

      // Certificates & JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        const certType = parsedUrl.searchParams.get('type');
        let certs = store.state.certificates;
        if (certType) certs = certs.filter((c) => c.certType === certType);
        return sendJson(res, 200, { certificates: certs.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const cert = body.certificate || body;
        const result = verifyCertificateWithJwks(cert, store.getJwks());
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/jwks/rotate') {
        requireRole(actor, ['admin']);
        const result = store.rotateSigningKey(actor);
        return sendJson(res, 200, result);
      }

      // API Keys
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireRole(actor, ['admin']);
        const keys = store.state.apiKeys.map(({ keyHash, ...safe }) => safe);
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const created = store.createApiKey({
          name: body.name,
          role: body.role || 'observer',
          allowedTenants: body.allowedTenants,
          allowedFeatures: body.allowedFeatures,
          createdBy: actor,
        });
        const { keyHash, ...safeKey } = created.key;
        return sendJson(res, 201, { apiKey: safeKey, plaintextKey: created.plaintext });
      }

      const keyRevokeMatch = pathname.match(/^\/api\/api-keys\/([a-z0-9_-]+)\/revoke$/);
      if (method === 'POST' && keyRevokeMatch) {
        requireRole(actor, ['admin']);
        const revoked = store.revokeApiKey(keyRevokeMatch[1], actor);
        if (!revoked) return sendJson(res, 404, { error: 'API key not found', code: 'API_KEY_NOT_FOUND' });
        const { keyHash, ...safeKey } = revoked;
        return sendJson(res, 200, { apiKey: safeKey });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const webhooks = store.state.webhooks.map(({ secret, previousSecret, ...safe }) => ({
          ...safe,
          hasPreviousSecret: Boolean(previousSecret),
        }));
        return sendJson(res, 200, { webhooks });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(actor, ['admin', 'product_manager', 'revops']);
        const body = await readJsonBody(req);
        const webhook = registerWebhook(store, body, actor, { allowLocalhost: allowLocalhostWebhooks });
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([a-z0-9_-]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const result = rotateWebhookSecret(store, whRotateMatch[1], actor, body.graceHours || 24);
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        return sendJson(res, 200, { deliveries: store.state.webhookDeliveries.slice().reverse() });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([a-z0-9_-]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRole(actor, ['admin', 'product_manager', 'revops']);
        const replayed = await replayDelivery(store, whReplayMatch[1], actor, { allowLocalhost: allowLocalhostWebhooks });
        return sendJson(res, 200, { delivery: replayed });
      }

      // Audit Ledger
      if (method === 'GET' && pathname === '/api/audit') {
        const limit = Math.min(500, Math.max(1, Number(parsedUrl.searchParams.get('limit') || 100)));
        return sendJson(res, 200, {
          entries: store.state.auditLog.slice(-limit).reverse(),
          total: store.state.auditLog.length,
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        return sendJson(res, 200, store.verifyAuditChain());
      }

      // Exports (Formula-Safe UTF-8 BOM CSV & Printable A4 HTML)
      if (method === 'GET' && pathname === '/api/exports/entitlements.csv') {
        const csv = exportEntitlementsCsv(store);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="quotaforge-entitlements.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/overrides.csv') {
        const csv = exportOverridesCsv(store);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="quotaforge-overrides.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/entitlement-pack.html') {
        const html = exportEntitlementPackHtml(store);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    seededCredentials,
    close: () => new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
    }),
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4055);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.QUOTAFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'quotaforge.json');
  const instance = createQuotaForgeServer({
    dataFile,
    exposeDemoKeys: process.env.QUOTAFORGE_EXPOSE_DEMO_KEYS !== 'false',
  });
  instance.server.listen(port, host, () => {
    console.log(`[QuotaForge] SaaS Entitlements & Plan Matrix Studio listening on http://${host}:${port}`);
    if (instance.seededCredentials) {
      console.log(`[QuotaForge] Demo Admin Key: ${instance.seededCredentials.adminKey}`);
      console.log(`[QuotaForge] Demo Customer Portal: http://${host}:${port}/portal/${instance.seededCredentials.demoPortalSlug} (PIN: ${instance.seededCredentials.demoPortalPin})`);
    }
  });
}

module.exports = { createQuotaForgeServer };
