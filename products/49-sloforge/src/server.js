'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');

const { SLOStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { seedDemoData } = require('./seed');
const {
  randomId,
  sanitizeObject,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  verifyEd25519Certificate,
  buildJwks
} = require('./security');
const {
  createService,
  setServiceManualFreeze,
  createSlo,
  importOpenSloSpec,
  createMaintenanceWindow,
  ingestSliSamples,
  evaluateSloFull,
  acknowledgeBurnAlert,
  resolveBurnAlert,
  resetSloBaseline
} = require('./slo-engine');
const {
  requestFreezeWaiver,
  approveFreezeWaiver,
  rejectFreezeWaiver,
  evaluateReleaseGate
} = require('./gate-engine');
const {
  createSlaContract,
  evaluateSlaContract,
  issueSlaAttestationCertificate,
  issueWorkspacePostureCertificate
} = require('./sla-engine');
const {
  storeVaultDocument,
  retrieveVaultDocument,
  rotateVaultKey,
  listVaultDocumentsMetadata
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  deliverToWebhook,
  dispatchWebhookEvent,
  replayWebhookDelivery
} = require('./webhook-engine');
const { runRadarSweep } = require('./radar-engine');
const {
  exportOpenSloJson,
  exportOpenSloYaml,
  exportPrometheusRulesYaml,
  exportSlosCsv,
  exportAlertsCsv,
  exportSlaContractsCsv,
  exportAuditLogCsv,
  exportReliabilityPackHtml,
  exportCustomerSlaReportHtml,
  exportPrometheusMetrics
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
    res.setHeader('X-Frame-Options', 'DENY');
  }
}

function sendJson(res, statusCode, data) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  const isHtml = contentType.startsWith('text/html');
  setSecurityHeaders(res, isHtml);
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': Buffer.byteLength(text, 'utf8'),
    ...extraHeaders
  });
  res.end(text);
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
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(sanitizeObject(JSON.parse(raw)));
      } catch {
        const err = new Error('Invalid JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  if (urlObj.searchParams.get('api_key')) {
    return String(urlObj.searchParams.get('api_key')).trim();
  }
  return '';
}

function getActor(req, keyRecord) {
  const hdr = req.headers['x-actor-email'];
  if (hdr && typeof hdr === 'string' && hdr.trim()) {
    return hdr.trim().slice(0, 120);
  }
  return keyRecord ? `${keyRecord.name} (${keyRecord.role})` : 'anonymous';
}

function checkServiceScope(keyRecord, serviceSlug) {
  if (!keyRecord || !keyRecord.allowedServiceSlugs) return true;
  if (!serviceSlug) return true;
  return keyRecord.allowedServiceSlugs.includes(String(serviceSlug).toLowerCase());
}

function requireRole(keyRecord, allowedRoles) {
  if (!keyRecord || !allowedRoles.includes(keyRecord.role)) {
    const err = new Error(`Forbidden: role "${keyRecord ? keyRecord.role : 'none'}" lacks permission for this action`);
    err.statusCode = 403;
    err.code = 'RBAC_FORBIDDEN';
    throw err;
  }
}

function requireServiceAccess(keyRecord, serviceSlug) {
  if (!checkServiceScope(keyRecord, serviceSlug)) {
    const err = new Error(`API key is not scoped to access service "${serviceSlug}"`);
    err.statusCode = 403;
    err.code = 'SERVICE_SCOPE_FORBIDDEN';
    throw err;
  }
}

function createApp(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'sloforge-state.json');
  const allowLocalTestWebhooks = Boolean(options.allowLocalTestWebhooks);
  const store = new SLOStore(dataFile);
  const sseHub = new SseHub();

  let bootstrapInfo = null;
  if (options.seed !== false && store.state.services.length === 0) {
    bootstrapInfo = seedDemoData(store);
  } else if (store.state.apiKeys.length === 0) {
    const adminKey = store.createApiKey({ name: 'Bootstrap Admin Key', role: 'admin', createdBy: 'bootstrap' });
    bootstrapInfo = { adminApiKey: adminKey.rawKey };
  }

  function buildDashboardSummary(keyRecord) {
    const nowMs = Date.now();
    const visibleServices = store.state.services.filter((s) => checkServiceScope(keyRecord, s.slug));
    const visibleSlugs = new Set(visibleServices.map((s) => s.slug));
    const visibleSlos = store.state.slos.filter((s) => visibleSlugs.has(s.serviceSlug));
    const sloEvals = visibleSlos.map((s) => evaluateSloFull(store, s, nowMs));
    const visibleAlerts = store.state.burnAlerts.filter((a) => visibleSlugs.has(a.serviceSlug));
    const activeAlerts = visibleAlerts.filter((a) => a.status !== 'RESOLVED');

    const visibleContracts = store.state.slaContracts.filter((c) =>
      c.sloIds.some((id) => visibleSlos.some((s) => s.id === id))
    );
    const slaEvals = visibleContracts.map((c) => evaluateSlaContract(store, c, nowMs));

    const frozenServices = visibleServices.filter((svc) => {
      if (svc.manualFreeze) return true;
      const evs = sloEvals.filter((e) => e.serviceSlug === svc.slug && e.blocking);
      return evs.some(
        (e) =>
          e.budget.exhausted ||
          e.mwmbr.firingTiers.some((t) => t.severity === 'CRITICAL' || t.severity === 'HIGH')
      );
    });

    const totalCreditExposureCents = slaEvals.reduce((sum, s) => sum + s.creditCents, 0);
    const totalMcvCents = slaEvals.reduce((sum, s) => sum + s.monthlyContractValueCents, 0);

    return {
      workspace: {
        id: store.state.workspace.id,
        name: store.state.workspace.name,
        blockReleaseOnCriticalBurn: store.state.workspace.blockReleaseOnCriticalBurn,
        blockReleaseOnHighBurn: store.state.workspace.blockReleaseOnHighBurn,
        allowReliabilityFixDuringFreeze: store.state.workspace.allowReliabilityFixDuringFreeze,
        lastSweepAt: store.state.sweepState.lastSweepAt
      },
      kpis: {
        totalServices: visibleServices.length,
        totalSlos: sloEvals.length,
        healthySlos: sloEvals.filter((e) => e.budget.status === 'HEALTHY').length,
        warningSlos: sloEvals.filter((e) => e.budget.status === 'WARNING').length,
        burningSlos: sloEvals.filter((e) => e.budget.status === 'BURNING').length,
        exhaustedSlos: sloEvals.filter((e) => e.budget.status === 'EXHAUSTED').length,
        activeBurnAlerts: activeAlerts.length,
        criticalBurnAlerts: activeAlerts.filter((a) => a.severity === 'CRITICAL').length,
        frozenServicesCount: frozenServices.length,
        frozenServiceSlugs: frozenServices.map((s) => s.slug),
        totalSlaContracts: slaEvals.length,
        breachedSlaContracts: slaEvals.filter((s) => s.breached).length,
        nearBreachSlaContracts: slaEvals.filter((s) => s.status === 'NEAR_BREACH').length,
        totalMonthlyContractValueCents: totalMcvCents,
        totalCreditExposureCents,
        pendingWaivers: store.state.waivers.filter((w) => w.status === 'PENDING' && visibleSlugs.has(w.serviceSlug)).length,
        auditChainValid: store.verifyAuditChain().valid
      },
      slos: sloEvals,
      slaSummary: slaEvals,
      activeAlerts: activeAlerts.slice(-20).reverse()
    };
  }

  function buildPublicWidgetData(serviceSlug = null) {
    const nowMs = Date.now();
    const slos = serviceSlug
      ? store.state.slos.filter((s) => s.serviceSlug === serviceSlug)
      : store.state.slos;
    const evals = slos.map((s) => evaluateSloFull(store, s, nowMs));
    const healthy = evals.filter((e) => e.budget.status === 'HEALTHY').length;
    const burning = evals.filter((e) => e.budget.status === 'BURNING').length;
    const exhausted = evals.filter((e) => e.budget.status === 'EXHAUSTED').length;
    const avgSli =
      evals.length > 0
        ? Number((evals.reduce((sum, e) => sum + e.budget.currentSliPercent, 0) / evals.length).toFixed(3))
        : 100;
    let status = 'OPERATIONAL';
    if (exhausted > 0) status = 'BUDGET_EXHAUSTED';
    else if (burning > 0) status = 'ACTIVE_BURN';
    else if (evals.some((e) => e.budget.status === 'WARNING')) status = 'DEGRADED';

    return {
      workspaceName: store.state.workspace.name,
      scope: serviceSlug || 'all-services',
      status,
      averageSliPercent: avgSli,
      totalSlos: evals.length,
      healthySlos: healthy,
      burningSlos: burning,
      exhaustedSlos: exhausted,
      evaluatedAt: new Date(nowMs).toISOString()
    };
  }

  function buildZeroLeakagePortalView(portalRecord) {
    const contract = store.state.slaContracts.find((c) => c.id === portalRecord.contractId);
    if (!contract) {
      const err = new Error('Contract associated with this portal no longer exists');
      err.statusCode = 404;
      err.code = 'SLA_CONTRACT_NOT_FOUND';
      throw err;
    }
    const ev = evaluateSlaContract(store, contract, Date.now());
    const contractCerts = store.state.certificates
      .filter((c) => c.certType === 'SLOC1' && c.meta && c.meta.contractId === contract.id)
      .map((c) => ({
        certId: c.certId,
        certType: c.certType,
        kid: c.kid,
        issuedAt: c.issuedAt,
        periodLabel: c.meta.periodLabel || null,
        token: c.token,
        payload: c.payload
      }));

    const coveredServiceSlugs = new Set(ev.coveredSlos.map((s) => s.serviceSlug));
    const maintenanceExclusions = store.state.maintenanceWindows
      .filter((m) => coveredServiceSlugs.has(m.serviceSlug))
      .map((m) => ({
        serviceSlug: m.serviceSlug,
        title: m.title,
        startAt: m.startAt,
        endAt: m.endAt
      }));

    // Zero-leakage projection: NO monthlyContractValueCents (internal ARR/MRR hidden unless needed; only creditPercent + compliance status), NO other customers, NO internal waivers/secrets!
    return {
      portalId: portalRecord.id,
      workspaceName: store.state.workspace.name,
      customerName: contract.customerName,
      guaranteedSlaPercent: contract.guaranteedSlaPercent,
      compositeAttainmentPercent: ev.compositeAttainmentPercent,
      status: ev.status,
      breached: ev.breached,
      creditPercent: ev.creditPercent,
      headroomMinutes: ev.headroomMinutes,
      headroomPercent: ev.headroomPercent,
      excludedMaintenanceEvents: ev.excludedMaintenanceEvents,
      coveredSlos: ev.coveredSlos,
      maintenanceExclusions,
      certificates: contractCerts,
      evaluatedAt: ev.evaluatedAt
    };
  }

  function serveStatic(req, res, pathname) {
    let targetFile = 'index.html';
    if (pathname === '/' || pathname === '/index.html') targetFile = 'index.html';
    else if (pathname === '/portal' || pathname === '/portal.html') targetFile = 'portal.html';
    else {
      const clean = path.posix.normalize(pathname).replace(/^\/+/, '');
      if (clean.includes('..')) {
        sendJson(res, 403, { error: 'Forbidden path', code: 'PATH_TRAVERSAL' });
        return true;
      }
      targetFile = clean;
    }
    const absPath = path.join(PUBLIC_DIR, targetFile);
    if (!absPath.startsWith(PUBLIC_DIR) || !fs.existsSync(absPath) || fs.statSync(absPath).isDirectory()) {
      return false;
    }
    const ext = path.extname(absPath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(absPath);
    const isHtml = ext === '.html';
    setSecurityHeaders(res, isHtml);
    if (targetFile === 'widget.js') {
      res.setHeader('Access-Control-Allow-Origin', '*');
    }
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': content.length
    });
    res.end(content);
    return true;
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public endpoints (no API key required)
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'SLOForge',
          version: '1.0.0',
          workspace: store.state.workspace.name,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/sloforge-keys.json') {
        return sendJson(res, 200, buildJwks(store.state.signingKeys.keys));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/v1/public/widget-summary') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        const svc = urlObj.searchParams.get('service') || null;
        return sendJson(res, 200, buildPublicWidgetData(svc));
      }

      if (method === 'POST' && pathname === '/api/v1/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = body.jwks || buildJwks(store.state.signingKeys.keys);
        const check = verifyEd25519Certificate(body.token, jwks, body.expectedType || null);
        return sendJson(res, 200, check);
      }

      // Public Zero-Leakage Customer SLA Portal endpoints (SLCP1 token + optional scrypt PIN)
      if (pathname === '/api/v1/portal/view' && (method === 'GET' || method === 'POST')) {
        const body = method === 'POST' ? await readJsonBody(req) : {};
        const token =
          body.token ||
          urlObj.searchParams.get('token') ||
          (req.headers['x-portal-token'] ? String(req.headers['x-portal-token']) : '');
        const pin = body.pin || req.headers['x-portal-pin'] || '';

        const verified = verifyToken(
          token,
          store.state.workspace.portalSigningSecret,
          store.state.revokedJtis,
          'SLCP1'
        );
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error, code: verified.code });
        }
        const portal = store.state.portals.find((p) => p.id === verified.payload.portalId);
        if (!portal || portal.revoked) {
          return sendJson(res, 401, { error: 'Portal link has been revoked', code: 'TOKEN_REVOKED' });
        }
        if (portal.pinProtected) {
          if (!pin) {
            return sendJson(res, 401, {
              error: 'PIN required to unlock customer SLA portal',
              code: 'PORTAL_PIN_REQUIRED',
              pinRequired: true,
              customerName: portal.customerName
            });
          }
          if (!verifyPin(pin, portal.pinHash)) {
            return sendJson(res, 401, {
              error: 'Invalid portal PIN',
              code: 'PORTAL_PIN_INVALID',
              pinRequired: true
            });
          }
        }
        return sendJson(res, 200, buildZeroLeakagePortalView(portal));
      }

      // Static frontend UI & widget assets
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        if (serveStatic(req, res, pathname)) return;
      }

      // Authenticated API routes
      if (!pathname.startsWith('/api/v1/')) {
        return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
      }

      const rawKey = extractApiKey(req, urlObj);
      const keyRecord = store.authenticateApiKey(rawKey);
      if (!keyRecord) {
        return sendJson(res, 401, {
          error: 'Unauthorized: valid SLOForge API key required',
          code: 'UNAUTHORIZED'
        });
      }
      const actor = getActor(req, keyRecord);

      // SSE Stream
      if (method === 'GET' && pathname === '/api/v1/events/stream') {
        sseHub.addClient(res, { role: keyRecord.role, actor });
        return;
      }

      // Dashboard Summary
      if (method === 'GET' && pathname === '/api/v1/dashboard') {
        return sendJson(res, 200, buildDashboardSummary(keyRecord));
      }

      // Workspace Settings
      if (method === 'PATCH' && pathname === '/api/v1/workspace') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering']);
        const body = await readJsonBody(req);
        const ws = store.state.workspace;
        if (typeof body.name === 'string' && body.name.trim()) ws.name = body.name.trim().slice(0, 120);
        if (typeof body.blockReleaseOnCriticalBurn === 'boolean') {
          ws.blockReleaseOnCriticalBurn = body.blockReleaseOnCriticalBurn;
        }
        if (typeof body.blockReleaseOnHighBurn === 'boolean') {
          ws.blockReleaseOnHighBurn = body.blockReleaseOnHighBurn;
        }
        if (typeof body.allowReliabilityFixDuringFreeze === 'boolean') {
          ws.allowReliabilityFixDuringFreeze = body.allowReliabilityFixDuringFreeze;
        }
        if (Number.isFinite(Number(body.slaNearBreachHeadroomPercent))) {
          ws.slaNearBreachHeadroomPercent = Math.max(1, Math.min(90, Number(body.slaNearBreachHeadroomPercent)));
        }
        store.appendAudit({
          action: 'workspace.updated',
          actor,
          resourceType: 'workspace',
          resourceId: ws.id,
          details: { name: ws.name }
        });
        store.save();
        return sendJson(res, 200, { workspace: ws });
      }

      // Services
      if (method === 'GET' && pathname === '/api/v1/services') {
        const list = store.state.services.filter((s) => checkServiceScope(keyRecord, s.slug));
        return sendJson(res, 200, { services: list });
      }

      if (method === 'POST' && pathname === '/api/v1/services') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const body = await readJsonBody(req);
        if (body.slug) requireServiceAccess(keyRecord, body.slug);
        const svc = createService(store, { ...body, actor });
        sseHub.broadcast('service.created', { slug: svc.slug, name: svc.name });
        return sendJson(res, 201, { service: svc });
      }

      const freezeMatch = /^\/api\/v1\/services\/([a-z0-9-]+)\/freeze$/.exec(pathname);
      if (method === 'POST' && freezeMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering']);
        const slug = freezeMatch[1];
        requireServiceAccess(keyRecord, slug);
        const body = await readJsonBody(req);
        const svc = setServiceManualFreeze(store, slug, {
          frozen: body.frozen !== false,
          reason: body.reason || '',
          actor
        });
        sseHub.broadcast('service.freeze_changed', { slug: svc.slug, frozen: svc.manualFreeze });
        if (svc.manualFreeze) {
          await dispatchWebhookEvent(
            store,
            'freeze.triggered',
            { serviceSlug: svc.slug, reason: svc.manualFreezeReason, triggeredBy: actor },
            { allowLocalTestWebhooks }
          );
        }
        return sendJson(res, 200, { service: svc });
      }

      // SLOs
      if (method === 'GET' && pathname === '/api/v1/slos') {
        const nowMs = Date.now();
        const svcFilter = urlObj.searchParams.get('service');
        const list = store.state.slos
          .filter((s) => checkServiceScope(keyRecord, s.serviceSlug))
          .filter((s) => !svcFilter || s.serviceSlug === svcFilter)
          .map((s) => ({
            ...s,
            evaluation: evaluateSloFull(store, s, nowMs)
          }));
        return sendJson(res, 200, { slos: list });
      }

      if (method === 'POST' && pathname === '/api/v1/slos') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const body = await readJsonBody(req);
        requireServiceAccess(keyRecord, body.serviceSlug);
        const slo = createSlo(store, { ...body, actor });
        sseHub.broadcast('slo.created', { sloId: slo.id, serviceSlug: slo.serviceSlug, name: slo.name });
        return sendJson(res, 201, { slo, evaluation: evaluateSloFull(store, slo) });
      }

      if (method === 'POST' && pathname === '/api/v1/slos/import-openslo') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const body = await readJsonBody(req);
        const spec = body.spec && body.kind === 'SLO' ? body : body.document;
        if (spec && spec.spec && spec.spec.service) {
          requireServiceAccess(keyRecord, spec.spec.service);
        }
        const slo = importOpenSloSpec(store, spec, actor);
        return sendJson(res, 201, { slo, evaluation: evaluateSloFull(store, slo) });
      }

      const sloIdMatch = /^\/api\/v1\/slos\/([a-z0-9_]+)$/.exec(pathname);
      if (method === 'GET' && sloIdMatch) {
        const slo = store.state.slos.find((s) => s.id === sloIdMatch[1]);
        if (!slo) return sendJson(res, 404, { error: 'SLO not found', code: 'SLO_NOT_FOUND' });
        requireServiceAccess(keyRecord, slo.serviceSlug);
        return sendJson(res, 200, { slo, evaluation: evaluateSloFull(store, slo) });
      }

      const sloSamplesMatch = /^\/api\/v1\/slos\/([a-z0-9_]+)\/samples$/.exec(pathname);
      if (method === 'POST' && sloSamplesMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const slo = store.state.slos.find((s) => s.id === sloSamplesMatch[1]);
        if (!slo) return sendJson(res, 404, { error: 'SLO not found', code: 'SLO_NOT_FOUND' });
        requireServiceAccess(keyRecord, slo.serviceSlug);
        const body = await readJsonBody(req);
        const samples = Array.isArray(body.samples) ? body.samples : body;
        const result = ingestSliSamples(store, slo.id, samples, { actor });
        sseHub.broadcast('sli.ingested', {
          sloId: slo.id,
          serviceSlug: slo.serviceSlug,
          budgetRemainingPercent: result.evaluation.budget.budgetRemainingPercent,
          status: result.evaluation.budget.status
        });
        for (const alrt of result.alertSync.opened) {
          await dispatchWebhookEvent(
            store,
            'burn.firing',
            {
              alertId: alrt.id,
              sloId: slo.id,
              serviceSlug: slo.serviceSlug,
              severity: alrt.severity,
              longBurnRate: alrt.longBurnRate,
              shortBurnRate: alrt.shortBurnRate
            },
            { allowLocalTestWebhooks }
          );
        }
        return sendJson(res, 200, result);
      }

      const sloResetMatch = /^\/api\/v1\/slos\/([a-z0-9_]+)\/reset-baseline$/.exec(pathname);
      if (method === 'POST' && sloResetMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering']);
        const slo = store.state.slos.find((s) => s.id === sloResetMatch[1]);
        if (!slo) return sendJson(res, 404, { error: 'SLO not found', code: 'SLO_NOT_FOUND' });
        requireServiceAccess(keyRecord, slo.serviceSlug);
        const body = await readJsonBody(req);
        const result = resetSloBaseline(store, slo.id, { reason: body.reason || 'Remediation verified', actor });
        sseHub.broadcast('slo.baseline_reset', { sloId: slo.id, certId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      const sloOpenSloMatch = /^\/api\/v1\/slos\/([a-z0-9_]+)\/openslo$/.exec(pathname);
      if (method === 'GET' && sloOpenSloMatch) {
        const slo = store.state.slos.find((s) => s.id === sloOpenSloMatch[1]);
        if (!slo) return sendJson(res, 404, { error: 'SLO not found', code: 'SLO_NOT_FOUND' });
        requireServiceAccess(keyRecord, slo.serviceSlug);
        const fmt = urlObj.searchParams.get('format') || 'yaml';
        if (fmt === 'json') {
          return sendJson(res, 200, exportOpenSloJson(slo));
        }
        return sendText(res, 200, exportOpenSloYaml(slo), 'text/yaml; charset=utf-8', {
          'Content-Disposition': `attachment; filename="${slo.serviceSlug}-${slo.id}-openslo.yaml"`
        });
      }

      const sloPromMatch = /^\/api\/v1\/slos\/([a-z0-9_]+)\/prometheus-rules$/.exec(pathname);
      if (method === 'GET' && sloPromMatch) {
        const slo = store.state.slos.find((s) => s.id === sloPromMatch[1]);
        if (!slo) return sendJson(res, 404, { error: 'SLO not found', code: 'SLO_NOT_FOUND' });
        requireServiceAccess(keyRecord, slo.serviceSlug);
        return sendText(res, 200, exportPrometheusRulesYaml(slo), 'text/yaml; charset=utf-8', {
          'Content-Disposition': `attachment; filename="${slo.serviceSlug}-${slo.id}-mwmbr-rules.yaml"`
        });
      }

      // Maintenance Windows
      if (method === 'GET' && pathname === '/api/v1/maintenance') {
        const list = store.state.maintenanceWindows.filter((m) => checkServiceScope(keyRecord, m.serviceSlug));
        return sendJson(res, 200, { maintenanceWindows: list });
      }

      if (method === 'POST' && pathname === '/api/v1/maintenance') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const body = await readJsonBody(req);
        requireServiceAccess(keyRecord, body.serviceSlug);
        const win = createMaintenanceWindow(store, { ...body, actor });
        sseHub.broadcast('maintenance.scheduled', { id: win.id, serviceSlug: win.serviceSlug });
        return sendJson(res, 201, { maintenanceWindow: win });
      }

      // Burn Alerts
      if (method === 'GET' && pathname === '/api/v1/alerts') {
        const statusFilter = urlObj.searchParams.get('status');
        const list = store.state.burnAlerts
          .filter((a) => checkServiceScope(keyRecord, a.serviceSlug))
          .filter((a) => !statusFilter || a.status === statusFilter.toUpperCase())
          .slice()
          .reverse();
        return sendJson(res, 200, { alerts: list });
      }

      const alertAckMatch = /^\/api\/v1\/alerts\/([a-z0-9_]+)\/acknowledge$/.exec(pathname);
      if (method === 'POST' && alertAckMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const target = store.state.burnAlerts.find((a) => a.id === alertAckMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'Alert not found', code: 'ALERT_NOT_FOUND' });
        requireServiceAccess(keyRecord, target.serviceSlug);
        const body = await readJsonBody(req);
        const alert = acknowledgeBurnAlert(store, target.id, { actor, note: body.note || '' });
        sseHub.broadcast('alert.acknowledged', { alertId: alert.id, serviceSlug: alert.serviceSlug });
        return sendJson(res, 200, { alert });
      }

      const alertResolveMatch = /^\/api\/v1\/alerts\/([a-z0-9_]+)\/resolve$/.exec(pathname);
      if (method === 'POST' && alertResolveMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const target = store.state.burnAlerts.find((a) => a.id === alertResolveMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'Alert not found', code: 'ALERT_NOT_FOUND' });
        requireServiceAccess(keyRecord, target.serviceSlug);
        const body = await readJsonBody(req);
        const alert = resolveBurnAlert(store, target.id, { actor, note: body.note || '' });
        sseHub.broadcast('alert.resolved', { alertId: alert.id, serviceSlug: alert.serviceSlug });
        return sendJson(res, 200, { alert });
      }

      // Release Freeze Gate & Dual-Control Waivers
      if (method === 'POST' && pathname === '/api/v1/gate/evaluate') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer', 'observer']);
        const body = await readJsonBody(req);
        requireServiceAccess(keyRecord, body.serviceSlug);
        const gate = evaluateReleaseGate(store, {
          serviceSlug: body.serviceSlug,
          deploySha: body.deploySha || '',
          environment: body.environment || 'production',
          changeType: body.changeType || 'feature',
          actor
        });
        sseHub.broadcast('gate.evaluated', {
          gateId: gate.id,
          serviceSlug: gate.serviceSlug,
          verdict: gate.verdict,
          blocked: gate.blocked
        });
        if (gate.blocked && body.enforce) {
          return sendJson(res, 409, {
            error: `Release blocked for "${gate.serviceSlug}" by SLOForge Error Budget Gate`,
            code: 'RELEASE_GATE_BLOCKED',
            gate
          });
        }
        return sendJson(res, 200, { gate });
      }

      if (method === 'GET' && pathname === '/api/v1/gate/evaluations') {
        const list = store.state.gateEvaluations
          .filter((g) => checkServiceScope(keyRecord, g.serviceSlug))
          .slice(-50)
          .reverse();
        return sendJson(res, 200, { evaluations: list });
      }

      if (method === 'GET' && pathname === '/api/v1/waivers') {
        const list = store.state.waivers
          .filter((w) => checkServiceScope(keyRecord, w.serviceSlug))
          .slice()
          .reverse();
        return sendJson(res, 200, { waivers: list });
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const body = await readJsonBody(req);
        requireServiceAccess(keyRecord, body.serviceSlug);
        const waiver = requestFreezeWaiver(store, {
          serviceSlug: body.serviceSlug,
          deploySha: body.deploySha,
          reason: body.reason,
          postmortemRef: body.postmortemRef || '',
          ttlHours: body.ttlHours,
          requestedBy: body.requestedBy || actor
        });
        sseHub.broadcast('waiver.requested', { waiverId: waiver.id, serviceSlug: waiver.serviceSlug });
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = /^\/api\/v1\/waivers\/([a-z0-9_]+)\/approve$/.exec(pathname);
      if (method === 'POST' && waiverApproveMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering']);
        const target = store.state.waivers.find((w) => w.id === waiverApproveMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
        requireServiceAccess(keyRecord, target.serviceSlug);
        const body = await readJsonBody(req);
        const result = approveFreezeWaiver(store, target.id, {
          approvedBy: body.approvedBy || actor,
          approverRole: keyRecord.role,
          comment: body.comment || ''
        });
        sseHub.broadcast('waiver.approved', {
          waiverId: result.waiver.id,
          serviceSlug: result.waiver.serviceSlug,
          certId: result.certificate.certId
        });
        await dispatchWebhookEvent(
          store,
          'waiver.approved',
          {
            waiverId: result.waiver.id,
            serviceSlug: result.waiver.serviceSlug,
            deploySha: result.waiver.deploySha,
            approvedBy: result.waiver.approvedBy,
            certId: result.certificate.certId
          },
          { allowLocalTestWebhooks }
        );
        return sendJson(res, 200, result);
      }

      const waiverRejectMatch = /^\/api\/v1\/waivers\/([a-z0-9_]+)\/reject$/.exec(pathname);
      if (method === 'POST' && waiverRejectMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering']);
        const target = store.state.waivers.find((w) => w.id === waiverRejectMatch[1]);
        if (!target) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
        requireServiceAccess(keyRecord, target.serviceSlug);
        const body = await readJsonBody(req);
        const waiver = rejectFreezeWaiver(store, target.id, {
          rejectedBy: body.rejectedBy || actor,
          reason: body.reason || 'Rejected'
        });
        return sendJson(res, 200, { waiver });
      }

      // Enterprise Customer SLA Contracts
      if (method === 'GET' && pathname === '/api/v1/sla-contracts') {
        const nowMs = Date.now();
        const contracts = store.state.slaContracts.map((c) => ({
          ...c,
          evaluation: evaluateSlaContract(store, c, nowMs)
        }));
        return sendJson(res, 200, { contracts });
      }

      if (method === 'POST' && pathname === '/api/v1/sla-contracts') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'customer_success']);
        const body = await readJsonBody(req);
        const contract = createSlaContract(store, { ...body, actor });
        sseHub.broadcast('sla_contract.created', { contractId: contract.id, customerName: contract.customerName });
        return sendJson(res, 201, { contract, evaluation: evaluateSlaContract(store, contract) });
      }

      const slaCertMatch = /^\/api\/v1\/sla-contracts\/([a-z0-9_]+)\/certificate$/.exec(pathname);
      if (method === 'POST' && slaCertMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'customer_success']);
        const body = await readJsonBody(req);
        const result = issueSlaAttestationCertificate(store, slaCertMatch[1], {
          periodLabel: body.periodLabel || null,
          actor
        });
        sseHub.broadcast('cert.issued', { certId: result.certificate.certId, certType: 'SLOC1' });
        await dispatchWebhookEvent(
          store,
          'cert.issued',
          {
            certId: result.certificate.certId,
            certType: 'SLOC1',
            contractId: slaCertMatch[1],
            creditCents: result.evaluation.creditCents
          },
          { allowLocalTestWebhooks }
        );
        return sendJson(res, 201, result);
      }

      const slaReportMatch = /^\/api\/v1\/sla-contracts\/([a-z0-9_]+)\/report\.html$/.exec(pathname);
      if (method === 'GET' && slaReportMatch) {
        const contract = store.state.slaContracts.find((c) => c.id === slaReportMatch[1]);
        if (!contract) return sendJson(res, 404, { error: 'SLA contract not found', code: 'SLA_CONTRACT_NOT_FOUND' });
        return sendText(res, 200, exportCustomerSlaReportHtml(store, contract), 'text/html; charset=utf-8');
      }

      // Workspace Posture Certificate (SLPS1) & Certificates Registry
      if (method === 'GET' && pathname === '/api/v1/certificates') {
        return sendJson(res, 200, { certificates: store.state.certificates.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/v1/certificates/posture') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering']);
        const cert = issueWorkspacePostureCertificate(store, { actor });
        sseHub.broadcast('cert.issued', { certId: cert.certId, certType: 'SLPS1' });
        return sendJson(res, 201, { certificate: cert });
      }

      // Zero-Leakage Customer SLA Portals
      if (method === 'GET' && pathname === '/api/v1/portals') {
        const list = store.state.portals.map((p) => ({
          id: p.id,
          contractId: p.contractId,
          customerName: p.customerName,
          jti: p.jti,
          pinProtected: p.pinProtected,
          expiresAt: p.expiresAt,
          revoked: p.revoked,
          createdBy: p.createdBy,
          createdAt: p.createdAt,
          portalPath: `/portal.html?token=${encodeURIComponent(p.token)}`
        }));
        return sendJson(res, 200, { portals: list });
      }

      if (method === 'POST' && pathname === '/api/v1/portals') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'customer_success']);
        const body = await readJsonBody(req);
        const contract = store.state.slaContracts.find((c) => c.id === body.contractId);
        if (!contract) {
          return sendJson(res, 404, { error: 'SLA contract not found', code: 'SLA_CONTRACT_NOT_FOUND' });
        }
        const ttlHours = Math.max(1, Math.min(24 * 365, Number(body.ttlHours) || 24 * 30));
        const portalId = randomId('prt');
        const signed = signToken(
          { portalId, contractId: contract.id, customerName: contract.customerName },
          store.state.workspace.portalSigningSecret,
          ttlHours * 3600,
          'SLCP1'
        );
        const hasPin = typeof body.pin === 'string' && body.pin.trim().length > 0;
        const record = {
          id: portalId,
          contractId: contract.id,
          customerName: contract.customerName,
          jti: signed.payload.jti,
          token: signed.token,
          pinProtected: hasPin,
          pinHash: hasPin ? hashPin(body.pin.trim()) : null,
          expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
          revoked: false,
          createdBy: actor,
          createdAt: new Date().toISOString()
        };
        store.state.portals.push(record);
        store.appendAudit({
          action: 'portal.created',
          actor,
          resourceType: 'portal',
          resourceId: record.id,
          details: { contractId: contract.id, pinProtected: hasPin, jti: record.jti }
        });
        store.save();
        return sendJson(res, 201, {
          portal: {
            id: record.id,
            contractId: record.contractId,
            customerName: record.customerName,
            jti: record.jti,
            token: record.token,
            pinProtected: record.pinProtected,
            expiresAt: record.expiresAt,
            portalPath: `/portal.html?token=${encodeURIComponent(record.token)}`
          }
        });
      }

      const portalRevokeMatch = /^\/api\/v1\/portals\/([a-z0-9_]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && portalRevokeMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'customer_success']);
        const portal = store.state.portals.find((p) => p.id === portalRevokeMatch[1]);
        if (!portal) return sendJson(res, 404, { error: 'Portal not found', code: 'PORTAL_NOT_FOUND' });
        portal.revoked = true;
        portal.revokedAt = new Date().toISOString();
        store.revokeJti(portal.jti, actor, 'portal_revoked');
        await dispatchWebhookEvent(
          store,
          'portal.revoked',
          { portalId: portal.id, contractId: portal.contractId, jti: portal.jti },
          { allowLocalTestWebhooks }
        );
        return sendJson(res, 200, { revoked: true, portalId: portal.id, jti: portal.jti });
      }

      // AES-256-GCM Postmortem & Evidence Vault
      if (method === 'GET' && pathname === '/api/v1/vault/documents') {
        const svc = urlObj.searchParams.get('service') || null;
        if (svc) requireServiceAccess(keyRecord, svc);
        const docs = listVaultDocumentsMetadata(store, svc).filter((d) =>
          checkServiceScope(keyRecord, d.serviceSlug)
        );
        return sendJson(res, 200, {
          activeKeyId: store.state.vaultKeys.activeKeyId,
          documents: docs
        });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/documents') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const body = await readJsonBody(req);
        if (!body.serviceSlug || body.content === undefined) {
          return sendJson(res, 400, { error: 'serviceSlug and content are required', code: 'VAULT_INPUT_INVALID' });
        }
        requireServiceAccess(keyRecord, body.serviceSlug);
        const doc = storeVaultDocument(store, {
          serviceSlug: body.serviceSlug,
          docType: body.docType || 'postmortem_rca',
          title: body.title,
          content: body.content,
          metadata: body.metadata || {},
          uploadedBy: actor
        });
        return sendJson(res, 201, { document: doc });
      }

      const vaultDocMatch = /^\/api\/v1\/vault\/documents\/([a-z0-9_]+)$/.exec(pathname);
      if (method === 'GET' && vaultDocMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer', 'customer_success']);
        const meta = store.state.vaultDocuments.find((d) => d.id === vaultDocMatch[1]);
        if (!meta) return sendJson(res, 404, { error: 'Vault document not found', code: 'VAULT_DOC_NOT_FOUND' });
        requireServiceAccess(keyRecord, meta.serviceSlug);
        const doc = retrieveVaultDocument(store, vaultDocMatch[1], { actor });
        return sendJson(res, 200, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-key') {
        requireRole(keyRecord, ['admin', 'sre_lead']);
        const resRot = rotateVaultKey(store, actor);
        return sendJson(res, 200, resRot);
      }

      // Radar Sweep
      if (method === 'POST' && pathname === '/api/v1/radar/sweep') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'service_engineer']);
        const body = await readJsonBody(req);
        const report = await runRadarSweep(store, {
          force: Boolean(body.force),
          actor,
          allowLocalTestWebhooks
        });
        sseHub.broadcast('radar.swept', {
          slosEvaluated: report.slosEvaluated,
          triggeredCount: report.triggeredCount
        });
        return sendJson(res, 200, report);
      }

      // Signing Keys (Ed25519 JWKS rotation)
      if (method === 'POST' && pathname === '/api/v1/keys/rotate-signing-key') {
        requireRole(keyRecord, ['admin']);
        const nextKey = store.rotateSigningKey(actor);
        return sendJson(res, 200, {
          activeKid: nextKey.kid,
          jwks: buildJwks(store.state.signingKeys.keys)
        });
      }

      // API Keys (RBAC + service-scoped isolation)
      if (method === 'GET' && pathname === '/api/v1/api-keys') {
        requireRole(keyRecord, ['admin', 'sre_lead']);
        const safeKeys = store.state.apiKeys.map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          prefix: k.prefix,
          allowedServiceSlugs: k.allowedServiceSlugs,
          revoked: k.revoked,
          createdBy: k.createdBy,
          createdAt: k.createdAt
        }));
        return sendJson(res, 200, { apiKeys: safeKeys });
      }

      if (method === 'POST' && pathname === '/api/v1/api-keys') {
        requireRole(keyRecord, ['admin']);
        const body = await readJsonBody(req);
        const created = store.createApiKey({
          name: body.name || `${body.role || 'service_engineer'} key`,
          role: body.role || 'service_engineer',
          allowedServiceSlugs: body.allowedServiceSlugs || null,
          createdBy: actor
        });
        return sendJson(res, 201, {
          apiKey: {
            id: created.record.id,
            name: created.record.name,
            role: created.record.role,
            prefix: created.record.prefix,
            allowedServiceSlugs: created.record.allowedServiceSlugs,
            rawKey: created.rawKey
          }
        });
      }

      const revokeKeyMatch = /^\/api\/v1\/api-keys\/([a-z0-9_]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && revokeKeyMatch) {
        requireRole(keyRecord, ['admin']);
        const rec = store.revokeApiKey(revokeKeyMatch[1], actor);
        if (!rec) return sendJson(res, 404, { error: 'API key not found', code: 'API_KEY_NOT_FOUND' });
        return sendJson(res, 200, { revoked: true, keyId: rec.id });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'observer']);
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
          webhooks: list,
          deliveries: store.state.webhookDeliveries.slice(-40).reverse()
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        requireRole(keyRecord, ['admin', 'sre_lead']);
        const body = await readJsonBody(req);
        const wh = registerWebhook(store, {
          url: body.url,
          events: body.events || ['*'],
          format: body.format || 'json',
          description: body.description || '',
          allowLocalTestWebhooks,
          actor
        });
        return sendJson(res, 201, { webhook: wh });
      }

      const whRotateMatch = /^\/api\/v1\/webhooks\/([a-z0-9_]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead']);
        const body = await readJsonBody(req);
        const wh = rotateWebhookSecret(store, whRotateMatch[1], {
          graceHours: body.graceHours || 24,
          actor
        });
        return sendJson(res, 200, { webhook: wh });
      }

      const whTestMatch = /^\/api\/v1\/webhooks\/([a-z0-9_]+)\/test$/.exec(pathname);
      if (method === 'POST' && whTestMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead']);
        const wh = store.state.webhooks.find((w) => w.id === whTestMatch[1]);
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found', code: 'WEBHOOK_NOT_FOUND' });
        const dlv = await deliverToWebhook(
          store,
          wh,
          'sloforge.test',
          { message: 'SLOForge webhook verification ping', workspace: store.state.workspace.name },
          { allowLocalTestWebhooks }
        );
        return sendJson(res, 200, { delivery: dlv });
      }

      const whReplayMatch = /^\/api\/v1\/webhooks\/deliveries\/([a-z0-9_]+)\/replay$/.exec(pathname);
      if (method === 'POST' && whReplayMatch) {
        requireRole(keyRecord, ['admin', 'sre_lead']);
        const dlv = await replayWebhookDelivery(store, whReplayMatch[1], { allowLocalTestWebhooks });
        return sendJson(res, 200, { delivery: dlv });
      }

      // Exports (BOM CSV + A4 HTML)
      if (method === 'GET' && pathname === '/api/v1/exports/slos.csv') {
        return sendText(res, 200, exportSlosCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sloforge-slos.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/alerts.csv') {
        return sendText(res, 200, exportAlertsCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sloforge-burn-alerts.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/sla-contracts.csv') {
        return sendText(res, 200, exportSlaContractsCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sloforge-sla-contracts.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/audit-log.csv') {
        requireRole(keyRecord, ['admin', 'sre_lead', 'vp_engineering', 'observer']);
        return sendText(res, 200, exportAuditLogCsv(store), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sloforge-audit-log.csv"'
        });
      }
      if (method === 'GET' && pathname === '/api/v1/exports/reliability-pack.html') {
        return sendText(res, 200, exportReliabilityPackHtml(store), 'text/html; charset=utf-8');
      }

      // Audit Log & Integrity Verification
      if (method === 'GET' && pathname === '/api/v1/audit/log') {
        const limit = Math.max(1, Math.min(500, Number(urlObj.searchParams.get('limit')) || 100));
        return sendJson(res, 200, {
          entries: store.state.auditLog.slice(-limit).reverse(),
          verification: store.verifyAuditChain()
        });
      }

      if (method === 'GET' && pathname === '/api/v1/audit/verify') {
        return sendJson(res, 200, store.verifyAuditChain());
      }

      return sendJson(res, 404, { error: 'Endpoint not found', code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR'
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, 500, { error: err.message || 'Unexpected error', code: 'UNHANDLED_ERROR' });
    });
  });

  return {
    server,
    store,
    sseHub,
    bootstrapInfo,
    close: () =>
      new Promise((resolve) => {
        sseHub.closeAll();
        server.close(() => resolve());
      })
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4949);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.server.listen(port, host, () => {
    // eslint-disable-next-line no-console
    console.log(`SLOForge listening on http://${host}:${port}`);
    if (app.bootstrapInfo && app.bootstrapInfo.adminApiKey) {
      // eslint-disable-next-line no-console
      console.log(`Bootstrap Admin API Key: ${app.bootstrapInfo.adminApiKey}`);
      if (app.bootstrapInfo.demoPortalPin) {
        // eslint-disable-next-line no-console
        console.log(`Demo Customer Portal PIN: ${app.bootstrapInfo.demoPortalPin}`);
      }
    }
  });
}

module.exports = { createApp };
