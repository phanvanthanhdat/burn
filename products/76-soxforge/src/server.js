'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  hashApiKey,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  verifyAuditChain,
} = require('./security');
const {
  getPeriodMateriality,
  setPeriodMateriality,
  createEntity,
  createAccount,
  lintControl,
  createControl,
} = require('./scoping-engine');
const {
  computePcaobSampleSize,
  recordWalkthrough,
  reviewWalkthrough,
  recordTestRun,
  reviewTestRun,
} = require('./testing-engine');
const {
  logDeficiency,
  updateRemediation,
  verifyRemediationRetest,
  computeDeficiencyAggregation,
} = require('./deficiency-engine');
const {
  assertNotFrozenOrLocked,
  computePortfolioSummary,
  evaluateFilingGate,
  initiateSubCertification,
  approveSubCertification,
  setAuditFreeze,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  runPostureSweep,
  createAuditorPortalInvite,
  loginAuditorPortal,
  revokeAuditorPortalSession,
  getSanitizedPortalSnapshot,
  submitPortalPbcRequest,
  respondPbcRequest,
} = require('./governance-engine');
const {
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
} = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchEvent, replayDelivery } = require('./webhook-engine');
const {
  exportRcmCsv,
  exportTestingCsv,
  exportDeficienciesCsv,
  exportSox404HtmlPack,
  renderPrometheusMetrics,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function setSecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (!isWidget) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
    res.setHeader('X-Frame-Options', 'DENY');
  }
}

function sendJson(res, status, data, extraHeaders = {}) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    ...extraHeaders,
  });
  res.end(body);
}

function sendError(res, err) {
  const status = Number(err && err.status) || 500;
  const payload = {
    error: (err && err.message) || 'Internal server error',
    code: (err && err.code) || 'INTERNAL_ERROR',
  };
  if (err && err.details) payload.details = err.details;
  if (err && err.retryAfterSeconds) payload.retryAfterSeconds = err.retryAfterSeconds;
  sendJson(res, status, payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 2 * 1024 * 1024) {
        const err = new Error('Payload too large');
        err.status = 413;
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
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const bad = new Error('Invalid JSON payload');
        bad.status = 400;
        bad.code = 'INVALID_JSON';
        reject(bad);
      }
    });
    req.on('error', reject);
  });
}

function extractBearer(req) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return req.headers['x-api-key'] ? String(req.headers['x-api-key']).trim() : '';
}

function authenticateApiKey(state, req, urlObj) {
  const raw = extractBearer(req) || urlObj.searchParams.get('apiKey') || '';
  if (!raw) {
    const err = new Error('Missing API key');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  const hashed = hashApiKey(raw);
  const keyRec = (state.apiKeys || []).find((k) => k.active && k.keyHash === hashed);
  if (!keyRec) {
    const err = new Error('Invalid or inactive API key');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  return keyRec;
}

function requireRole(actor, allowedRoles) {
  if (!allowedRoles.includes(actor.role)) {
    const err = new Error(`Role '${actor.role}' is not permitted for this operation`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function assertEntityAccess(actor, entityId) {
  if (Array.isArray(actor.entityIds) && actor.entityIds.length > 0 && entityId && !actor.entityIds.includes(entityId)) {
    const err = new Error(`Entity '${entityId}' is outside API key scope`);
    err.status = 403;
    err.code = 'ENTITY_SCOPE_FORBIDDEN';
    throw err;
  }
}

function serveStaticFile(res, filePath, isWidget = false) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const data = fs.readFileSync(filePath);
  setSecurityHeaders(res, isWidget);
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': data.length,
  });
  res.end(data);
}

function createServer(options = {}) {
  const dataFile = options.dataFile || process.env.SOXFORGE_DATA_FILE || null;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.SOXFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true');
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  async function emitDomainEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    const results = await dispatchEvent(store.getState(), eventType, payload, { allowLocalhost: allowLocalhostWebhooks });
    if (results.length > 0) store.persist();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = urlObj.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // === Public Static & Discovery Endpoints ===
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'styles.css'));
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'app.js'));
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.js'));
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'widget.js'), true);
      }

      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'soxforge',
          version: '1.0.0',
          activePeriod: store.getState().activePeriod,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/soxforge-keys.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const period = urlObj.searchParams.get('period') || store.getState().activePeriod || '2026-FY';
        const body = renderPrometheusMetrics(store.getState(), period);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
          'Content-Length': Buffer.byteLength(body, 'utf8'),
        });
        res.end(body);
        return;
      }

      // Public sanitized trust badge endpoint for 1-line Shadow-DOM widget
      if (method === 'GET' && pathname === '/api/public/posture') {
        const period = urlObj.searchParams.get('period') || store.getState().activePeriod || '2026-FY';
        const summary = computePortfolioSummary(store.getState(), period);
        return sendJson(
          res,
          200,
          {
            organization: store.getState().organization?.name || 'SOXForge Enterprise',
            period,
            icfrReadinessScore: summary.icfrReadinessScore,
            icfrOpinion: summary.deficiencies.icfrOpinion,
            keyControlsCount: summary.keyControlsCount,
            toeEffectivePct: summary.toeEffectivePct,
            periodLocked: summary.periodLocked,
            openMaterialWeaknesses: summary.deficiencies.totalEffectiveMaterialWeaknesses,
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // === Zero-Leakage PIN-Gated External Big-4 Auditor Portal API ===
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => loginAuditorPortal(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }
      if (method === 'GET' && pathname === '/api/portal/snapshot') {
        const portalToken = extractBearer(req);
        const snap = getSanitizedPortalSnapshot(store.getState(), portalToken);
        return sendJson(res, 200, snap);
      }
      if (method === 'POST' && pathname === '/api/portal/pbc') {
        const portalToken = extractBearer(req);
        const body = await readJsonBody(req);
        const pbc = store.mutate((st) => submitPortalPbcRequest(st, portalToken, body));
        await emitDomainEvent('pbc.submitted', { pbcId: pbc.id, entityId: pbc.entityId, controlId: pbc.controlId });
        return sendJson(res, 201, pbc);
      }

      // === Authenticated Internal API ===
      const state = store.getState();
      const actor = authenticateApiKey(state, req, urlObj);
      const entityScope = Array.isArray(actor.entityIds) && actor.entityIds.length > 0 ? actor.entityIds : null;

      // SSE Live Stream
      if (method === 'GET' && pathname === '/api/events') {
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, { actorId: actor.id, role: actor.role, entityIds: entityScope });
        return;
      }

      // Auth profile
      if (method === 'GET' && pathname === '/api/me') {
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          email: actor.email,
          role: actor.role,
          entityIds: actor.entityIds,
        });
      }

      // Portfolio summary
      if (method === 'GET' && pathname === '/api/portfolio/summary') {
        const period = urlObj.searchParams.get('period') || state.activePeriod || '2026-FY';
        const filterEntity = urlObj.searchParams.get('entityId');
        let scope = entityScope;
        if (filterEntity) {
          assertEntityAccess(actor, filterEntity);
          scope = [filterEntity];
        }
        return sendJson(res, 200, computePortfolioSummary(state, period, scope));
      }

      // Materiality
      if (method === 'GET' && pathname === '/api/materiality') {
        const period = urlObj.searchParams.get('period') || state.activePeriod || '2026-FY';
        return sendJson(res, 200, getPeriodMateriality(state, period));
      }
      if (method === 'POST' && pathname === '/api/materiality') {
        requireRole(actor, ['admin', 'cfo_approver']);
        const body = await readJsonBody(req);
        assertNotFrozenOrLocked(state, body.period || state.activePeriod);
        const mat = store.mutate((st) => setPeriodMateriality(st, body, actor));
        await emitDomainEvent('materiality.updated', { period: mat.period, overallMaterialityCents: mat.overallMaterialityCents });
        return sendJson(res, 200, mat);
      }

      // Entities
      if (method === 'GET' && pathname === '/api/entities') {
        const list = (state.entities || []).filter((e) => !entityScope || entityScope.includes(e.id));
        return sendJson(res, 200, { entities: list });
      }
      if (method === 'POST' && pathname === '/api/entities') {
        requireRole(actor, ['admin', 'cfo_approver']);
        assertNotFrozenOrLocked(state);
        const body = await readJsonBody(req);
        const ent = store.mutate((st) => createEntity(st, body, actor));
        return sendJson(res, 201, ent);
      }

      // FSLA Accounts
      if (method === 'GET' && pathname === '/api/accounts') {
        const list = (state.accounts || []).filter((a) => !entityScope || entityScope.includes(a.entityId));
        return sendJson(res, 200, { accounts: list });
      }
      if (method === 'POST' && pathname === '/api/accounts') {
        requireRole(actor, ['admin', 'cfo_approver', 'ia_manager']);
        const body = await readJsonBody(req);
        assertEntityAccess(actor, body.entityId);
        assertNotFrozenOrLocked(state, body.period || state.activePeriod);
        const acc = store.mutate((st) => createAccount(st, body, actor));
        return sendJson(res, 201, acc);
      }

      // Controls & RCM Linter
      if (method === 'GET' && pathname === '/api/controls') {
        const list = (state.controls || []).filter((c) => !entityScope || entityScope.includes(c.entityId));
        return sendJson(res, 200, { controls: list });
      }
      if (method === 'POST' && pathname === '/api/controls/lint') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintControl(state, body));
      }
      if (method === 'POST' && pathname === '/api/controls') {
        requireRole(actor, ['admin', 'cfo_approver', 'ia_manager']);
        const body = await readJsonBody(req);
        assertEntityAccess(actor, body.entityId);
        assertNotFrozenOrLocked(state, body.period || state.activePeriod);
        const created = store.mutate((st) => createControl(st, body, actor));
        await emitDomainEvent('control.created', { controlId: created.control.id, entityId: created.control.entityId });
        return sendJson(res, 201, created);
      }

      // PCAOB AS 2201 Sample-Size Calculator
      if (method === 'POST' && pathname === '/api/sampling/calculate') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, computePcaobSampleSize(body));
      }

      // Walkthroughs (TOD)
      if (method === 'GET' && pathname === '/api/walkthroughs') {
        const list = (state.walkthroughs || []).filter((w) => !entityScope || entityScope.includes(w.entityId));
        return sendJson(res, 200, { walkthroughs: list });
      }
      if (method === 'POST' && pathname === '/api/walkthroughs') {
        requireRole(actor, ['admin', 'ia_manager', 'control_owner']);
        const body = await readJsonBody(req);
        const ctl = (state.controls || []).find((c) => c.id === body.controlId);
        if (ctl) assertEntityAccess(actor, ctl.entityId);
        assertNotFrozenOrLocked(state, body.period || (ctl && ctl.period) || state.activePeriod);
        const wt = store.mutate((st) => recordWalkthrough(st, body, actor));
        await emitDomainEvent('walkthrough.recorded', { walkthroughId: wt.id, controlId: wt.controlId, entityId: wt.entityId });
        return sendJson(res, 201, wt);
      }
      const wtReviewMatch = pathname.match(/^\/api\/walkthroughs\/([^/]+)\/review$/);
      if (method === 'POST' && wtReviewMatch) {
        requireRole(actor, ['admin', 'ia_manager', 'cfo_approver']);
        const wtId = decodeURIComponent(wtReviewMatch[1]);
        const existing = (state.walkthroughs || []).find((w) => w.id === wtId);
        if (existing) {
          assertEntityAccess(actor, existing.entityId);
          assertNotFrozenOrLocked(state, existing.period);
        }
        const body = await readJsonBody(req);
        const wt = store.mutate((st) => reviewWalkthrough(st, wtId, body, actor));
        await emitDomainEvent('walkthrough.certified', { walkthroughId: wt.id, controlId: wt.controlId, entityId: wt.entityId });
        return sendJson(res, 200, wt);
      }

      // Operating Effectiveness Tests (TOE)
      if (method === 'GET' && pathname === '/api/tests') {
        const list = (state.testRuns || []).filter((t) => !entityScope || entityScope.includes(t.entityId));
        return sendJson(res, 200, { testRuns: list });
      }
      if (method === 'POST' && pathname === '/api/tests') {
        requireRole(actor, ['admin', 'ia_manager']);
        const body = await readJsonBody(req);
        const ctl = (state.controls || []).find((c) => c.id === body.controlId);
        if (ctl) assertEntityAccess(actor, ctl.entityId);
        assertNotFrozenOrLocked(state, body.period || (ctl && ctl.period) || state.activePeriod);
        const run = store.mutate((st) => recordTestRun(st, body, actor));
        await emitDomainEvent('test_run.recorded', { testRunId: run.id, controlId: run.controlId, entityId: run.entityId, conclusion: run.conclusion });
        return sendJson(res, 201, run);
      }
      const toeReviewMatch = pathname.match(/^\/api\/tests\/([^/]+)\/review$/);
      if (method === 'POST' && toeReviewMatch) {
        requireRole(actor, ['admin', 'ia_manager', 'cfo_approver']);
        const runId = decodeURIComponent(toeReviewMatch[1]);
        const existing = (state.testRuns || []).find((t) => t.id === runId);
        if (existing) {
          assertEntityAccess(actor, existing.entityId);
          assertNotFrozenOrLocked(state, existing.period);
        }
        const body = await readJsonBody(req);
        const run = store.mutate((st) => reviewTestRun(st, runId, body, actor));
        await emitDomainEvent('test_run.certified', { testRunId: run.id, controlId: run.controlId, entityId: run.entityId, conclusion: run.conclusion });
        return sendJson(res, 200, run);
      }

      // Deficiencies & Materiality Aggregation
      if (method === 'GET' && pathname === '/api/deficiencies') {
        const period = urlObj.searchParams.get('period') || state.activePeriod || '2026-FY';
        const list = (state.deficiencies || []).filter((d) => (!period || d.period === period) && (!entityScope || entityScope.includes(d.entityId)));
        const aggregation = computeDeficiencyAggregation(state, period, entityScope);
        return sendJson(res, 200, { deficiencies: list, aggregation });
      }
      if (method === 'POST' && pathname === '/api/deficiencies') {
        requireRole(actor, ['admin', 'ia_manager', 'cfo_approver']);
        const body = await readJsonBody(req);
        const ctl = (state.controls || []).find((c) => c.id === body.controlId);
        if (ctl) assertEntityAccess(actor, ctl.entityId);
        assertNotFrozenOrLocked(state, body.period || (ctl && ctl.period) || state.activePeriod);
        const def = store.mutate((st) => logDeficiency(st, body, actor));
        await emitDomainEvent('deficiency.logged', { deficiencyId: def.id, controlId: def.controlId, entityId: def.entityId, severity: def.severity });
        return sendJson(res, 201, def);
      }
      const defRemMatch = pathname.match(/^\/api\/deficiencies\/([^/]+)\/remediation$/);
      if (method === 'POST' && defRemMatch) {
        requireRole(actor, ['admin', 'ia_manager', 'control_owner']);
        const defId = decodeURIComponent(defRemMatch[1]);
        const existing = (state.deficiencies || []).find((d) => d.id === defId);
        if (existing) {
          assertEntityAccess(actor, existing.entityId);
          assertNotFrozenOrLocked(state, existing.period);
        }
        const body = await readJsonBody(req);
        const def = store.mutate((st) => updateRemediation(st, defId, body, actor));
        return sendJson(res, 200, def);
      }
      const defVerifyMatch = pathname.match(/^\/api\/deficiencies\/([^/]+)\/verify-retest$/);
      if (method === 'POST' && defVerifyMatch) {
        requireRole(actor, ['admin', 'ia_manager', 'cfo_approver']);
        const defId = decodeURIComponent(defVerifyMatch[1]);
        const existing = (state.deficiencies || []).find((d) => d.id === defId);
        if (existing) {
          assertEntityAccess(actor, existing.entityId);
          assertNotFrozenOrLocked(state, existing.period);
        }
        const body = await readJsonBody(req);
        const def = store.mutate((st) => verifyRemediationRetest(st, defId, body, actor));
        await emitDomainEvent('deficiency.remediated', { deficiencyId: def.id, controlId: def.controlId, entityId: def.entityId });
        return sendJson(res, 200, def);
      }

      // SOX §302 / §404 Sub-Certifications & Period Lock
      if (method === 'GET' && pathname === '/api/subcertifications') {
        return sendJson(res, 200, {
          subCertifications: state.subCertifications || [],
          lockedPeriods: (state.governance && state.governance.lockedPeriods) || [],
        });
      }
      if (method === 'POST' && pathname === '/api/subcertifications') {
        requireRole(actor, ['admin', 'ia_manager', 'control_owner', 'cfo_approver']);
        const body = await readJsonBody(req);
        const sub = store.mutate((st) => initiateSubCertification(st, body, actor));
        return sendJson(res, 201, sub);
      }
      const subApproveMatch = pathname.match(/^\/api\/subcertifications\/([^/]+)\/approve$/);
      if (method === 'POST' && subApproveMatch) {
        requireRole(actor, ['admin', 'cfo_approver']);
        const subId = decodeURIComponent(subApproveMatch[1]);
        const body = await readJsonBody(req);
        const sub = store.mutate((st) => approveSubCertification(st, subId, body, actor));
        await emitDomainEvent('subcert.certified', { subCertificationId: sub.id, period: sub.period, assertionType: sub.assertionType });
        return sendJson(res, 200, sub);
      }

      // Global SEC/PCAOB Audit Freeze
      if (method === 'POST' && pathname === '/api/governance/audit-freeze') {
        requireRole(actor, ['admin', 'cfo_approver']);
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setAuditFreeze(st, body.active, body.reason, actor));
        await emitDomainEvent('governance.audit_freeze', freeze);
        return sendJson(res, 200, freeze);
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const list = (state.waivers || []).filter((w) => !entityScope || entityScope.includes(w.entityId));
        return sendJson(res, 200, { waivers: list });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requireRole(actor, ['admin', 'ia_manager', 'control_owner']);
        const body = await readJsonBody(req);
        const ctl = (state.controls || []).find((c) => c.id === body.controlId);
        if (ctl) assertEntityAccess(actor, ctl.entityId);
        const w = store.mutate((st) => requestWaiver(st, body, actor));
        return sendJson(res, 201, w);
      }
      const wApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wApproveMatch) {
        requireRole(actor, ['admin', 'cfo_approver']);
        const w = store.mutate((st) => approveWaiver(st, decodeURIComponent(wApproveMatch[1]), actor));
        await emitDomainEvent('waiver.approved', { waiverId: w.id, controlId: w.controlId, entityId: w.entityId });
        return sendJson(res, 200, w);
      }
      const wRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && wRevokeMatch) {
        requireRole(actor, ['admin', 'cfo_approver']);
        const body = await readJsonBody(req);
        const w = store.mutate((st) => revokeWaiver(st, decodeURIComponent(wRevokeMatch[1]), body.reason, actor));
        return sendJson(res, 200, w);
      }

      // SOX 404 Filing / ERP Close Gate
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const body = await readJsonBody(req);
        const period = body.period || state.activePeriod || '2026-FY';
        const verdict = evaluateFilingGate(state, period, { requireSubCertification: Boolean(body.requireSubCertification) });
        return sendJson(res, 200, verdict);
      }

      // 24h-Cooldown ICFR Posture Radar
      if (method === 'GET' && pathname === '/api/radar/sweeps') {
        return sendJson(res, 200, {
          lastRunAt: state.radar?.lastRunAt || null,
          sweeps: state.radar?.sweeps || [],
        });
      }
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRole(actor, ['admin', 'cfo_approver', 'ia_manager']);
        const body = await readJsonBody(req);
        if (body.force) requireRole(actor, ['admin']);
        const sweep = store.mutate((st) => runPostureSweep(st, body, actor));
        await emitDomainEvent('radar.sweep_completed', { sweepId: sweep.id, score: sweep.icfrReadinessScore });
        return sendJson(res, 200, sweep);
      }

      // AES-256-GCM 7-Year Workpaper Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const list = listVaultArtifacts(state, {
          entityIds: entityScope,
          controlId: urlObj.searchParams.get('controlId') || null,
        });
        return sendJson(res, 200, { activeKekId: state.vault?.activeKekId || 'kek_v1', artifacts: list });
      }
      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        requireRole(actor, ['admin', 'ia_manager', 'control_owner']);
        const body = await readJsonBody(req);
        assertEntityAccess(actor, body.entityId);
        const art = store.mutate((st) => storeVaultArtifact(st, body, actor));
        return sendJson(res, 201, art);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requireRole(actor, ['admin', 'cfo_approver', 'ia_manager', 'external_auditor']);
        const artId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = (state.vault?.artifacts || []).find((a) => a.id === artId);
        if (target) assertEntityAccess(actor, target.entityId);
        const body = await readJsonBody(req);
        const plain = store.mutate((st) => decryptVaultArtifact(st, artId, actor, body.reason));
        return sendJson(res, 200, plain);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requireRole(actor, ['admin', 'cfo_approver']);
        const artId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setLegalHold(st, artId, body.legalHold, actor, body.reason));
        return sendJson(res, 200, updated);
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requireRole(actor, ['admin']);
        const artId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const shredded = store.mutate((st) => shredVaultArtifact(st, artId, actor, body.reason));
        return sendJson(res, 200, shredded);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRole(actor, ['admin']);
        const rot = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, rot);
      }

      // Portal Invite Management & PBC Responses
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireRole(actor, ['admin', 'cfo_approver', 'ia_manager']);
        const safe = (state.portalInvites || []).map((i) => ({
          id: i.id,
          firmName: i.firmName,
          auditorEmail: i.auditorEmail,
          period: i.period,
          entityIds: i.entityIds,
          active: i.active,
          sessionCount: (i.issuedJtis || []).length,
          createdBy: i.createdBy,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites: safe });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requireRole(actor, ['admin', 'cfo_approver']);
        const body = await readJsonBody(req);
        const inv = store.mutate((st) => createAuditorPortalInvite(st, body, actor));
        return sendJson(res, 201, inv);
      }
      const portalRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        requireRole(actor, ['admin', 'cfo_approver']);
        const body = await readJsonBody(req);
        const resRev = store.mutate((st) => revokeAuditorPortalSession(st, decodeURIComponent(portalRevokeMatch[1]), body.jti || null, actor));
        return sendJson(res, 200, resRev);
      }
      if (method === 'GET' && pathname === '/api/pbc') {
        const list = (state.pbcRequests || []).filter((p) => !entityScope || !p.entityId || entityScope.includes(p.entityId));
        return sendJson(res, 200, { pbcRequests: list });
      }
      const pbcRespMatch = pathname.match(/^\/api\/pbc\/([^/]+)\/respond$/);
      if (method === 'POST' && pbcRespMatch) {
        requireRole(actor, ['admin', 'ia_manager', 'control_owner', 'cfo_approver']);
        const body = await readJsonBody(req);
        const pbc = store.mutate((st) => respondPbcRequest(st, decodeURIComponent(pbcRespMatch[1]), body.response, actor));
        return sendJson(res, 200, pbc);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(actor, ['admin', 'cfo_approver', 'ia_manager']);
        const safe = (state.webhooks || []).map((w) => ({
          id: w.id,
          url: w.url,
          events: w.events,
          entityId: w.entityId,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          rotatedAt: w.rotatedAt,
          createdAt: w.createdAt,
        }));
        return sendJson(res, 200, { webhooks: safe, deliveries: state.webhookDeliveries || [] });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(actor, ['admin']);
        const body = await readJsonBody(req);
        const wh = store.mutate((st) => registerWebhook(st, body, actor, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, wh);
      }
      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotMatch) {
        requireRole(actor, ['admin']);
        const rot = store.mutate((st) => rotateWebhookSecret(st, decodeURIComponent(whRotMatch[1]), actor));
        return sendJson(res, 200, rot);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRole(actor, ['admin']);
        const dlv = await replayDelivery(state, decodeURIComponent(whReplayMatch[1]), actor, { allowLocalhost: allowLocalhostWebhooks });
        store.persist();
        return sendJson(res, 200, dlv);
      }

      // Security: JWKS rotation, offline cert verify, audit chain verify
      if (method === 'POST' && pathname === '/api/security/rotate-keys') {
        requireRole(actor, ['admin']);
        const rotated = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, rotated);
      }
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateWithJwks(body.token, getJwks(state), body.expectedPrefix || null));
      }
      if (method === 'GET' && pathname === '/api/audit-log') {
        const logs = (state.auditLog || []).filter((l) => !entityScope || !l.entityId || entityScope.includes(l.entityId));
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog || []),
          entries: logs.slice(-100).reverse(),
        });
      }

      // Exports (UTF-8 BOM CSVs + XSS-Safe Printable A4 HTML)
      if (method === 'GET' && pathname === '/api/exports/rcm.csv') {
        const period = urlObj.searchParams.get('period') || null;
        const buf = exportRcmCsv(state, period, entityScope);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="soxforge-rcm.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/testing.csv') {
        const period = urlObj.searchParams.get('period') || null;
        const buf = exportTestingCsv(state, period, entityScope);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="soxforge-testing.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/deficiencies.csv') {
        const period = urlObj.searchParams.get('period') || null;
        const buf = exportDeficienciesCsv(state, period, entityScope);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="soxforge-deficiencies.csv"',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/sox404-pack.html') {
        const period = urlObj.searchParams.get('period') || state.activePeriod || '2026-FY';
        const html = exportSox404HtmlPack(state, period, entityScope);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(html, 'utf8'),
        });
        res.end(html);
        return;
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      return sendError(res, err);
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3076);
  const { server } = createServer();
  server.listen(port, '127.0.0.1', () => {
    process.stdout.write(`SOXForge v1.0.0 listening on http://127.0.0.1:${port}\n`);
  });
}

module.exports = { createServer };
