'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { createSeedState } = require('./seed');
const {
  assertNoPrototypePollution,
  hashApiKey,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  verifyPortalToken,
  verifyAuditChain,
} = require('./security');
const {
  listFactors,
  registerCustomFactor,
  calculateExactGrams,
  formatTonnes,
  getFactorByIdOrCode,
} = require('./factor-engine');
const {
  createEntity,
  recordActivity,
  registerRec,
  retireRecToPeriod,
  summarizeInventory,
} = require('./carbon-ledger-engine');
const {
  evaluateSbtiTrajectory,
  recordBaseYearStructuralChange,
  createInitiative,
  registerSupplier,
  updateSupplierPrimaryData,
  summarizeSuppliers,
} = require('./target-engine');
const {
  evaluateCsrdReadiness,
  initiatePeriodLock,
  approvePeriodLock,
  requestDisclosureCertification,
  certifyDisclosure,
  requestWaiver,
  approveWaiver,
  runRadarSweep,
  hydrateRfpAnswers,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalAccess,
  buildBuyerPortalDossier,
  submitBuyerQuestion,
  evaluateRfpGate,
} = require('./assurance-engine');
const {
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportActivitiesCsv,
  exportRecsCsv,
  exportSuppliersCsv,
  exportAuditCsv,
  exportAssuranceReportHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
} = require('./exporters');
const { SseHub } = require('./sse-hub');

const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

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
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  setSecurityHeaders(res);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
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
        const err = new Error('Request body exceeds limit');
        err.status = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err && err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Malformed JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function extractBearer(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const alt = req.headers['x-api-key'];
  return typeof alt === 'string' ? alt.trim() : '';
}

function authenticateApiKey(state, req) {
  const raw = extractBearer(req);
  if (!raw) return null;
  const h = hashApiKey(raw);
  return (state.apiKeys || []).find((k) => k.active && k.keyHash === h) || null;
}

function requireRoles(actor, allowedRoles) {
  if (!actor) {
    const err = new Error('Authentication required (Bearer API key)');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(actor.role)) {
    const err = new Error(`Role ${actor.role} is not permitted for this action`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function enforceEntityScope(actor, entityId) {
  if (!actor || !entityId) return;
  if (Array.isArray(actor.entityIds) && actor.entityIds.length > 0) {
    if (!actor.entityIds.includes(entityId)) {
      const err = new Error(`API key is not authorized for entity ${entityId}`);
      err.status = 403;
      err.code = 'ENTITY_SCOPE_FORBIDDEN';
      throw err;
    }
  }
}

function filterByActorEntities(actor, items) {
  if (!actor || !Array.isArray(actor.entityIds) || actor.entityIds.length === 0) return items;
  return items.filter((item) => !item.entityId || actor.entityIds.includes(item.entityId));
}

function createServer(options = {}) {
  const store = new AtomicStore(options.dataFile || null, createSeedState);
  const sseHub = new SseHub();
  const webhookOptions = { allowLocalhost: Boolean(options.allowLocalhostWebhooks) };

  const ALL_ROLES = [
    'SUPER_ADMIN',
    'SUSTAINABILITY_LEAD',
    'CARBON_ANALYST',
    'ASSURANCE_REVIEWER',
    'PROCUREMENT_OPS',
    'OBSERVER',
  ];
  const WRITE_LEDGER_ROLES = ['SUPER_ADMIN', 'SUSTAINABILITY_LEAD', 'CARBON_ANALYST'];
  const ASSURANCE_ROLES = ['SUPER_ADMIN', 'SUSTAINABILITY_LEAD', 'ASSURANCE_REVIEWER'];
  const SUPPLIER_ROLES = ['SUPER_ADMIN', 'SUSTAINABILITY_LEAD', 'PROCUREMENT_OPS', 'CARBON_ANALYST'];
  const ADMIN_LEAD_ROLES = ['SUPER_ADMIN', 'SUSTAINABILITY_LEAD'];

  const emitAndWebhook = (eventType, payload) => {
    sseHub.broadcast(eventType, payload);
    const state = store.getState();
    dispatchEvent(state, eventType, payload, webhookOptions)
      .then(() => store.persist())
      .catch(() => {});
  };

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;
      const method = req.method.toUpperCase();
      const state = store.getState();

      // --- PUBLIC & WELL-KNOWN ROUTES ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'ESGForge',
          version: '1.0.0',
          entities: state.entities.length,
          activities: state.activities.length,
          auditChainValid: verifyAuditChain(state.auditLog).valid,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/esgforge-keys.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', buildPrometheusMetrics(state));
      }

      if (method === 'GET' && pathname === '/api/widget/posture') {
        const entityId = url.searchParams.get('entityId') || 'ent_us_hq';
        const period = url.searchParams.get('period') || 'FY2026';
        const rd = evaluateCsrdReadiness(state, entityId, period);
        setSecurityHeaders(res, true);
        res.setHeader('Access-Control-Allow-Origin', '*');
        const body = JSON.stringify({
          entityId: rd.entityId,
          entityName: rd.entityName,
          period: rd.period,
          status: rd.status,
          readinessScoreBps: rd.readinessScoreBps,
          totalMarketTonnes: rd.inventory.totalMarketTonnes,
          recCoverageBps: rd.inventory.recCoverageBps,
          sbtiStatus: rd.trajectory.status,
        });
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(body, 'utf8'),
        });
        return res.end(body);
      }

      // --- STATIC UI / PORTAL / WIDGET ---
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        const mapRoute =
          pathname === '/' || pathname === '/index.html'
            ? 'index.html'
            : pathname === '/portal' || pathname === '/portal.html'
              ? 'portal.html'
              : pathname.replace(/^\/+/, '');
        const resolved = path.resolve(PUBLIC_DIR, mapRoute);
        if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
          return sendJson(res, 404, { error: 'Not Found', code: 'NOT_FOUND' });
        }
        const ext = path.extname(resolved);
        const isWidget = path.basename(resolved) === 'widget.js';
        setSecurityHeaders(res, isWidget);
        if (isWidget) {
          res.setHeader('Access-Control-Allow-Origin', '*');
        }
        const content = fs.readFileSync(resolved);
        res.writeHead(200, {
          'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
          'Content-Length': content.length,
        });
        return res.end(content);
      }

      // --- EXTERNAL BUYER RFP PORTAL AUTH & ZERO-LEAKAGE ROUTES ---
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const authResult = store.mutate((s) => authenticatePortalInvite(s, body.inviteId, body.pin));
        return sendJson(res, 200, authResult);
      }

      if (pathname === '/api/portal/dossier' || pathname === '/api/portal/questions') {
        const token = extractBearer(req) || url.searchParams.get('token') || '';
        const verified = verifyPortalToken(state, token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Portal token invalid or revoked', code: verified.code });
        }
        if (method === 'GET' && pathname === '/api/portal/dossier') {
          return sendJson(res, 200, buildBuyerPortalDossier(state, verified.payload));
        }
        if (method === 'POST' && pathname === '/api/portal/questions') {
          const body = await readJsonBody(req);
          const q = store.mutate((s) => submitBuyerQuestion(s, verified.payload, body.question));
          emitAndWebhook('portal.buyer_question', { entityId: q.entityId, questionId: q.id, buyerCompany: q.buyerCompany });
          return sendJson(res, 201, q);
        }
      }

      // --- PUBLIC OFFLINE CERTIFICATE VERIFIER ---
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(state));
        return sendJson(res, result.valid ? 200 : 422, result);
      }

      // --- AUTHENTICATED API ROUTES ---
      const actor = authenticateApiKey(state, req);

      // Live SSE stream (supports ?apiKey= query param for EventSource compatibility)
      if (method === 'GET' && pathname === '/api/stream') {
        const qKey = url.searchParams.get('apiKey');
        const sseActor =
          actor ||
          (qKey ? (state.apiKeys || []).find((k) => k.active && k.keyHash === hashApiKey(qKey)) : null);
        requireRoles(sseActor, ALL_ROLES);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, { entityIds: sseActor.entityIds || [] });
        return;
      }

      requireRoles(actor, ALL_ROLES);

      // Session / Auth info
      if (method === 'GET' && pathname === '/api/me') {
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          role: actor.role,
          entityIds: actor.entityIds,
        });
      }

      // --- ENTITIES ---
      if (method === 'GET' && pathname === '/api/entities') {
        const list =
          actor.entityIds && actor.entityIds.length > 0
            ? state.entities.filter((e) => actor.entityIds.includes(e.id))
            : state.entities;
        return sendJson(res, 200, { entities: list });
      }

      if (method === 'POST' && pathname === '/api/entities') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const body = await readJsonBody(req);
        const entity = store.mutate((s) => createEntity(s, body, actor));
        emitAndWebhook('entity.created', { entityId: entity.id, name: entity.name });
        return sendJson(res, 201, entity);
      }

      // --- EMISSION FACTORS ---
      if (method === 'GET' && pathname === '/api/factors') {
        const factors = listFactors(state, {
          scope: url.searchParams.get('scope'),
          region: url.searchParams.get('region'),
          category: url.searchParams.get('category'),
        });
        return sendJson(res, 200, { factors });
      }

      if (method === 'POST' && pathname === '/api/factors') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const body = await readJsonBody(req);
        const factor = store.mutate((s) => registerCustomFactor(s, body, actor));
        emitAndWebhook('factor.registered', { factorId: factor.id, code: factor.code });
        return sendJson(res, 201, factor);
      }

      if (method === 'POST' && pathname === '/api/factors/calculate') {
        const body = await readJsonBody(req);
        const factor = getFactorByIdOrCode(state, body.factorId || body.factorCode);
        if (!factor) {
          return sendJson(res, 404, { error: 'Emission factor not found', code: 'FACTOR_NOT_FOUND' });
        }
        const grams = calculateExactGrams(body.quantity, factor.gramsPerUnit, body.equityShareBps ?? 10000);
        return sendJson(res, 200, {
          factorCode: factor.code,
          factorVersion: factor.version,
          quantity: Number(body.quantity),
          unit: factor.unit,
          equityShareBps: Number(body.equityShareBps ?? 10000),
          grams,
          tonnes: formatTonnes(grams),
        });
      }

      // --- ACTIVITIES & INVENTORY SUMMARY ---
      if (method === 'GET' && pathname === '/api/activities') {
        const entityId = url.searchParams.get('entityId');
        const period = url.searchParams.get('period');
        const scope = url.searchParams.get('scope');
        if (entityId) enforceEntityScope(actor, entityId);
        let list = filterByActorEntities(actor, state.activities);
        if (entityId) list = list.filter((a) => a.entityId === entityId);
        if (period) list = list.filter((a) => a.period === period);
        if (scope) list = list.filter((a) => a.scope === scope.toUpperCase());
        return sendJson(res, 200, { activities: list });
      }

      if (method === 'POST' && pathname === '/api/activities') {
        requireRoles(actor, WRITE_LEDGER_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const resObj = store.mutate((s) => recordActivity(s, body, actor));
        if (!resObj.deduplicated) {
          emitAndWebhook('activity.recorded', {
            entityId: resObj.activity.entityId,
            activityId: resObj.activity.id,
            scope: resObj.activity.scope,
            locationGrams: resObj.activity.locationGrams,
          });
        }
        return sendJson(res, resObj.deduplicated ? 200 : 201, resObj);
      }

      if (method === 'GET' && pathname === '/api/inventory/summary') {
        const entityId = url.searchParams.get('entityId') || (actor.entityIds && actor.entityIds[0]) || null;
        const period = url.searchParams.get('period') || 'FY2026';
        if (entityId) enforceEntityScope(actor, entityId);
        const summary = summarizeInventory(state, { entityId, period });
        return sendJson(res, 200, summary);
      }

      // --- SCOPE 2 REC / GO CERTIFICATES & RETIREMENTS ---
      if (method === 'GET' && pathname === '/api/recs') {
        const entityId = url.searchParams.get('entityId');
        if (entityId) enforceEntityScope(actor, entityId);
        let list = filterByActorEntities(actor, state.recs);
        let retirements = filterByActorEntities(actor, state.recRetirements);
        if (entityId) {
          list = list.filter((r) => r.entityId === entityId);
          retirements = retirements.filter((r) => r.entityId === entityId);
        }
        return sendJson(res, 200, { recs: list, retirements });
      }

      if (method === 'POST' && pathname === '/api/recs') {
        requireRoles(actor, WRITE_LEDGER_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const rec = store.mutate((s) => registerRec(s, body, actor));
        emitAndWebhook('rec.registered', { entityId: rec.entityId, recId: rec.id, totalKwh: rec.totalKwh });
        return sendJson(res, 201, rec);
      }

      if (method === 'POST' && pathname === '/api/recs/retire') {
        requireRoles(actor, WRITE_LEDGER_ROLES);
        const body = await readJsonBody(req);
        const recObj = state.recs.find((r) => r.id === body.recId);
        if (recObj) enforceEntityScope(actor, body.entityId || recObj.entityId);
        const result = store.mutate((s) => retireRecToPeriod(s, body, actor));
        emitAndWebhook('rec.retired', {
          entityId: result.retirement.entityId,
          recId: result.rec.id,
          kwh: result.retirement.kwh,
          period: result.retirement.period,
        });
        return sendJson(res, 201, result);
      }

      // --- SBTI TARGETS, ABATEMENT INITIATIVES, BASE-YEAR & SUPPLIERS ---
      if (method === 'GET' && pathname === '/api/targets/trajectory') {
        const entityId = url.searchParams.get('entityId') || 'ent_us_hq';
        const period = url.searchParams.get('period') || 'FY2026';
        enforceEntityScope(actor, entityId);
        const trajectory = evaluateSbtiTrajectory(state, entityId, period);
        const initiatives = state.initiatives.filter((i) => i.entityId === entityId);
        const baseYearEvents = state.baseYearEvents.filter((e) => e.entityId === entityId);
        return sendJson(res, 200, { trajectory, initiatives, baseYearEvents });
      }

      if (method === 'POST' && pathname === '/api/targets/initiatives') {
        requireRoles(actor, WRITE_LEDGER_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const init = store.mutate((s) => createInitiative(s, body, actor));
        emitAndWebhook('initiative.created', { entityId: init.entityId, initiativeId: init.id });
        return sendJson(res, 201, init);
      }

      if (method === 'POST' && pathname === '/api/targets/base-year-change') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const out = store.mutate((s) => recordBaseYearStructuralChange(s, body, actor));
        emitAndWebhook('base_year.structural_change', {
          entityId: out.event.entityId,
          recalcRequired: out.trajectory.baseYearRecalcRequired,
        });
        return sendJson(res, 201, out);
      }

      if (method === 'GET' && pathname === '/api/suppliers') {
        const entityId = url.searchParams.get('entityId') || null;
        if (entityId) enforceEntityScope(actor, entityId);
        const scopedEntity = entityId || (actor.entityIds && actor.entityIds[0]) || null;
        return sendJson(res, 200, summarizeSuppliers(state, scopedEntity));
      }

      if (method === 'POST' && pathname === '/api/suppliers') {
        requireRoles(actor, SUPPLIER_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const sup = store.mutate((s) => registerSupplier(s, body, actor));
        emitAndWebhook('supplier.registered', { entityId: sup.entityId, supplierId: sup.id });
        return sendJson(res, 201, sup);
      }

      const supPatchMatch = pathname.match(/^\/api\/suppliers\/([^/]+)\/primary-data$/);
      if (method === 'POST' && supPatchMatch) {
        requireRoles(actor, SUPPLIER_ROLES);
        const supId = supPatchMatch[1];
        const existing = state.suppliers.find((s) => s.id === supId);
        if (existing) enforceEntityScope(actor, existing.entityId);
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => updateSupplierPrimaryData(s, supId, body, actor));
        emitAndWebhook('supplier.primary_data_updated', { entityId: updated.entityId, supplierId: updated.id });
        return sendJson(res, 200, updated);
      }

      // --- CSRD / ISSB S2 READINESS, ASSURANCE LOCKS, DISCLOSURES, WAIVERS, RADAR, RFP GATE ---
      if (method === 'GET' && pathname === '/api/assurance/readiness') {
        const entityId = url.searchParams.get('entityId') || 'ent_us_hq';
        const period = url.searchParams.get('period') || 'FY2026';
        enforceEntityScope(actor, entityId);
        return sendJson(res, 200, {
          readiness: evaluateCsrdReadiness(state, entityId, period),
          periodLocks: state.periodLocks.filter((l) => l.entityId === entityId),
          disclosures: state.disclosures.filter((d) => d.entityId === entityId),
          waivers: state.waivers.filter((w) => w.entityId === entityId),
          radarSweeps: state.radarSweeps.filter((s) => s.entityId === entityId),
          rfpAnswers: hydrateRfpAnswers(state, entityId, period),
        });
      }

      if (method === 'POST' && pathname === '/api/assurance/period-locks') {
        requireRoles(actor, WRITE_LEDGER_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const lock = store.mutate((s) => initiatePeriodLock(s, body, actor));
        emitAndWebhook('period_lock.initiated', { entityId: lock.entityId, lockId: lock.id, period: lock.period });
        return sendJson(res, 201, lock);
      }

      const lockApproveMatch = pathname.match(/^\/api\/assurance\/period-locks\/([^/]+)\/approve$/);
      if (method === 'POST' && lockApproveMatch) {
        requireRoles(actor, ASSURANCE_ROLES);
        const lockId = lockApproveMatch[1];
        const existing = state.periodLocks.find((l) => l.id === lockId);
        if (existing) enforceEntityScope(actor, existing.entityId);
        const body = await readJsonBody(req);
        const lock = store.mutate((s) => approvePeriodLock(s, lockId, body, actor));
        emitAndWebhook('period_lock.assured', { entityId: lock.entityId, lockId: lock.id, period: lock.period });
        return sendJson(res, 200, lock);
      }

      if (method === 'POST' && pathname === '/api/assurance/disclosures') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const disc = store.mutate((s) => requestDisclosureCertification(s, body, actor));
        emitAndWebhook('disclosure.requested', { entityId: disc.entityId, disclosureId: disc.id });
        return sendJson(res, 201, disc);
      }

      const discCertMatch = pathname.match(/^\/api\/assurance\/disclosures\/([^/]+)\/certify$/);
      if (method === 'POST' && discCertMatch) {
        requireRoles(actor, ASSURANCE_ROLES);
        const discId = discCertMatch[1];
        const existing = state.disclosures.find((d) => d.id === discId);
        if (existing) enforceEntityScope(actor, existing.entityId);
        const body = await readJsonBody(req);
        const disc = store.mutate((s) => certifyDisclosure(s, discId, body, actor));
        emitAndWebhook('disclosure.certified', { entityId: disc.entityId, disclosureId: disc.id });
        return sendJson(res, 200, disc);
      }

      if (method === 'POST' && pathname === '/api/assurance/waivers') {
        requireRoles(actor, WRITE_LEDGER_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const waiver = store.mutate((s) => requestWaiver(s, body, actor));
        emitAndWebhook('waiver.requested', { entityId: waiver.entityId, waiverId: waiver.id });
        return sendJson(res, 201, waiver);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/assurance\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requireRoles(actor, ASSURANCE_ROLES);
        const waiverId = waiverApproveMatch[1];
        const existing = state.waivers.find((w) => w.id === waiverId);
        if (existing) enforceEntityScope(actor, existing.entityId);
        const waiver = store.mutate((s) => approveWaiver(s, waiverId, actor));
        emitAndWebhook('waiver.approved', { entityId: waiver.entityId, waiverId: waiver.id });
        return sendJson(res, 200, waiver);
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        requireRoles(actor, ASSURANCE_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId || 'ent_us_hq');
        const sweep = store.mutate((s) => runRadarSweep(s, body, actor, actor.role === 'SUPER_ADMIN'));
        emitAndWebhook('radar.sweep_executed', { entityId: sweep.entityId, sweepId: sweep.id, status: sweep.status });
        return sendJson(res, 201, sweep);
      }

      if (method === 'GET' && pathname === '/api/gate/rfp-check') {
        const entityId = url.searchParams.get('entityId') || 'ent_us_hq';
        const period = url.searchParams.get('period') || 'FY2026';
        const minReadinessBps = url.searchParams.get('minReadinessBps')
          ? Number(url.searchParams.get('minReadinessBps'))
          : 7500;
        const requireAssuredLock = url.searchParams.get('requireAssuredLock') === 'true';
        enforceEntityScope(actor, entityId);
        const gate = evaluateRfpGate(state, entityId, period, { minReadinessBps, requireAssuredLock });
        return sendJson(res, gate.allowed ? 200 : 451, gate);
      }

      // --- AES-256-GCM EVIDENCE VAULT ---
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const entityId = url.searchParams.get('entityId');
        const period = url.searchParams.get('period');
        if (entityId) enforceEntityScope(actor, entityId);
        let list = listVaultArtifacts(state, { entityId, period });
        list = filterByActorEntities(actor, list);
        return sendJson(res, 200, { activeKekId: state.vault ? state.vault.activeKekId : 'kek_v1', artifacts: list });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        requireRoles(actor, WRITE_LEDGER_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const art = store.mutate((s) => storeVaultArtifact(s, body, actor));
        emitAndWebhook('vault.artifact_stored', { entityId: art.entityId, artifactId: art.id });
        return sendJson(res, 201, art);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        requireRoles(actor, ['SUPER_ADMIN', 'SUSTAINABILITY_LEAD', 'ASSURANCE_REVIEWER', 'CARBON_ANALYST']);
        const artId = vaultDecryptMatch[1];
        const rawArt = state.vault && state.vault.artifacts.find((a) => a.id === artId);
        if (rawArt) enforceEntityScope(actor, rawArt.entityId);
        const decrypted = store.mutate((s) => decryptVaultArtifact(s, artId, actor));
        return sendJson(res, 200, decrypted);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requireRoles(actor, ASSURANCE_ROLES);
        const artId = vaultHoldMatch[1];
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => setLegalHold(s, artId, body.legalHold, actor, body.reason));
        return sendJson(res, 200, updated);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requireRoles(actor, ['SUPER_ADMIN']);
        const artId = vaultShredMatch[1];
        const body = await readJsonBody(req);
        const shredded = store.mutate((s) => shredVaultArtifact(s, artId, actor, body.reason));
        return sendJson(res, 200, shredded);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRoles(actor, ['SUPER_ADMIN']);
        const out = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, out);
      }

      // --- BUYER RFP PORTAL ADMIN INVITE MANAGEMENT ---
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireRoles(actor, ASSURANCE_ROLES);
        const invites = filterByActorEntities(actor, state.portalInvites || []).map((i) => ({
          id: i.id,
          entityId: i.entityId,
          period: i.period,
          buyerCompany: i.buyerCompany,
          buyerEmail: i.buyerEmail,
          rfpReference: i.rfpReference,
          revoked: i.revoked,
          issuedTokenCount: (i.issuedJtis || []).length,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites, buyerQuestions: state.buyerQuestions || [] });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const body = await readJsonBody(req);
        enforceEntityScope(actor, body.entityId);
        const invite = store.mutate((s) => createPortalInvite(s, body, actor));
        return sendJson(res, 201, invite);
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const body = await readJsonBody(req);
        const out = store.mutate((s) => revokePortalAccess(s, body, actor));
        return sendJson(res, 200, out);
      }

      // --- GOVERNANCE: SIGNING KEYS, WEBHOOKS, AUDIT, EXPORTS ---
      if (method === 'POST' && pathname === '/api/security/rotate-keys') {
        requireRoles(actor, ['SUPER_ADMIN']);
        const out = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, out);
      }

      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map((w) => ({
            id: w.id,
            url: w.url,
            events: w.events,
            entityId: w.entityId,
            active: w.active,
            hasPreviousSecret: Boolean(w.previousSecret),
            createdAt: w.createdAt,
          })),
          deliveries: (state.webhookDeliveries || []).slice(-30),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const body = await readJsonBody(req);
        const wh = store.mutate((s) => registerWebhook(s, body, actor, webhookOptions));
        return sendJson(res, 201, wh);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const out = store.mutate((s) => rotateWebhookSecret(s, whRotateMatch[1], actor));
        return sendJson(res, 200, out);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRoles(actor, ADMIN_LEAD_ROLES);
        const delivery = await replayDelivery(state, whReplayMatch[1], actor, webhookOptions);
        store.persist();
        return sendJson(res, 200, delivery);
      }

      if (method === 'GET' && pathname === '/api/audit') {
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog),
          entries: (state.auditLog || []).slice(-100),
        });
      }

      if (method === 'GET' && pathname === '/api/exports/activities.csv') {
        const entityId = url.searchParams.get('entityId') || (actor.entityIds && actor.entityIds[0]) || null;
        if (entityId) enforceEntityScope(actor, entityId);
        const csv = exportActivitiesCsv(state, { entityId, period: url.searchParams.get('period') });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="esgforge-activities.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/recs.csv') {
        const entityId = url.searchParams.get('entityId') || (actor.entityIds && actor.entityIds[0]) || null;
        if (entityId) enforceEntityScope(actor, entityId);
        const csv = exportRecsCsv(state, { entityId });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="esgforge-recs.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/suppliers.csv') {
        const entityId = url.searchParams.get('entityId') || (actor.entityIds && actor.entityIds[0]) || null;
        if (entityId) enforceEntityScope(actor, entityId);
        const csv = exportSuppliersCsv(state, { entityId });
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="esgforge-suppliers.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const csv = exportAuditCsv(state);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="esgforge-audit.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/assurance-report.html') {
        const entityId = url.searchParams.get('entityId') || 'ent_us_hq';
        const period = url.searchParams.get('period') || 'FY2026';
        enforceEntityScope(actor, entityId);
        const html = exportAssuranceReportHtml(state, entityId, period);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle') {
        const entityId = url.searchParams.get('entityId') || (actor.entityIds && actor.entityIds[0]) || null;
        const period = url.searchParams.get('period') || 'FY2026';
        if (entityId) enforceEntityScope(actor, entityId);
        return sendJson(res, 200, buildForensicBundle(state, entityId, period));
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err && Number.isInteger(err.status) ? err.status : 500;
      const code = (err && err.code) || 'INTERNAL_ERROR';
      return sendJson(res, status, { error: err.message || 'Internal Server Error', code });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.shutdown = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      server.close(() => resolve());
    });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4730);
  const dataFile = process.env.ESGFORGE_DATA_FILE || path.resolve(__dirname, '..', 'data', 'esgforge-state.json');
  const srv = createServer({
    dataFile,
    allowLocalhostWebhooks: process.env.ESGFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true',
  });
  srv.listen(port, () => {
    console.log(`ESGForge Carbon & CSRD Command Studio listening on http://localhost:${port}`);
  });
}

module.exports = { createServer };
