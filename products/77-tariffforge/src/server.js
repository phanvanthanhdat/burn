'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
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
  HS_CATALOG,
  classifyProduct,
  lintSkuClassification,
  createSkuClassification,
  approveSkuClassification,
} = require('./classifier-engine');
const {
  FTA_AGREEMENTS,
  evaluateRulesOfOrigin,
  createOriginAssessment,
  certifyOriginCertificate,
} = require('./origin-engine');
const {
  DESTINATION_RULES,
  simulateLandedCost,
  compareSourcingCorridors,
  createShipmentEntry,
  certifyShipmentEntry,
} = require('./landed-cost-engine');
const {
  computePortfolioSummary,
  evaluateCustomsGate,
  createWaiver,
  approveWaiver,
  toggleAuditFreeze,
  runPostureRadar,
  createBrokerInvite,
  authenticateBrokerInvite,
  revokeBrokerSession,
  getBrokerPortalView,
  submitBrokerQuery,
  answerBrokerQuery,
} = require('./governance-engine');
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
  exportClassificationsCsv,
  exportOriginCertsCsv,
  exportLandedCostCsv,
  exportCustomsDossierHtml,
} = require('./exporters');
const { SseHub } = require('./sse-hub');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', STRICT_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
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

function sendBuffer(res, status, contentType, buf, extraHeaders = {}) {
  setSecurityHeaders(res);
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
        const err = new Error('Request payload too large');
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function authenticateRequest(req, state, urlObj) {
  let token = '';
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (req.headers['x-api-key']) {
    token = String(req.headers['x-api-key']).trim();
  } else if (urlObj.searchParams.get('apiKey')) {
    token = String(urlObj.searchParams.get('apiKey')).trim();
  }
  if (!token) return null;
  const h = hashApiKey(token);
  return (state.apiKeys || []).find((k) => k.keyHash === h) || null;
}

function requireRole(actor, allowedRoles) {
  if (!actor) {
    const err = new Error('Authentication required (Bearer API key)');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (!allowedRoles.includes(actor.role)) {
    const err = new Error(`Role ${actor.role} is not authorized for this operation`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
}

function assertImporterScope(actor, importerId) {
  if (!importerId) return;
  if (actor && Array.isArray(actor.importerIds) && actor.importerIds.length > 0) {
    if (!actor.importerIds.includes(importerId)) {
      const err = new Error(`Actor ${actor.role} cannot access importer ${importerId}`);
      err.status = 403;
      err.code = 'IMPORTER_SCOPE_FORBIDDEN';
      throw err;
    }
  }
}

function scopeFilterList(items, actor, importerIdParam = null) {
  return items.filter((item) => {
    const itemImporter = item.importerId || item.id;
    if (importerIdParam && itemImporter !== importerIdParam) return false;
    if (actor && Array.isArray(actor.importerIds) && actor.importerIds.length > 0) {
      return actor.importerIds.includes(itemImporter);
    }
    return true;
  });
}

function createServer(options = {}) {
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.PORT || 3077);
  const dataFile = options.dataFile !== undefined ? options.dataFile : process.env.TARIFFFORGE_DATA_FILE || null;
  const allowLocalhostWebhooks = Boolean(
    options.allowLocalhostWebhooks !== undefined
      ? options.allowLocalhostWebhooks
      : process.env.TARIFFFORGE_ALLOW_LOCALHOST_WEBHOOKS === 'true'
  );

  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  const metrics = {
    requestsTotal: 0,
    gateEvaluationsTotal: 0,
    simulationsTotal: 0,
  };

  function emitLive(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    const state = store.getState();
    dispatchEvent(state, eventType, payload, { allowLocalhost: allowLocalhostWebhooks })
      .then(() => store.persist())
      .catch(() => {
        // delivery failures are captured in state.webhookDeliveries
      });
  }

  function serveStatic(res, filePath) {
    if (!fs.existsSync(filePath)) {
      sendJson(res, 404, { error: 'Not Found', code: 'NOT_FOUND' });
      return;
    }
    const ext = path.extname(filePath);
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const buf = fs.readFileSync(filePath);
    sendBuffer(res, 200, mime, buf);
  }

  const server = http.createServer(async (req, res) => {
    metrics.requestsTotal += 1;
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method || 'GET';

    try {
      // --- PUBLIC / STATIC ROUTES ---
      if (method === 'GET' && pathname === '/') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStatic(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }
      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'TariffForge',
          version: state.meta.version,
          auditFreezeActive: Boolean(state.governance && state.governance.auditFreezeActive),
          timestamp: new Date().toISOString(),
        });
      }
      if (method === 'GET' && pathname === '/.well-known/tariffforge-keys.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }
      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const summary = computePortfolioSummary(state);
        return sendJson(res, 200, {
          product: 'TariffForge',
          readinessScore: summary.readinessScore,
          approvedSkus: summary.approvedSkus,
          certifiedOriginCerts: summary.certifiedOriginCerts,
          certifiedShipments: summary.certifiedShipments,
          totalFtaSavingsCents: summary.totalFtaSavingsCents,
          auditFreezeActive: summary.auditFreezeActive,
          jwksUrl: '/.well-known/tariffforge-keys.json',
          updatedAt: new Date().toISOString(),
        });
      }
      if (method === 'GET' && pathname === '/metrics') {
        const state = store.getState();
        const summary = computePortfolioSummary(state);
        const lines = [
          '# HELP tariffforge_requests_total Total HTTP requests handled',
          '# TYPE tariffforge_requests_total counter',
          `tariffforge_requests_total ${metrics.requestsTotal}`,
          '# HELP tariffforge_gate_evaluations_total Total customs clearance gate evaluations',
          '# TYPE tariffforge_gate_evaluations_total counter',
          `tariffforge_gate_evaluations_total ${metrics.gateEvaluationsTotal}`,
          '# HELP tariffforge_simulations_total Total landed-cost simulations run',
          '# TYPE tariffforge_simulations_total counter',
          `tariffforge_simulations_total ${metrics.simulationsTotal}`,
          '# HELP tariffforge_readiness_score Current trade compliance readiness score (0-100)',
          '# TYPE tariffforge_readiness_score gauge',
          `tariffforge_readiness_score ${summary.readinessScore}`,
          '# HELP tariffforge_duty_exposure_cents Total duty exposure across active entries in cents',
          '# TYPE tariffforge_duty_exposure_cents gauge',
          `tariffforge_duty_exposure_cents ${summary.totalDutyExposureCents}`,
          '# HELP tariffforge_fta_savings_cents Total FTA duty savings in cents',
          '# TYPE tariffforge_fta_savings_cents gauge',
          `tariffforge_fta_savings_cents ${summary.totalFtaSavingsCents}`,
          '# HELP tariffforge_cbam_liability_cents Total EU CBAM carbon surcharge liability in cents',
          '# TYPE tariffforge_cbam_liability_cents gauge',
          `tariffforge_cbam_liability_cents ${summary.totalCbamLiabilityCents}`,
        ];
        return sendBuffer(res, 200, 'text/plain; version=0.0.4; charset=utf-8', Buffer.from(`${lines.join('\n')}\n`, 'utf8'));
      }

      // --- PUBLIC ZERO-LEAKAGE BROKER PORTAL ROUTES ---
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((s) => authenticateBrokerInvite(s, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }
      if (method === 'GET' && pathname === '/api/portal/view') {
        const portalToken =
          (req.headers['x-portal-token'] && String(req.headers['x-portal-token'])) ||
          ((req.headers.authorization || '').startsWith('Bearer ') ? req.headers.authorization.slice(7).trim() : '');
        const view = getBrokerPortalView(store.getState(), portalToken);
        return sendJson(res, 200, view);
      }
      if (method === 'POST' && pathname === '/api/portal/queries') {
        const portalToken =
          (req.headers['x-portal-token'] && String(req.headers['x-portal-token'])) ||
          ((req.headers.authorization || '').startsWith('Bearer ') ? req.headers.authorization.slice(7).trim() : '');
        const body = await readJsonBody(req);
        const query = store.mutate((s) => submitBrokerQuery(s, portalToken, body));
        emitLive('broker.query_submitted', { queryId: query.id, importerId: query.importerId, subject: query.subject });
        return sendJson(res, 201, query);
      }

      // --- AUTHENTICATED API ROUTES ---
      const state = store.getState();
      const actor = authenticateRequest(req, state, urlObj);
      const ALL_ROLES = ['ADMIN', 'TRADE_OFFICER', 'CLASSIFIER', 'SUPPLY_OPS', 'EXTERNAL_BROKER', 'ENTITY_OBSERVER'];
      const WRITE_OPS = ['ADMIN', 'TRADE_OFFICER', 'CLASSIFIER', 'SUPPLY_OPS'];
      const APPROVER_ROLES = ['ADMIN', 'TRADE_OFFICER'];

      if (method === 'GET' && pathname === '/api/me') {
        requireRole(actor, ALL_ROLES);
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          email: actor.email,
          role: actor.role,
          importerIds: actor.importerIds,
        });
      }

      if (method === 'GET' && pathname === '/api/events') {
        requireRole(actor, ALL_ROLES);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, { role: actor.role, importerIds: actor.importerIds });
        return;
      }

      if (method === 'GET' && pathname === '/api/portfolio/summary') {
        requireRole(actor, ALL_ROLES);
        const importerId = urlObj.searchParams.get('importerId') || null;
        if (importerId) assertImporterScope(actor, importerId);
        const summary = computePortfolioSummary(state, importerId, actor.importerIds);
        return sendJson(res, 200, summary);
      }

      if (method === 'GET' && pathname === '/api/importers') {
        requireRole(actor, ALL_ROLES);
        const importers = scopeFilterList(state.importers || [], actor);
        return sendJson(res, 200, { importers });
      }

      if (method === 'GET' && pathname === '/api/catalog/hs') {
        requireRole(actor, ALL_ROLES);
        return sendJson(res, 200, { catalog: HS_CATALOG, ftaAgreements: FTA_AGREEMENTS, destinationRules: DESTINATION_RULES });
      }

      // --- HS CLASSIFIER & SKU REGISTRY ---
      if (method === 'POST' && pathname === '/api/classify') {
        requireRole(actor, ALL_ROLES);
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyProduct(body));
      }

      if (method === 'POST' && pathname === '/api/skus/lint') {
        requireRole(actor, ALL_ROLES);
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintSkuClassification(body));
      }

      if (method === 'GET' && pathname === '/api/skus') {
        requireRole(actor, ALL_ROLES);
        const importerId = urlObj.searchParams.get('importerId') || null;
        if (importerId) assertImporterScope(actor, importerId);
        const skus = scopeFilterList(state.skus || [], actor, importerId);
        return sendJson(res, 200, { skus });
      }

      if (method === 'POST' && pathname === '/api/skus') {
        requireRole(actor, ['ADMIN', 'TRADE_OFFICER', 'CLASSIFIER']);
        const body = await readJsonBody(req);
        assertImporterScope(actor, body.importerId);
        const sku = store.mutate((s) => createSkuClassification(s, body, actor));
        emitLive('sku.classified', { skuId: sku.id, skuCode: sku.skuCode, hsCode: sku.hsCode, importerId: sku.importerId });
        return sendJson(res, 201, sku);
      }

      const skuApproveMatch = pathname.match(/^\/api\/skus\/([^/]+)\/approve$/);
      if (method === 'POST' && skuApproveMatch) {
        requireRole(actor, APPROVER_ROLES);
        const skuId = decodeURIComponent(skuApproveMatch[1]);
        const target = (state.skus || []).find((s) => s.id === skuId || s.skuCode === skuId);
        if (target) assertImporterScope(actor, target.importerId);
        const body = await readJsonBody(req);
        const sku = store.mutate((s) => approveSkuClassification(s, skuId, body, actor));
        emitLive('sku.approved', { skuId: sku.id, skuCode: sku.skuCode, hsCode: sku.hsCode, importerId: sku.importerId });
        return sendJson(res, 200, sku);
      }

      // --- FTA RULES OF ORIGIN & CERTIFICATES (TFCO1) ---
      if (method === 'POST' && pathname === '/api/origin/evaluate') {
        requireRole(actor, ALL_ROLES);
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateRulesOfOrigin(body));
      }

      if (method === 'GET' && pathname === '/api/origin/certificates') {
        requireRole(actor, ALL_ROLES);
        const importerId = urlObj.searchParams.get('importerId') || null;
        if (importerId) assertImporterScope(actor, importerId);
        const certificates = scopeFilterList(state.originCertificates || [], actor, importerId);
        return sendJson(res, 200, { certificates });
      }

      if (method === 'POST' && pathname === '/api/origin/certificates') {
        requireRole(actor, WRITE_OPS);
        const body = await readJsonBody(req);
        if (body.importerId) assertImporterScope(actor, body.importerId);
        const rec = store.mutate((s) => createOriginAssessment(s, body, actor));
        emitLive('origin.assessed', {
          originCertId: rec.id,
          skuCode: rec.skuCode,
          ftaCode: rec.ftaCode,
          qualifies: rec.evaluation.qualifies,
          importerId: rec.importerId,
        });
        return sendJson(res, 201, rec);
      }

      const originCertifyMatch = pathname.match(/^\/api\/origin\/certificates\/([^/]+)\/certify$/);
      if (method === 'POST' && originCertifyMatch) {
        requireRole(actor, APPROVER_ROLES);
        const certId = decodeURIComponent(originCertifyMatch[1]);
        const target = (state.originCertificates || []).find((c) => c.id === certId);
        if (target) assertImporterScope(actor, target.importerId);
        const body = await readJsonBody(req);
        const rec = store.mutate((s) => certifyOriginCertificate(s, certId, body, actor));
        emitLive('origin.certified', {
          originCertId: rec.id,
          ftaCode: rec.ftaCode,
          skuCode: rec.skuCode,
          importerId: rec.importerId,
          certKid: rec.certificate.kid,
        });
        return sendJson(res, 200, rec);
      }

      // --- LANDED-COST SIMULATOR & SHIPMENT ENTRIES (TFLC1) ---
      if (method === 'POST' && pathname === '/api/landed-cost/simulate') {
        requireRole(actor, ALL_ROLES);
        const body = await readJsonBody(req);
        metrics.simulationsTotal += 1;
        return sendJson(res, 200, simulateLandedCost(state, body));
      }

      if (method === 'POST' && pathname === '/api/landed-cost/compare') {
        requireRole(actor, ALL_ROLES);
        const body = await readJsonBody(req);
        metrics.simulationsTotal += 1;
        return sendJson(res, 200, compareSourcingCorridors(state, body));
      }

      if (method === 'GET' && pathname === '/api/shipments') {
        requireRole(actor, ALL_ROLES);
        const importerId = urlObj.searchParams.get('importerId') || null;
        if (importerId) assertImporterScope(actor, importerId);
        const shipments = scopeFilterList(state.shipments || [], actor, importerId);
        return sendJson(res, 200, { shipments });
      }

      if (method === 'POST' && pathname === '/api/shipments') {
        requireRole(actor, WRITE_OPS);
        const body = await readJsonBody(req);
        assertImporterScope(actor, body.importerId);
        const entry = store.mutate((s) => createShipmentEntry(s, body, actor));
        emitLive('shipment.created', {
          shipmentId: entry.id,
          entryNumber: entry.entryNumber,
          importerId: entry.importerId,
          totalLandedCostCents: entry.simulation.breakdownCents.totalLandedCostCents,
        });
        return sendJson(res, 201, entry);
      }

      const shipCertifyMatch = pathname.match(/^\/api\/shipments\/([^/]+)\/certify$/);
      if (method === 'POST' && shipCertifyMatch) {
        requireRole(actor, APPROVER_ROLES);
        const shipmentId = decodeURIComponent(shipCertifyMatch[1]);
        const target = (state.shipments || []).find((s) => s.id === shipmentId || s.entryNumber === shipmentId);
        if (target) assertImporterScope(actor, target.importerId);
        const body = await readJsonBody(req);
        const entry = store.mutate((s) => certifyShipmentEntry(s, shipmentId, body, actor));
        emitLive('shipment.certified', {
          shipmentId: entry.id,
          entryNumber: entry.entryNumber,
          importerId: entry.importerId,
          certKid: entry.certificate.kid,
        });
        return sendJson(res, 200, entry);
      }

      // --- CLEARANCE GATE, WAIVERS (TFWA1), AUDIT FREEZE, RADAR (TFPS1) ---
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        requireRole(actor, ALL_ROLES);
        const body = await readJsonBody(req);
        if (body.importerId) assertImporterScope(actor, body.importerId);
        metrics.gateEvaluationsTotal += 1;
        const verdict = evaluateCustomsGate(state, body);
        emitLive('gate.evaluated', {
          decision: verdict.decision,
          importerId: verdict.importerId,
          shipmentId: verdict.shipmentId,
        });
        return sendJson(res, 200, verdict);
      }

      if (method === 'GET' && pathname === '/api/waivers') {
        requireRole(actor, ALL_ROLES);
        const waivers = scopeFilterList(state.waivers || [], actor);
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requireRole(actor, WRITE_OPS);
        const body = await readJsonBody(req);
        assertImporterScope(actor, body.importerId);
        const waiver = store.mutate((s) => createWaiver(s, body, actor));
        emitLive('waiver.requested', { waiverId: waiver.id, importerId: waiver.importerId });
        return sendJson(res, 201, waiver);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        requireRole(actor, APPROVER_ROLES);
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const waiver = store.mutate((s) => approveWaiver(s, waiverId, actor));
        emitLive('waiver.approved', { waiverId: waiver.id, importerId: waiver.importerId, certKid: waiver.certificate.kid });
        return sendJson(res, 200, waiver);
      }

      if (method === 'POST' && pathname === '/api/governance/audit-freeze') {
        requireRole(actor, ['ADMIN']);
        const body = await readJsonBody(req);
        const freeze = store.mutate((s) => toggleAuditFreeze(s, body.active, body.reason, actor));
        emitLive('governance.audit_freeze', freeze);
        return sendJson(res, 200, freeze);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        requireRole(actor, APPROVER_ROLES);
        const body = await readJsonBody(req);
        if (body.force && actor.role !== 'ADMIN') {
          const err = new Error('Only ADMIN can override 24h Posture Radar cooldown');
          err.status = 403;
          err.code = 'ADMIN_REQUIRED_FOR_FORCE';
          throw err;
        }
        const snap = store.mutate((s) => runPostureRadar(s, body, actor));
        emitLive('radar.executed', { snapshotId: snap.id, readinessScore: snap.summary.readinessScore });
        return sendJson(res, 201, snap);
      }

      if (method === 'GET' && pathname === '/api/radar/snapshots') {
        requireRole(actor, ALL_ROLES);
        return sendJson(res, 200, { snapshots: state.radarSnapshots || [] });
      }

      // --- 5-YEAR CBP 19 CFR §163 AES-256-GCM VAULT ---
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        requireRole(actor, ALL_ROLES);
        const importerId = urlObj.searchParams.get('importerId') || null;
        if (importerId) assertImporterScope(actor, importerId);
        const artifacts = listVaultArtifacts(state, { importerId, importerIds: actor.importerIds });
        return sendJson(res, 200, { activeKekId: state.vault?.activeKekId || 'kek_v1', artifacts });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        requireRole(actor, WRITE_OPS);
        const body = await readJsonBody(req);
        assertImporterScope(actor, body.importerId);
        const meta = store.mutate((s) => storeVaultArtifact(s, body, actor));
        emitLive('vault.record_stored', { artifactId: meta.id, importerId: meta.importerId, category: meta.category });
        return sendJson(res, 201, meta);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        requireRole(actor, ['ADMIN', 'TRADE_OFFICER', 'CLASSIFIER', 'EXTERNAL_BROKER']);
        const artifactId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = (state.vault?.artifacts || []).find((a) => a.id === artifactId);
        if (target) assertImporterScope(actor, target.importerId);
        const body = await readJsonBody(req);
        const decrypted = store.mutate((s) => decryptVaultArtifact(s, artifactId, actor, body.reason));
        return sendJson(res, 200, decrypted);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requireRole(actor, ['ADMIN', 'TRADE_OFFICER']);
        const artifactId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const meta = store.mutate((s) => setLegalHold(s, artifactId, body.legalHold, actor, body.reason));
        return sendJson(res, 200, meta);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requireRole(actor, ['ADMIN']);
        const artifactId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const meta = store.mutate((s) => shredVaultArtifact(s, artifactId, actor, body.reason));
        return sendJson(res, 200, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireRole(actor, ['ADMIN']);
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }

      // --- EXPORTS (WIRE UTF-8 BOM CSV + XSS-SAFE A4 HTML DOSSIER) ---
      if (method === 'GET' && pathname === '/api/exports/classifications.csv') {
        requireRole(actor, ALL_ROLES);
        const buf = exportClassificationsCsv(state, actor.importerIds);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="tariffforge-classifications.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/origin-certs.csv') {
        requireRole(actor, ALL_ROLES);
        const buf = exportOriginCertsCsv(state, actor.importerIds);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="tariffforge-origin-certs.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/landed-cost.csv') {
        requireRole(actor, ALL_ROLES);
        const buf = exportLandedCostCsv(state, actor.importerIds);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="tariffforge-landed-cost.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/customs-dossier.html') {
        requireRole(actor, ALL_ROLES);
        const importerId = urlObj.searchParams.get('importerId') || null;
        if (importerId) assertImporterScope(actor, importerId);
        const html = exportCustomsDossierHtml(state, importerId, actor.importerIds);
        return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
      }

      // --- BROKER PORTAL ADMIN & QUERIES ---
      if (method === 'GET' && pathname === '/api/broker/invites') {
        requireRole(actor, APPROVER_ROLES);
        const invites = (state.brokerInvites || []).map((i) => ({
          id: i.id,
          brokerFirm: i.brokerFirm,
          brokerEmail: i.brokerEmail,
          importerIds: i.importerIds,
          active: i.active,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/broker/invites') {
        requireRole(actor, APPROVER_ROLES);
        const body = await readJsonBody(req);
        const inv = store.mutate((s) => createBrokerInvite(s, body, actor));
        return sendJson(res, 201, inv);
      }

      if (method === 'POST' && pathname === '/api/broker/sessions/revoke') {
        requireRole(actor, APPROVER_ROLES);
        const body = await readJsonBody(req);
        const result = store.mutate((s) => revokeBrokerSession(s, body.jti, actor));
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/broker/queries') {
        requireRole(actor, ALL_ROLES);
        const queries = scopeFilterList(state.brokerQueries || [], actor);
        return sendJson(res, 200, { queries });
      }

      const queryAnswerMatch = pathname.match(/^\/api\/broker\/queries\/([^/]+)\/answer$/);
      if (method === 'POST' && queryAnswerMatch) {
        requireRole(actor, APPROVER_ROLES);
        const queryId = decodeURIComponent(queryAnswerMatch[1]);
        const body = await readJsonBody(req);
        const query = store.mutate((s) => answerBrokerQuery(s, queryId, body.response, actor));
        emitLive('broker.query_answered', { queryId: query.id, importerId: query.importerId });
        return sendJson(res, 200, query);
      }

      // --- WEBHOOKS, KEYS & AUDIT CHAIN ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(actor, APPROVER_ROLES);
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map((w) => ({
            id: w.id,
            url: w.url,
            events: w.events,
            importerId: w.importerId,
            active: w.active,
            hasPreviousSecret: Boolean(w.previousSecret),
            createdAt: w.createdAt,
          })),
          deliveries: state.webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(actor, ['ADMIN']);
        const body = await readJsonBody(req);
        const wh = store.mutate((s) => registerWebhook(s, body, actor, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, wh);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(actor, ['ADMIN']);
        const whId = decodeURIComponent(whRotateMatch[1]);
        const rotated = store.mutate((s) => rotateWebhookSecret(s, whId, actor));
        return sendJson(res, 200, rotated);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireRole(actor, ['ADMIN']);
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(state, deliveryId, actor, { allowLocalhost: allowLocalhostWebhooks });
        store.persist();
        return sendJson(res, 200, delivery);
      }

      if (method === 'POST' && pathname === '/api/security/keys/rotate') {
        requireRole(actor, ['ADMIN']);
        const rotated = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, rotated);
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireRole(actor, ALL_ROLES);
        const body = await readJsonBody(req);
        const verified = verifyCertificateWithJwks(body.token, getJwks(state), body.expectedPrefix || null);
        return sendJson(res, 200, verified);
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireRole(actor, ALL_ROLES);
        return sendJson(res, 200, verifyAuditChain(state.auditLog));
      }

      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(actor, ALL_ROLES);
        const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit') || 50)));
        const filtered = (state.auditLog || []).filter((entry) => {
          if (actor.importerIds && entry.importerId && !actor.importerIds.includes(entry.importerId)) {
            return false;
          }
          return true;
        });
        return sendJson(res, 200, {
          chain: verifyAuditChain(state.auditLog),
          entries: filtered.slice(-limit).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = Number(err.status || 500);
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
    get state() {
      return store.getState();
    },
    start(listenPort = port) {
      return new Promise((resolve) => {
        server.listen(listenPort, '127.0.0.1', () => {
          const addr = server.address();
          resolve({ port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
        });
      });
    },
    stop() {
      sseHub.closeAll();
      return new Promise((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const app = createServer();
  app.start().then(({ port, baseUrl }) => {
    process.stdout.write(`TariffForge Studio listening on ${baseUrl} (port ${port})\n`);
  });
}

module.exports = { createServer };
