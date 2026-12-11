'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessEntityScope,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  HIPAA_ENTITY_TYPES,
  HIPAA_SAFEGUARD_FAMILIES,
  HIPAA_CONTROLS_CATALOG,
  MANDATORY_BAA_CLAUSES,
  validateNpi,
  validateEin,
  classifyHipaaEntity,
  scanForPhiIdentifiers,
  evaluateEntityControls,
  scoreSraRisk,
  lintBaaClauses,
  adjudicateBreachLoProCo,
  evaluateRestoreDrill,
  compileOcrAuditProtocolJson,
} = require('./hipaa-engine');
const {
  findEntityOrThrow,
  registerEntity,
  updateControlState,
  certifyAnnualSra,
  createRiskItem,
  closeRiskItem,
  createBaa,
  executeBaa,
  reportBreachIncident,
  adjudicateAndCertifyBreach,
  recordAccessReview,
  attestAccessReview,
  recordRestoreDrill,
  certifyRestoreDrill,
  createWaiver,
  approveWaiver,
  toggleGlobalFreeze,
  evaluateHipaaGate,
  runPostureRadar,
  createPortalInvite,
  sanitizeInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  getScopedPortalSummary,
  submitPortalRfi,
  computeOverview,
} = require('./compliance-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhookEndpoint,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportRisksCsv,
  exportBaasCsv,
  exportBreachesCsv,
  exportAuditCsv,
  exportOcrDossierHtml,
  exportPrometheusMetrics,
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...securityHeaders(),
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...securityHeaders(),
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
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const e = new Error('Invalid JSON payload');
        e.status = 400;
        e.code = 'INVALID_JSON';
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, relFile) {
  const safePath = path.normalize(path.join(PUBLIC_DIR, relFile));
  if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath)) {
    sendJson(res, 404, { error: 'Static asset not found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(safePath).toLowerCase();
  const content = fs.readFileSync(safePath);
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': content.length,
    ...securityHeaders(),
  };
  if (relFile === 'widget.js') {
    headers['Access-Control-Allow-Origin'] = '*';
  }
  res.writeHead(200, headers);
  res.end(content);
}

function createApp(options = {}) {
  const dataPath =
    options.dataPath ||
    process.env.HIPAAFORGE_DATA_PATH ||
    path.join(__dirname, '..', 'data', 'hipaaforge-state.json');
  const allowLoopbackWebhooks = Boolean(
    options.allowLoopbackWebhooks || process.env.HIPAAFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1'
  );
  const store = new AtomicStore(dataPath, createInitialState);
  const sseHub = new SseHub();

  function authenticateApiKey(req, urlObj) {
    const state = store.getState();
    const key =
      req.headers['x-api-key'] ||
      (urlObj && urlObj.searchParams.get('apiKey')) ||
      '';
    if (!key) return null;
    const found = (state.apiKeys || []).find((k) => k.key === String(key).trim());
    return found || null;
  }

  function requireAuth(req, res, urlObj, permission) {
    const actor = authenticateApiKey(req, urlObj);
    if (!actor) {
      sendJson(res, 401, { error: 'Valid X-API-Key header required', code: 'UNAUTHORIZED' });
      return null;
    }
    if (permission && !hasPermission(actor.role, permission)) {
      sendJson(res, 403, {
        error: `Role ${actor.role} lacks permission "${permission}"`,
        code: 'FORBIDDEN_ROLE',
      });
      return null;
    }
    return actor;
  }

  function authenticatePortal(req, res) {
    const authHeader = String(req.headers.authorization || '');
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : String(req.headers['x-portal-token'] || '').trim();
    const check = verifyPortalToken(store.getState(), token);
    if (!check.valid) {
      sendJson(res, 401, { error: 'Invalid or revoked portal session token', code: check.code });
      return null;
    }
    return check;
  }

  async function notifyEvent(eventName, payload, entityScope = 'ALL') {
    sseHub.broadcast(eventName, payload, entityScope);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static UI, Portal & Widget
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/styles.css', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public Infrastructure Endpoints
      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'HIPAAForge',
          version: '1.0.0',
          entities: (state.entities || []).length,
          auditEvents: (state.auditLog || []).length,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(store.getState()), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Public Zero-Leakage Posture Badge Endpoint (for widget.js)
      const pubPostureMatch = pathname.match(/^\/api\/public\/posture\/([^/]+)$/);
      if (method === 'GET' && pubPostureMatch) {
        const entityId = decodeURIComponent(pubPostureMatch[1]);
        const gate = evaluateHipaaGate(store.getState(), entityId);
        return sendJson(
          res,
          200,
          {
            entityId: gate.entityId,
            entityName: gate.entityName,
            entityType: gate.entityType,
            decision: gate.decision,
            readinessPct: gate.readinessPct,
            nprmReadinessPct: gate.nprmReadinessPct,
            sraCertified: gate.sraCertified,
            evaluatedAt: gate.evaluatedAt,
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      // Public Pure Calculators / Validators & Offline Certificate Verifier
      if (method === 'POST' && pathname === '/api/tools/validate-npi') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateNpi(body.npi));
      }
      if (method === 'POST' && pathname === '/api/tools/validate-ein') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateEin(body.ein));
      }
      if (method === 'POST' && pathname === '/api/tools/classify-entity') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyHipaaEntity(body));
      }
      if (method === 'POST' && pathname === '/api/tools/scan-phi') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, scanForPhiIdentifiers(body.text));
      }
      if (method === 'POST' && pathname === '/api/tools/loproco-simulate') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, adjudicateBreachLoProCo(body));
      }
      if (method === 'POST' && pathname === '/api/tools/lint-baa') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintBaaClauses(body));
      }
      if (method === 'POST' && pathname === '/api/tools/verify-cert') {
        const body = await readJsonBody(req);
        const jwks = body.jwks || getJwks(store.getState());
        return sendJson(res, 200, verifyCertificateOffline(body.certificate, body.expectedPrefix || null, jwks));
      }

      // External Zero-Leakage HHS OCR / Covered-Entity Portal Auth & Scoped Endpoints
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }
      if (method === 'GET' && pathname === '/api/portal/summary') {
        const check = authenticatePortal(req, res);
        if (!check) return;
        const summary = getScopedPortalSummary(store.getState(), check.payload);
        return sendJson(res, 200, summary);
      }
      if (method === 'POST' && pathname === '/api/portal/rfis') {
        const check = authenticatePortal(req, res);
        if (!check) return;
        const body = await readJsonBody(req);
        const rfi = store.mutate((st) => submitPortalRfi(st, check.payload, body));
        await notifyEvent('portal.rfi_submitted', { rfiId: rfi.id, entityId: rfi.entityId }, check.payload.entityScope);
        return sendJson(res, 201, rfi);
      }

      // SSE Real-Time Event Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, res, urlObj, 'overview:read');
        if (!actor) return;
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          ...securityHeaders(),
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Reference Catalog & Overview
      if (method === 'GET' && pathname === '/api/catalog') {
        const actor = requireAuth(req, res, urlObj, 'controls:read');
        if (!actor) return;
        return sendJson(res, 200, {
          entityTypes: HIPAA_ENTITY_TYPES,
          families: HIPAA_SAFEGUARD_FAMILIES,
          controls: HIPAA_CONTROLS_CATALOG,
          mandatoryBaaClauses: MANDATORY_BAA_CLAUSES,
        });
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, urlObj, 'overview:read');
        if (!actor) return;
        return sendJson(res, 200, computeOverview(store.getState(), actor));
      }

      // Entities, Controls, Annual SRA & OCR Audit Protocol
      if (method === 'GET' && pathname === '/api/entities') {
        const actor = requireAuth(req, res, urlObj, 'entities:read');
        if (!actor) return;
        const state = store.getState();
        const entities = (state.entities || [])
          .filter((e) => canAccessEntityScope(actor, e.entityScope))
          .map((e) => ({
            ...e,
            gate: evaluateHipaaGate(state, e.id, actor),
          }));
        return sendJson(res, 200, { entities });
      }

      if (method === 'POST' && pathname === '/api/entities') {
        const actor = requireAuth(req, res, urlObj, 'entities:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const entity = store.mutate((st) => registerEntity(st, body, actor));
        await notifyEvent('entity.registered', { entityId: entity.id, entityScope: entity.entityScope }, entity.entityScope);
        return sendJson(res, 201, entity);
      }

      const entControlsMatch = pathname.match(/^\/api\/entities\/([^/]+)\/controls$/);
      if (method === 'GET' && entControlsMatch) {
        const actor = requireAuth(req, res, urlObj, 'controls:read');
        if (!actor) return;
        const entityId = decodeURIComponent(entControlsMatch[1]);
        const state = store.getState();
        const entity = findEntityOrThrow(state, entityId, actor);
        return sendJson(res, 200, evaluateEntityControls(entity, (state.controlStates || {})[entity.id] || {}));
      }

      const entCtrlPutMatch = pathname.match(/^\/api\/entities\/([^/]+)\/controls\/(.+)$/);
      if (method === 'PUT' && entCtrlPutMatch) {
        const actor = requireAuth(req, res, urlObj, 'controls:write');
        if (!actor) return;
        const entityId = decodeURIComponent(entCtrlPutMatch[1]);
        const controlId = decodeURIComponent(entCtrlPutMatch[2]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => updateControlState(st, entityId, controlId, body, actor));
        const ent = findEntityOrThrow(store.getState(), entityId, actor);
        await notifyEvent('control.updated', { entityId, controlId, status: result.status }, ent.entityScope);
        return sendJson(res, 200, result);
      }

      const entSraMatch = pathname.match(/^\/api\/entities\/([^/]+)\/certify-sra$/);
      if (method === 'POST' && entSraMatch) {
        const actor = requireAuth(req, res, urlObj, 'sra:certify');
        if (!actor) return;
        const entityId = decodeURIComponent(entSraMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyAnnualSra(st, entityId, body, actor));
        await notifyEvent('sra.certified', { entityId, kid: result.certificate.kid }, result.entity.entityScope);
        return sendJson(res, 200, result);
      }

      const entGateMatch = pathname.match(/^\/api\/entities\/([^/]+)\/hipaa-gate$/);
      if (method === 'GET' && entGateMatch) {
        const actor = requireAuth(req, res, urlObj, 'entities:read');
        if (!actor) return;
        const entityId = decodeURIComponent(entGateMatch[1]);
        return sendJson(res, 200, evaluateHipaaGate(store.getState(), entityId, actor));
      }

      const entOcrMatch = pathname.match(/^\/api\/entities\/([^/]+)\/ocr-protocol$/);
      if (method === 'GET' && entOcrMatch) {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const entityId = decodeURIComponent(entOcrMatch[1]);
        const state = store.getState();
        const entity = findEntityOrThrow(state, entityId, actor);
        return sendJson(res, 200, compileOcrAuditProtocolJson(state, entity));
      }

      // SRA Risks
      if (method === 'GET' && pathname === '/api/risks') {
        const actor = requireAuth(req, res, urlObj, 'risks:read');
        if (!actor) return;
        const entityId = urlObj.searchParams.get('entityId');
        const risks = (store.getState().risks || []).filter((r) => {
          if (!canAccessEntityScope(actor, r.entityScope)) return false;
          if (entityId && r.entityId !== entityId) return false;
          return true;
        });
        return sendJson(res, 200, { risks });
      }
      if (method === 'POST' && pathname === '/api/risks') {
        const actor = requireAuth(req, res, urlObj, 'risks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const risk = store.mutate((st) => createRiskItem(st, body, actor));
        await notifyEvent('risk.created', { riskId: risk.id, entityId: risk.entityId, severity: risk.severity }, risk.entityScope);
        return sendJson(res, 201, risk);
      }
      const riskCloseMatch = pathname.match(/^\/api\/risks\/([^/]+)\/close$/);
      if (method === 'POST' && riskCloseMatch) {
        const actor = requireAuth(req, res, urlObj, 'risks:close');
        if (!actor) return;
        const riskId = decodeURIComponent(riskCloseMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closeRiskItem(st, riskId, body, actor));
        await notifyEvent('risk.closed', { riskId, entityId: result.risk.entityId }, result.risk.entityScope);
        return sendJson(res, 200, result);
      }

      // BAAs
      if (method === 'GET' && pathname === '/api/baas') {
        const actor = requireAuth(req, res, urlObj, 'baas:read');
        if (!actor) return;
        const entityId = urlObj.searchParams.get('entityId');
        const baas = (store.getState().baas || []).filter((b) => {
          if (!canAccessEntityScope(actor, b.entityScope)) return false;
          if (entityId && b.entityId !== entityId) return false;
          return true;
        });
        return sendJson(res, 200, { baas });
      }
      if (method === 'POST' && pathname === '/api/baas') {
        const actor = requireAuth(req, res, urlObj, 'baas:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const baa = store.mutate((st) => createBaa(st, body, actor));
        await notifyEvent('baa.created', { baaId: baa.id, entityId: baa.entityId }, baa.entityScope);
        return sendJson(res, 201, baa);
      }
      const baaExecMatch = pathname.match(/^\/api\/baas\/([^/]+)\/execute$/);
      if (method === 'POST' && baaExecMatch) {
        const actor = requireAuth(req, res, urlObj, 'baas:execute');
        if (!actor) return;
        const baaId = decodeURIComponent(baaExecMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => executeBaa(st, baaId, body, actor));
        await notifyEvent('baa.executed', { baaId, entityId: result.baa.entityId }, result.baa.entityScope);
        return sendJson(res, 200, result);
      }

      // HITECH Breaches & 4-Factor LoProCo
      if (method === 'GET' && pathname === '/api/breaches') {
        const actor = requireAuth(req, res, urlObj, 'breaches:read');
        if (!actor) return;
        const entityId = urlObj.searchParams.get('entityId');
        const breaches = (store.getState().breaches || []).filter((b) => {
          if (!canAccessEntityScope(actor, b.entityScope)) return false;
          if (entityId && b.entityId !== entityId) return false;
          return true;
        });
        return sendJson(res, 200, { breaches });
      }
      if (method === 'POST' && pathname === '/api/breaches') {
        const actor = requireAuth(req, res, urlObj, 'breaches:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const breach = store.mutate((st) => reportBreachIncident(st, body, actor));
        await notifyEvent('breach.reported', { breachId: breach.id, entityId: breach.entityId, isMajorBreach500Plus: breach.isMajorBreach500Plus }, breach.entityScope);
        return sendJson(res, 201, breach);
      }
      const breachCertMatch = pathname.match(/^\/api\/breaches\/([^/]+)\/certify$/);
      if (method === 'POST' && breachCertMatch) {
        const actor = requireAuth(req, res, urlObj, 'breaches:adjudicate');
        if (!actor) return;
        const breachId = decodeURIComponent(breachCertMatch[1]);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => adjudicateAndCertifyBreach(st, breachId, body, actor));
        await notifyEvent('breach.certified', { breachId, status: result.breach.status }, result.breach.entityScope);
        return sendJson(res, 200, result);
      }

      // Minimum-Necessary & 24h Termination Access Reviews
      if (method === 'GET' && pathname === '/api/access-reviews') {
        const actor = requireAuth(req, res, urlObj, 'access:read');
        if (!actor) return;
        const reviews = (store.getState().accessReviews || []).filter((a) => canAccessEntityScope(actor, a.entityScope));
        return sendJson(res, 200, { accessReviews: reviews });
      }
      if (method === 'POST' && pathname === '/api/access-reviews') {
        const actor = requireAuth(req, res, urlObj, 'access:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const review = store.mutate((st) => recordAccessReview(st, body, actor));
        await notifyEvent('access_review.recorded', { reviewId: review.id, entityId: review.entityId }, review.entityScope);
        return sendJson(res, 201, review);
      }
      const acrAttestMatch = pathname.match(/^\/api\/access-reviews\/([^/]+)\/attest$/);
      if (method === 'POST' && acrAttestMatch) {
        const actor = requireAuth(req, res, urlObj, 'access:attest');
        if (!actor) return;
        const reviewId = decodeURIComponent(acrAttestMatch[1]);
        const result = store.mutate((st) => attestAccessReview(st, reviewId, actor));
        await notifyEvent('access_review.attested', { reviewId, entityId: result.review.entityId }, result.review.entityScope);
        return sendJson(res, 200, result);
      }

      // 72-Hour ePHI Restore Drills
      if (method === 'GET' && pathname === '/api/restore-drills') {
        const actor = requireAuth(req, res, urlObj, 'drills:read');
        if (!actor) return;
        const drills = (store.getState().restoreDrills || []).filter((d) => canAccessEntityScope(actor, d.entityScope));
        return sendJson(res, 200, { restoreDrills: drills });
      }
      if (method === 'POST' && pathname === '/api/restore-drills') {
        const actor = requireAuth(req, res, urlObj, 'drills:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const drill = store.mutate((st) => recordRestoreDrill(st, body, actor));
        await notifyEvent('restore_drill.recorded', { drillId: drill.id, entityId: drill.entityId }, drill.entityScope);
        return sendJson(res, 201, drill);
      }
      const drillCertMatch = pathname.match(/^\/api\/restore-drills\/([^/]+)\/certify$/);
      if (method === 'POST' && drillCertMatch) {
        const actor = requireAuth(req, res, urlObj, 'drills:certify');
        if (!actor) return;
        const drillId = decodeURIComponent(drillCertMatch[1]);
        const result = store.mutate((st) => certifyRestoreDrill(st, drillId, actor));
        await notifyEvent('restore_drill.certified', { drillId, entityId: result.drill.entityId }, result.drill.entityScope);
        return sendJson(res, 200, result);
      }

      // Compensating Control Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, 'waivers:read');
        if (!actor) return;
        const waivers = (store.getState().waivers || []).filter((w) => canAccessEntityScope(actor, w.entityScope));
        return sendJson(res, 200, { waivers });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, urlObj, 'waivers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => createWaiver(st, body, actor));
        await notifyEvent('waiver.created', { waiverId: waiver.id, entityId: waiver.entityId }, waiver.entityScope);
        return sendJson(res, 201, waiver);
      }
      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, res, urlObj, 'waivers:approve');
        if (!actor) return;
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const result = store.mutate((st) => approveWaiver(st, waiverId, actor));
        await notifyEvent('waiver.approved', { waiverId, entityId: result.waiver.entityId }, result.waiver.entityScope);
        return sendJson(res, 200, result);
      }

      // Governance: Global OCR Freeze, Radar, Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, res, urlObj, 'governance:freeze');
        if (!actor) return;
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => toggleGlobalFreeze(st, body.active, body.reason, actor));
        await notifyEvent('governance.freeze_updated', freeze, 'ALL');
        return sendJson(res, 200, freeze);
      }
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, res, urlObj, 'radar:run');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => runPostureRadar(st, actor, Boolean(body.force)));
        await notifyEvent('radar.completed', { entitiesEvaluated: result.entitiesEvaluated, passCount: result.passCount }, 'ALL');
        return sendJson(res, 200, result);
      }
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, res, urlObj, 'keys:rotate');
        if (!actor) return;
        const rotated = store.mutate((st) => {
          const r = rotateSigningKeys(st);
          appendAudit(st, 'SIGNING_KEY_ROTATED', actor, { activeKid: r.activeKid, totalKeys: r.totalKeys });
          return r;
        });
        return sendJson(res, 200, rotated);
      }

      // 6-Year AES-256-GCM AAD ePHI-Safe Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, urlObj, 'vault:read');
        if (!actor) return;
        const vault = store.getState().vault || { kekVersion: 1, documents: [] };
        const docs = (vault.documents || [])
          .filter((d) => canAccessEntityScope(actor, d.entityScope))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: vault.kekVersion, documents: docs });
      }
      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, urlObj, 'vault:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        let entityScope = body.entityScope;
        if (body.entityId && body.entityId !== 'GLOBAL') {
          const ent = findEntityOrThrow(store.getState(), body.entityId, actor);
          entityScope = ent.entityScope;
        } else if (!entityScope) {
          entityScope = actor.entityScope !== 'ALL' ? actor.entityScope : 'TELEHEALTH_BA';
        }
        if (!canAccessEntityScope(actor, entityScope)) {
          return sendJson(res, 403, { error: 'Entity scope forbidden', code: 'ENTITY_SCOPE_FORBIDDEN' });
        }
        const doc = store.mutate((st) => storeVaultDocument(st, { ...body, entityScope }, actor));
        return sendJson(res, 201, doc);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, urlObj, 'vault:rotate');
        if (!actor) return;
        const resRot = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, resRot);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, res, urlObj, 'vault:decrypt');
        if (!actor) return;
        const docId = decodeURIComponent(vaultDecryptMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessEntityScope(actor, target.entityScope)) {
          return sendJson(res, 403, { error: 'Entity scope forbidden', code: 'ENTITY_SCOPE_FORBIDDEN' });
        }
        const doc = store.mutate((st) => decryptVaultDocument(st, docId, actor));
        return sendJson(res, 200, doc);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, res, urlObj, 'vault:hold');
        if (!actor) return;
        const docId = decodeURIComponent(vaultHoldMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessEntityScope(actor, target.entityScope)) {
          return sendJson(res, 403, { error: 'Entity scope forbidden', code: 'ENTITY_SCOPE_FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const doc = store.mutate((st) => setLegalHold(st, docId, body.legalHold, body.reason, actor));
        return sendJson(res, 200, doc);
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, res, urlObj, 'vault:shred');
        if (!actor) return;
        const docId = decodeURIComponent(vaultShredMatch[1]);
        const target = ((store.getState().vault && store.getState().vault.documents) || []).find((d) => d.id === docId);
        if (target && !canAccessEntityScope(actor, target.entityScope)) {
          return sendJson(res, 403, { error: 'Entity scope forbidden', code: 'ENTITY_SCOPE_FORBIDDEN' });
        }
        const body = await readJsonBody(req);
        const doc = store.mutate((st) => shredVaultDocument(st, docId, actor, { bypassRetention: Boolean(body.bypassRetention) }));
        return sendJson(res, 200, doc);
      }

      // Portal Admin Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessEntityScope(actor, i.entityScope))
          .map(sanitizeInvite);
        return sendJson(res, 200, { invites });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, invite);
      }
      const invRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && invRevokeMatch) {
        const actor = requireAuth(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const inviteId = decodeURIComponent(invRevokeMatch[1]);
        const invite = store.mutate((st) => revokePortalInvite(st, inviteId, actor));
        return sendJson(res, 200, invite);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, 'webhooks:read');
        if (!actor) return;
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: (state.webhooks || []).map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
            previousSecretExpiresAt: w.previousSecretExpiresAt,
          })),
          deliveries: (state.webhookDeliveries || []).slice(-50),
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const ep = store.mutate((st) => createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks }));
        return sendJson(res, 201, ep);
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const webhookId = decodeURIComponent(whRotateMatch[1]);
        const body = await readJsonBody(req);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, webhookId, actor, body.graceSeconds));
        return sendJson(res, 200, rotated);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), deliveryId, actor, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 200, delivery);
      }

      // Exports (Entity-Scoped Formula-Safe CSVs & XSS-Safe A4 Dossier HTML)
      if (method === 'GET' && pathname === '/api/exports/risks.csv') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportRisksCsv(store.getState(), actor, urlObj.searchParams.get('entityId'));
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', { 'Content-Disposition': 'attachment; filename="hipaa-sra-risks.csv"' });
      }
      if (method === 'GET' && pathname === '/api/exports/baas.csv') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportBaasCsv(store.getState(), actor, urlObj.searchParams.get('entityId'));
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', { 'Content-Disposition': 'attachment; filename="hipaa-baas.csv"' });
      }
      if (method === 'GET' && pathname === '/api/exports/breaches.csv') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportBreachesCsv(store.getState(), actor, urlObj.searchParams.get('entityId'));
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', { 'Content-Disposition': 'attachment; filename="hitech-breaches.csv"' });
      }
      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportAuditCsv(store.getState(), actor);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', { 'Content-Disposition': 'attachment; filename="hipaa-audit-chain.csv"' });
      }
      if (method === 'GET' && pathname === '/api/exports/ocr-dossier.html') {
        const actor = requireAuth(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const html = exportOcrDossierHtml(store.getState(), actor, urlObj.searchParams.get('entityId'));
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, urlObj, 'audit:read');
        if (!actor) return;
        const state = store.getState();
        const verification = verifyAuditChain(state.auditLog || []);
        const entries = (state.auditLog || []).filter((e) => canAccessEntityScope(actor, e.entityScope)).slice(-100);
        return sendJson(res, 200, { verification, entries });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      const body = { error: err.message || 'Internal Server Error', code: err.code || 'INTERNAL_ERROR' };
      if (err.details !== undefined) body.details = err.details;
      return sendJson(res, status, body);
    }
  });

  return {
    server,
    store,
    sseHub,
    listen(port = 3103, host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3103);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.listen(port, host).then(({ url }) => {
    console.log(`HIPAAForge listening at ${url}`);
  });
}

module.exports = { createApp };
