'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessSiteScope,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  validateFeiNumber,
  validateDunsNumber,
  validateEudraSiteId,
  scanForUnblindedSubjectPhi,
  classifyGampAndCsa,
  computeRegulatoryExposureCents,
} = require('./gxp-engine');
const {
  createSystem,
  updateControl,
  createProtocol,
  updateProtocolCases,
  approveProtocol,
  createCapa,
  updateCapa,
  closeCapa,
  createChangeControl,
  approveChangeControl,
  createPeriodicReview,
  certifyPeriodicReview,
  createSupplierAudit,
  certifySupplierAudit,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setInspectionFreeze,
  evaluateGxPGate,
  compileVsrDossier,
  certifyVsr,
  runPostureRadar,
  createPortalInvite,
  revokePortalInvite,
  authenticatePortalInvite,
  getPortalView,
  submitPortalObservation,
  enforceSiteAccess,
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
  exportRtmCsv,
  exportCapaRegisterCsv,
  exportAuditTrailCsv,
  exportVsrDossierHtml,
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
  const buf = Buffer.from(String(text), 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...securityHeaders(),
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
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
        } else {
          const syntaxErr = new Error('Malformed JSON request body');
          syntaxErr.status = 400;
          syntaxErr.code = 'INVALID_JSON';
          reject(syntaxErr);
        }
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    sendJson(res, 404, { error: 'Not Found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(fullPath);
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': content.length,
    ...securityHeaders(),
  });
  res.end(content);
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'gxpforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function authenticateApiKey(req, urlObj) {
    const state = store.getState();
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null) ||
      urlObj.searchParams.get('apiKey');
    if (!apiKey) return null;
    return (state.users || []).find((u) => u.apiKey === apiKey) || null;
  }

  function requireAuth(req, urlObj, permission) {
    const actor = authenticateApiKey(req, urlObj);
    if (!actor) {
      const err = new Error('Valid X-API-Key header is required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (permission && !hasPermission(actor.role, permission)) {
      const err = new Error(`Role "${actor.role}" lacks permission "${permission}"`);
      err.status = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
    return actor;
  }

  function requirePortalAuth(req) {
    const state = store.getState();
    const token =
      req.headers['x-portal-token'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const verified = verifyPortalToken(state, token);
    if (!verified.valid) {
      const err = new Error(`External portal authentication failed: ${verified.code}`);
      err.status = 401;
      err.code = verified.code;
      throw err;
    }
    return verified.payload;
  }

  async function notifyEvent(eventName, payload, siteScope = 'ALL') {
    sseHub.broadcast(eventName, payload, siteScope);
    const state = store.getState();
    await dispatchEvent(state, eventName, payload, { allowLoopback: allowLoopbackWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static UI, Portal & 1-Line Shadow-DOM Widget
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/widget.js', '/styles.css'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public Discovery, Health, JWKS, Metrics & Widget Badge
      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'GxPForge',
          version: state.meta.version,
          systemsCount: (state.systems || []).length,
          inspectionFreeze: Boolean(state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active),
          auditValid: verifyAuditChain(state.auditLog).valid,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const state = store.getState();
        const systems = state.systems || [];
        const gates = systems.map((s) => evaluateGxPGate(state, s.id));
        const passing = gates.filter((g) => g.decision === 'PASS').length;
        const openCapas = (state.capas || []).filter((c) => c.status !== 'CLOSED').length;
        const lines = [
          '# HELP gxpforge_systems_total Total registered GxP computerized systems',
          '# TYPE gxpforge_systems_total gauge',
          `gxpforge_systems_total ${systems.length}`,
          '# HELP gxpforge_systems_validated_pass Systems passing GxP VSR release gate',
          '# TYPE gxpforge_systems_validated_pass gauge',
          `gxpforge_systems_validated_pass ${passing}`,
          '# HELP gxpforge_capas_open Total open Deviation/CAPA items',
          '# TYPE gxpforge_capas_open gauge',
          `gxpforge_capas_open ${openCapas}`,
          '# HELP gxpforge_inspection_freeze Active FDA/EMA inspection freeze flag',
          '# TYPE gxpforge_inspection_freeze gauge',
          `gxpforge_inspection_freeze ${state.governance && state.governance.inspectionFreeze && state.governance.inspectionFreeze.active ? 1 : 0}`,
          '# HELP gxpforge_audit_entries_total Total SHA-256 chained audit trail entries',
          '# TYPE gxpforge_audit_entries_total counter',
          `gxpforge_audit_entries_total ${(state.auditLog || []).length}`,
        ];
        return sendText(res, 200, lines.join('\n') + '\n', 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const systemId = urlObj.searchParams.get('systemId') || (state.systems[0] && state.systems[0].id);
        if (!systemId) return sendJson(res, 404, { error: 'No GxP system registered', code: 'SYSTEM_NOT_FOUND' });
        const gate = evaluateGxPGate(state, systemId);
        const sys = state.systems.find((s) => s.id === systemId);
        return sendJson(res, 200, {
          systemId: sys.id,
          systemName: sys.name,
          version: sys.version,
          gxpDomain: sys.classification.gxpDomain,
          gampCategory: sys.classification.gampCategory,
          csaAssuranceRigor: sys.classification.csaAssuranceRigor,
          decision: gate.decision,
          alcoaScorePct: gate.alcoa.scorePct,
          validationState: sys.validationState,
          vsrCertified: Boolean(sys.vsrCertificate),
          evaluatedAt: gate.evaluatedAt,
        });
      }

      // Public Verification & Domain Utility Endpoints
      if (method === 'POST' && pathname === '/api/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyCertificateOffline(body.certificate, body.expectedPrefix, getJwks(store.getState()));
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      if (method === 'POST' && pathname === '/api/utilities/validate-identifiers') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, {
          fdaFei: body.fdaFei !== undefined ? validateFeiNumber(body.fdaFei) : null,
          dunsNumber: body.dunsNumber !== undefined ? validateDunsNumber(body.dunsNumber) : null,
          eudraSiteId: body.eudraSiteId !== undefined ? validateEudraSiteId(body.eudraSiteId) : null,
        });
      }

      if (method === 'POST' && pathname === '/api/utilities/scan-phi') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, scanForUnblindedSubjectPhi(body.text || ''));
      }

      if (method === 'POST' && pathname === '/api/utilities/classify-gamp-csa') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyGampAndCsa(body));
      }

      if (method === 'POST' && pathname === '/api/utilities/calculate-exposure') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, computeRegulatoryExposureCents(body));
      }

      // Zero-Leakage External Inspector / Sponsor QA Portal Auth & API
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const session = requirePortalAuth(req);
        const requestedSystemId = urlObj.searchParams.get('systemId') || session.systemId;
        const view = getPortalView(store.getState(), session, requestedSystemId);
        return sendJson(res, 200, view);
      }

      if (method === 'POST' && pathname === '/api/portal/observations') {
        const session = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const obs = store.mutate((st) => submitPortalObservation(st, session, body));
        await notifyEvent('portal.observation.submitted', { observationId: obs.id, systemId: obs.systemId });
        return sendJson(res, 201, obs);
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          ...securityHeaders(),
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Authenticated Overview & Identity
      if (method === 'GET' && pathname === '/api/me') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          role: actor.role,
          siteScope: actor.siteScope,
        });
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        const state = store.getState();
        const systems = (state.systems || []).filter((s) => canAccessSiteScope(actor, s.siteScope));
        const gates = systems.map((s) => evaluateGxPGate(state, s.id));
        const totalExposureCents = gates.reduce((sum, g) => sum + BigInt(g.exposure.totalExposureCents), 0n);
        const allowedIds = new Set(systems.map((s) => s.id));
        const protocols = (state.protocols || []).filter((p) => allowedIds.has(p.systemId));
        const capas = (state.capas || []).filter((c) => allowedIds.has(c.systemId));
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, siteScope: actor.siteScope },
          inspectionFreeze: state.governance.inspectionFreeze,
          kpis: {
            totalSystems: systems.length,
            validatedPassSystems: gates.filter((g) => g.decision === 'PASS').length,
            blockedSystems: gates.filter((g) => g.decision === 'BLOCKED').length,
            approvedProtocols: protocols.filter((p) => p.qaApproved).length,
            totalProtocols: protocols.length,
            openCapas: capas.filter((c) => c.status !== 'CLOSED').length,
            totalExposureCents: totalExposureCents.toString(),
          },
          gates,
          auditIntegrity: verifyAuditChain(state.auditLog),
        });
      }

      // Systems, Gates, Dossiers & VSR Certification
      if (method === 'GET' && pathname === '/api/systems') {
        const actor = requireAuth(req, urlObj, 'systems:read');
        const state = store.getState();
        const systems = (state.systems || [])
          .filter((s) => canAccessSiteScope(actor, s.siteScope))
          .map((s) => ({ ...s, gate: evaluateGxPGate(state, s.id) }));
        return sendJson(res, 200, { systems });
      }

      if (method === 'POST' && pathname === '/api/systems') {
        const actor = requireAuth(req, urlObj, 'systems:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createSystem(st, body, actor));
        await notifyEvent('system.registered', { systemId: created.system.id }, created.system.siteScope);
        return sendJson(res, 201, created);
      }

      const gateMatch = pathname.match(/^\/api\/systems\/([^/]+)\/gate$/);
      if (method === 'GET' && gateMatch) {
        const actor = requireAuth(req, urlObj, 'systems:read');
        const state = store.getState();
        const sys = (state.systems || []).find((s) => s.id === gateMatch[1]);
        if (!sys) return sendJson(res, 404, { error: 'System not found', code: 'SYSTEM_NOT_FOUND' });
        enforceSiteAccess(actor, sys.siteScope);
        return sendJson(res, 200, evaluateGxPGate(state, sys.id));
      }

      const dossierMatch = pathname.match(/^\/api\/systems\/([^/]+)\/vsr-dossier$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(req, urlObj, 'systems:read');
        const state = store.getState();
        const sys = (state.systems || []).find((s) => s.id === dossierMatch[1]);
        if (!sys) return sendJson(res, 404, { error: 'System not found', code: 'SYSTEM_NOT_FOUND' });
        enforceSiteAccess(actor, sys.siteScope);
        return sendJson(res, 200, compileVsrDossier(state, sys.id));
      }

      const vsrCertMatch = pathname.match(/^\/api\/systems\/([^/]+)\/certify-vsr$/);
      if (method === 'POST' && vsrCertMatch) {
        const actor = requireAuth(req, urlObj, 'vsr:certify');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyVsr(st, vsrCertMatch[1], body, actor));
        await notifyEvent('vsr.certified', { systemId: result.system.id, dossierSha256: result.dossier.dossierSha256 }, result.system.siteScope);
        return sendJson(res, 200, result);
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, urlObj, 'controls:read');
        const systemId = urlObj.searchParams.get('systemId');
        const state = store.getState();
        const controls = (state.controls || []).filter(
          (c) => canAccessSiteScope(actor, c.siteScope) && (!systemId || c.systemId === systemId)
        );
        return sendJson(res, 200, { controls });
      }

      const controlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && controlMatch) {
        const actor = requireAuth(req, urlObj, 'controls:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateControl(st, controlMatch[1], body, actor));
        await notifyEvent('control.updated', { controlId: updated.id, status: updated.status }, updated.siteScope);
        return sendJson(res, 200, updated);
      }

      // IQ/OQ/PQ Validation Protocols
      if (method === 'GET' && pathname === '/api/protocols') {
        const actor = requireAuth(req, urlObj, 'protocols:read');
        const systemId = urlObj.searchParams.get('systemId');
        const protocols = (store.getState().protocols || []).filter(
          (p) => canAccessSiteScope(actor, p.siteScope) && (!systemId || p.systemId === systemId)
        );
        return sendJson(res, 200, { protocols });
      }

      if (method === 'POST' && pathname === '/api/protocols') {
        const actor = requireAuth(req, urlObj, 'protocols:write');
        const body = await readJsonBody(req);
        const prt = store.mutate((st) => createProtocol(st, body, actor));
        await notifyEvent('protocol.created', { protocolId: prt.id, systemId: prt.systemId }, prt.siteScope);
        return sendJson(res, 201, prt);
      }

      const prtUpdateMatch = pathname.match(/^\/api\/protocols\/([^/]+)\/cases$/);
      if (method === 'PATCH' && prtUpdateMatch) {
        const actor = requireAuth(req, urlObj, 'protocols:write');
        const body = await readJsonBody(req);
        const prt = store.mutate((st) => updateProtocolCases(st, prtUpdateMatch[1], body, actor));
        await notifyEvent('protocol.executed', { protocolId: prt.id, status: prt.summary.executionStatus }, prt.siteScope);
        return sendJson(res, 200, prt);
      }

      const prtApproveMatch = pathname.match(/^\/api\/protocols\/([^/]+)\/approve$/);
      if (method === 'POST' && prtApproveMatch) {
        const actor = requireAuth(req, urlObj, 'protocols:approve');
        const body = await readJsonBody(req);
        const resObj = store.mutate((st) => approveProtocol(st, prtApproveMatch[1], body, actor));
        await notifyEvent('protocol.approved', { protocolId: resObj.protocol.id }, resObj.protocol.siteScope);
        return sendJson(res, 200, resObj);
      }

      // Deviations & CAPAs
      if (method === 'GET' && pathname === '/api/capas') {
        const actor = requireAuth(req, urlObj, 'capas:read');
        const systemId = urlObj.searchParams.get('systemId');
        const capas = (store.getState().capas || []).filter(
          (c) => canAccessSiteScope(actor, c.siteScope) && (!systemId || c.systemId === systemId)
        );
        return sendJson(res, 200, { capas });
      }

      if (method === 'POST' && pathname === '/api/capas') {
        const actor = requireAuth(req, urlObj, 'capas:write');
        const body = await readJsonBody(req);
        const capa = store.mutate((st) => createCapa(st, body, actor));
        await notifyEvent('capa.created', { capaId: capa.id, severity: capa.severity }, capa.siteScope);
        return sendJson(res, 201, capa);
      }

      const capaPatchMatch = pathname.match(/^\/api\/capas\/([^/]+)$/);
      if (method === 'PATCH' && capaPatchMatch) {
        const actor = requireAuth(req, urlObj, 'capas:write');
        const body = await readJsonBody(req);
        const capa = store.mutate((st) => updateCapa(st, capaPatchMatch[1], body, actor));
        return sendJson(res, 200, capa);
      }

      const capaCloseMatch = pathname.match(/^\/api\/capas\/([^/]+)\/close$/);
      if (method === 'POST' && capaCloseMatch) {
        const actor = requireAuth(req, urlObj, 'capas:close');
        const body = await readJsonBody(req);
        const resObj = store.mutate((st) => closeCapa(st, capaCloseMatch[1], body, actor));
        await notifyEvent('capa.closed', { capaId: resObj.capa.id }, resObj.capa.siteScope);
        return sendJson(res, 200, resObj);
      }

      // GxP Change Controls
      if (method === 'GET' && pathname === '/api/changes') {
        const actor = requireAuth(req, urlObj, 'changes:read');
        const systemId = urlObj.searchParams.get('systemId');
        const changes = (store.getState().changeControls || []).filter(
          (c) => canAccessSiteScope(actor, c.siteScope) && (!systemId || c.systemId === systemId)
        );
        return sendJson(res, 200, { changes });
      }

      if (method === 'POST' && pathname === '/api/changes') {
        const actor = requireAuth(req, urlObj, 'changes:write');
        const body = await readJsonBody(req);
        const cc = store.mutate((st) => createChangeControl(st, body, actor));
        await notifyEvent('change.created', { changeId: cc.id }, cc.siteScope);
        return sendJson(res, 201, cc);
      }

      const changeApproveMatch = pathname.match(/^\/api\/changes\/([^/]+)\/approve$/);
      if (method === 'POST' && changeApproveMatch) {
        const actor = requireAuth(req, urlObj, 'changes:approve');
        const body = await readJsonBody(req);
        const resObj = store.mutate((st) => approveChangeControl(st, changeApproveMatch[1], body, actor));
        await notifyEvent('change.approved', { changeId: resObj.changeControl.id }, resObj.changeControl.siteScope);
        return sendJson(res, 200, resObj);
      }

      // EU GMP Annex 11.11 Periodic Reviews
      if (method === 'GET' && pathname === '/api/periodic-reviews') {
        const actor = requireAuth(req, urlObj, 'reviews:read');
        const systemId = urlObj.searchParams.get('systemId');
        const periodicReviews = (store.getState().periodicReviews || []).filter(
          (r) => canAccessSiteScope(actor, r.siteScope) && (!systemId || r.systemId === systemId)
        );
        return sendJson(res, 200, { periodicReviews });
      }

      if (method === 'POST' && pathname === '/api/periodic-reviews') {
        const actor = requireAuth(req, urlObj, 'reviews:write');
        const body = await readJsonBody(req);
        const review = store.mutate((st) => createPeriodicReview(st, body, actor));
        return sendJson(res, 201, review);
      }

      const reviewCertMatch = pathname.match(/^\/api\/periodic-reviews\/([^/]+)\/certify$/);
      if (method === 'POST' && reviewCertMatch) {
        const actor = requireAuth(req, urlObj, 'reviews:certify');
        const body = await readJsonBody(req);
        const resObj = store.mutate((st) => certifyPeriodicReview(st, reviewCertMatch[1], body, actor));
        await notifyEvent('periodic_review.certified', { reviewId: resObj.review.id }, resObj.review.siteScope);
        return sendJson(res, 200, resObj);
      }

      // GAMP 5 Supplier Qualification Audits
      if (method === 'GET' && pathname === '/api/supplier-audits') {
        const actor = requireAuth(req, urlObj, 'suppliers:read');
        const systemId = urlObj.searchParams.get('systemId');
        const supplierAudits = (store.getState().supplierAudits || []).filter(
          (a) => canAccessSiteScope(actor, a.siteScope) && (!systemId || a.systemId === systemId)
        );
        return sendJson(res, 200, { supplierAudits });
      }

      if (method === 'POST' && pathname === '/api/supplier-audits') {
        const actor = requireAuth(req, urlObj, 'suppliers:write');
        const body = await readJsonBody(req);
        const audit = store.mutate((st) => createSupplierAudit(st, body, actor));
        return sendJson(res, 201, audit);
      }

      const supCertMatch = pathname.match(/^\/api\/supplier-audits\/([^/]+)\/certify$/);
      if (method === 'POST' && supCertMatch) {
        const actor = requireAuth(req, urlObj, 'suppliers:certify');
        const body = await readJsonBody(req);
        const resObj = store.mutate((st) => certifySupplierAudit(st, supCertMatch[1], body, actor));
        await notifyEvent('supplier_audit.certified', { supplierAuditId: resObj.supplierAudit.id }, resObj.supplierAudit.siteScope);
        return sendJson(res, 200, resObj);
      }

      // Risk-Based Control Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessSiteScope(actor, w.siteScope));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => createWaiver(st, body, actor));
        return sendJson(res, 201, waiver);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, urlObj, 'waivers:approve');
        const body = await readJsonBody(req);
        const resObj = store.mutate((st) => approveWaiver(st, waiverApproveMatch[1], body, actor));
        await notifyEvent('waiver.approved', { waiverId: resObj.waiver.id }, resObj.waiver.siteScope);
        return sendJson(res, 200, resObj);
      }

      const waiverRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waiverRevokeMatch) {
        const actor = requireAuth(req, urlObj, 'waivers:approve');
        const waiver = store.mutate((st) => revokeWaiver(st, waiverRevokeMatch[1], actor));
        return sendJson(res, 200, waiver);
      }

      // Governance: Inspection Freeze, 24h Posture Radar, Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setInspectionFreeze(st, body.active, body.reason, actor));
        await notifyEvent('governance.freeze.updated', freeze);
        return sendJson(res, 200, freeze);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => runPostureRadar(st, actor, { force: body.force }));
        await notifyEvent('radar.executed', { radarId: result.snapshot.id });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, urlObj, 'keys:rotate');
        const rotated = store.mutate((st) => {
          const out = rotateSigningKeys(st);
          appendAudit(st, 'ED25519_SIGNING_KEY_ROTATED', actor, { activeKid: out.activeKid });
          return out;
        });
        return sendJson(res, 200, rotated);
      }

      // 10-Year AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:read');
        const state = store.getState();
        const docs = ((state.vault && state.vault.documents) || [])
          .filter((d) => canAccessSiteScope(actor, d.siteScope))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          kekVersion: state.vault ? state.vault.kekVersion : 1,
          documents: docs,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:write');
        const body = await readJsonBody(req);
        const state = store.getState();
        let siteScope = body.siteScope;
        if (!siteScope && body.systemId) {
          const sys = (state.systems || []).find((s) => s.id === body.systemId);
          if (sys) siteScope = sys.siteScope;
        }
        siteScope = String(siteScope || (actor.siteScope !== 'ALL' ? actor.siteScope : 'BOSTON_BIOLOGICS')).toUpperCase();
        enforceSiteAccess(actor, siteScope);
        const doc = store.mutate((st) => storeVaultDocument(st, { ...body, siteScope }, actor));
        return sendJson(res, 201, doc);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, 'vault:rotate');
        const rotated = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, rotated);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, urlObj, 'vault:decrypt');
        const doc = (store.getState().vault.documents || []).find((d) => d.id === vaultDecryptMatch[1]);
        if (doc) enforceSiteAccess(actor, doc.siteScope);
        const decrypted = store.mutate((st) => decryptVaultDocument(st, vaultDecryptMatch[1], actor));
        return sendJson(res, 200, decrypted);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, urlObj, 'vault:hold');
        const body = await readJsonBody(req);
        const doc = (store.getState().vault.documents || []).find((d) => d.id === vaultHoldMatch[1]);
        if (doc) enforceSiteAccess(actor, doc.siteScope);
        const updated = store.mutate((st) => setLegalHold(st, vaultHoldMatch[1], body.hold, body.reason, actor));
        return sendJson(res, 200, updated);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, urlObj, 'vault:shred');
        const body = await readJsonBody(req);
        const doc = (store.getState().vault.documents || []).find((d) => d.id === vaultShredMatch[1]);
        if (doc) enforceSiteAccess(actor, doc.siteScope);
        const shredded = store.mutate((st) =>
          shredVaultDocument(st, vaultShredMatch[1], actor, { bypassRetention: body.bypassRetention })
        );
        return sendJson(res, 200, shredded);
      }

      // Portal Invite Admin
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessSiteScope(actor, i.siteScope))
          .map(({ pinHash, ...safe }) => safe);
        const observations = (store.getState().portalObservations || []).filter((o) => {
          const sys = (store.getState().systems || []).find((s) => s.id === o.systemId);
          return !sys || canAccessSiteScope(actor, sys.siteScope);
        });
        return sendJson(res, 200, { invites, observations });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, invite);
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const revoked = store.mutate((st) => revokePortalInvite(st, inviteRevokeMatch[1], actor));
        return sendJson(res, 200, revoked);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, 'webhooks:read');
        const state = store.getState();
        const endpoints = (state.webhooks || []).map(({ secret, previousSecret, ...safe }) => ({
          ...safe,
          hasPreviousSecret: Boolean(previousSecret),
        }));
        return sendJson(res, 200, { endpoints, deliveries: state.webhookDeliveries || [] });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((st) =>
          createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        return sendJson(res, 201, ep);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const body = await readJsonBody(req);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, whRotateMatch[1], actor, body.graceSeconds));
        return sendJson(res, 200, rotated);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const replayed = await replayDelivery(store.getState(), whReplayMatch[1], actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, replayed);
      }

      // Exports (UTF-8 BOM CSV & XSS-Safe A4 HTML VSR Dossier)
      if (method === 'GET' && pathname === '/api/exports/rtm.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const systemId = urlObj.searchParams.get('systemId');
        const csv = exportRtmCsv(store.getState(), actor, systemId);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="gxpforge-rtm.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/capas.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const systemId = urlObj.searchParams.get('systemId');
        const csv = exportCapaRegisterCsv(store.getState(), actor, systemId);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="gxpforge-capas.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const csv = exportAuditTrailCsv(store.getState(), actor);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="gxpforge-audit-trail.csv"',
        });
      }

      const htmlExportMatch = pathname.match(/^\/api\/exports\/systems\/([^/]+)\/vsr\.html$/);
      if (method === 'GET' && htmlExportMatch) {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const html = exportVsrDossierHtml(store.getState(), actor, htmlExportMatch[1]);
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      // Audit Trail & Integrity Check
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, urlObj, 'audit:read');
        const state = store.getState();
        const entries = (state.auditLog || []).filter((e) => canAccessSiteScope(actor, e.siteScope));
        return sendJson(res, 200, {
          integrity: verifyAuditChain(state.auditLog),
          entries: entries.slice(-200).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.details !== undefined ? { details: err.details } : {}),
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3105);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp({
    dataFile: process.env.GXPFORGE_DATA_FILE,
    allowLoopbackWebhooks: process.env.GXPFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  app.server.listen(port, host, () => {
    console.log(`GxPForge Studio running at http://${host}:${port}`);
  });
}

module.exports = { createApp };
