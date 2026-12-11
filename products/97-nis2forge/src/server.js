'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createSeededState } = require('./seed');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessMemberState,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  NIS2_SECTORS,
  ART21_MEASURES,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  classifyNis2Entity,
  evaluateCsirtSla,
  evaluateBoardGovernance,
  scoreSupplierRisk,
} = require('./nis2-engine');
const {
  registerEntity,
  submitArt27Registry,
  createArt21Assessment,
  updateArt21Assessment,
  verifyArt21Assessment,
  registerBoardMember,
  recordBoardTraining,
  createBoardResolution,
  certifyBoardResolution,
  createCsirtIncident,
  advanceCsirtIncidentStage,
  certifyCsirtIncidentClosure,
  registerSupplier,
  updateSupplierReview,
  requestWaiver,
  approveWaiver,
  setSupervisoryFreeze,
  evaluateEntityNis2Gate,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalTokenOrInvite,
  getPortalWorkspace,
  getOverview,
  getPublicPosture,
} = require('./compliance-engine');
const {
  ensureVault,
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
  exportEntitiesCsv,
  exportIncidentsCsv,
  exportSuppliersCsv,
  exportBoardCsv,
  exportAuditCsv,
  buildCsirtIncidentXml,
  buildNcaSupervisoryDossierHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) {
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
        if (!err.status) {
          err.status = 400;
          err.code = 'INVALID_JSON';
        }
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filename) {
  const safeName = path.basename(filename);
  const fullPath = path.join(PUBLIC_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    sendJson(res, 404, { error: 'Static asset not found' });
    return;
  }
  const ext = path.extname(safeName).toLowerCase();
  const buf = fs.readFileSync(fullPath);
  sendBuffer(res, 200, buf, MIME_TYPES[ext] || 'application/octet-stream');
}

function createServer(options = {}) {
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : path.join(__dirname, '..', 'data', 'nis2forge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);

  const store = new AtomicStore(dataFile, createSeededState);
  const sse = new SseHub();

  function authenticateApiKey(req) {
    const state = store.getState();
    const headerKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null);
    if (!headerKey) return null;
    return (state.apiKeys || []).find((k) => k.key === headerKey) || null;
  }

  function requireAuth(req, res, permission) {
    const actor = authenticateApiKey(req);
    if (!actor) {
      sendJson(res, 401, { code: 'UNAUTHORIZED', error: 'Valid X-API-Key header required' });
      return null;
    }
    if (permission && !hasPermission(actor.role, permission)) {
      sendJson(res, 403, {
        code: 'RBAC_FORBIDDEN',
        error: `Role ${actor.role} lacks required permission "${permission}"`,
      });
      return null;
    }
    return actor;
  }

  function requirePortalAuth(req, res) {
    const token =
      req.headers['x-portal-token'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : null);
    const verified = verifyPortalToken(store.getState(), token);
    if (!verified.valid) {
      sendJson(res, 401, { code: verified.code, error: 'Valid NI2X1 portal session token required' });
      return null;
    }
    return verified;
  }

  async function emitDomainEvent(eventName, payload) {
    sse.broadcast(eventName, payload);
    try {
      await dispatchEvent(store.getState(), eventName, payload, { allowLoopback: allowLoopbackWebhooks });
      store.save();
    } catch {
      // webhook dispatch errors are recorded on delivery records
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // --- PUBLIC STATIC & DISCOVERY ROUTES ---
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js');

      if (method === 'GET' && pathname === '/api/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'NIS2Forge',
          version: '1.0.0',
          directive: 'Directive (EU) 2022/2555',
          entities: (st.entities || []).length,
          uptimeSec: Math.floor(process.uptime()),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/nis2forge-keys.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        return sendJson(res, 200, getPublicPosture(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const txt = buildPrometheusMetrics(store.getState());
        return sendBuffer(res, 200, Buffer.from(txt, 'utf8'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      if (method === 'POST' && pathname === '/api/certs/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateOffline(body.certificate, body.expectedPrefix || null, getJwks(store.getState()));
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // --- EXTERNAL PARTNER PORTAL ROUTES (ZERO-LEAKAGE NI2X1) ---
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }

      if (method === 'GET' && pathname === '/api/portal/workspace') {
        const session = requirePortalAuth(req, res);
        if (!session) return;
        const workspace = getPortalWorkspace(store.getState(), session.payload);
        return sendJson(res, 200, workspace);
      }

      if (method === 'POST' && pathname === '/api/portal/supplier-attest') {
        const session = requirePortalAuth(req, res);
        if (!session) return;
        if (session.payload.partnerRole !== 'DIRECT_SUPPLIER') {
          return sendJson(res, 403, { code: 'PORTAL_ROLE_FORBIDDEN', error: 'Only DIRECT_SUPPLIER portal tokens may submit supplier attestations' });
        }
        const body = await readJsonBody(req);
        const targetId = body.supplierId || session.payload.supplierId;
        const state = store.getState();
        const sup = (state.suppliers || []).find((s) => s.id === targetId);
        if (!sup || sup.entityId !== session.payload.entityId || (session.payload.supplierId && sup.id !== session.payload.supplierId)) {
          return sendJson(res, 403, { code: 'PORTAL_SCOPE_VIOLATION', error: 'Cross-entity or cross-supplier access forbidden' });
        }
        const updated = store.mutate((st) =>
          updateSupplierReview(
            st,
            sup.id,
            {
              hasSecuritySlaClause: body.hasSecuritySlaClause !== undefined ? body.hasSecuritySlaClause : true,
              hasIncidentNotify24hClause: body.hasIncidentNotify24hClause !== undefined ? body.hasIncidentNotify24hClause : true,
              iso27001OrSoc2Verified: body.iso27001OrSoc2Verified !== undefined ? body.iso27001OrSoc2Verified : true,
              reviewStatus: 'VERIFIED',
              attestationNotes: body.attestationNotes || 'Attested via Zero-Leakage Supplier Portal',
            },
            { id: `portal:${session.payload.inviteId}`, role: 'DIRECT_SUPPLIER', memberStateScope: session.payload.memberState }
          )
        );
        await emitDomainEvent('supplier.attested', { supplierId: updated.id, entityId: updated.entityId });
        return sendJson(res, 200, { supplier: updated });
      }

      if (method === 'POST' && pathname === '/api/portal/board-training') {
        const session = requirePortalAuth(req, res);
        if (!session) return;
        if (session.payload.partnerRole !== 'BOARD_DIRECTOR') {
          return sendJson(res, 403, { code: 'PORTAL_ROLE_FORBIDDEN', error: 'Only BOARD_DIRECTOR portal tokens may record director training' });
        }
        const body = await readJsonBody(req);
        const targetId = body.directorId || session.payload.directorId;
        const state = store.getState();
        const dir = (state.boardMembers || []).find((d) => d.id === targetId);
        if (!dir || dir.entityId !== session.payload.entityId || (session.payload.directorId && dir.id !== session.payload.directorId)) {
          return sendJson(res, 403, { code: 'PORTAL_SCOPE_VIOLATION', error: 'Cross-entity director access forbidden' });
        }
        const updated = store.mutate((st) =>
          recordBoardTraining(
            st,
            dir.id,
            { completedAt: body.completedAt || new Date().toISOString(), trainingCourseRef: body.trainingCourseRef || 'ART20-PORTAL-ATTEST-2026' },
            { id: `portal:${session.payload.inviteId}`, role: 'BOARD_DIRECTOR', memberStateScope: session.payload.memberState }
          )
        );
        return sendJson(res, 200, { director: updated });
      }

      // --- LIVE SSE STREAM ---
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, res, 'overview:read');
        if (!actor) return;
        sse.subscribe(req, res);
        return;
      }

      // --- CATALOG & CLASSIFY PREVIEW ---
      if (method === 'GET' && pathname === '/api/catalog') {
        const actor = requireAuth(req, res, 'overview:read');
        if (!actor) return;
        return sendJson(res, 200, {
          sectors: Object.values(NIS2_SECTORS),
          art21Measures: ART21_MEASURES,
          nonWaivableProhibitions: Array.from(NON_WAIVABLE_PROHIBITIONS),
          allowedWaiverTypes: Array.from(ALLOWED_WAIVER_TYPES),
        });
      }

      if (method === 'POST' && pathname === '/api/classify-preview') {
        const actor = requireAuth(req, res, 'overview:read');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = classifyNis2Entity(body);
        return sendJson(res, result.valid ? 200 : 400, result);
      }

      // --- OVERVIEW & AUTH CONTEXT ---
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, res, 'overview:read');
        if (!actor) return;
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, memberStateScope: actor.memberStateScope },
          ...getOverview(store.getState(), actor),
        });
      }

      // --- ENTITIES & ART. 27 REGISTRY & NIS2 GATE ---
      if (method === 'GET' && pathname === '/api/entities') {
        const actor = requireAuth(req, res, 'entities:read');
        if (!actor) return;
        const st = store.getState();
        const entities = (st.entities || [])
          .filter((e) => canAccessMemberState(actor, e.memberState))
          .map((e) => ({ ...e, gate: evaluateEntityNis2Gate(st, e.id) }));
        return sendJson(res, 200, { entities });
      }

      if (method === 'POST' && pathname === '/api/entities') {
        const actor = requireAuth(req, res, 'entities:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const entity = store.mutate((st) => registerEntity(st, body, actor));
        await emitDomainEvent('entity.registered', { entityId: entity.id, classification: entity.classification, memberState: entity.memberState });
        return sendJson(res, 201, { entity });
      }

      const entArt27Match = pathname.match(/^\/api\/entities\/([^/]+)\/art27-registry$/);
      if (method === 'POST' && entArt27Match) {
        const actor = requireAuth(req, res, 'entities:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const entity = store.mutate((st) => submitArt27Registry(st, entArt27Match[1], body, actor));
        return sendJson(res, 200, { entity });
      }

      const entGateMatch = pathname.match(/^\/api\/entities\/([^/]+)\/nis2-gate$/);
      if (method === 'GET' && entGateMatch) {
        const actor = requireAuth(req, res, 'entities:read');
        if (!actor) return;
        const st = store.getState();
        const ent = (st.entities || []).find((e) => e.id === entGateMatch[1]);
        if (!ent) return sendJson(res, 404, { code: 'ENTITY_NOT_FOUND', error: 'Entity not found' });
        if (!canAccessMemberState(actor, ent.memberState)) {
          return sendJson(res, 403, { code: 'MEMBER_STATE_SCOPE_VIOLATION', error: 'Cross-member-state access forbidden' });
        }
        const gate = evaluateEntityNis2Gate(st, ent.id);
        return sendJson(res, 200, gate);
      }

      const entDossierMatch = pathname.match(/^\/api\/entities\/([^/]+)\/dossier\.html$/);
      if (method === 'GET' && entDossierMatch) {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const st = store.getState();
        const ent = (st.entities || []).find((e) => e.id === entDossierMatch[1]);
        if (!ent) return sendJson(res, 404, { code: 'ENTITY_NOT_FOUND', error: 'Entity not found' });
        if (!canAccessMemberState(actor, ent.memberState)) {
          return sendJson(res, 403, { code: 'MEMBER_STATE_SCOPE_VIOLATION', error: 'Cross-member-state access forbidden' });
        }
        const html = buildNcaSupervisoryDossierHtml(st, ent.id);
        return sendBuffer(res, 200, Buffer.from(html, 'utf8'), 'text/html; charset=utf-8');
      }

      // --- ART. 21(2) TEN-MEASURE ASSESSMENTS ---
      if (method === 'GET' && pathname === '/api/assessments') {
        const actor = requireAuth(req, res, 'assessments:read');
        if (!actor) return;
        const list = (store.getState().assessments || []).filter((a) => canAccessMemberState(actor, a.memberState));
        return sendJson(res, 200, { assessments: list });
      }

      if (method === 'POST' && pathname === '/api/assessments') {
        const actor = requireAuth(req, res, 'assessments:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const assessment = store.mutate((st) => createArt21Assessment(st, body, actor));
        return sendJson(res, 201, { assessment });
      }

      const asmPatchMatch = pathname.match(/^\/api\/assessments\/([^/]+)$/);
      if (method === 'PATCH' && asmPatchMatch) {
        const actor = requireAuth(req, res, 'assessments:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const assessment = store.mutate((st) => updateArt21Assessment(st, asmPatchMatch[1], body, actor));
        return sendJson(res, 200, { assessment });
      }

      const asmVerifyMatch = pathname.match(/^\/api\/assessments\/([^/]+)\/verify$/);
      if (method === 'POST' && asmVerifyMatch) {
        const actor = requireAuth(req, res, 'assessments:verify');
        if (!actor) return;
        const out = store.mutate((st) => verifyArt21Assessment(st, asmVerifyMatch[1], actor));
        await emitDomainEvent('assessment.verified', { assessmentId: out.assessment.id, entityId: out.assessment.entityId });
        return sendJson(res, 200, out);
      }

      // --- ART. 20 BOARD GOVERNANCE & TRAINING LEDGER ---
      if (method === 'GET' && pathname === '/api/board') {
        const actor = requireAuth(req, res, 'board:read');
        if (!actor) return;
        const st = store.getState();
        const directors = (st.boardMembers || []).filter((d) => canAccessMemberState(actor, d.memberState));
        const resolutions = (st.boardResolutions || []).filter((r) => canAccessMemberState(actor, r.memberState));
        const evaluated = evaluateBoardGovernance(directors, null);
        return sendJson(res, 200, {
          directors: evaluated.evaluatedMembers,
          summary: {
            totalDirectors: evaluated.totalDirectors,
            compliantCount: evaluated.compliantCount,
            expiringSoonCount: evaluated.expiringSoonCount,
            expiredCount: evaluated.expiredCount,
          },
          resolutions,
        });
      }

      if (method === 'POST' && pathname === '/api/board/directors') {
        const actor = requireAuth(req, res, 'board:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const director = store.mutate((st) => registerBoardMember(st, body, actor));
        return sendJson(res, 201, { director });
      }

      const dirTrainMatch = pathname.match(/^\/api\/board\/directors\/([^/]+)\/training$/);
      if (method === 'POST' && dirTrainMatch) {
        const actor = requireAuth(req, res, 'board:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const director = store.mutate((st) => recordBoardTraining(st, dirTrainMatch[1], body, actor));
        return sendJson(res, 200, { director });
      }

      if (method === 'POST' && pathname === '/api/board/resolutions') {
        const actor = requireAuth(req, res, 'board:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const resolution = store.mutate((st) => createBoardResolution(st, body, actor));
        return sendJson(res, 201, { resolution });
      }

      const resCertMatch = pathname.match(/^\/api\/board\/resolutions\/([^/]+)\/certify$/);
      if (method === 'POST' && resCertMatch) {
        const actor = requireAuth(req, res, 'board:certify');
        if (!actor) return;
        const out = store.mutate((st) => certifyBoardResolution(st, resCertMatch[1], actor));
        await emitDomainEvent('board.resolution.certified', { resolutionId: out.resolution.id, entityId: out.resolution.entityId });
        return sendJson(res, 200, out);
      }

      // --- ART. 23 CSIRT SIGNIFICANT INCIDENT STUDIO ---
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, res, 'incidents:read');
        if (!actor) return;
        const incidents = (store.getState().incidents || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({ ...i, sla: evaluateCsirtSla(i) }));
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, res, 'incidents:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const incident = store.mutate((st) => createCsirtIncident(st, body, actor));
        await emitDomainEvent('incident.opened', { incidentId: incident.id, entityId: incident.entityId, significant: incident.significant });
        return sendJson(res, 201, { incident });
      }

      const incStageMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/stage$/);
      if (method === 'POST' && incStageMatch) {
        const actor = requireAuth(req, res, 'incidents:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const incident = store.mutate((st) => advanceCsirtIncidentStage(st, incStageMatch[1], body, actor));
        await emitDomainEvent('incident.stage.submitted', { incidentId: incident.id, stage: incident.stage });
        return sendJson(res, 200, { incident });
      }

      const incCertMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/certify$/);
      if (method === 'POST' && incCertMatch) {
        const actor = requireAuth(req, res, 'incidents:certify');
        if (!actor) return;
        const out = store.mutate((st) => certifyCsirtIncidentClosure(st, incCertMatch[1], actor));
        await emitDomainEvent('incident.certified_closed', { incidentId: out.incident.id, entityId: out.incident.entityId });
        return sendJson(res, 200, out);
      }

      const incXmlMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/xml$/);
      if (method === 'GET' && incXmlMatch) {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const st = store.getState();
        const inc = (st.incidents || []).find((i) => i.id === incXmlMatch[1]);
        if (!inc) return sendJson(res, 404, { code: 'INCIDENT_NOT_FOUND', error: 'Incident not found' });
        if (!canAccessMemberState(actor, inc.memberState)) {
          return sendJson(res, 403, { code: 'MEMBER_STATE_SCOPE_VIOLATION', error: 'Cross-member-state access forbidden' });
        }
        const xml = buildCsirtIncidentXml(st, inc);
        return sendBuffer(res, 200, Buffer.from(xml, 'utf8'), 'application/xml; charset=utf-8');
      }

      // --- ART. 21(2)(d) SUPPLY-CHAIN & SUPPLIER RISK ---
      if (method === 'GET' && pathname === '/api/suppliers') {
        const actor = requireAuth(req, res, 'suppliers:read');
        if (!actor) return;
        const suppliers = (store.getState().suppliers || [])
          .filter((s) => canAccessMemberState(actor, s.memberState))
          .map((s) => ({ ...s, risk: scoreSupplierRisk(s) }));
        return sendJson(res, 200, { suppliers });
      }

      if (method === 'POST' && pathname === '/api/suppliers') {
        const actor = requireAuth(req, res, 'suppliers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const supplier = store.mutate((st) => registerSupplier(st, body, actor));
        return sendJson(res, 201, { supplier });
      }

      const supPatchMatch = pathname.match(/^\/api\/suppliers\/([^/]+)$/);
      if (method === 'PATCH' && supPatchMatch) {
        const actor = requireAuth(req, res, 'suppliers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const supplier = store.mutate((st) => updateSupplierReview(st, supPatchMatch[1], body, actor));
        return sendJson(res, 200, { supplier });
      }

      // --- WAIVERS & GOVERNANCE FREEZE & POSTURE RADAR ---
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, 'waivers:read');
        if (!actor) return;
        const waivers = (store.getState().waivers || []).filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, res, 'waivers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => requestWaiver(st, body, actor));
        return sendJson(res, 201, { waiver });
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, res, 'waivers:approve');
        if (!actor) return;
        const out = store.mutate((st) => approveWaiver(st, wavApproveMatch[1], actor));
        return sendJson(res, 200, out);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, res, 'governance:freeze');
        if (!actor) return;
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setSupervisoryFreeze(st, body, actor));
        await emitDomainEvent('governance.freeze', freeze);
        return sendJson(res, 200, { freeze });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, res, 'radar:run');
        if (!actor) return;
        const out = store.mutate((st) => runPostureRadar(st, actor));
        await emitDomainEvent('radar.executed', { radarId: out.snapshot.id, blockedCount: out.snapshot.blockedCount });
        return sendJson(res, 200, out);
      }

      // --- 7-YEAR AES-256-GCM AAD VAULT ---
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, 'vault:read');
        if (!actor) return;
        const vault = ensureVault(store.getState());
        const docs = vault.documents
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: vault.kekVersion, documents: docs });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, res, 'vault:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        if (!canAccessMemberState(actor, body.memberState || 'DE')) {
          return sendJson(res, 403, { code: 'MEMBER_STATE_SCOPE_VIOLATION', error: 'Cross-member-state vault write forbidden' });
        }
        const doc = store.mutate((st) => storeVaultDocument(st, body, actor));
        return sendJson(res, 201, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, res, 'vault:rotate');
        if (!actor) return;
        const out = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, out);
      }

      const vltDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vltDecryptMatch) {
        const actor = requireAuth(req, res, 'vault:decrypt');
        if (!actor) return;
        const doc = store.mutate((st) => decryptVaultDocument(st, vltDecryptMatch[1], actor));
        return sendJson(res, 200, { document: doc });
      }

      const vltHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vltHoldMatch) {
        const actor = requireAuth(req, res, 'vault:hold');
        if (!actor) return;
        const body = await readJsonBody(req);
        const doc = store.mutate((st) => setLegalHold(st, vltHoldMatch[1], body.enabled, body.reason, actor));
        return sendJson(res, 200, { document: doc });
      }

      const vltShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vltShredMatch) {
        const actor = requireAuth(req, res, 'vault:shred');
        if (!actor) return;
        const doc = store.mutate((st) => shredVaultDocument(st, vltShredMatch[1], actor));
        return sendJson(res, 200, { document: doc });
      }

      // --- PORTAL ADMIN INVITES & REVOCATION ---
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, 'portal:admin');
        if (!actor) return;
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => ({
            id: i.id,
            entityId: i.entityId,
            memberState: i.memberState,
            partnerRole: i.partnerRole,
            partnerName: i.partnerName,
            partnerEmail: i.partnerEmail,
            status: i.status,
            createdAt: i.createdAt,
          }));
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, res, 'portal:admin');
        if (!actor) return;
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, { invite });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, res, 'portal:admin');
        if (!actor) return;
        const body = await readJsonBody(req);
        const out = store.mutate((st) => revokePortalTokenOrInvite(st, body, actor));
        return sendJson(res, 200, out);
      }

      // --- WEBHOOKS & KEYS ---
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, 'webhooks:read');
        if (!actor) return;
        const st = store.getState();
        return sendJson(res, 200, {
          webhooks: (st.webhooks || []).map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
          })),
          deliveries: st.webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, res, 'webhooks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const endpoint = store.mutate((st) =>
          createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        return sendJson(res, 201, { webhook: endpoint });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, res, 'webhooks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, whRotateMatch[1], actor, body.graceSeconds));
        return sendJson(res, 200, rotated);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, res, 'webhooks:write');
        if (!actor) return;
        const replayed = await replayDelivery(store.getState(), whReplayMatch[1], actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery: replayed });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, res, 'keys:rotate');
        if (!actor) return;
        const out = store.mutate((st) => {
          const rot = rotateSigningKeys(st);
          appendAudit(st, 'SIGNING_KEY_ROTATED', actor, { activeKid: rot.activeKid });
          return rot;
        });
        return sendJson(res, 200, out);
      }

      // --- EXPORTS, GL LEDGER & AUDIT ---
      if (method === 'GET' && pathname === '/api/exports/entities.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportEntitiesCsv(store.getState(), actor);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nis2-entities.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportIncidentsCsv(store.getState(), actor);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nis2-incidents.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/suppliers.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportSuppliersCsv(store.getState(), actor);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nis2-suppliers.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/board.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportBoardCsv(store.getState(), actor);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nis2-board.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        const buf = exportAuditCsv(store.getState(), actor);
        return sendBuffer(res, 200, buf, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="nis2-audit.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        const actor = requireAuth(req, res, 'exports:read');
        if (!actor) return;
        return sendJson(res, 200, buildForensicBundle(store.getState(), actor));
      }

      if (method === 'GET' && pathname === '/api/ledger/journal-entries') {
        const actor = requireAuth(req, res, 'overview:read');
        if (!actor) return;
        const entries = (store.getState().journalEntries || []).filter((j) => canAccessMemberState(actor, j.memberState));
        return sendJson(res, 200, { journalEntries: entries });
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, res, 'audit:read');
        if (!actor) return;
        const st = store.getState();
        const logs = (st.auditLog || []).filter((l) => canAccessMemberState(actor, l.memberStateScope));
        return sendJson(res, 200, {
          verification: verifyAuditChain(st.auditLog || []),
          entries: logs.slice(-150),
        });
      }

      return sendJson(res, 404, { code: 'NOT_FOUND', error: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      sendJson(res, status, { code, error: err.message });
    }
  });

  return {
    server,
    store,
    sse,
    listen(port = 3097, host = '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ port: addr.port, host: addr.address, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    close() {
      sse.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3097);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createServer();
  instance.listen(port, host).then(({ url }) => {
    console.log(`NIS2Forge EU Directive (EU) 2022/2555 Command Studio listening on ${url}`);
  });
}

module.exports = { createServer };
