'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { StateStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  SECURITY_HEADERS,
  sanitizeObject,
  authenticateApiKey,
  hasRole,
  createApiKey,
  getPublicJwks,
  rotateSigningKey,
  verifyCertificateToken,
  verifyAuditChain,
  appendAudit
} = require('./security');
const {
  lintAssignmentText,
  registerRepository,
  registerContributor,
  recordAssignment,
  computeCoverageSummary
} = require('./assignment-engine');
const { disclosePriorInvention, reviewPriorInvention, listConflictFindings } = require('./conflict-engine');
const {
  createCleanRoomSession,
  addCleanRoomMember,
  certifyCleanRoomSession,
  recordAiProvenance,
  recordOssFinding,
  updateOssFinding
} = require('./provenance-engine');
const { registerIpAsset, recordAssetTitleTransfer, listEvaluatedAssets } = require('./asset-engine');
const {
  createDiligencePack,
  requestWaiver,
  approveWaiver,
  evaluateDiligenceGate,
  certifyDiligencePack,
  setGlobalFreeze,
  createDiligencePortal,
  authenticatePortal,
  getZeroLeakagePortalView,
  addPortalBuyerNote,
  revokePortalAccess
} = require('./governance-engine');
const {
  sanitizeVaultMeta,
  storeVaultDocument,
  decryptVaultDocument,
  setVaultLegalHold,
  shredVaultDocument,
  rotateVaultKek
} = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchEvent, replayDelivery } = require('./webhook-engine');
const { runRadarSweep } = require('./radar-engine');
const {
  exportContributorsCsv,
  exportPriorInventionsCsv,
  exportAssetsCsv,
  exportAuditCsv,
  exportDiligenceDossierHtml,
  buildPrometheusMetrics
} = require('./exporters');
const { seedDemoWorkspace } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch (err) {
        if (err && err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, Object.assign({}, SECURITY_HEADERS, { 'Content-Type': 'application/json; charset=utf-8' }, extraHeaders));
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  res.writeHead(statusCode, Object.assign({}, SECURITY_HEADERS, { 'Content-Type': contentType }, extraHeaders));
  res.end(body);
}

function serveStatic(res, relPath, extraHeaders = {}) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Not Found', code: 'STATIC_NOT_FOUND' });
  }
  const ext = path.extname(fullPath);
  const content = fs.readFileSync(fullPath);
  const headers = Object.assign({}, SECURITY_HEADERS, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' }, extraHeaders);
  res.writeHead(200, headers);
  res.end(content);
}

function createIpForgeServer(options = {}) {
  const store = new StateStore(options.stateFile || null);
  const sseHub = new SseHub();
  const webhookOptions = { allowLocalhost: Boolean(options.allowLocalhostWebhooks) };
  let seededCredentials = null;
  if (options.seedDemo !== false) {
    seededCredentials = seedDemoWorkspace(store.state);
    store.save();
  }

  function requireAuth(req, allowedRoles) {
    const actor = authenticateApiKey(store.state, req.headers.authorization, req.headers['x-api-key']);
    if (!actor) {
      throw Object.assign(new Error('Valid API key required'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    if (allowedRoles && !hasRole(actor, allowedRoles)) {
      throw Object.assign(new Error(`Role "${actor.role}" is not authorized for this action`), {
        statusCode: 403,
        code: 'FORBIDDEN'
      });
    }
    return actor;
  }

  async function emitDomainEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    await dispatchEvent(store.state, eventType, payload, webhookOptions);
    store.save();
  }

  function checkIdempotency(req, routeKey) {
    const key = req.headers['idempotency-key'];
    if (!key) return null;
    const composite = `${routeKey}:${String(key).trim()}`;
    return store.state.idempotencyKeys[composite] || null;
  }

  function saveIdempotency(req, routeKey, statusCode, payload) {
    const key = req.headers['idempotency-key'];
    if (!key) return;
    const composite = `${routeKey}:${String(key).trim()}`;
    store.state.idempotencyKeys[composite] = { statusCode, payload };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // Static & Public Endpoints
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStatic(res, 'widget.js', { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'ipforge',
          version: '1.0.0',
          legalEntityName: store.state.workspace.legalEntityName,
          globalFreeze: store.state.workspace.globalFreeze,
          repositories: store.state.repositories.length,
          contributors: store.state.contributors.length,
          certificates: store.state.certificates.length
        });
      }

      if (method === 'GET' && pathname === '/api/demo-bootstrap') {
        return sendJson(res, 200, {
          legalEntityName: store.state.workspace.legalEntityName,
          demoAdminKey: seededCredentials ? seededCredentials.adminKey : null,
          demoGeneralCounselKey: seededCredentials ? seededCredentials.generalCounselKey : null,
          demoPortalSlug: seededCredentials ? seededCredentials.portalSlug : 'ma-series-b-2026',
          demoPortalPin: seededCredentials ? seededCredentials.portalPin : '20264090'
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getPublicJwks(store.state), { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const cov = computeCoverageSummary(store.state);
        const gate = evaluateDiligenceGate(store.state);
        return sendJson(
          res,
          200,
          {
            legalEntityName: store.state.workspace.legalEntityName,
            gateDecision: gate.decision,
            commitCoverageBps: cov.commitCoverageBps,
            contributorCoverageBps: cov.contributorCoverageBps,
            certifiedPacks: store.state.diligencePacks.filter((p) => p.status === 'certified').length,
            globalFreeze: store.state.workspace.globalFreeze
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', buildPrometheusMetrics(store.state));
      }

      // Public Zero-Leakage M&A Diligence Portal Endpoints
      const portalAuthMatch = pathname.match(/^\/api\/portal\/([^/]+)\/auth$/);
      if (method === 'POST' && portalAuthMatch) {
        const body = await readJsonBody(req);
        const result = authenticatePortal(store.state, decodeURIComponent(portalAuthMatch[1]), body.pin);
        store.save();
        return sendJson(res, 200, result);
      }

      const portalViewMatch = pathname.match(/^\/api\/portal\/([^/]+)\/summary$/);
      if (method === 'GET' && portalViewMatch) {
        const token = req.headers['x-portal-token'] || parsedUrl.searchParams.get('token') || '';
        const view = getZeroLeakagePortalView(store.state, decodeURIComponent(portalViewMatch[1]), token);
        return sendJson(res, 200, view);
      }

      const portalNoteMatch = pathname.match(/^\/api\/portal\/([^/]+)\/notes$/);
      if (method === 'POST' && portalNoteMatch) {
        const token = req.headers['x-portal-token'] || '';
        const body = await readJsonBody(req);
        const note = addPortalBuyerNote(store.state, decodeURIComponent(portalNoteMatch[1]), token, body);
        store.save();
        await emitDomainEvent('portal.buyer_note_submitted', { slug: portalNoteMatch[1], noteId: note.id });
        return sendJson(res, 201, note);
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        const keyFromQuery = parsedUrl.searchParams.get('apiKey');
        const actor = authenticateApiKey(store.state, req.headers.authorization, req.headers['x-api-key'] || keyFromQuery);
        if (!actor) {
          return sendJson(res, 401, { error: 'Valid API key required for SSE stream', code: 'UNAUTHORIZED' });
        }
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          'X-Content-Type-Options': 'nosniff'
        });
        sseHub.addClient(res, { packId: parsedUrl.searchParams.get('packId') || null });
        return;
      }

      // Workspace Overview & Settings
      if (method === 'GET' && pathname === '/api/overview') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        const coverage = computeCoverageSummary(store.state);
        const gate = evaluateDiligenceGate(store.state);
        const assets = listEvaluatedAssets(store.state);
        const conflicts = listConflictFindings(store.state);
        return sendJson(res, 200, {
          workspace: store.state.workspace,
          coverage,
          gate,
          counts: {
            repositories: store.state.repositories.length,
            contributors: store.state.contributors.length,
            assignments: store.state.assignments.length,
            priorInventions: store.state.priorInventions.length,
            conflictFindings: conflicts.length,
            cleanRooms: store.state.cleanRooms.length,
            aiProvenance: store.state.aiProvenance.length,
            ossFindings: store.state.ossFindings.length,
            ipAssets: assets.length,
            mismatchedAssets: assets.filter((a) => !a.titleMatchesEntity).length,
            diligencePacks: store.state.diligencePacks.length,
            vaultDocuments: store.state.vaultDocuments.filter((d) => !d.shredded).length,
            certificates: store.state.certificates.length
          },
          auditIntegrity: verifyAuditChain(store.state.auditLog)
        });
      }

      if (method === 'POST' && pathname === '/api/workspace/freeze') {
        const actor = requireAuth(req, ['admin', 'general_counsel']);
        const body = await readJsonBody(req);
        const result = setGlobalFreeze(store.state, body.enabled, body.reason, actor);
        store.save();
        await emitDomainEvent('workspace.freeze_updated', result);
        return sendJson(res, 200, result);
      }

      // Repositories
      if (method === 'GET' && pathname === '/api/repositories') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { repositories: store.state.repositories });
      }

      if (method === 'POST' && pathname === '/api/repositories') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const cached = checkIdempotency(req, 'POST:/api/repositories');
        if (cached) return sendJson(res, cached.statusCode, cached.payload);
        const body = await readJsonBody(req);
        const repo = registerRepository(store.state, body, actor);
        saveIdempotency(req, 'POST:/api/repositories', 201, repo);
        store.save();
        await emitDomainEvent('repository.registered', { repoId: repo.id, name: repo.name });
        return sendJson(res, 201, repo);
      }

      // Contributors & PIIA Coverage
      if (method === 'GET' && pathname === '/api/contributors') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        const coverage = computeCoverageSummary(store.state, { repoId: parsedUrl.searchParams.get('repoId') || undefined });
        return sendJson(res, 200, { contributors: store.state.contributors, coverage });
      }

      if (method === 'POST' && pathname === '/api/contributors') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const cached = checkIdempotency(req, 'POST:/api/contributors');
        if (cached) return sendJson(res, cached.statusCode, cached.payload);
        const body = await readJsonBody(req);
        const contributor = registerContributor(store.state, body, actor);
        saveIdempotency(req, 'POST:/api/contributors', 201, contributor);
        store.save();
        await emitDomainEvent('contributor.registered', { contributorId: contributor.id, fullName: contributor.fullName });
        return sendJson(res, 201, contributor);
      }

      if (method === 'GET' && pathname === '/api/coverage') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, computeCoverageSummary(store.state, { repoId: parsedUrl.searchParams.get('repoId') || undefined }));
      }

      // Assignments & PIIA Linter
      if (method === 'GET' && pathname === '/api/assignments') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { assignments: store.state.assignments });
      }

      if (method === 'POST' && pathname === '/api/assignments/lint') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel']);
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintAssignmentText(body));
      }

      if (method === 'POST' && pathname === '/api/assignments') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const cached = checkIdempotency(req, 'POST:/api/assignments');
        if (cached) return sendJson(res, cached.statusCode, cached.payload);
        const body = await readJsonBody(req);
        const assignment = recordAssignment(store.state, body, actor);
        saveIdempotency(req, 'POST:/api/assignments', 201, assignment);
        store.save();
        await emitDomainEvent('assignment.recorded', { assignmentId: assignment.id, contributorId: assignment.contributorId });
        return sendJson(res, 201, assignment);
      }

      // Prior-Invention Carve-Outs
      if (method === 'GET' && pathname === '/api/prior-inventions') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, {
          priorInventions: store.state.priorInventions,
          conflictFindings: listConflictFindings(store.state)
        });
      }

      if (method === 'POST' && pathname === '/api/prior-inventions') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const body = await readJsonBody(req);
        const record = disclosePriorInvention(store.state, body, actor);
        store.save();
        await emitDomainEvent('prior_invention.disclosed', { inventionId: record.id, overlapScore: record.overlapScore });
        return sendJson(res, 201, record);
      }

      const pinvReviewMatch = pathname.match(/^\/api\/prior-inventions\/([^/]+)\/review$/);
      if (method === 'PATCH' && pinvReviewMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'outside_counsel']);
        const body = await readJsonBody(req);
        const updated = reviewPriorInvention(store.state, decodeURIComponent(pinvReviewMatch[1]), body, actor);
        store.save();
        await emitDomainEvent('prior_invention.reviewed', { inventionId: updated.id, status: updated.status });
        return sendJson(res, 200, updated);
      }

      // Clean-Room Sessions
      if (method === 'GET' && pathname === '/api/clean-rooms') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { cleanRooms: store.state.cleanRooms });
      }

      if (method === 'POST' && pathname === '/api/clean-rooms') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const body = await readJsonBody(req);
        const session = createCleanRoomSession(store.state, body, actor);
        store.save();
        await emitDomainEvent('clean_room.created', { cleanRoomId: session.id, name: session.name });
        return sendJson(res, 201, session);
      }

      const crmMemberMatch = pathname.match(/^\/api\/clean-rooms\/([^/]+)\/members$/);
      if (method === 'POST' && crmMemberMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const body = await readJsonBody(req);
        const session = addCleanRoomMember(store.state, decodeURIComponent(crmMemberMatch[1]), body.team, body.memberEmail, actor);
        store.save();
        return sendJson(res, 200, session);
      }

      const crmCertMatch = pathname.match(/^\/api\/clean-rooms\/([^/]+)\/certify$/);
      if (method === 'POST' && crmCertMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'outside_counsel']);
        const body = await readJsonBody(req);
        const result = certifyCleanRoomSession(store.state, decodeURIComponent(crmCertMatch[1]), body, actor);
        store.save();
        await emitDomainEvent('clean_room.certified', { cleanRoomId: result.session.id, certificateId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      // AI-Code Provenance & OSS Copyleft Scanner
      if (method === 'GET' && pathname === '/api/ai-provenance') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { aiProvenance: store.state.aiProvenance });
      }

      if (method === 'POST' && pathname === '/api/ai-provenance') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const body = await readJsonBody(req);
        const rec = recordAiProvenance(store.state, body, actor);
        store.save();
        await emitDomainEvent('ai_provenance.recorded', { id: rec.id, repoId: rec.repoId, flagCount: rec.policyFlags.length });
        return sendJson(res, 201, rec);
      }

      if (method === 'GET' && pathname === '/api/oss-findings') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { ossFindings: store.state.ossFindings });
      }

      if (method === 'POST' && pathname === '/api/oss-findings') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const body = await readJsonBody(req);
        const finding = recordOssFinding(store.state, body, actor);
        store.save();
        await emitDomainEvent('oss_finding.recorded', { findingId: finding.id, spdxLicense: finding.spdxLicense, severity: finding.severity });
        return sendJson(res, 201, finding);
      }

      const ossPatchMatch = pathname.match(/^\/api\/oss-findings\/([^/]+)$/);
      if (method === 'PATCH' && ossPatchMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const body = await readJsonBody(req);
        const updated = updateOssFinding(store.state, decodeURIComponent(ossPatchMatch[1]), body, actor);
        store.save();
        return sendJson(res, 200, updated);
      }

      // Formal IP Assets
      if (method === 'GET' && pathname === '/api/ip-assets') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { ipAssets: listEvaluatedAssets(store.state, parsedUrl.searchParams.get('asOf') || undefined) });
      }

      if (method === 'POST' && pathname === '/api/ip-assets') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const body = await readJsonBody(req);
        const asset = registerIpAsset(store.state, body, actor);
        store.save();
        await emitDomainEvent('ip_asset.registered', { assetId: asset.id, titleMatchesEntity: asset.titleMatchesEntity });
        return sendJson(res, 201, asset);
      }

      const assetTitleMatch = pathname.match(/^\/api\/ip-assets\/([^/]+)\/title$/);
      if (method === 'PATCH' && assetTitleMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const body = await readJsonBody(req);
        const updated = recordAssetTitleTransfer(store.state, decodeURIComponent(assetTitleMatch[1]), body, actor);
        store.save();
        return sendJson(res, 200, updated);
      }

      // Diligence Packs, Gate, Waivers & Certification
      if (method === 'GET' && pathname === '/api/diligence-packs') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { diligencePacks: store.state.diligencePacks });
      }

      if (method === 'POST' && pathname === '/api/diligence-packs') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const body = await readJsonBody(req);
        const pack = createDiligencePack(store.state, body, actor);
        store.save();
        return sendJson(res, 201, pack);
      }

      const packCertMatch = pathname.match(/^\/api\/diligence-packs\/([^/]+)\/certify$/);
      if (method === 'POST' && packCertMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'outside_counsel']);
        const result = certifyDiligencePack(store.state, decodeURIComponent(packCertMatch[1]), actor);
        store.save();
        await emitDomainEvent('diligence_pack.certified', { packId: result.pack.id, certificateId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        const body = await readJsonBody(req);
        const evaluation = evaluateDiligenceGate(store.state, body);
        return sendJson(res, evaluation.statusCode, evaluation);
      }

      if (method === 'GET' && pathname === '/api/waivers') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { waivers: store.state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead']);
        const body = await readJsonBody(req);
        const waiver = requestWaiver(store.state, body, actor);
        store.save();
        return sendJson(res, 201, waiver);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'outside_counsel']);
        const result = approveWaiver(store.state, decodeURIComponent(waiverApproveMatch[1]), actor);
        store.save();
        await emitDomainEvent('waiver.approved', { waiverId: result.waiver.id, blockerCode: result.waiver.blockerCode });
        return sendJson(res, 200, result);
      }

      // Diligence Portals Admin
      if (method === 'GET' && pathname === '/api/portals') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        return sendJson(res, 200, {
          portals: (store.state.diligencePortals || []).map((p) => ({
            id: p.id,
            slug: p.slug,
            packId: p.packId,
            buyerFirmName: p.buyerFirmName,
            active: p.active,
            createdAt: p.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const body = await readJsonBody(req);
        const portal = createDiligencePortal(store.state, body, actor);
        store.save();
        return sendJson(res, 201, portal);
      }

      const portalRevokeMatch = pathname.match(/^\/api\/portals\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel']);
        const result = revokePortalAccess(store.state, decodeURIComponent(portalRevokeMatch[1]), actor);
        store.save();
        return sendJson(res, 200, result);
      }

      // AES-256-GCM AAD Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, {
          activeKekId: store.state.crypto.activeKekId,
          documents: (store.state.vaultDocuments || []).map(sanitizeVaultMeta)
        });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const body = await readJsonBody(req);
        const meta = storeVaultDocument(store.state, body, actor);
        store.save();
        return sendJson(res, 201, meta);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'outside_counsel']);
        const body = await readJsonBody(req);
        const result = decryptVaultDocument(store.state, decodeURIComponent(vaultDecryptMatch[1]), body.reason, actor);
        store.save();
        return sendJson(res, 200, result);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (method === 'PATCH' && vaultHoldMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel']);
        const body = await readJsonBody(req);
        const meta = setVaultLegalHold(store.state, decodeURIComponent(vaultHoldMatch[1]), body.legalHold, body.reason, actor);
        store.save();
        return sendJson(res, 200, meta);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel']);
        const body = await readJsonBody(req);
        const meta = shredVaultDocument(store.state, decodeURIComponent(vaultShredMatch[1]), body.reason, actor);
        store.save();
        return sendJson(res, 200, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, ['admin', 'general_counsel']);
        const result = rotateVaultKek(store.state, actor);
        store.save();
        return sendJson(res, 200, result);
      }

      // Radar, Certificates & Key Rotation
      if (method === 'GET' && pathname === '/api/radar/alerts') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'eng_lead', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { alerts: store.state.radarAlerts });
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const body = await readJsonBody(req);
        const result = runRadarSweep(store.state, actor, { force: Boolean(body.force) });
        store.save();
        await emitDomainEvent('radar.sweep_executed', { emittedCount: result.emittedCount, totalFindings: result.totalFindings });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/certificates') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, { certificates: store.state.certificates });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateToken(body.token, getPublicJwks(store.state)));
      }

      if (method === 'POST' && pathname === '/api/crypto/rotate-signing-key') {
        const actor = requireAuth(req, ['admin', 'general_counsel']);
        const result = rotateSigningKey(store.state);
        appendAudit(store.state, {
          action: 'crypto.signing_key_rotated',
          actor,
          resourceType: 'jwks',
          resourceId: result.activeKid,
          details: result
        });
        store.save();
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt
          })),
          deliveries: store.state.webhookDeliveries.slice(-50)
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const body = await readJsonBody(req);
        const hook = registerWebhook(store.state, body, actor, webhookOptions);
        store.save();
        return sendJson(res, 201, hook);
      }

      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel']);
        const result = rotateWebhookSecret(store.state, decodeURIComponent(whRotMatch[1]), actor);
        store.save();
        return sendJson(res, 200, result);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, ['admin', 'general_counsel', 'ip_manager']);
        const result = await replayDelivery(store.state, decodeURIComponent(whReplayMatch[1]), actor, webhookOptions);
        store.save();
        return sendJson(res, 200, result);
      }

      // API Keys
      if (method === 'POST' && pathname === '/api/keys') {
        const actor = requireAuth(req, ['admin']);
        const body = await readJsonBody(req);
        const created = createApiKey(store.state, body);
        appendAudit(store.state, {
          action: 'api_key.created',
          actor,
          resourceType: 'api_key',
          resourceId: created.record.id,
          details: { role: created.record.role, name: created.record.name }
        });
        store.save();
        return sendJson(res, 201, { id: created.record.id, role: created.record.role, rawKey: created.rawKey });
      }

      // Audit Log & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        return sendJson(res, 200, {
          integrity: verifyAuditChain(store.state.auditLog),
          entries: store.state.auditLog.slice(-100)
        });
      }

      if (method === 'GET' && pathname === '/api/exports/contributors.csv') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        const buf = exportContributorsCsv(store.state);
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="ipforge-contributors-piia.csv"'
        }));
        return res.end(buf);
      }

      if (method === 'GET' && pathname === '/api/exports/prior-inventions.csv') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        const buf = exportPriorInventionsCsv(store.state);
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="ipforge-prior-inventions.csv"'
        }));
        return res.end(buf);
      }

      if (method === 'GET' && pathname === '/api/exports/assets.csv') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        const buf = exportAssetsCsv(store.state);
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="ipforge-ip-assets.csv"'
        }));
        return res.end(buf);
      }

      if (method === 'GET' && pathname === '/api/exports/audit.csv') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        const buf = exportAuditCsv(store.state);
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="ipforge-audit-chain.csv"'
        }));
        return res.end(buf);
      }

      if (method === 'GET' && pathname === '/api/exports/diligence-dossier.html') {
        requireAuth(req, ['admin', 'general_counsel', 'ip_manager', 'outside_counsel', 'auditor']);
        const html = exportDiligenceDossierHtml(store.state, parsedUrl.searchParams.get('packId') || undefined);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'ROUTE_NOT_FOUND' });
    } catch (err) {
      const status = err && Number.isInteger(err.statusCode) ? err.statusCode : 500;
      const body = {
        error: err && err.message ? err.message : 'Internal server error',
        code: (err && err.code) || 'INTERNAL_ERROR'
      };
      if (err && err.details) body.details = err.details;
      if (err && err.gate) body.gate = err.gate;
      if (err && err.contaminatedMembers) body.contaminatedMembers = err.contaminatedMembers;
      return sendJson(res, status, body);
    }
  });

  function shutdown() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, seededCredentials, shutdown };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3065);
  const host = process.env.HOST || '127.0.0.1';
  const stateFile = process.env.IPFORGE_STATE_FILE || null;
  const instance = createIpForgeServer({ stateFile });
  instance.server.listen(port, host, () => {
    console.log(`IPForge listening on http://${host}:${port}`);
    if (instance.seededCredentials) {
      console.log(`Demo Admin API Key: ${instance.seededCredentials.adminKey}`);
      console.log(`Demo M&A Portal: http://${host}:${port}/portal?slug=${instance.seededCredentials.portalSlug} (PIN: ${instance.seededCredentials.portalPin})`);
    }
  });
}

module.exports = { createIpForgeServer };
