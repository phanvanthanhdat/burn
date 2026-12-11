'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const {
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  verifyAuditChain,
  hasPrototypePollutionKeys,
  sanitizeObject,
  appendAudit,
} = require('./security');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const { upsertWatchlistEntry, EMBARGOED_TERRITORIES } = require('./watchlist-engine');
const { upsertCorporateEntity, addOwnershipEdge, evaluateEntityFiftyPercentRule, evaluateAllEntitiesFiftyPercentRule } = require('./ownership-engine');
const { upsertAccount, screenSubject, rescreenAllAccounts, proposeHitResolution, finalizeHitResolution } = require('./screening-engine');
const { registerSoftwareProduct, evaluateExportTransaction } = require('./export-engine');
const {
  evaluateComplianceGate,
  requestWaiver,
  approveWaiver,
  setGlobalFreeze,
  createAuditorPortal,
  authenticateAuditorPortal,
  getZeroLeakagePortalView,
  addPortalAuditorNote,
  revokePortalJti,
} = require('./governance-engine');
const { runComplianceRadarSweep } = require('./radar-engine');
const { storeArtifact, decryptArtifact, rotateKek, setLegalHold, shredArtifact, listArtifacts } = require('./vault-engine');
const { registerWebhook, rotateWebhookSecret, dispatchWebhookEvent, replayDelivery } = require('./webhook-engine');
const {
  exportScreeningsCsv,
  exportBisSelfClassificationCsv,
  exportUboRegisterCsv,
  exportComplianceDossierHtml,
  exportForensicBundle,
  exportPrometheusMetrics,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const STRICT_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', STRICT_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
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

function sendBuffer(res, status, buf, contentType, extraHeaders = {}) {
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
        const err = new Error('Payload too large.');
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
      if (!raw) {
        resolve({});
        return;
      }
      if (hasPrototypePollutionKeys(raw)) {
        const err = new Error('Prototype pollution keys (__proto__, constructor, prototype) are forbidden.');
        err.status = 400;
        err.code = 'PROTOTYPE_POLLUTION_BLOCKED';
        reject(err);
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        resolve(sanitizeObject(parsed));
      } catch {
        const err = new Error('Invalid JSON request body.');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function extractBearerOrKey(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const apiKeyHeader = req.headers['x-api-key'];
  if (apiKeyHeader) return String(apiKeyHeader).trim();
  return null;
}

function sanitizeAccountForRole(account, role) {
  if (role === 'observer' || role === 'auditor') {
    return {
      ...account,
      contactEmail: account.contactEmail ? '[REDACTED_OBSERVER_ROLE]' : null,
      internalLegalNotes: account.internalLegalNotes ? '[REDACTED_PRIVILEGED_NOTES]' : '',
    };
  }
  return account;
}

function createServer(options = {}) {
  const store = new AtomicStore(options.dataFile || null);
  let state = store.load();
  if (!state) {
    state = createInitialState();
    store.save(state);
  }
  const sseHub = new SseHub();
  const idempotencyCache = new Map();
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);

  function persist() {
    store.save(state);
  }

  function authenticate(req, allowedRoles = null) {
    const key = extractBearerOrKey(req);
    if (!key) {
      const err = new Error('API key required (Authorization: Bearer <key> or X-API-Key).');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    const actor = state.apiKeys[key];
    if (!actor) {
      const err = new Error('Invalid API key.');
      err.status = 401;
      err.code = 'INVALID_API_KEY';
      throw err;
    }
    if (allowedRoles && !allowedRoles.includes(actor.role)) {
      const err = new Error(`Role "${actor.role}" is not permitted for this operation.`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
    return actor;
  }

  function serveStatic(res, fileName) {
    const fullPath = path.join(PUBLIC_DIR, fileName);
    if (!fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'Static asset not found' });
      return;
    }
    const ext = path.extname(fullPath);
    const buf = fs.readFileSync(fullPath);
    sendBuffer(res, 200, buf, MIME_TYPES[ext] || 'application/octet-stream');
  }

  async function handleRequest(req, res) {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public static UI, Portal & 1-Line Shadow-DOM Widget
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStatic(res, 'widget.js');

      // Public unauthenticated well-known & health endpoints
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'SanctionForge',
          version: '1.0.0',
          organization: state.workspace.organizationName,
          watchlistEntries: state.watchlistEntries.filter((e) => e.active !== false).length,
          listVersionSha256: state.watchlistMeta ? state.watchlistMeta.listVersionSha256 : null,
          freezeActive: Boolean(state.freeze && state.freeze.active),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(state));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const gate = evaluateComplianceGate(state, {}, 'public_widget');
        return sendJson(res, 200, {
          organizationName: state.workspace.organizationName,
          framework: state.workspace.complianceFramework,
          gateDecision: gate.decision,
          watchlistSources: state.watchlistMeta ? state.watchlistMeta.sources : [],
          classifiedProductsCount: state.exportProducts.length,
          latestPostureCertId: state.latestPostureCertId,
          updatedAt: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const buf = Buffer.from(exportPrometheusMetrics(state), 'utf8');
        return sendBuffer(res, 200, buf, 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Zero-Leakage Auditor Portal public login & token-gated routes
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const authRes = authenticateAuditorPortal(state, body.slug, body.pin);
        persist();
        return sendJson(res, 200, authRes);
      }

      if (method === 'GET' && pathname === '/api/portal/view') {
        const token = extractBearerOrKey(req);
        const view = getZeroLeakagePortalView(state, token);
        return sendJson(res, 200, view);
      }

      if (method === 'POST' && pathname === '/api/portal/notes') {
        const token = extractBearerOrKey(req);
        const body = await readJsonBody(req);
        const note = addPortalAuditorNote(state, token, body);
        persist();
        sseHub.broadcast('portal_note', { noteId: note.id, author: note.author });
        return sendJson(res, 201, { note });
      }

      // Live SSE stream (authenticated via Bearer/X-API-Key or ?key= query param)
      if (method === 'GET' && pathname === '/api/events') {
        const qKey = parsedUrl.searchParams.get('key');
        const key = extractBearerOrKey(req) || qKey;
        if (!key || !state.apiKeys[key]) {
          return sendJson(res, 401, { code: 'UNAUTHORIZED', error: 'Valid API key required for SSE stream.' });
        }
        return sseHub.subscribe(req, res);
      }

      // Idempotency-Key cache check for mutating requests
      const idemKey = req.headers['idempotency-key'] ? String(req.headers['idempotency-key']).trim() : null;
      if (idemKey && (method === 'POST' || method === 'PUT' || method === 'PATCH')) {
        const cacheKey = `${method}:${pathname}:${idemKey}`;
        if (idempotencyCache.has(cacheKey)) {
          const cached = idempotencyCache.get(cacheKey);
          return sendJson(res, cached.status, cached.body, { 'X-Idempotency-Replayed': 'true' });
        }
      }

      function respondIdempotent(status, body) {
        if (idemKey && (method === 'POST' || method === 'PUT' || method === 'PATCH')) {
          const cacheKey = `${method}:${pathname}:${idemKey}`;
          idempotencyCache.set(cacheKey, { status, body });
        }
        return sendJson(res, status, body);
      }

      // Workspace Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = authenticate(req);
        const gate = evaluateComplianceGate(state, {}, actor);
        const uboEvals = evaluateAllEntitiesFiftyPercentRule(state);
        return sendJson(res, 200, {
          actor,
          workspace: state.workspace,
          watchlistMeta: state.watchlistMeta,
          freeze: state.freeze,
          gate,
          metrics: {
            watchlistCount: state.watchlistEntries.filter((e) => e.active !== false).length,
            accountsCount: state.accounts.length,
            clearedAccounts: state.accounts.filter((a) => a.screeningStatus === 'CLEAR').length,
            blockedAccounts: state.accounts.filter((a) => a.screeningStatus && a.screeningStatus.startsWith('BLOCKED')).length,
            openHits: state.hits.filter((h) => h.status === 'OPEN' || h.status === 'PENDING_APPROVAL').length,
            ubo50PctBlocked: uboEvals.filter((u) => u.isBlockedBy50PercentRule).length,
            uboHighRiskWarnings: uboEvals.filter((u) => u.highRiskWarning).length,
            classifiedProducts: state.exportProducts.length,
            activeWaivers: state.waivers.filter((w) => w.status === 'APPROVED').length,
            vaultArtifacts: state.vault ? state.vault.artifacts.filter((a) => !a.shredded).length : 0,
            auditChain: verifyAuditChain(state),
          },
          latestPostureCertId: state.latestPostureCertId,
          embargoedTerritories: Object.values(EMBARGOED_TERRITORIES),
        });
      }

      // Watchlist Management
      if (method === 'GET' && pathname === '/api/watchlists') {
        authenticate(req);
        return sendJson(res, 200, {
          watchlistMeta: state.watchlistMeta,
          entries: state.watchlistEntries,
          embargoedTerritories: Object.values(EMBARGOED_TERRITORIES),
        });
      }

      if (method === 'POST' && pathname === '/api/watchlists') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst']);
        const body = await readJsonBody(req);
        const result = upsertWatchlistEntry(state, body, actor);
        persist();
        sseHub.broadcast('watchlist_updated', { entryId: result.entry.id, listVersionSha256: result.watchlistMeta.listVersionSha256 });
        await dispatchWebhookEvent(state, 'watchlist.updated', { entryId: result.entry.id, listVersionSha256: result.watchlistMeta.listVersionSha256 }, { allowLocalhost: allowLocalhostWebhooks });
        persist();
        return respondIdempotent(201, result);
      }

      // Accounts & Sanctions Screening
      if (method === 'GET' && pathname === '/api/accounts') {
        const actor = authenticate(req);
        return sendJson(res, 200, {
          accounts: state.accounts.map((a) => sanitizeAccountForRole(a, actor.role)),
        });
      }

      if (method === 'POST' && pathname === '/api/accounts') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst']);
        const body = await readJsonBody(req);
        const account = upsertAccount(state, body, actor);
        persist();
        sseHub.broadcast('account_upserted', { accountId: account.id, legalName: account.legalName });
        return respondIdempotent(201, { account });
      }

      if (method === 'POST' && pathname === '/api/screenings') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst', 'export_officer']);
        const body = await readJsonBody(req);
        const screening = screenSubject(state, body, actor);
        persist();
        sseHub.broadcast('screening_completed', { screeningId: screening.id, verdict: screening.verdict, subjectName: screening.subjectName });
        if (screening.verdict !== 'CLEAR') {
          await dispatchWebhookEvent(state, 'screening.flagged', { screeningId: screening.id, accountId: screening.accountId, verdict: screening.verdict }, { allowLocalhost: allowLocalhostWebhooks });
          persist();
        }
        return respondIdempotent(201, { screening });
      }

      if (method === 'GET' && pathname === '/api/screenings') {
        authenticate(req);
        return sendJson(res, 200, { screenings: state.screenings });
      }

      if (method === 'POST' && pathname === '/api/screenings/rescreen-all') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst']);
        const summary = rescreenAllAccounts(state, actor);
        persist();
        sseHub.broadcast('delta_rescreen_completed', { accountsScreened: summary.accountsScreened, flaggedCount: summary.flaggedCount });
        return respondIdempotent(200, summary);
      }

      // Hit Triage & Dual-Control SoD Resolution
      if (method === 'GET' && pathname === '/api/hits') {
        authenticate(req);
        return sendJson(res, 200, { hits: state.hits, allowlist: state.falsePositiveAllowlist });
      }

      const proposeHitMatch = pathname.match(/^\/api\/hits\/([^/]+)\/propose$/);
      if (method === 'POST' && proposeHitMatch) {
        const actor = authenticate(req, ['admin', 'cco', 'analyst']);
        const body = await readJsonBody(req);
        const hit = proposeHitResolution(state, proposeHitMatch[1], body, actor);
        persist();
        sseHub.broadcast('hit_proposed', { hitId: hit.id, proposedResolution: hit.proposedResolution });
        return respondIdempotent(200, { hit });
      }

      const finalizeHitMatch = pathname.match(/^\/api\/hits\/([^/]+)\/resolve$/);
      if (method === 'POST' && finalizeHitMatch) {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const hit = finalizeHitResolution(state, finalizeHitMatch[1], body, actor);
        persist();
        sseHub.broadcast('hit_resolved', { hitId: hit.id, status: hit.status, certId: hit.resolutionCertId });
        await dispatchWebhookEvent(state, 'hit.resolved', { hitId: hit.id, status: hit.status, certId: hit.resolutionCertId }, { allowLocalhost: allowLocalhostWebhooks });
        persist();
        return respondIdempotent(200, { hit });
      }

      // OFAC 50% Rule UBO Ownership Graph
      if (method === 'GET' && pathname === '/api/ubo/graph') {
        authenticate(req);
        return sendJson(res, 200, {
          entities: state.uboEntities,
          edges: state.uboEdges,
          evaluations: evaluateAllEntitiesFiftyPercentRule(state),
        });
      }

      if (method === 'POST' && pathname === '/api/ubo/entities') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst']);
        const body = await readJsonBody(req);
        const entity = upsertCorporateEntity(state, body, actor);
        persist();
        return respondIdempotent(201, { entity });
      }

      if (method === 'POST' && pathname === '/api/ubo/edges') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst']);
        const body = await readJsonBody(req);
        const edge = addOwnershipEdge(state, body, actor);
        const evaluation = evaluateEntityFiftyPercentRule(state, edge.ownedEntityId);
        persist();
        sseHub.broadcast('ubo_updated', { ownedEntityId: edge.ownedEntityId, status: evaluation.status, effectiveBlockedBps: evaluation.effectiveBlockedBps });
        return respondIdempotent(201, { edge, evaluation });
      }

      const uboEvalMatch = pathname.match(/^\/api\/ubo\/evaluate\/([^/]+)$/);
      if (method === 'GET' && uboEvalMatch) {
        authenticate(req);
        const evaluation = evaluateEntityFiftyPercentRule(state, uboEvalMatch[1]);
        return sendJson(res, 200, { evaluation });
      }

      // BIS EAR / ECCN Software Export Classifier
      if (method === 'GET' && pathname === '/api/exports/products') {
        authenticate(req);
        return sendJson(res, 200, { products: state.exportProducts, evaluations: state.exportEvaluations });
      }

      if (method === 'POST' && pathname === '/api/exports/products') {
        const actor = authenticate(req, ['admin', 'cco', 'export_officer']);
        const body = await readJsonBody(req);
        const product = registerSoftwareProduct(state, body, actor);
        persist();
        sseHub.broadcast('product_classified', { productId: product.id, eccn: product.eccn });
        return respondIdempotent(201, { product });
      }

      if (method === 'POST' && pathname === '/api/exports/evaluate') {
        const actor = authenticate(req, ['admin', 'cco', 'export_officer', 'analyst']);
        const body = await readJsonBody(req);
        const evaluation = evaluateExportTransaction(state, body, actor);
        persist();
        return respondIdempotent(evaluation.decision === 'ALLOW' ? 200 : 409, { evaluation });
      }

      // Compliance Gate, Waivers, Freeze & Radar
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        const actor = authenticate(req);
        const body = await readJsonBody(req);
        const gate = evaluateComplianceGate(state, body, actor);
        persist();
        return sendJson(res, gate.httpStatus, gate);
      }

      if (method === 'GET' && pathname === '/api/waivers') {
        authenticate(req);
        return sendJson(res, 200, { waivers: state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst', 'export_officer']);
        const body = await readJsonBody(req);
        const waiver = requestWaiver(state, body, actor);
        persist();
        return respondIdempotent(201, { waiver });
      }

      const approveWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && approveWaiverMatch) {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const waiver = approveWaiver(state, approveWaiverMatch[1], body, actor);
        persist();
        sseHub.broadcast('waiver_approved', { waiverId: waiver.id, certId: waiver.certificateId });
        return respondIdempotent(200, { waiver });
      }

      if (method === 'POST' && pathname === '/api/freeze') {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const freeze = setGlobalFreeze(state, body.active, body.reason, actor);
        persist();
        sseHub.broadcast('freeze_changed', { active: freeze.active, reason: freeze.reason });
        return respondIdempotent(200, { freeze });
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst', 'export_officer']);
        const body = await readJsonBody(req);
        const sweep = runComplianceRadarSweep(state, actor, body);
        persist();
        sseHub.broadcast('radar_swept', { totalFindings: sweep.totalFindings, postureCertId: sweep.postureCertificate.certId });
        return respondIdempotent(200, sweep);
      }

      // Certificates & Dual-Key JWKS Rotation
      if (method === 'GET' && pathname === '/api/certificates') {
        authenticate(req);
        return sendJson(res, 200, { certificates: Object.values(state.certificates) });
      }

      const certMatch = pathname.match(/^\/api\/certificates\/([^/]+)$/);
      if (method === 'GET' && certMatch) {
        authenticate(req);
        const cert = state.certificates[certMatch[1]];
        if (!cert) return sendJson(res, 404, { code: 'CERT_NOT_FOUND', error: 'Certificate not found.' });
        return sendJson(res, 200, { certificate: cert });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        authenticate(req);
        const body = await readJsonBody(req);
        const verification = verifyCertificateWithJwks(body.certificate, getJwks(state));
        return sendJson(res, verification.valid ? 200 : 422, verification);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = authenticate(req, ['admin', 'cco']);
        const newKey = rotateSigningKeys(state);
        appendAudit(state, {
          actor,
          action: 'ED25519_SIGNING_KEY_ROTATED',
          resourceType: 'signing_key',
          resourceId: newKey.kid,
          details: { kid: newKey.kid },
        });
        persist();
        return respondIdempotent(200, { activeKid: newKey.kid, jwks: getJwks(state) });
      }

      // AES-256-GCM AAD Encrypted KYC & OFAC License Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        authenticate(req);
        return sendJson(res, 200, {
          activeKekId: state.vault ? state.vault.activeKekId : null,
          artifacts: listArtifacts(state),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        const actor = authenticate(req, ['admin', 'cco', 'analyst', 'export_officer']);
        const body = await readJsonBody(req);
        const artifact = storeArtifact(state, body, actor);
        persist();
        return respondIdempotent(201, { artifact });
      }

      const decryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && decryptMatch) {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const decrypted = decryptArtifact(state, decryptMatch[1], body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact: decrypted });
      }

      const holdMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && holdMatch) {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const artifact = setLegalHold(state, holdMatch[1], body.enabled, body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      const shredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && shredMatch) {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const artifact = shredArtifact(state, shredMatch[1], body.reason, actor);
        persist();
        return sendJson(res, 200, { artifact });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = authenticate(req, ['admin', 'cco']);
        const rotated = rotateKek(state, actor);
        persist();
        return respondIdempotent(200, rotated);
      }

      // Auditor Portal Management
      if (method === 'GET' && pathname === '/api/portals') {
        authenticate(req);
        return sendJson(res, 200, {
          portals: state.portals.map((p) => ({
            id: p.id,
            slug: p.slug,
            title: p.title,
            auditorOrg: p.auditorOrg,
            accountIds: p.accountIds,
            active: p.active,
            notesCount: p.notes.length,
            createdAt: p.createdAt,
          })),
        });
      }

      if (method === 'POST' && pathname === '/api/portals') {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const portal = createAuditorPortal(state, body, actor);
        persist();
        return respondIdempotent(201, { portal });
      }

      if (method === 'POST' && pathname === '/api/portals/revoke-jti') {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const resRev = revokePortalJti(state, body.jti, actor);
        persist();
        return respondIdempotent(200, resRev);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        authenticate(req, ['admin', 'cco', 'analyst', 'auditor', 'observer']);
        return sendJson(res, 200, {
          webhooks: state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
            rotatedAt: w.rotatedAt || null,
          })),
          deliveries: state.webhookDeliveries.slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = authenticate(req, ['admin', 'cco']);
        const body = await readJsonBody(req);
        const webhook = registerWebhook(state, body, actor, { allowLocalhost: allowLocalhostWebhooks });
        persist();
        return respondIdempotent(201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = authenticate(req, ['admin', 'cco']);
        const webhook = rotateWebhookSecret(state, whRotateMatch[1], actor);
        persist();
        return respondIdempotent(200, { webhook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = authenticate(req, ['admin', 'cco']);
        const delivery = await replayDelivery(state, whReplayMatch[1], actor, { allowLocalhost: allowLocalhostWebhooks });
        persist();
        return respondIdempotent(200, { delivery });
      }

      // Governance Exports & Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        authenticate(req);
        return sendJson(res, 200, {
          verification: verifyAuditChain(state),
          entries: state.auditLog.slice(-100),
        });
      }

      if (method === 'GET' && pathname === '/api/exports/screenings.csv') {
        authenticate(req);
        return sendBuffer(res, 200, exportScreeningsCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sanctionforge-screenings.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/bis-self-classification.csv') {
        authenticate(req);
        return sendBuffer(res, 200, exportBisSelfClassificationCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sanctionforge-bis-self-classification.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/ubo-register.csv') {
        authenticate(req);
        return sendBuffer(res, 200, exportUboRegisterCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="sanctionforge-ubo-register.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        authenticate(req);
        const buf = Buffer.from(exportComplianceDossierHtml(state), 'utf8');
        return sendBuffer(res, 200, buf, 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        authenticate(req);
        return sendJson(res, 200, exportForensicBundle(state));
      }

      return sendJson(res, 404, { code: 'NOT_FOUND', error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err.status || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendJson(res, status, { code, error: err.message });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, 500, { code: 'UNHANDLED_ERROR', error: err.message });
    });
  });

  server.getState = () => state;
  server.persist = persist;
  server.closeAllSse = () => sseHub.closeAll();

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3066);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.SANCTIONFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'sanctionforge-state.json');
  const server = createServer({ dataFile });
  server.listen(port, host, () => {
    process.stdout.write(`SanctionForge running on http://${host}:${port}\n`);
  });
}

module.exports = { createServer };
