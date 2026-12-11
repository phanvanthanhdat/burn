'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  verifyPortalToken,
  assertNoPrototypePollution,
  verifyAuditChain,
  hashApiKey,
  timingSafeEqualHex,
} = require('./security');
const { classifyLease } = require('./classification-engine');
const { registerEntity, createLease } = require('./schedule-engine');
const { previewModification, proposeModification, approveModification } = require('./modification-engine');
const {
  generateJournalEntriesForPeriod,
  submitPeriodClose,
  approveAndLockPeriodClose,
  compileFootnoteDisclosures,
} = require('./ledger-engine');
const {
  storeVaultArtifact,
  listVaultArtifacts,
  decryptVaultArtifact,
  setLegalHold,
  shredVaultArtifact,
  rotateVaultKek,
} = require('./vault-engine');
const {
  requestWaiver,
  approveWaiver,
  evaluateCloseGate,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalToken,
  getZeroLeakageCpaPortalView,
  addCpaPortalComment,
  createApiKey,
} = require('./governance-engine');
const { runRadarSweep } = require('./radar-engine');
const { registerWebhook, rotateWebhookSecret, dispatchEvent, replayDelivery } = require('./webhook-engine');
const {
  buildSchedulesCsv,
  buildJournalEntriesCsv,
  buildMaturityFootnoteCsv,
  buildAuditPackHtml,
  buildSingleLeaseWorkpaperHtml,
  buildForensicJson,
  buildPrometheusMetrics,
} = require('./exporters');
const { createDemoState, DEMO_KEYS } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function setSecurityHeaders(res) {
  res.setHeader('Content-Security-Policy', STRICT_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  setSecurityHeaders(res);
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 2MB limit');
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
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const e = new Error('Malformed JSON request body');
        e.status = 400;
        e.code = 'INVALID_JSON';
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filename, contentType) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    sendJson(res, 404, { error: 'Not found', code: 'STATIC_NOT_FOUND' });
    return;
  }
  const content = fs.readFileSync(fullPath, 'utf8');
  sendText(res, 200, content, contentType, { 'Cache-Control': 'no-cache' });
}

function authenticateApiRequest(state, req) {
  const authHeader = req.headers.authorization || '';
  const apiKeyHeader = req.headers['x-api-key'] || '';
  let rawKey = '';
  if (authHeader.startsWith('Bearer ')) {
    rawKey = authHeader.slice(7).trim();
  } else if (apiKeyHeader) {
    rawKey = String(apiKeyHeader).trim();
  }
  if (!rawKey) return null;
  const candidateHash = hashApiKey(rawKey);
  const found = (state.apiKeys || []).find((k) => !k.revoked && timingSafeEqualHex(k.keyHash, candidateHash));
  if (!found) return null;
  return {
    id: found.id,
    name: found.name,
    role: found.role,
    entityIds: Array.isArray(found.entityIds) ? found.entityIds : [],
  };
}

function requireAuth(actor, allowedRoles, entityId = null) {
  if (!actor) {
    const err = new Error('Authentication required');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (allowedRoles && !allowedRoles.includes(actor.role)) {
    const err = new Error(`Role '${actor.role}' is not permitted for this operation`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
  if (entityId && actor.entityIds.length > 0 && !actor.entityIds.includes(entityId)) {
    const err = new Error(`API key is not scoped for entity ${entityId}`);
    err.status = 403;
    err.code = 'ENTITY_SCOPE_FORBIDDEN';
    throw err;
  }
}

function filterByEntityScope(actor, items, getter = (x) => x.entityId) {
  if (!actor || !actor.entityIds || actor.entityIds.length === 0) return items;
  return items.filter((item) => actor.entityIds.includes(getter(item)));
}

function createServer(options = {}) {
  const store = new AtomicStore(options.dataFile || null, () => createDemoState());
  const sse = new SseHub();
  const webhookOptions = { allowLocalhost: Boolean(options.allowLocalhostWebhooks) };

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', 'http://localhost');
      const pathname = urlObj.pathname;
      const method = req.method || 'GET';
      const state = store.getState();

      // --- Public & Static Routes ---
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          status: 'ok',
          product: 'LeaseForge',
          version: '1.0.0',
          entities: (state.entities || []).length,
          leases: (state.leases || []).length,
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/leaseforge-keys.json') {
        sendJson(res, 200, getJwks(state));
        return;
      }

      if (method === 'GET' && pathname === '/metrics') {
        sendText(res, 200, buildPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
        return;
      }

      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        serveStaticFile(res, 'index.html', 'text/html; charset=utf-8');
        return;
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        serveStaticFile(res, 'portal.html', 'text/html; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/styles.css') {
        serveStaticFile(res, 'styles.css', 'text/css; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/app.js') {
        serveStaticFile(res, 'app.js', 'application/javascript; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/portal.js') {
        serveStaticFile(res, 'portal.js', 'application/javascript; charset=utf-8');
        return;
      }
      if (method === 'GET' && pathname === '/widget.js') {
        serveStaticFile(res, 'widget.js', 'application/javascript; charset=utf-8');
        return;
      }

      // Public widget posture summary (zero internal secrets)
      if (method === 'GET' && pathname === '/api/public/posture') {
        const entityId = urlObj.searchParams.get('entityId') || (state.entities[0] && state.entities[0].id);
        const asOfPeriodYm = urlObj.searchParams.get('asOfPeriodYm') || '2026-12';
        const entity = (state.entities || []).find((e) => e.id === entityId);
        if (!entity) {
          sendJson(res, 404, { error: 'Entity not found', code: 'ENTITY_NOT_FOUND' });
          return;
        }
        const gate = evaluateCloseGate(state, entity.id, asOfPeriodYm);
        sendJson(res, 200, {
          product: 'LeaseForge',
          entityName: entity.name,
          standard: entity.defaultStandard,
          asOfPeriodYm,
          closeGateDecision: gate.decision,
          leaseCount: (state.leases || []).filter((l) => l.entityId === entity.id).length,
          reconcilesExactToBalanceSheet: gate.summary.reconcilesExactToBalanceSheet,
          auditChainValid: verifyAuditChain(state.auditLog || []).valid,
        });
        return;
      }

      // --- Zero-Leakage CPA Workpaper Portal Auth & Data Routes ---
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const result = store.mutate((s) => authenticatePortalInvite(s, body.inviteCode, body.pin));
        sendJson(res, 200, result);
        return;
      }

      if (pathname === '/api/portal/workpaper' || pathname === '/api/portal/comments') {
        const authHeader = req.headers.authorization || '';
        const portalToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
        const check = verifyPortalToken(state, portalToken);
        if (!check.valid) {
          sendJson(res, 401, { error: 'Invalid CPA portal token', code: check.code });
          return;
        }
        if (method === 'GET' && pathname === '/api/portal/workpaper') {
          const view = getZeroLeakageCpaPortalView(state, check.payload);
          sendJson(res, 200, view);
          return;
        }
        if (method === 'POST' && pathname === '/api/portal/comments') {
          const body = await readJsonBody(req);
          const comment = store.mutate((s) => addCpaPortalComment(s, check.payload, body.message));
          sse.broadcast('portal.pbc_comment', { entityId: check.payload.entityId, comment });
          sendJson(res, 201, comment);
          return;
        }
      }

      // --- Authenticated API Routes ---
      const actor = authenticateApiRequest(state, req);

      // SSE Real-Time Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const queryKey = urlObj.searchParams.get('apiKey') || '';
        let sseActor = actor;
        if (!sseActor && queryKey) {
          const h = hashApiKey(queryKey);
          const found = (state.apiKeys || []).find((k) => !k.revoked && timingSafeEqualHex(k.keyHash, h));
          if (found) sseActor = { id: found.id, name: found.name, role: found.role, entityIds: found.entityIds || [] };
        }
        requireAuth(sseActor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        sse.addClient(res, { actor: sseActor.name, entityIds: sseActor.entityIds });
        return;
      }

      // Overview Dashboard
      if (method === 'GET' && pathname === '/api/overview') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        const asOfPeriodYm = urlObj.searchParams.get('asOfPeriodYm') || '2026-12';
        const scopedEntities = filterByEntityScope(actor, state.entities || [], (e) => e.id);
        const scopedLeases = filterByEntityScope(actor, state.leases || []);
        const entityFootnotes = scopedEntities.map((e) => compileFootnoteDisclosures(state, e.id, asOfPeriodYm));
        const totalRouAssetCents = entityFootnotes.reduce((s, f) => s + f.balanceSheetSummary.totalRouAssetCents, 0);
        const totalLeaseLiabilityCents = entityFootnotes.reduce(
          (s, f) => s + f.balanceSheetSummary.totalLeaseLiabilityCents,
          0
        );
        const pendingModifications = scopedLeases.reduce(
          (s, l) => s + (l.modifications || []).filter((m) => m.status === 'PENDING_APPROVAL').length,
          0
        );
        const lockedCloses = filterByEntityScope(actor, state.periodCloses || []).filter(
          (c) => c.status === 'LOCKED'
        ).length;
        sendJson(res, 200, {
          actor: { name: actor.name, role: actor.role, entityIds: actor.entityIds },
          asOfPeriodYm,
          kpis: {
            entityCount: scopedEntities.length,
            leaseCount: scopedLeases.length,
            activeLeases: scopedLeases.filter((l) => l.status === 'ACTIVE').length,
            totalRouAssetCents,
            totalLeaseLiabilityCents,
            pendingModifications,
            lockedCloses,
            auditChainValid: verifyAuditChain(state.auditLog || []).valid,
          },
          entityFootnotes,
        });
        return;
      }

      // Entities
      if (method === 'GET' && pathname === '/api/entities') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        sendJson(res, 200, { entities: filterByEntityScope(actor, state.entities || [], (e) => e.id) });
        return;
      }

      if (method === 'POST' && pathname === '/api/entities') {
        requireAuth(actor, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const entity = store.mutate((s) => registerEntity(s, body, actor));
        sse.broadcast('entity.registered', { entityId: entity.id, name: entity.name });
        sendJson(res, 201, entity);
        return;
      }

      // Stateless Classifier Preview
      if (method === 'POST' && pathname === '/api/classify') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        const body = await readJsonBody(req);
        const result = classifyLease(body);
        sendJson(res, 200, result);
        return;
      }

      // Leases CRUD & Schedule
      if (method === 'GET' && pathname === '/api/leases') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        const entityId = urlObj.searchParams.get('entityId');
        let list = filterByEntityScope(actor, state.leases || []);
        if (entityId) {
          requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], entityId);
          list = list.filter((l) => l.entityId === entityId);
        }
        sendJson(res, 200, { leases: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/leases') {
        const body = await readJsonBody(req);
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant'], body.entityId);
        const lease = store.mutate((s) => createLease(s, body, actor));
        sse.broadcast('lease.created', {
          entityId: lease.entityId,
          leaseId: lease.id,
          contractCode: lease.contractCode,
          classification: lease.classification,
        });
        await dispatchEvent(state, 'lease.created', { entityId: lease.entityId, leaseId: lease.id, contractCode: lease.contractCode }, webhookOptions);
        store.persist();
        sendJson(res, 201, lease);
        return;
      }

      const leaseMatch = pathname.match(/^\/api\/leases\/([^/]+)$/);
      if (method === 'GET' && leaseMatch) {
        const lease = (state.leases || []).find((l) => l.id === leaseMatch[1]);
        if (!lease) {
          sendJson(res, 404, { error: 'Lease not found', code: 'LEASE_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], lease.entityId);
        sendJson(res, 200, lease);
        return;
      }

      const leaseWorkpaperMatch = pathname.match(/^\/api\/leases\/([^/]+)\/workpaper\.html$/);
      if (method === 'GET' && leaseWorkpaperMatch) {
        const lease = (state.leases || []).find((l) => l.id === leaseWorkpaperMatch[1]);
        if (!lease) {
          sendJson(res, 404, { error: 'Lease not found', code: 'LEASE_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], lease.entityId);
        sendText(res, 200, buildSingleLeaseWorkpaperHtml(lease), 'text/html; charset=utf-8');
        return;
      }

      // Lease Modifications
      const modPreviewMatch = pathname.match(/^\/api\/leases\/([^/]+)\/modifications\/preview$/);
      if (method === 'POST' && modPreviewMatch) {
        const lease = (state.leases || []).find((l) => l.id === modPreviewMatch[1]);
        if (!lease) {
          sendJson(res, 404, { error: 'Lease not found', code: 'LEASE_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], lease.entityId);
        const body = await readJsonBody(req);
        const preview = previewModification(lease, body);
        sendJson(res, 200, preview);
        return;
      }

      const modCreateMatch = pathname.match(/^\/api\/leases\/([^/]+)\/modifications$/);
      if (method === 'POST' && modCreateMatch) {
        const lease = (state.leases || []).find((l) => l.id === modCreateMatch[1]);
        if (!lease) {
          sendJson(res, 404, { error: 'Lease not found', code: 'LEASE_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant'], lease.entityId);
        const body = await readJsonBody(req);
        const result = store.mutate((s) => proposeModification(s, lease.id, body, actor));
        sse.broadcast('lease.modification', {
          entityId: lease.entityId,
          leaseId: lease.id,
          modificationId: result.modification.id,
          status: result.modification.status,
        });
        await dispatchEvent(
          state,
          result.modification.status === 'APPLIED' ? 'lease.modification_applied' : 'lease.modification_proposed',
          { entityId: lease.entityId, leaseId: lease.id, modification: result.modification },
          webhookOptions
        );
        store.persist();
        sendJson(res, 201, result);
        return;
      }

      const modApproveMatch = pathname.match(/^\/api\/leases\/([^/]+)\/modifications\/([^/]+)\/approve$/);
      if (method === 'POST' && modApproveMatch) {
        const lease = (state.leases || []).find((l) => l.id === modApproveMatch[1]);
        if (!lease) {
          sendJson(res, 404, { error: 'Lease not found', code: 'LEASE_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo', 'controller'], lease.entityId);
        const result = store.mutate((s) => approveModification(s, lease.id, modApproveMatch[2], actor));
        sse.broadcast('lease.modification_approved', {
          entityId: lease.entityId,
          leaseId: lease.id,
          modificationId: result.modification.id,
        });
        await dispatchEvent(
          state,
          'lease.modification_applied',
          { entityId: lease.entityId, leaseId: lease.id, modification: result.modification },
          webhookOptions
        );
        store.persist();
        sendJson(res, 200, result);
        return;
      }

      // Journal Entries & Period Close Locks
      if (method === 'GET' && pathname === '/api/journal-entries') {
        const entityId = urlObj.searchParams.get('entityId') || (state.entities[0] && state.entities[0].id);
        const periodYm = urlObj.searchParams.get('periodYm') || '2026-01';
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], entityId);
        const batch = generateJournalEntriesForPeriod(state, entityId, periodYm);
        sendJson(res, 200, batch);
        return;
      }

      if (method === 'GET' && pathname === '/api/period-closes') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        sendJson(res, 200, { periodCloses: filterByEntityScope(actor, state.periodCloses || []) });
        return;
      }

      if (method === 'POST' && pathname === '/api/period-closes') {
        const body = await readJsonBody(req);
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant'], body.entityId);
        const closeRec = store.mutate((s) => submitPeriodClose(s, body.entityId, body.periodYm, actor, body.notes));
        sse.broadcast('period_close.submitted', { entityId: closeRec.entityId, periodYm: closeRec.periodYm, closeId: closeRec.id });
        sendJson(res, 201, closeRec);
        return;
      }

      const closeApproveMatch = pathname.match(/^\/api\/period-closes\/([^/]+)\/lock$/);
      if (method === 'POST' && closeApproveMatch) {
        const closeRec = (state.periodCloses || []).find((c) => c.id === closeApproveMatch[1]);
        if (!closeRec) {
          sendJson(res, 404, { error: 'Period close not found', code: 'PERIOD_CLOSE_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo', 'controller'], closeRec.entityId);
        const locked = store.mutate((s) => approveAndLockPeriodClose(s, closeRec.id, actor));
        sse.broadcast('period_close.locked', { entityId: locked.entityId, periodYm: locked.periodYm, closeId: locked.id });
        await dispatchEvent(state, 'period_close.locked', { entityId: locked.entityId, periodYm: locked.periodYm, closeId: locked.id }, webhookOptions);
        store.persist();
        sendJson(res, 200, locked);
        return;
      }

      // Footnote Disclosures
      if (method === 'GET' && pathname === '/api/footnotes') {
        const entityId = urlObj.searchParams.get('entityId') || (state.entities[0] && state.entities[0].id);
        const asOfPeriodYm = urlObj.searchParams.get('asOfPeriodYm') || '2026-12';
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], entityId);
        const disclosures = compileFootnoteDisclosures(state, entityId, asOfPeriodYm);
        sendJson(res, 200, disclosures);
        return;
      }

      // Encrypted Contract & Appraisal Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor']);
        const entityId = urlObj.searchParams.get('entityId') || undefined;
        const leaseId = urlObj.searchParams.get('leaseId') || undefined;
        if (entityId) requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor'], entityId);
        const items = filterByEntityScope(actor, listVaultArtifacts(state, { entityId, leaseId }));
        sendJson(res, 200, { activeKekId: state.vault ? state.vault.activeKekId : null, artifacts: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        const body = await readJsonBody(req);
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant'], body.entityId);
        const art = store.mutate((s) => storeVaultArtifact(s, body, actor));
        sendJson(res, 201, art);
        return;
      }

      const artDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'GET' && artDecryptMatch) {
        const meta = (state.vault && state.vault.artifacts || []).find((a) => a.id === artDecryptMatch[1]);
        if (!meta) {
          sendJson(res, 404, { error: 'Artifact not found', code: 'ARTIFACT_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo', 'controller', 'auditor'], meta.entityId);
        const plain = store.mutate((s) => decryptVaultArtifact(s, meta.id, actor));
        sendJson(res, 200, plain);
        return;
      }

      const artHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && artHoldMatch) {
        const meta = (state.vault && state.vault.artifacts || []).find((a) => a.id === artHoldMatch[1]);
        if (!meta) {
          sendJson(res, 404, { error: 'Artifact not found', code: 'ARTIFACT_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo'], meta.entityId);
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => setLegalHold(s, meta.id, body.legalHold, actor, body.reason));
        sendJson(res, 200, updated);
        return;
      }

      const artShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && artShredMatch) {
        const meta = (state.vault && state.vault.artifacts || []).find((a) => a.id === artShredMatch[1]);
        if (!meta) {
          sendJson(res, 404, { error: 'Artifact not found', code: 'ARTIFACT_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo'], meta.entityId);
        const body = await readJsonBody(req);
        const shredded = store.mutate((s) => shredVaultArtifact(s, meta.id, actor, body.reason));
        sendJson(res, 200, shredded);
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requireAuth(actor, ['admin', 'cfo']);
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        sendJson(res, 200, result);
        return;
      }

      // Radar Sweep
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const body = await readJsonBody(req);
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant'], body.entityId || null);
        const sweep = store.mutate((s) => runRadarSweep(s, body, actor));
        sse.broadcast('radar.sweep', { sweepId: sweep.id, alertCount: sweep.alerts.length });
        await dispatchEvent(state, 'radar.sweep', { sweepId: sweep.id, alerts: sweep.alerts }, webhookOptions);
        store.persist();
        sendJson(res, 200, sweep);
        return;
      }

      if (method === 'GET' && pathname === '/api/radar/history') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        sendJson(res, 200, { history: state.radarHistory || [] });
        return;
      }

      // Governance: Waivers, Close Gate, CPA Portal Invites, API Keys, JWKS, Audit Chain
      if (method === 'GET' && pathname === '/api/waivers') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor']);
        sendJson(res, 200, { waivers: filterByEntityScope(actor, state.waivers || []) });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const body = await readJsonBody(req);
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant'], body.entityId);
        const waiver = store.mutate((s) => requestWaiver(s, body, actor));
        sendJson(res, 201, waiver);
        return;
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const w = (state.waivers || []).find((x) => x.id === waiverApproveMatch[1]);
        if (!w) {
          sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
          return;
        }
        requireAuth(actor, ['admin', 'cfo'], w.entityId);
        const approved = store.mutate((s) => approveWaiver(s, w.id, actor));
        sendJson(res, 200, approved);
        return;
      }

      if (method === 'POST' && pathname === '/api/gate/close') {
        const body = await readJsonBody(req);
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], body.entityId);
        const decision = evaluateCloseGate(state, body.entityId, body.periodYm);
        sendJson(res, 200, decision);
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const body = await readJsonBody(req);
        requireAuth(actor, ['admin', 'cfo', 'controller'], body.entityId);
        const invite = store.mutate((s) => createPortalInvite(s, body, actor));
        sendJson(res, 201, invite);
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'auditor']);
        const invites = filterByEntityScope(actor, state.portalInvites || []).map((i) => ({
          id: i.id,
          inviteCode: i.inviteCode,
          entityId: i.entityId,
          auditorFirm: i.auditorFirm,
          auditorEmail: i.auditorEmail,
          asOfPeriodYm: i.asOfPeriodYm,
          status: i.status,
          expiresAt: i.expiresAt,
          commentCount: (i.comments || []).length,
        }));
        sendJson(res, 200, { invites });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        requireAuth(actor, ['admin', 'cfo', 'controller']);
        const body = await readJsonBody(req);
        const resRevoke = store.mutate((s) => revokePortalToken(s, body.jti, actor));
        sendJson(res, 200, resRevoke);
        return;
      }

      if (method === 'GET' && pathname === '/api/keys') {
        requireAuth(actor, ['admin', 'cfo']);
        const keys = (state.apiKeys || []).map((k) => ({
          id: k.id,
          name: k.name,
          role: k.role,
          entityIds: k.entityIds,
          keyPrefix: k.keyPrefix,
          revoked: k.revoked,
          createdAt: k.createdAt,
        }));
        sendJson(res, 200, { keys });
        return;
      }

      if (method === 'POST' && pathname === '/api/keys') {
        requireAuth(actor, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const created = store.mutate((s) => createApiKey(s, body, actor));
        sendJson(res, 201, created);
        return;
      }

      if (method === 'POST' && pathname === '/api/security/rotate-jwks') {
        requireAuth(actor, ['admin', 'cfo']);
        const rotated = store.mutate((s) => rotateSigningKeys(s, actor));
        sendJson(res, 200, rotated);
        return;
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly']);
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(state));
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requireAuth(actor, ['admin', 'cfo', 'controller', 'auditor', 'readonly']);
        const verification = verifyAuditChain(state.auditLog || []);
        sendJson(res, 200, {
          ...verification,
          recent: (state.auditLog || []).slice(-20),
        });
        return;
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(actor, ['admin', 'cfo', 'controller']);
        const list = (state.webhooks || []).map((w) => ({
          id: w.id,
          url: w.url,
          events: w.events,
          entityId: w.entityId,
          active: w.active,
          hasPreviousSecret: Boolean(w.previousSecret),
          createdAt: w.createdAt,
        }));
        sendJson(res, 200, { webhooks: list, deliveries: (state.webhookDeliveries || []).slice(-30) });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireAuth(actor, ['admin', 'cfo', 'controller']);
        const body = await readJsonBody(req);
        const wh = store.mutate((s) => registerWebhook(s, body, actor, webhookOptions));
        sendJson(res, 201, {
          id: wh.id,
          url: wh.url,
          events: wh.events,
          secret: wh.secret,
          entityId: wh.entityId,
        });
        return;
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        requireAuth(actor, ['admin', 'cfo']);
        const rotated = store.mutate((s) => rotateWebhookSecret(s, whRotateMatch[1], actor));
        sendJson(res, 200, rotated);
        return;
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(actor, ['admin', 'cfo', 'controller']);
        const delivery = await replayDelivery(state, whReplayMatch[1], actor, webhookOptions);
        store.persist();
        sendJson(res, 200, delivery);
        return;
      }

      // Exports (Raw UTF-8 BOM CSVs, A4 HTML Pack, Forensic JSON)
      if (method === 'GET' && pathname === '/api/exports/schedules.csv') {
        const entityId = urlObj.searchParams.get('entityId') || null;
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], entityId);
        const csv = buildSchedulesCsv(state, entityId);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="leaseforge-schedules.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        const entityId = urlObj.searchParams.get('entityId') || (state.entities[0] && state.entities[0].id);
        const periodYm = urlObj.searchParams.get('periodYm') || '2026-01';
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], entityId);
        const csv = buildJournalEntriesCsv(state, entityId, periodYm);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="leaseforge-je-${periodYm}.csv"`,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/maturity-footnote.csv') {
        const entityId = urlObj.searchParams.get('entityId') || (state.entities[0] && state.entities[0].id);
        const asOfPeriodYm = urlObj.searchParams.get('asOfPeriodYm') || '2026-12';
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], entityId);
        const csv = buildMaturityFootnoteCsv(state, entityId, asOfPeriodYm);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="leaseforge-footnote-${asOfPeriodYm}.csv"`,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const entityId = urlObj.searchParams.get('entityId') || (state.entities[0] && state.entities[0].id);
        const asOfPeriodYm = urlObj.searchParams.get('asOfPeriodYm') || '2026-12';
        requireAuth(actor, ['admin', 'cfo', 'controller', 'accountant', 'auditor', 'readonly'], entityId);
        const html = buildAuditPackHtml(state, entityId, asOfPeriodYm);
        sendText(res, 200, html, 'text/html; charset=utf-8');
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        requireAuth(actor, ['admin', 'cfo', 'auditor']);
        sendJson(res, 200, buildForensicJson(state));
        return;
      }

      sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND', path: pathname });
    } catch (err) {
      const status = err.status || 500;
      sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  });

  server.store = store;
  server.sse = sse;
  server.closeAll = () => {
    sse.closeAll();
    return new Promise((resolve) => server.close(resolve));
  };

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3071);
  const dataFile = process.env.LEASEFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'leaseforge-state.json');
  const srv = createServer({ dataFile, allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === 'true' });
  srv.listen(port, () => {
    console.log(`LeaseForge ASC 842 / IFRS 16 Studio running on http://localhost:${port}`);
    console.log(`Demo Admin API Key: ${DEMO_KEYS.admin}`);
  });
}

module.exports = { createServer, STRICT_CSP, DEMO_KEYS };
