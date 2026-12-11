'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { createSeedState } = require('./seed');
const {
  assertNoPrototypePollution,
  getJwks,
  rotateSigningKeys,
  verifyPortalToken,
  verifyAuditChain,
} = require('./security');
const {
  updateFxRate,
  createBankAccount,
  setAccountFreeze,
  postLedgerTransaction,
  summarizeCashPosition,
} = require('./cash-ledger-engine');
const { analyzeConcentration, proposeCashSweep, approveCashSweep } = require('./concentration-engine');
const {
  addForecastItem,
  build13WeekForecast,
  buildScenarioMatrix,
  computeForecastVariance,
} = require('./forecast-engine');
const {
  createCovenant,
  evaluateCovenants,
  submitCovenantCertification,
  certifyCovenantCertification,
  evaluateTreasuryGate,
} = require('./covenant-engine');
const {
  authenticateApiKey,
  hasPermission,
  canAccessEntity,
  createApiKeyRecord,
  proposeWaiver,
  approveWaiver,
  runRadarSweep,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalSession,
  buildPortalPackage,
  addPortalComment,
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
  exportCashPositionCsv,
  exportForecastCsv,
  exportCovenantsCsv,
  exportBoardPackHtml,
  buildPrometheusMetrics,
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
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', STRICT_CSP);
  }
}

function sendJson(res, status, data) {
  setSecurityHeaders(res, false);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(data));
}

function sendText(res, status, contentType, body, extraHeaders = {}) {
  setSecurityHeaders(res, contentType.startsWith('text/html'));
  res.statusCode = status;
  res.setHeader('Content-Type', contentType);
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.end(body);
}

function readJsonBody(req, maxBytes = 1_048_576) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('Request payload exceeds 1MB limit');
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
        const bad = new Error('Malformed JSON request body');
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
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.headers['x-api-key']) return String(req.headers['x-api-key']).trim();
  return '';
}

function createServer(options = {}) {
  const dataFile = options.dataFile !== undefined ? options.dataFile : path.join(__dirname, '..', 'data', 'treasuryforge.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createSeedState);
  const sse = new SseHub();

  function requireAuth(req, permission, entityId = null) {
    const rawKey = extractBearer(req);
    const actor = authenticateApiKey(store.getState(), rawKey);
    if (!actor) {
      const err = new Error('Valid API key required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (permission && !hasPermission(actor, permission)) {
      const err = new Error(`Role ${actor.role} lacks permission: ${permission}`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE';
      throw err;
    }
    if (entityId && !canAccessEntity(actor, entityId)) {
      const err = new Error(`API key not scoped to entity: ${entityId}`);
      err.status = 403;
      err.code = 'ENTITY_SCOPE_FORBIDDEN';
      throw err;
    }
    return actor;
  }

  function emitLiveEvent(eventType, payload) {
    sse.broadcast(eventType, payload);
    // Dispatch outbound webhooks asynchronously and persist delivery history
    dispatchEvent(store.getState(), eventType, payload, { allowLocalhost: allowLocalhostWebhooks })
      .then((deliveries) => {
        if (deliveries.length > 0) store.persist();
      })
      .catch(() => {
        // webhook delivery errors are recorded on delivery items
      });
  }

  function serveStatic(res, relPath) {
    const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
    const fullPath = path.join(PUBLIC_DIR, safePath);
    if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
      sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    const content = fs.readFileSync(fullPath);
    sendText(res, 200, MIME_TYPES[ext] || 'application/octet-stream', content);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Public static routes
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js' || pathname === '/widget.js')) {
        return serveStatic(res, pathname.slice(1));
      }

      // Public operational / discovery endpoints
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'TreasuryForge',
          version: '1.0.0',
          entities: (st.entities || []).length,
          accounts: (st.accounts || []).length,
          covenants: (st.covenants || []).length,
          auditEntries: (st.auditLog || []).length,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/treasuryforge-keys.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', buildPrometheusMetrics(store.getState()));
      }

      // Public widget posture summary (zero-leakage aggregate metrics only)
      if (method === 'GET' && pathname === '/api/widget/posture') {
        const entityId = urlObj.searchParams.get('entityId') || 'ent_us_hq';
        const st = store.getState();
        const conc = analyzeConcentration(st, entityId);
        const cov = evaluateCovenants(st, entityId);
        const fc = build13WeekForecast(st, { entityId, scenario: 'BASE' });
        return sendJson(res, 200, {
          entityId,
          insuredRatioBps: conc.insuredRatioBps,
          covenantStatus: cov.overallStatus,
          runwayMonths: fc.runwayMonths,
          asOf: conc.asOf,
        });
      }

      // External PIN-gated Board/Lender Portal authentication (unauthenticated entry)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const session = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        return sendJson(res, 200, session);
      }

      // Narrow external Portal Token guard ONLY for external portal reader/comment routes
      if (pathname === '/api/portal/package' || pathname === '/api/portal/comments') {
        const rawTok = extractBearer(req);
        const check = verifyPortalToken(store.getState(), rawTok);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Portal token invalid or revoked', code: check.code });
        }
        if (method === 'GET' && pathname === '/api/portal/package') {
          return sendJson(res, 200, buildPortalPackage(store.getState(), check.payload));
        }
        if (method === 'POST' && pathname === '/api/portal/comments') {
          const body = await readJsonBody(req);
          const comment = store.mutate((st) => addPortalComment(st, check.payload, body.message));
          emitLiveEvent('portal.comment_posted', { entityId: comment.entityId, commentId: comment.id });
          return sendJson(res, 201, comment);
        }
      }

      // Live SSE stream (supports Bearer header or ?apiKey= for EventSource browsers)
      if (method === 'GET' && pathname === '/api/events') {
        const rawKey = extractBearer(req) || urlObj.searchParams.get('apiKey') || '';
        const actor = authenticateApiKey(store.getState(), rawKey);
        if (!actor) {
          return sendJson(res, 401, { error: 'Valid API key required for SSE', code: 'UNAUTHORIZED' });
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache');
        res.setHeader('Connection', 'keep-alive');
        setSecurityHeaders(res, false);
        sse.addClient(res, { actorId: actor.id, entityIds: actor.entityIds });
        return;
      }

      // Authenticated API routes
      const queryEntityId = urlObj.searchParams.get('entityId') || null;

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        const st = store.getState();
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, entityIds: actor.entityIds },
          entities: st.entities.filter((e) => canAccessEntity(actor, e.id)),
          policy: st.policy,
          fxRatesMicros: st.fxRatesMicros,
          cash: summarizeCashPosition(st, scopedEntity),
          concentration: analyzeConcentration(st, scopedEntity),
          forecast: build13WeekForecast(st, { entityId: scopedEntity, scenario: 'BASE' }),
          scenarios: buildScenarioMatrix(st, scopedEntity),
          covenants: evaluateCovenants(st, scopedEntity),
          sweeps: (st.sweeps || []).filter((s) => !scopedEntity || s.entityId === scopedEntity),
          waivers: (st.waivers || []).filter((w) => !scopedEntity || w.entityId === scopedEntity),
          auditHealth: verifyAuditChain(st.auditLog || []),
        });
      }

      // FX Rates
      if (method === 'POST' && pathname === '/api/fx-rates') {
        const actor = requireAuth(req, 'account:write');
        const body = await readJsonBody(req);
        const resFx = store.mutate((st) => updateFxRate(st, body.currency, body.rateMicros, actor));
        emitLiveEvent('fx_rate.updated', resFx);
        return sendJson(res, 200, resFx);
      }

      // Accounts & Cash Position
      if (method === 'GET' && pathname === '/api/accounts') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        return sendJson(res, 200, summarizeCashPosition(store.getState(), scopedEntity));
      }

      if (method === 'POST' && pathname === '/api/accounts') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'account:write', body.entityId);
        const account = store.mutate((st) => createBankAccount(st, body, actor));
        emitLiveEvent('account.created', { entityId: account.entityId, accountId: account.id });
        return sendJson(res, 201, account);
      }

      const freezeMatch = pathname.match(/^\/api\/accounts\/([^/]+)\/freeze$/);
      if (method === 'POST' && freezeMatch) {
        const accountId = decodeURIComponent(freezeMatch[1]);
        const acct = (store.getState().accounts || []).find((a) => a.id === accountId);
        if (!acct) return sendJson(res, 404, { error: 'Account not found', code: 'ACCOUNT_NOT_FOUND' });
        const actor = requireAuth(req, 'account:write', acct.entityId);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setAccountFreeze(st, accountId, body.frozen !== false, actor, body.reason));
        emitLiveEvent('account.freeze_updated', { entityId: updated.entityId, accountId: updated.id, frozen: updated.frozen });
        return sendJson(res, 200, updated);
      }

      // Ledger Transactions
      if (method === 'GET' && pathname === '/api/transactions') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        const txs = (store.getState().transactions || []).filter((t) => !scopedEntity || t.entityId === scopedEntity);
        return sendJson(res, 200, { transactions: txs.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/transactions') {
        const body = await readJsonBody(req);
        const targetAcctId = body.accountId || body.fromAccountId;
        const targetAcct = (store.getState().accounts || []).find((a) => a.id === targetAcctId);
        const actor = requireAuth(req, 'ledger:write', targetAcct ? targetAcct.entityId : null);
        const tx = store.mutate((st) => postLedgerTransaction(st, body, actor));
        emitLiveEvent('ledger.transaction_posted', { entityId: tx.entityId, transactionId: tx.id, type: tx.type });
        return sendJson(res, 201, tx);
      }

      // Concentration & Cash Sweeps
      if (method === 'GET' && pathname === '/api/concentration') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        return sendJson(res, 200, analyzeConcentration(store.getState(), scopedEntity));
      }

      if (method === 'GET' && pathname === '/api/sweeps') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        const sweeps = (store.getState().sweeps || []).filter((s) => !scopedEntity || s.entityId === scopedEntity);
        return sendJson(res, 200, { sweeps: sweeps.slice().reverse() });
      }

      if (method === 'POST' && pathname === '/api/sweeps') {
        const body = await readJsonBody(req);
        const fromAcct = (store.getState().accounts || []).find((a) => a.id === body.fromAccountId);
        const actor = requireAuth(req, 'sweep:propose', fromAcct ? fromAcct.entityId : null);
        const sweep = store.mutate((st) => proposeCashSweep(st, body, actor));
        emitLiveEvent('sweep.proposed', { entityId: sweep.entityId, sweepId: sweep.id });
        return sendJson(res, 201, sweep);
      }

      const sweepApproveMatch = pathname.match(/^\/api\/sweeps\/([^/]+)\/approve$/);
      if (method === 'POST' && sweepApproveMatch) {
        const sweepId = decodeURIComponent(sweepApproveMatch[1]);
        const existing = (store.getState().sweeps || []).find((s) => s.id === sweepId);
        if (!existing) return sendJson(res, 404, { error: 'Sweep not found', code: 'SWEEP_NOT_FOUND' });
        const actor = requireAuth(req, 'sweep:approve', existing.entityId);
        const result = store.mutate((st) => approveCashSweep(st, sweepId, actor));
        emitLiveEvent('sweep.executed', { entityId: existing.entityId, sweepId, transactionId: result.transaction.id });
        return sendJson(res, 200, result);
      }

      // 13-Week Direct Cash-Flow Forecast & Stress Scenarios
      if (method === 'GET' && pathname === '/api/forecast') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        const scenario = urlObj.searchParams.get('scenario') || 'BASE';
        const startDate = urlObj.searchParams.get('startDate') || '2026-12-07';
        const st = store.getState();
        return sendJson(res, 200, {
          forecast: build13WeekForecast(st, { entityId: scopedEntity, scenario, startDate }),
          scenarios: buildScenarioMatrix(st, scopedEntity, startDate),
          variance: computeForecastVariance(st, scopedEntity, 1),
          items: (st.forecastItems || []).filter((i) => !scopedEntity || i.entityId === scopedEntity),
        });
      }

      if (method === 'POST' && pathname === '/api/forecast/items') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'forecast:write', body.entityId);
        const item = store.mutate((st) => addForecastItem(st, body, actor));
        emitLiveEvent('forecast.item_added', { entityId: item.entityId, itemId: item.id });
        return sendJson(res, 201, item);
      }

      // Debt Covenants, Certifications & Treasury Payment Gate
      if (method === 'GET' && pathname === '/api/covenants') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        const st = store.getState();
        return sendJson(res, 200, {
          evaluation: evaluateCovenants(st, scopedEntity),
          certifications: (st.covenantCertifications || []).filter((c) => !scopedEntity || c.entityId === scopedEntity),
        });
      }

      if (method === 'POST' && pathname === '/api/covenants') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'covenant:write', body.entityId);
        const cov = store.mutate((st) => createCovenant(st, body, actor));
        emitLiveEvent('covenant.created', { entityId: cov.entityId, covenantId: cov.id });
        return sendJson(res, 201, cov);
      }

      if (method === 'POST' && pathname === '/api/covenants/certifications') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'covenant:submit', body.entityId);
        const rec = store.mutate((st) => submitCovenantCertification(st, body, actor));
        emitLiveEvent('covenant_cert.submitted', { entityId: rec.entityId, certId: rec.id });
        return sendJson(res, 201, rec);
      }

      const certApproveMatch = pathname.match(/^\/api\/covenants\/certifications\/([^/]+)\/certify$/);
      if (method === 'POST' && certApproveMatch) {
        const certId = decodeURIComponent(certApproveMatch[1]);
        const existing = (store.getState().covenantCertifications || []).find((c) => c.id === certId);
        if (!existing) return sendJson(res, 404, { error: 'Covenant certification not found', code: 'COVENANT_CERT_NOT_FOUND' });
        const actor = requireAuth(req, 'covenant:certify', existing.entityId);
        const rec = store.mutate((st) => certifyCovenantCertification(st, certId, actor));
        emitLiveEvent('covenant_cert.certified', { entityId: rec.entityId, certId: rec.id, overallStatus: rec.overallStatus });
        return sendJson(res, 200, rec);
      }

      if (method === 'POST' && pathname === '/api/gate/treasury') {
        const body = await readJsonBody(req);
        requireAuth(req, 'read', body.entityId || 'ent_us_hq');
        const decision = evaluateTreasuryGate(store.getState(), body);
        return sendJson(res, 200, decision);
      }

      // Policy Exception Waivers (TFWA1)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        return sendJson(res, 200, {
          waivers: (store.getState().waivers || []).filter((w) => !scopedEntity || w.entityId === scopedEntity),
        });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'waiver:propose', body.entityId);
        const waiver = store.mutate((st) => proposeWaiver(st, body, actor));
        emitLiveEvent('waiver.proposed', { entityId: waiver.entityId, waiverId: waiver.id });
        return sendJson(res, 201, waiver);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const waiverId = decodeURIComponent(waiverApproveMatch[1]);
        const existing = (store.getState().waivers || []).find((w) => w.id === waiverId);
        if (!existing) return sendJson(res, 404, { error: 'Waiver not found', code: 'WAIVER_NOT_FOUND' });
        const actor = requireAuth(req, 'waiver:approve', existing.entityId);
        const waiver = store.mutate((st) => approveWaiver(st, waiverId, actor));
        emitLiveEvent('waiver.approved', { entityId: waiver.entityId, waiverId: waiver.id });
        return sendJson(res, 200, waiver);
      }

      // Treasury Posture Radar Sweep (TFPS1)
      if (method === 'GET' && pathname === '/api/radar') {
        requireAuth(req, 'read', queryEntityId);
        return sendJson(res, 200, { history: store.getState().radarHistory || [] });
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'radar:run', body.entityId || null);
        const rec = store.mutate((st) => runRadarSweep(st, body, actor));
        emitLiveEvent('radar.sweep_completed', { entityId: rec.entityId, sweepId: rec.id, postureGrade: rec.postureGrade });
        return sendJson(res, 201, rec);
      }

      // AES-256-GCM AAD Bank Mandate & Credit Agreement Vault
      if (method === 'GET' && pathname === '/api/vault/artifacts') {
        const actor = requireAuth(req, 'vault:read', queryEntityId);
        const scopedEntity = queryEntityId || (actor.entityIds.length === 1 ? actor.entityIds[0] : null);
        return sendJson(res, 200, {
          activeKekId: store.getState().vault?.activeKekId || 'kek_v1',
          artifacts: listVaultArtifacts(store.getState(), { entityId: scopedEntity }),
        });
      }

      if (method === 'POST' && pathname === '/api/vault/artifacts') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'vault:write', body.entityId);
        const meta = store.mutate((st) => storeVaultArtifact(st, body, actor));
        emitLiveEvent('vault.artifact_stored', { entityId: meta.entityId, artifactId: meta.id });
        return sendJson(res, 201, meta);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const artId = decodeURIComponent(vaultDecryptMatch[1]);
        const art = (store.getState().vault?.artifacts || []).find((a) => a.id === artId);
        if (!art) return sendJson(res, 404, { error: 'Artifact not found', code: 'ARTIFACT_NOT_FOUND' });
        const actor = requireAuth(req, 'vault:read', art.entityId);
        const plain = store.mutate((st) => decryptVaultArtifact(st, artId, actor));
        return sendJson(res, 200, plain);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const artId = decodeURIComponent(vaultHoldMatch[1]);
        const art = (store.getState().vault?.artifacts || []).find((a) => a.id === artId);
        if (!art) return sendJson(res, 404, { error: 'Artifact not found', code: 'ARTIFACT_NOT_FOUND' });
        const actor = requireAuth(req, 'vault:admin', art.entityId);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => setLegalHold(st, artId, body.legalHold, actor, body.reason));
        return sendJson(res, 200, meta);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/artifacts\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const artId = decodeURIComponent(vaultShredMatch[1]);
        const art = (store.getState().vault?.artifacts || []).find((a) => a.id === artId);
        if (!art) return sendJson(res, 404, { error: 'Artifact not found', code: 'ARTIFACT_NOT_FOUND' });
        const actor = requireAuth(req, 'vault:admin', art.entityId);
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => shredVaultArtifact(st, artId, actor, body.reason));
        return sendJson(res, 200, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:admin');
        const resRot = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, resRot);
      }

      // Admin Portal Invite & Session Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin', queryEntityId);
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessEntity(actor, i.entityId))
          .map(({ pinHash, ...safe }) => safe);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const body = await readJsonBody(req);
        const actor = requireAuth(req, 'portal:admin', body.entityId);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, invite);
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const out = store.mutate((st) => revokePortalSession(st, body.jti, actor));
        return sendJson(res, 200, out);
      }

      // Security: Keys, API Keys & Audit Chain
      if (method === 'POST' && pathname === '/api/security/rotate-keys') {
        const actor = requireAuth(req, '*');
        const resRot = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, resRot);
      }

      if (method === 'GET' && pathname === '/api/security/api-keys') {
        requireAuth(req, '*');
        const keys = (store.getState().apiKeys || []).map(({ keyHash, ...safe }) => safe);
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/security/api-keys') {
        const actor = requireAuth(req, '*');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createApiKeyRecord(st, body, actor));
        return sendJson(res, 201, created);
      }

      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, 'read');
        const log = store.getState().auditLog || [];
        return sendJson(res, 200, {
          verification: verifyAuditChain(log),
          entries: log.slice(-100).reverse(),
        });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhook:admin');
        const st = store.getState();
        const webhooks = (st.webhooks || []).map(({ secret, previousSecret, ...safe }) => ({
          ...safe,
          hasSecret: Boolean(secret),
          hasPreviousSecret: Boolean(previousSecret),
        }));
        return sendJson(res, 200, {
          webhooks,
          deliveries: (st.webhookDeliveries || []).slice(-50).reverse(),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhook:admin');
        const body = await readJsonBody(req);
        const wh = store.mutate((st) => registerWebhook(st, body, actor, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, {
          id: wh.id,
          url: wh.url,
          events: wh.events,
          entityId: wh.entityId,
          secret: wh.secret,
          createdAt: wh.createdAt,
        });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhook:admin');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, whId, actor));
        return sendJson(res, 200, rotated);
      }

      if (method === 'POST' && pathname === '/api/webhooks/test') {
        const actor = requireAuth(req, 'webhook:admin');
        const body = await readJsonBody(req);
        const deliveries = await dispatchEvent(
          store.getState(),
          body.eventType || 'treasury.ping',
          { entityId: body.entityId || 'ent_us_hq', triggeredBy: actor.name, ts: new Date().toISOString() },
          { allowLocalhost: allowLocalhostWebhooks }
        );
        store.persist();
        return sendJson(res, 200, { deliveries });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, 'webhook:admin');
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), deliveryId, actor, { allowLocalhost: allowLocalhostWebhooks });
        store.persist();
        return sendJson(res, 200, delivery);
      }

      // Exports (CSV + Printable A4 Board Pack HTML)
      if (method === 'GET' && pathname === '/api/exports/cash-position.csv') {
        requireAuth(req, 'export:read', queryEntityId);
        const csv = exportCashPositionCsv(store.getState(), queryEntityId);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="treasuryforge-cash-position.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/forecast.csv') {
        requireAuth(req, 'export:read', queryEntityId);
        const scenario = urlObj.searchParams.get('scenario') || 'BASE';
        const csv = exportForecastCsv(store.getState(), queryEntityId, scenario);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="treasuryforge-13week-forecast.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/covenants.csv') {
        requireAuth(req, 'export:read', queryEntityId);
        const csv = exportCovenantsCsv(store.getState(), queryEntityId);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="treasuryforge-covenants.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/board-pack.html') {
        requireAuth(req, 'export:read', queryEntityId);
        const html = exportBoardPackHtml(store.getState(), queryEntityId);
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = Number(err.status) || 500;
      const body = {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      };
      if (err.retryAfterSeconds) body.retryAfterSeconds = err.retryAfterSeconds;
      return sendJson(res, status, body);
    }
  });

  server.store = store;
  server.sse = sse;

  const origClose = server.close.bind(server);
  server.close = (cb) => {
    sse.closeAll();
    return origClose(cb);
  };

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3072);
  const srv = createServer({
    dataFile: process.env.TREASURYFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'treasuryforge.json'),
    allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === 'true',
  });
  srv.listen(port, '127.0.0.1', () => {
    console.log(`TreasuryForge listening on http://127.0.0.1:${port}`);
  });
}

module.exports = { createServer };
