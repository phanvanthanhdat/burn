'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  randomId,
  assertNoPrototypePollution,
  hasPermission,
  canAccessState,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  actorLabel,
} = require('./security');
const {
  STATE_STATUTORY_RULES,
  resolveJurisdiction,
  lintHolderRule,
  createCustomRule,
  publishCustomRule,
  evaluateItemDormancy,
} = require('./jurisdiction-engine');
const {
  registerPropertyItem,
  recordOwnerActivity,
  resolveOwnerClaim,
  dispatchDueDiligence,
  markDueDiligenceRpo,
  certifyDueDiligence,
  computePortfolioMetrics,
} = require('./property-engine');
const {
  prepareStateFiling,
  certifyAndRemitFiling,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setGlobalFreeze,
  evaluateEscheatGate,
  runPostureRadar,
} = require('./filing-engine');
const {
  ensureVaultState,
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
  exportItemsCsv,
  exportFilingsJeCsv,
  exportDueDiligenceCsv,
  exportNaupaFile,
  exportAuditPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const STATIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/portal': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', type: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'application/javascript; charset=utf-8' },
  '/portal.js': { file: 'portal.js', type: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', type: 'application/javascript; charset=utf-8' },
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (e) {
        if (e.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(e);
        const err = new Error('Invalid JSON payload');
        err.status = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(text);
}

function authenticateApiKey(state, req) {
  const key = req.headers['x-api-key'] || (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  if (!key) return null;
  const user = state.apiKeys?.[key];
  return user || null;
}

function requireAuth(state, req, perm) {
  const actor = authenticateApiKey(state, req);
  if (!actor) {
    const err = new Error('Valid X-API-Key header required');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (perm && !hasPermission(actor, perm)) {
    const err = new Error(`Role ${actor.role} lacks permission ${perm}`);
    err.status = 403;
    err.code = 'FORBIDDEN_ROLE';
    throw err;
  }
  return actor;
}

function requireStateScope(actor, stateCode) {
  if (!canAccessState(actor, stateCode)) {
    const err = new Error(`State scope ${actor.stateScope} cannot access jurisdiction ${stateCode}`);
    err.status = 403;
    err.code = 'FORBIDDEN_STATE_SCOPE';
    throw err;
  }
}

function sanitizeOwnerPortalItem(state, item) {
  const ev = evaluateItemDormancy(state, item);
  // Zero-Leakage: NEVER expose internal penaltyExposureCents, interestExposureCents, audit flags, or other owners
  return {
    id: item.id,
    externalRef: item.externalRef,
    propertyType: item.propertyType,
    description: item.description,
    amountCents: item.amountCents,
    reportingState: ev.reportingState,
    stateName: ev.stateName,
    status: item.status,
    computedStatus: ev.computedStatus,
    lastActivityDate: item.lastActivityDate,
    dormancyDate: ev.dormancyDate,
    filingDeadlineAt: ev.filingDeadlineAt,
    claimedAt: item.claimedAt || null,
    claimReference: item.claimReference || null,
  };
}

function createServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'escheatforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  const emitEvent = async (eventName, payload) => {
    sseHub.broadcast(eventName, payload);
    const state = store.getState();
    if ((state.webhooks || []).length > 0) {
      await dispatchEvent(state, eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
      store.save();
    }
  };

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url, 'http://localhost');
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static UI & Assets
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const meta = STATIC_FILES[pathname];
        const fullPath = path.join(PUBLIC_DIR, meta.file);
        if (!fs.existsSync(fullPath)) {
          return sendJson(res, 404, { error: 'Asset not found', code: 'NOT_FOUND' });
        }
        const content = fs.readFileSync(fullPath);
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': meta.type,
          'Cache-Control': 'no-cache',
        });
        res.end(content);
        return;
      }

      // Public Health, JWKS, Widget Posture, Prometheus /metrics
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: state.product,
          version: state.version,
          workspaceName: state.workspaceName,
          holderDomicileState: state.holder?.domicileState || 'DE',
          asOfDate: state.governance?.asOfDate,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const cycle = parsedUrl.searchParams.get('cycle') || '2026-FALL';
        const gate = evaluateEscheatGate(state, cycle);
        const latest = state.governance?.latestPosture;
        // Zero-Leakage public posture (never exposes owner names, TINs, or penalty dollars)
        return sendJson(res, 200, {
          product: state.product,
          workspaceName: state.workspaceName,
          cycleKey: cycle,
          gateStatus: gate.status,
          postureGrade: latest?.grade || (gate.passed ? 'A' : 'C'),
          postureScore: latest?.score ?? (gate.passed ? 95 : 70),
          statesTracked: Object.keys(STATE_STATUTORY_RULES).length,
          ruupaAuditReady: gate.passed,
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const state = store.getState();
        const metrics = computePortfolioMetrics(state);
        const gate = evaluateEscheatGate(state, '2026-FALL');
        const lines = [
          '# HELP escheatforge_open_liability_cents Total open unclaimed property liability in cents',
          '# TYPE escheatforge_open_liability_cents gauge',
          `escheatforge_open_liability_cents ${metrics.totalOpenCents}`,
          '# HELP escheatforge_overdue_principal_cents Overdue unremitted principal in cents',
          '# TYPE escheatforge_overdue_principal_cents gauge',
          `escheatforge_overdue_principal_cents ${metrics.overdueCents}`,
          '# HELP escheatforge_penalty_exposure_cents Statutory late penalty exposure in cents',
          '# TYPE escheatforge_penalty_exposure_cents gauge',
          `escheatforge_penalty_exposure_cents ${metrics.penaltyExposureCents}`,
          '# HELP escheatforge_remitted_cents Total remitted to state treasuries in cents',
          '# TYPE escheatforge_remitted_cents gauge',
          `escheatforge_remitted_cents ${metrics.remittedCents}`,
          '# HELP escheatforge_gate_passed 1 if 2026-FALL compliance gate passes, 0 if blocked',
          '# TYPE escheatforge_gate_passed gauge',
          `escheatforge_gate_passed ${gate.passed ? 1 : 0}`,
          '',
        ];
        return sendText(res, 200, lines.join('\n'), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Live SSE Events Stream
      if (method === 'GET' && pathname === '/api/events') {
        requireAuth(store.getState(), req, 'overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      // Overview & Gate
      if (method === 'GET' && pathname === '/api/overview') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'overview:read');
        const cycle = parsedUrl.searchParams.get('cycle') || '2026-FALL';
        const metrics = computePortfolioMetrics(state);
        const gate = evaluateEscheatGate(state, cycle);
        const auditChain = verifyAuditChain(state.auditLog || []);
        return sendJson(res, 200, {
          workspaceName: state.workspaceName,
          holder: state.holder,
          cycleKey: cycle,
          actor: { name: actor.name, role: actor.role, stateScope: actor.stateScope },
          metrics,
          gate,
          globalFreeze: state.governance?.globalFreeze,
          latestPosture: state.governance?.latestPosture || null,
          counts: {
            items: (state.items || []).length,
            filings: (state.filings || []).length,
            dueDiligenceNotices: (state.dueDiligenceNotices || []).length,
            waivers: (state.waivers || []).length,
            vaultDocs: (state.vault?.documents || []).length,
          },
          auditChain,
        });
      }

      if (method === 'GET' && pathname === '/api/gate') {
        const state = store.getState();
        requireAuth(state, req, 'overview:read');
        const cycle = parsedUrl.searchParams.get('cycle') || '2026-FALL';
        return sendJson(res, 200, evaluateEscheatGate(state, cycle));
      }

      // Rules & Jurisdiction Resolver
      if (method === 'GET' && pathname === '/api/rules') {
        const state = store.getState();
        requireAuth(state, req, 'rules:read');
        return sendJson(res, 200, {
          statutoryRules: Object.values(STATE_STATUTORY_RULES),
          customRules: state.customRules || [],
        });
      }

      if (method === 'POST' && pathname === '/api/rules/lint') {
        const state = store.getState();
        requireAuth(state, req, 'rules:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintHolderRule(body));
      }

      if (method === 'POST' && pathname === '/api/rules') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'rules:write');
        const body = await readJsonBody(req);
        if (body.stateCode) requireStateScope(actor, body.stateCode);
        const created = store.mutate((st) => createCustomRule(st, actor, body));
        return sendJson(res, 201, created);
      }

      const pubRuleMatch = pathname.match(/^\/api\/rules\/([^/]+)\/publish$/);
      if (method === 'POST' && pubRuleMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'rules:write');
        const existing = (state.customRules || []).find((r) => r.id === pubRuleMatch[1]);
        if (existing) requireStateScope(actor, existing.stateCode);
        const published = store.mutate((st) => publishCustomRule(st, actor, pubRuleMatch[1]));
        return sendJson(res, 200, published);
      }

      if (method === 'POST' && pathname === '/api/jurisdiction/resolve') {
        const state = store.getState();
        requireAuth(state, req, 'items:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, resolveJurisdiction(state, body));
      }

      // Unclaimed Property Items Ledger
      if (method === 'GET' && pathname === '/api/items') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'items:read');
        const filterState = parsedUrl.searchParams.get('state');
        if (filterState) requireStateScope(actor, filterState);
        const list = (state.items || [])
          .filter((it) => canAccessState(actor, it.reportingState))
          .filter((it) => !filterState || it.reportingState === filterState.toUpperCase())
          .map((it) => ({ ...it, evaluation: evaluateItemDormancy(state, it) }));
        return sendJson(res, 200, { items: list });
      }

      if (method === 'POST' && pathname === '/api/items') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'items:write');
        const body = await readJsonBody(req);
        const preview = resolveJurisdiction(state, body);
        requireStateScope(actor, preview.reportingState);
        const created = store.mutate((st) => registerPropertyItem(st, actor, body));
        await emitEvent('property.registered', { id: created.id, externalRef: created.externalRef, reportingState: created.reportingState });
        return sendJson(res, 201, created);
      }

      const itemReactivateMatch = pathname.match(/^\/api\/items\/([^/]+)\/reactivate$/);
      if (method === 'POST' && itemReactivateMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'items:reactivate');
        const existing = (state.items || []).find((i) => i.id === itemReactivateMatch[1]);
        if (existing) requireStateScope(actor, existing.reportingState);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => recordOwnerActivity(st, actor, itemReactivateMatch[1], body));
        await emitEvent('property.reactivated', { id: updated.id, reportingState: updated.reportingState });
        return sendJson(res, 200, updated);
      }

      const itemClaimMatch = pathname.match(/^\/api\/items\/([^/]+)\/claim$/);
      if (method === 'POST' && itemClaimMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'items:reactivate');
        const existing = (state.items || []).find((i) => i.id === itemClaimMatch[1]);
        if (existing) requireStateScope(actor, existing.reportingState);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => resolveOwnerClaim(st, actor, itemClaimMatch[1], body));
        await emitEvent('property.claimed', { id: updated.id, reportingState: updated.reportingState });
        return sendJson(res, 200, updated);
      }

      // Statutory Due-Diligence Outreach
      if (method === 'GET' && pathname === '/api/due-diligence') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'dd:read');
        const notices = (state.dueDiligenceNotices || []).filter((n) => canAccessState(actor, n.reportingState));
        return sendJson(res, 200, { notices });
      }

      const ddDispatchMatch = pathname.match(/^\/api\/items\/([^/]+)\/due-diligence$/);
      if (method === 'POST' && ddDispatchMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'dd:write');
        const existing = (state.items || []).find((i) => i.id === ddDispatchMatch[1]);
        if (existing) requireStateScope(actor, existing.reportingState);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => dispatchDueDiligence(st, actor, ddDispatchMatch[1], body));
        await emitEvent('due_diligence.dispatched', { noticeId: result.notice.id, itemId: ddDispatchMatch[1] });
        return sendJson(res, 201, result);
      }

      const ddRpoMatch = pathname.match(/^\/api\/due-diligence\/([^/]+)\/rpo$/);
      if (method === 'POST' && ddRpoMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'dd:write');
        const existing = (state.dueDiligenceNotices || []).find((n) => n.id === ddRpoMatch[1]);
        if (existing) requireStateScope(actor, existing.reportingState);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => markDueDiligenceRpo(st, actor, ddRpoMatch[1], body.reason));
        return sendJson(res, 200, updated);
      }

      const ddCertMatch = pathname.match(/^\/api\/due-diligence\/([^/]+)\/certify$/);
      if (method === 'POST' && ddCertMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'dd:certify');
        const existing = (state.dueDiligenceNotices || []).find((n) => n.id === ddCertMatch[1]);
        if (existing) requireStateScope(actor, existing.reportingState);
        const body = await readJsonBody(req);
        const certified = store.mutate((st) => certifyDueDiligence(st, actor, ddCertMatch[1], body));
        await emitEvent('due_diligence.certified', { noticeId: certified.id, kid: certified.certificate.kid });
        return sendJson(res, 200, certified);
      }

      // State NAUPA II Filings & Remittances
      if (method === 'GET' && pathname === '/api/filings') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'filings:read');
        const filings = (state.filings || []).filter((f) => canAccessState(actor, f.stateCode));
        return sendJson(res, 200, { filings });
      }

      if (method === 'POST' && pathname === '/api/filings/prepare') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'filings:prepare');
        const body = await readJsonBody(req);
        requireStateScope(actor, body.stateCode || 'DE');
        const prepared = store.mutate((st) => prepareStateFiling(st, actor, body));
        await emitEvent('filing.prepared', { filingId: prepared.id, stateCode: prepared.stateCode, cycleKey: prepared.cycleKey });
        return sendJson(res, 201, prepared);
      }

      const filCertMatch = pathname.match(/^\/api\/filings\/([^/]+)\/certify$/);
      if (method === 'POST' && filCertMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'filings:certify');
        const existing = (state.filings || []).find((f) => f.id === filCertMatch[1]);
        if (existing) requireStateScope(actor, existing.stateCode);
        const body = await readJsonBody(req);
        const certified = store.mutate((st) => certifyAndRemitFiling(st, actor, filCertMatch[1], body));
        await emitEvent('filing.certified', { filingId: certified.id, stateCode: certified.stateCode, totalRemittanceCents: certified.totalRemittanceCents });
        return sendJson(res, 200, certified);
      }

      // Waivers, Global Freeze & Posture Radar
      if (method === 'GET' && pathname === '/api/waivers') {
        const state = store.getState();
        requireAuth(state, req, 'waivers:read');
        return sendJson(res, 200, { waivers: state.waivers || [] });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'waivers:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => requestWaiver(st, actor, body));
        return sendJson(res, 201, created);
      }

      const wAppMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wAppMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'waivers:approve');
        const approved = store.mutate((st) => approveWaiver(st, actor, wAppMatch[1]));
        await emitEvent('waiver.approved', { waiverId: approved.id, waiverType: approved.waiverType });
        return sendJson(res, 200, approved);
      }

      const wRevMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && wRevMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'waivers:approve');
        const body = await readJsonBody(req);
        const revoked = store.mutate((st) => revokeWaiver(st, actor, wRevMatch[1], body.reason));
        return sendJson(res, 200, revoked);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'governance:freeze');
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setGlobalFreeze(st, actor, body.active, body.reason));
        await emitEvent('governance.freeze_updated', freeze);
        return sendJson(res, 200, freeze);
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'radar:run');
        const body = await readJsonBody(req);
        const posture = store.mutate((st) => runPostureRadar(st, actor, body));
        await emitEvent('radar.completed', { cycleKey: posture.cycleKey, score: posture.score, grade: posture.grade });
        return sendJson(res, 200, posture);
      }

      // 10-Year RUUPA AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const state = store.getState();
        requireAuth(state, req, 'vault:read');
        const vault = ensureVaultState(state);
        return sendJson(res, 200, {
          activeKekId: vault.activeKekId,
          documents: vault.documents.map(sanitizeVaultMeta),
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'vault:write');
        const body = await readJsonBody(req);
        const meta = store.mutate((st) => storeVaultDocument(st, actor, body));
        return sendJson(res, 201, meta);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'vault:rotate');
        const rotated = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, rotated);
      }

      const vDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vDecMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'vault:decrypt');
        const decrypted = store.mutate((st) => decryptVaultDocument(st, actor, vDecMatch[1]));
        return sendJson(res, 200, decrypted);
      }

      const vHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vHoldMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'vault:hold');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setLegalHold(st, actor, vHoldMatch[1], body.active, body.reason));
        return sendJson(res, 200, updated);
      }

      const vShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vShredMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'vault:shred');
        const shredded = store.mutate((st) => shredVaultDocument(st, actor, vShredMatch[1]));
        return sendJson(res, 200, shredded);
      }

      // Zero-Leakage Owner Reactivation Portal (Admin Invite/Revoke + Public PIN Auth + Scoped Owner Endpoints)
      if (method === 'POST' && pathname === '/api/portal/invites') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        const invite = store.mutate((st) => {
          const rec = {
            id: randomId('inv'),
            ownerId: String(body.ownerId || '').trim(),
            ownerName: String(body.ownerName || 'Verified Owner').trim(),
            stateCode: String(body.stateCode || 'CA').trim().toUpperCase(),
            pinHash: hashPin(pin),
            active: true,
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(rec);
          appendAudit(st, { action: 'portal.invite_created', actor, targetId: rec.id, details: { ownerId: rec.ownerId } });
          return rec;
        });
        return sendJson(res, 201, { id: invite.id, ownerId: invite.ownerId, ownerName: invite.ownerName, pin });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'portal:admin');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'jti required', code: 'MISSING_JTI' });
        store.mutate((st) => {
          if (!st.security.revokedPortalJtis.includes(jti)) st.security.revokedPortalJtis.push(jti);
          appendAudit(st, { action: 'portal.token_revoked', actor, targetId: jti, details: { reason: body.reason || 'Revoked' } });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      if (method === 'POST' && pathname === '/api/portal/auth') {
        const state = store.getState();
        const body = await readJsonBody(req);
        const inv = (state.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!inv || !verifyPin(body.pin, inv.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid invite ID or PIN', code: 'INVALID_PORTAL_CREDENTIALS' });
        }
        const issued = issuePortalToken(state, {
          inviteId: inv.id,
          ownerId: inv.ownerId,
          ownerName: inv.ownerName,
        });
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          ownerId: inv.ownerId,
          ownerName: inv.ownerName,
        });
      }

      if (pathname === '/api/portal/summary' || pathname === '/api/portal/reactivate' || pathname === '/api/portal/claim') {
        const state = store.getState();
        const rawTok = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
        const check = verifyPortalToken(state, rawTok);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'Invalid or revoked owner portal token', code: check.code });
        }
        const { ownerId, ownerName } = check.payload;

        if (method === 'GET' && pathname === '/api/portal/summary') {
          const ownItems = (state.items || [])
            .filter((i) => i.ownerId === ownerId)
            .map((i) => sanitizeOwnerPortalItem(state, i));
          return sendJson(res, 200, {
            holderName: state.holder?.legalName,
            owner: { id: ownerId, name: ownerName },
            items: ownItems,
          });
        }

        if (method === 'POST' && pathname === '/api/portal/reactivate') {
          const body = await readJsonBody(req);
          const item = (state.items || []).find((i) => i.id === body.itemId);
          if (!item) return sendJson(res, 404, { error: 'Item not found', code: 'PROPERTY_ITEM_NOT_FOUND' });
          if (item.ownerId !== ownerId) {
            return sendJson(res, 403, { error: 'Cannot access another owner property record', code: 'PORTAL_OWNER_ISOLATION' });
          }
          const portalActor = { id: `portal:${ownerId}`, name: ownerName, role: 'OWNER_PORTAL' };
          const updated = store.mutate((st) =>
            recordOwnerActivity(st, portalActor, item.id, {
              channel: 'OWNER_SELF_SERVICE_PORTAL',
              note: body.note || 'Owner verified identity and confirmed active account via self-service portal',
            })
          );
          await emitEvent('portal.owner_reactivated', { itemId: updated.id, ownerId });
          return sendJson(res, 200, sanitizeOwnerPortalItem(store.getState(), updated));
        }

        if (method === 'POST' && pathname === '/api/portal/claim') {
          const body = await readJsonBody(req);
          const item = (state.items || []).find((i) => i.id === body.itemId);
          if (!item) return sendJson(res, 404, { error: 'Item not found', code: 'PROPERTY_ITEM_NOT_FOUND' });
          if (item.ownerId !== ownerId) {
            return sendJson(res, 403, { error: 'Cannot claim another owner property record', code: 'PORTAL_OWNER_ISOLATION' });
          }
          const portalActor = { id: `portal:${ownerId}`, name: ownerName, role: 'OWNER_PORTAL' };
          const updated = store.mutate((st) =>
            resolveOwnerClaim(st, portalActor, item.id, {
              payoutMethod: body.payoutMethod || 'ACH_REISSUE',
              note: body.note || 'Owner requested direct reissue via self-service portal',
            })
          );
          await emitEvent('portal.owner_claimed', { itemId: updated.id, ownerId });
          return sendJson(res, 200, sanitizeOwnerPortalItem(store.getState(), updated));
        }
      }

      // Signing Key Rotation & Certificate Verification
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'keys:rotate');
        const jwks = store.mutate((st) => rotateSigningKeys(st, actor));
        return sendJson(res, 200, jwks);
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const state = store.getState();
        requireAuth(state, req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateWithJwks(body.token, getJwks(state), body.prefix || null));
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const state = store.getState();
        requireAuth(state, req, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: state.webhookDeliveries || [],
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const state = store.getState();
        const actor = requireAuth(state, req, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((st) =>
          createWebhookEndpoint(st, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, ep);
      }

      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'webhooks:write');
        const rotated = store.mutate((st) => rotateWebhookSecret(st, actor, whRotMatch[1]));
        return sendJson(res, 200, rotated);
      }

      const whRepMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whRepMatch) {
        const state = store.getState();
        const actor = requireAuth(state, req, 'webhooks:write');
        const replayed = await replayDelivery(state, actor, whRepMatch[1], { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        return sendJson(res, 200, replayed);
      }

      // Exports (Raw UTF-8 BOM CSVs, Fixed-Width NAUPA II .txt, XSS-Safe A4 HTML)
      if (method === 'GET' && pathname === '/api/exports/items.csv') {
        const state = store.getState();
        requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportItemsCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="escheatforge-items.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/filings-je.csv') {
        const state = store.getState();
        requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportFilingsJeCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="escheatforge-filings-je.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/due-diligence.csv') {
        const state = store.getState();
        requireAuth(state, req, 'exports:read');
        return sendText(res, 200, exportDueDiligenceCsv(state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="escheatforge-due-diligence.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/naupa2.txt') {
        const state = store.getState();
        requireAuth(state, req, 'exports:read');
        const filingId = parsedUrl.searchParams.get('filingId') || state.filings?.[0]?.id;
        const naupa = exportNaupaFile(state, filingId);
        return sendText(res, 200, naupa.content, 'text/plain; charset=utf-8', {
          'Content-Disposition': `attachment; filename="naupa2-${filingId}.txt"`,
          'X-NAUPA-SHA256': naupa.sha256,
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const state = store.getState();
        requireAuth(state, req, 'exports:read');
        const cycle = parsedUrl.searchParams.get('cycle') || '2026-FALL';
        return sendText(res, 200, exportAuditPackHtml(state, cycle), 'text/html; charset=utf-8');
      }

      // Audit Log
      if (method === 'GET' && pathname === '/api/audit') {
        const state = store.getState();
        requireAuth(state, req, 'audit:read');
        return sendJson(res, 200, {
          chain: verifyAuditChain(state.auditLog || []),
          events: (state.auditLog || []).slice(-100).reverse(),
        });
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = Number(err.status) || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.lint ? { lint: err.lint } : {}),
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.on('close', () => sseHub.closeAll());
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3082);
  const srv = createServer();
  srv.listen(port, () => {
    console.log(`EscheatForge listening on http://localhost:${port}`);
  });
}

module.exports = { createServer };
