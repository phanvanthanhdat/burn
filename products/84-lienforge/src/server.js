'use strict';

const http = require('node:http');
const fs = require('node:fs');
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
  ensureSigningKeys,
  rotateSigningKeys,
  getJwks,
  verifyCertificateWithJwks,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
} = require('./security');
const {
  listStateStatutes,
  calculateStatutoryDeadlines,
  lintSubcontractCompliance,
  getStatutoryFormCode,
} = require('./statute-engine');
const {
  createProject,
  registerSubcontract,
  issuePreliminaryNotice,
  certifyPreliminaryNotice,
  submitPayApplication,
  recordPayAppPaymentCleared,
  submitLienWaiver,
  approveLienWaiver,
} = require('./billing-engine');
const {
  evaluateDrawReadiness,
  prepareDrawPackage,
  certifyDrawPackage,
  recordLienClaim,
  resolveLienClaim,
  createExceptionWaiver,
  approveExceptionWaiver,
  revokeExceptionWaiver,
  setGlobalAuditFreeze,
  evaluateDrawGate,
  runComplianceRadar,
} = require('./draw-engine');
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
  exportProjectsCsv,
  exportPayAppsCsv,
  exportWaiversCsv,
  exportJournalEntriesCsv,
  exportDrawDossierText,
  exportAuditPackHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Malformed JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function authenticateApiKey(state, req) {
  const headerKey = req.headers['x-api-key'];
  const auth = req.headers.authorization || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const raw = (headerKey || bearer || '').trim();
  if (!raw) return null;
  return (state.apiKeys || []).find((k) => k.key === raw) || null;
}

function requireAuth(state, req, perm) {
  const actor = authenticateApiKey(state, req);
  if (!actor) {
    const err = new Error('Authentication required');
    err.status = 401;
    err.code = 'UNAUTHORIZED';
    throw err;
  }
  if (perm && !hasPermission(actor, perm)) {
    const err = new Error(`Insufficient role permissions for ${perm}`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
  return actor;
}

function enforceStateAccess(actor, targetState) {
  if (!canAccessState(actor, targetState)) {
    const err = new Error(`State scope violation: actor restricted to ${actor.stateScope}, cannot access ${targetState}`);
    err.status = 403;
    err.code = 'STATE_SCOPE_FORBIDDEN';
    throw err;
  }
}

function requirePortalAuth(state, req) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const verified = verifyPortalToken(state, token);
  if (!verified.valid) {
    const err = new Error(`Portal auth failed: ${verified.code}`);
    err.status = 401;
    err.code = verified.code;
    throw err;
  }
  return verified.payload;
}

function serveStaticFile(res, relPath, { allowWidgetCors = false } = {}) {
  const full = path.join(PUBLIC_DIR, relPath);
  if (!fs.existsSync(full)) {
    return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
  }
  const ext = path.extname(full);
  const headers = {
    ...securityHeaders(),
    'Content-Type': CONTENT_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': 'no-cache',
  };
  if (allowWidgetCors) {
    headers['Access-Control-Allow-Origin'] = '*';
  }
  res.writeHead(200, headers);
  res.end(fs.readFileSync(full));
}

function buildOverview(state, actor) {
  const projects = (state.projects || []).filter((p) => canAccessState(actor, p.stateCode));
  const projectIds = new Set(projects.map((p) => p.id));
  const subcontracts = (state.subcontracts || []).filter((s) => projectIds.has(s.projectId));
  const payApps = (state.payApps || []).filter((pa) => projectIds.has(pa.projectId));
  const waivers = (state.waivers || []).filter((w) => projectIds.has(w.projectId));
  const draws = (state.draws || []).filter((d) => projectIds.has(d.projectId));
  const lienClaims = (state.lienClaims || []).filter((l) => projectIds.has(l.projectId));

  let totalContractCents = 0n;
  for (const p of projects) totalContractCents += BigInt(p.contractSumCents || 0);
  let totalRetainageHeldCents = 0n;
  for (const pa of payApps) totalRetainageHeldCents += BigInt(pa.retainageThisPeriodCents || 0);
  let activeLienExposureCents = 0n;
  for (const lc of lienClaims) {
    if (lc.status === 'ACTIVE_RECORDED') activeLienExposureCents += BigInt(lc.claimAmountCents || 0);
  }

  return {
    product: 'LienForge',
    version: state.version,
    actor: { name: actor.name, role: actor.role, stateScope: actor.stateScope },
    kpis: {
      projectsCount: projects.length,
      subcontractsCount: subcontracts.length,
      payAppsCount: payApps.length,
      approvedWaiversCount: waivers.filter((w) => w.status === 'APPROVED').length,
      pendingWaiversCount: waivers.filter((w) => w.status !== 'APPROVED').length,
      certifiedDrawsCount: draws.filter((d) => d.status === 'CERTIFIED_LOCKED').length,
      activeLienClaimsCount: lienClaims.filter((l) => l.status === 'ACTIVE_RECORDED').length,
      totalContractCents: totalContractCents.toString(),
      totalRetainageHeldCents: totalRetainageHeldCents.toString(),
      activeLienExposureCents: activeLienExposureCents.toString(),
      auditFreezeActive: Boolean(state.governance?.auditFreezeActive),
      lastPostureScore: state.governance?.lastRadarSweep?.postureScore ?? null,
    },
    governance: state.governance,
    auditChainValid: verifyAuditChain(state.auditLog).valid,
  };
}

function buildMetrics(state) {
  const activeLiens = (state.lienClaims || []).filter((c) => c.status === 'ACTIVE_RECORDED').length;
  const certifiedDraws = (state.draws || []).filter((d) => d.status === 'CERTIFIED_LOCKED').length;
  const approvedWaivers = (state.waivers || []).filter((w) => w.status === 'APPROVED').length;
  const lines = [
    '# HELP lienforge_projects_total Total tracked construction projects',
    '# TYPE lienforge_projects_total gauge',
    `lienforge_projects_total ${(state.projects || []).length}`,
    '# HELP lienforge_subcontracts_total Total tracked subcontracts and lower-tier suppliers',
    '# TYPE lienforge_subcontracts_total gauge',
    `lienforge_subcontracts_total ${(state.subcontracts || []).length}`,
    '# HELP lienforge_waivers_approved_total Total approved statutory mechanics lien waivers',
    '# TYPE lienforge_waivers_approved_total gauge',
    `lienforge_waivers_approved_total ${approvedWaivers}`,
    '# HELP lienforge_draws_certified_total Total certified and locked lender draw packages',
    '# TYPE lienforge_draws_certified_total gauge',
    `lienforge_draws_certified_total ${certifiedDraws}`,
    '# HELP lienforge_active_lien_claims_total Active recorded mechanics liens blocking title',
    '# TYPE lienforge_active_lien_claims_total gauge',
    `lienforge_active_lien_claims_total ${activeLiens}`,
    '# HELP lienforge_audit_freeze_active Global lender/title audit freeze status (1=active, 0=off)',
    '# TYPE lienforge_audit_freeze_active gauge',
    `lienforge_audit_freeze_active ${state.governance?.auditFreezeActive ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

function createAppServer(options = {}) {
  const dataFile = options.dataFile || null;
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  async function emitDomainEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    try {
      await dispatchEvent(store.getState(), eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
      store.save();
    } catch {
      // webhook failures are recorded in delivery history
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static UI assets
      if (method === 'GET' && pathname === '/') return serveStaticFile(res, 'index.html');
      if (method === 'GET' && pathname === '/portal') return serveStaticFile(res, 'portal.html');
      if (method === 'GET' && pathname === '/styles.css') return serveStaticFile(res, 'styles.css');
      if (method === 'GET' && pathname === '/app.js') return serveStaticFile(res, 'app.js');
      if (method === 'GET' && pathname === '/portal.js') return serveStaticFile(res, 'portal.js');
      if (method === 'GET' && pathname === '/widget.js') return serveStaticFile(res, 'widget.js', { allowWidgetCors: true });

      // Public well-known, health, metrics, widget & cert verify
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          product: 'LienForge',
          version: store.getState().version,
          timestamp: new Date().toISOString(),
        });
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }
      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, buildMetrics(store.getState()), 'text/plain; version=0.0.4; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/api/widget/posture') {
        const st = store.getState();
        const activeLiens = (st.lienClaims || []).filter((l) => l.status === 'ACTIVE_RECORDED').length;
        const certifiedDraws = (st.draws || []).filter((d) => d.status === 'CERTIFIED_LOCKED').length;
        return sendJson(
          res,
          200,
          {
            product: 'LienForge',
            status: st.governance?.auditFreezeActive ? 'AUDIT_FREEZE' : activeLiens > 0 ? 'ATTENTION' : 'CLEAR',
            trackedProjects: (st.projects || []).length,
            certifiedDraws,
            activeLienClaims: activeLiens,
            auditFreezeActive: Boolean(st.governance?.auditFreezeActive),
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }
      if (method === 'GET' && pathname === '/api/widget/project-check') {
        const code = String(urlObj.searchParams.get('projectCode') || '').trim().toUpperCase();
        const drawNum = Number(urlObj.searchParams.get('drawNumber') || 1);
        const st = store.getState();
        const project = (st.projects || []).find((p) => p.projectCode === code);
        if (!project) {
          return sendJson(
            res,
            200,
            { found: false, projectCode: code, clearanceStatus: 'UNKNOWN' },
            { 'Access-Control-Allow-Origin': '*' }
          );
        }
        const gate = evaluateDrawGate(st, { projectId: project.id, drawNumber: drawNum });
        return sendJson(
          res,
          200,
          {
            found: true,
            projectCode: project.projectCode,
            stateCode: project.stateCode,
            drawNumber: drawNum,
            clearanceStatus: gate.decision,
            blockerCount: gate.blockers.length,
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.expectedPrefix || null);
        return sendJson(res, 200, result);
      }

      // External Subcontractor Portal Routes (narrowly scoped so /api/portal/invites & /api/portal/revoke stay admin-protected)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const st = store.getState();
        const inv = (st.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!inv || !verifyPin(body.pin, inv.pinHash)) {
          return sendJson(res, 401, { error: 'INVALID_PORTAL_CREDENTIALS', message: 'Invalid invite ID or PIN' });
        }
        const issued = issuePortalToken(st, {
          inviteId: inv.id,
          projectId: inv.projectId,
          subcontractId: inv.subcontractId,
          vendorName: inv.vendorName,
          stateCode: inv.stateCode,
        });
        appendAudit(st, {
          action: 'portal.authenticated',
          actor: { id: inv.id, email: inv.vendorName, role: 'SUBCONTRACTOR_PORTAL' },
          stateCode: inv.stateCode,
          targetId: inv.subcontractId,
          details: { inviteId: inv.id, jti: issued.jti },
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          vendorName: inv.vendorName,
          subcontractId: inv.subcontractId,
          stateCode: inv.stateCode,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/summary') {
        const claims = requirePortalAuth(store.getState(), req);
        const st = store.getState();
        const sub = (st.subcontracts || []).find((s) => s.id === claims.subcontractId);
        const project = (st.projects || []).find((p) => p.id === claims.projectId);
        if (!sub || !project) {
          return sendJson(res, 404, { error: 'SUBCONTRACT_NOT_FOUND', message: 'Subcontract not found' });
        }
        const payApps = (st.payApps || [])
          .filter((pa) => pa.subcontractId === sub.id)
          .map((pa) => ({
            id: pa.id,
            drawNumber: pa.drawNumber,
            throughDate: pa.throughDate,
            currentPaymentDueCents: pa.currentPaymentDueCents,
            retainageThisPeriodCents: pa.retainageThisPeriodCents,
            paymentCleared: pa.paymentCleared,
            status: pa.status,
          }));
        const waivers = (st.waivers || [])
          .filter((w) => w.subcontractId === sub.id)
          .map((w) => ({
            id: w.id,
            payAppId: w.payAppId,
            drawNumber: w.drawNumber,
            waiverType: w.waiverType,
            formCode: w.formCode,
            waiverAmountCents: w.waiverAmountCents,
            status: w.status,
            certificateKid: w.certificate?.kid || null,
          }));
        return sendJson(res, 200, {
          project: {
            projectCode: project.projectCode,
            name: project.name,
            stateCode: project.stateCode,
            generalContractor: project.generalContractor,
          },
          subcontract: {
            id: sub.id,
            subcontractCode: sub.subcontractCode,
            vendorName: sub.vendorName,
            tradeScope: sub.tradeScope,
            role: sub.role,
            retainageBps: sub.retainageBps,
          },
          statutoryForms: {
            CONDITIONAL_PROGRESS: getStatutoryFormCode(sub.stateCode, 'CONDITIONAL_PROGRESS'),
            UNCONDITIONAL_PROGRESS: getStatutoryFormCode(sub.stateCode, 'UNCONDITIONAL_PROGRESS'),
            CONDITIONAL_FINAL: getStatutoryFormCode(sub.stateCode, 'CONDITIONAL_FINAL'),
            UNCONDITIONAL_FINAL: getStatutoryFormCode(sub.stateCode, 'UNCONDITIONAL_FINAL'),
          },
          payApps,
          waivers,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/waivers') {
        const claims = requirePortalAuth(store.getState(), req);
        const body = await readJsonBody(req);
        const st = store.getState();
        const pa = (st.payApps || []).find((p) => p.id === body.payAppId);
        if (!pa) {
          return sendJson(res, 404, { error: 'PAY_APP_NOT_FOUND', message: 'Pay application not found' });
        }
        if (pa.subcontractId !== claims.subcontractId) {
          return sendJson(res, 403, {
            error: 'PORTAL_SUBCONTRACTOR_ISOLATION',
            message: 'Portal token is strictly isolated to its bound subcontract',
          });
        }
        const waiver = store.mutate((s) =>
          submitLienWaiver(
            s,
            { id: claims.inviteId, email: claims.vendorName, name: claims.vendorName, role: 'SUBCONTRACTOR_PORTAL' },
            body,
            { fromPortal: true }
          )
        );
        await emitDomainEvent('waiver.portal_submitted', { waiverId: waiver.id, projectId: waiver.projectId, drawNumber: waiver.drawNumber });
        return sendJson(res, 201, {
          id: waiver.id,
          payAppId: waiver.payAppId,
          waiverType: waiver.waiverType,
          formCode: waiver.formCode,
          waiverAmountCents: waiver.waiverAmountCents,
          status: waiver.status,
        });
      }

      // Live SSE Events (Authenticated)
      if (method === 'GET' && pathname === '/api/events') {
        requireAuth(store.getState(), req, 'overview:read');
        return sseHub.subscribe(req, res);
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(store.getState(), req, 'overview:read');
        return sendJson(res, 200, buildOverview(store.getState(), actor));
      }

      // Statutory Directory, Deadlines Calculator & Static Subcontract Linter
      if (method === 'GET' && pathname === '/api/statutes') {
        requireAuth(store.getState(), req, 'overview:read');
        return sendJson(res, 200, { statutes: listStateStatutes() });
      }
      if (method === 'POST' && pathname === '/api/statutes/deadlines') {
        requireAuth(store.getState(), req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateStatutoryDeadlines(body));
      }
      if (method === 'POST' && pathname === '/api/statutes/lint') {
        requireAuth(store.getState(), req, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintSubcontractCompliance(body));
      }

      // Projects
      if (method === 'GET' && pathname === '/api/projects') {
        const actor = requireAuth(store.getState(), req, 'projects:read');
        const list = (store.getState().projects || []).filter((p) => canAccessState(actor, p.stateCode));
        return sendJson(res, 200, { projects: list });
      }
      if (method === 'POST' && pathname === '/api/projects') {
        const actor = requireAuth(store.getState(), req, 'projects:write');
        const body = await readJsonBody(req);
        enforceStateAccess(actor, body.stateCode);
        const project = store.mutate((s) => createProject(s, actor, body));
        await emitDomainEvent('project.created', { projectId: project.id, projectCode: project.projectCode, stateCode: project.stateCode });
        return sendJson(res, 201, project);
      }

      // Subcontracts
      if (method === 'GET' && pathname === '/api/subcontracts') {
        const actor = requireAuth(store.getState(), req, 'subcontracts:read');
        const projectId = urlObj.searchParams.get('projectId');
        let list = (store.getState().subcontracts || []).filter((s) => canAccessState(actor, s.stateCode));
        if (projectId) list = list.filter((s) => s.projectId === projectId);
        return sendJson(res, 200, { subcontracts: list });
      }
      if (method === 'POST' && pathname === '/api/subcontracts') {
        const actor = requireAuth(store.getState(), req, 'subcontracts:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const sub = store.mutate((s) => registerSubcontract(s, actor, body));
        await emitDomainEvent('subcontract.registered', { subcontractId: sub.id, projectId: sub.projectId, role: sub.role });
        return sendJson(res, 201, sub);
      }

      // Preliminary Notices / NTO
      if (method === 'GET' && pathname === '/api/notices') {
        const actor = requireAuth(store.getState(), req, 'notices:read');
        const list = (store.getState().notices || []).filter((n) => canAccessState(actor, n.stateCode));
        return sendJson(res, 200, { notices: list });
      }
      if (method === 'POST' && pathname === '/api/notices') {
        const actor = requireAuth(store.getState(), req, 'notices:write');
        const body = await readJsonBody(req);
        const sub = (store.getState().subcontracts || []).find((x) => x.id === body.subcontractId);
        if (sub) enforceStateAccess(actor, sub.stateCode);
        const notice = store.mutate((s) => issuePreliminaryNotice(s, actor, body));
        await emitDomainEvent('notice.issued', { noticeId: notice.id, subcontractId: notice.subcontractId, timely: notice.timely });
        return sendJson(res, 201, notice);
      }
      const certNoticeMatch = pathname.match(/^\/api\/notices\/([^/]+)\/certify$/);
      if (method === 'POST' && certNoticeMatch) {
        const actor = requireAuth(store.getState(), req, 'notices:certify');
        const existing = (store.getState().notices || []).find((n) => n.id === certNoticeMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const notice = store.mutate((s) => certifyPreliminaryNotice(s, actor, certNoticeMatch[1]));
        await emitDomainEvent('notice.certified', { noticeId: notice.id, kid: notice.certificate.kid });
        return sendJson(res, 200, notice);
      }

      // AIA G702/G703 Pay Applications
      if (method === 'GET' && pathname === '/api/pay-apps') {
        const actor = requireAuth(store.getState(), req, 'payapps:read');
        const projectId = urlObj.searchParams.get('projectId');
        let list = (store.getState().payApps || []).filter((pa) => canAccessState(actor, pa.stateCode));
        if (projectId) list = list.filter((pa) => pa.projectId === projectId);
        return sendJson(res, 200, { payApps: list });
      }
      if (method === 'POST' && pathname === '/api/pay-apps') {
        const actor = requireAuth(store.getState(), req, 'payapps:write');
        const body = await readJsonBody(req);
        const sub = (store.getState().subcontracts || []).find((x) => x.id === body.subcontractId);
        if (sub) enforceStateAccess(actor, sub.stateCode);
        const pa = store.mutate((s) => submitPayApplication(s, actor, body));
        await emitDomainEvent('payapp.submitted', { payAppId: pa.id, projectId: pa.projectId, drawNumber: pa.drawNumber });
        return sendJson(res, 201, pa);
      }
      const clearPayMatch = pathname.match(/^\/api\/pay-apps\/([^/]+)\/clear-payment$/);
      if (method === 'POST' && clearPayMatch) {
        const actor = requireAuth(store.getState(), req, 'payapps:write');
        const body = await readJsonBody(req);
        const existing = (store.getState().payApps || []).find((p) => p.id === clearPayMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const pa = store.mutate((s) => recordPayAppPaymentCleared(s, actor, clearPayMatch[1], body));
        await emitDomainEvent('payapp.payment_cleared', { payAppId: pa.id, clearanceRef: pa.paymentClearanceRef });
        return sendJson(res, 200, pa);
      }

      // Statutory Mechanics Lien Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(store.getState(), req, 'waivers:read');
        const projectId = urlObj.searchParams.get('projectId');
        let list = (store.getState().waivers || []).filter((w) => canAccessState(actor, w.stateCode));
        if (projectId) list = list.filter((w) => w.projectId === projectId);
        return sendJson(res, 200, { waivers: list });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(store.getState(), req, 'waivers:write');
        const body = await readJsonBody(req);
        const pa = (store.getState().payApps || []).find((p) => p.id === body.payAppId);
        if (pa) enforceStateAccess(actor, pa.stateCode);
        const waiver = store.mutate((s) => submitLienWaiver(s, actor, body));
        await emitDomainEvent('waiver.submitted', { waiverId: waiver.id, waiverType: waiver.waiverType, formCode: waiver.formCode });
        return sendJson(res, 201, waiver);
      }
      const approveWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && approveWaiverMatch) {
        const actor = requireAuth(store.getState(), req, 'waivers:approve');
        const existing = (store.getState().waivers || []).find((w) => w.id === approveWaiverMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const waiver = store.mutate((s) => approveLienWaiver(s, actor, approveWaiverMatch[1]));
        await emitDomainEvent('waiver.approved', { waiverId: waiver.id, kid: waiver.certificate.kid });
        return sendJson(res, 200, waiver);
      }

      // Lender Draws & Draw Release Gate
      if (method === 'GET' && pathname === '/api/draws') {
        const actor = requireAuth(store.getState(), req, 'draws:read');
        const list = (store.getState().draws || []).filter((d) => canAccessState(actor, d.stateCode));
        return sendJson(res, 200, { draws: list });
      }
      if (method === 'POST' && pathname === '/api/draws/prepare') {
        const actor = requireAuth(store.getState(), req, 'draws:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const draw = store.mutate((s) => prepareDrawPackage(s, actor, body));
        await emitDomainEvent('draw.prepared', { drawId: draw.id, projectCode: draw.projectCode, drawNumber: draw.drawNumber });
        return sendJson(res, 201, draw);
      }
      const certDrawMatch = pathname.match(/^\/api\/draws\/([^/]+)\/certify$/);
      if (method === 'POST' && certDrawMatch) {
        const actor = requireAuth(store.getState(), req, 'draws:certify');
        const existing = (store.getState().draws || []).find((d) => d.id === certDrawMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const draw = store.mutate((s) => certifyDrawPackage(s, actor, certDrawMatch[1]));
        await emitDomainEvent('draw.certified', { drawId: draw.id, projectCode: draw.projectCode, kid: draw.certificate.kid });
        return sendJson(res, 200, draw);
      }
      if (method === 'GET' && pathname === '/api/gate/draw') {
        const actor = requireAuth(store.getState(), req, 'draws:read');
        const projectId = urlObj.searchParams.get('projectId');
        const projectCode = urlObj.searchParams.get('projectCode');
        const drawNumber = Number(urlObj.searchParams.get('drawNumber') || 1);
        const result = evaluateDrawGate(store.getState(), { projectId, projectCode, drawNumber });
        if (result.stateCode) enforceStateAccess(actor, result.stateCode);
        return sendJson(res, 200, result);
      }

      // Mechanics Lien Claims & Bond-Offs
      if (method === 'GET' && pathname === '/api/liens') {
        const actor = requireAuth(store.getState(), req, 'liens:read');
        const list = (store.getState().lienClaims || []).filter((l) => canAccessState(actor, l.stateCode));
        return sendJson(res, 200, { lienClaims: list });
      }
      if (method === 'POST' && pathname === '/api/liens') {
        const actor = requireAuth(store.getState(), req, 'liens:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const claim = store.mutate((s) => recordLienClaim(s, actor, body));
        await emitDomainEvent('lien_claim.recorded', { claimId: claim.id, projectCode: claim.projectCode, claimAmountCents: claim.claimAmountCents });
        return sendJson(res, 201, claim);
      }
      const resolveLienMatch = pathname.match(/^\/api\/liens\/([^/]+)\/resolve$/);
      if (method === 'POST' && resolveLienMatch) {
        const actor = requireAuth(store.getState(), req, 'liens:write');
        const body = await readJsonBody(req);
        const existing = (store.getState().lienClaims || []).find((c) => c.id === resolveLienMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const claim = store.mutate((s) => resolveLienClaim(s, actor, resolveLienMatch[1], body));
        await emitDomainEvent('lien_claim.resolved', { claimId: claim.id, status: claim.status });
        return sendJson(res, 200, claim);
      }

      // Draw Exception Waivers (Joint-Check / Bond-Off)
      if (method === 'GET' && pathname === '/api/exceptions') {
        const actor = requireAuth(store.getState(), req, 'exceptions:read');
        const list = (store.getState().exceptions || []).filter((e) => canAccessState(actor, e.stateCode));
        return sendJson(res, 200, { exceptions: list });
      }
      if (method === 'POST' && pathname === '/api/exceptions') {
        const actor = requireAuth(store.getState(), req, 'exceptions:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const ex = store.mutate((s) => createExceptionWaiver(s, actor, body));
        await emitDomainEvent('exception.created', { exceptionId: ex.id, exceptionType: ex.exceptionType });
        return sendJson(res, 201, ex);
      }
      const approveExMatch = pathname.match(/^\/api\/exceptions\/([^/]+)\/approve$/);
      if (method === 'POST' && approveExMatch) {
        const actor = requireAuth(store.getState(), req, 'exceptions:approve');
        const existing = (store.getState().exceptions || []).find((e) => e.id === approveExMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const ex = store.mutate((s) => approveExceptionWaiver(s, actor, approveExMatch[1]));
        await emitDomainEvent('exception.approved', { exceptionId: ex.id, kid: ex.certificate.kid });
        return sendJson(res, 200, ex);
      }
      const revokeExMatch = pathname.match(/^\/api\/exceptions\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeExMatch) {
        const actor = requireAuth(store.getState(), req, 'exceptions:approve');
        const body = await readJsonBody(req);
        const existing = (store.getState().exceptions || []).find((e) => e.id === revokeExMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const ex = store.mutate((s) => revokeExceptionWaiver(s, actor, revokeExMatch[1], body.reason));
        await emitDomainEvent('exception.revoked', { exceptionId: ex.id });
        return sendJson(res, 200, ex);
      }

      // Governance: Global Audit Freeze, Radar Sweep, JWKS Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(store.getState(), req, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((s) => setGlobalAuditFreeze(s, actor, Boolean(body.active), body.reason));
        await emitDomainEvent('governance.freeze_updated', { active: gov.auditFreezeActive, reason: gov.freezeReason });
        return sendJson(res, 200, gov);
      }
      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(store.getState(), req, 'radar:run');
        const body = await readJsonBody(req);
        const allowForce = Boolean(body.force) && (actor.role === 'ADMIN' || actor.role === 'CONSTRUCTION_CFO');
        const sweep = store.mutate((s) => runComplianceRadar(s, actor, { force: allowForce }));
        await emitDomainEvent('radar.completed', { sweepId: sweep.id, postureScore: sweep.postureScore, alertCount: sweep.alertCount });
        return sendJson(res, 200, sweep);
      }
      if (method === 'POST' && pathname === '/api/security/keys/rotate') {
        const actor = requireAuth(store.getState(), req, 'keys:rotate');
        const jwks = store.mutate((s) => rotateSigningKeys(s, actor));
        return sendJson(res, 200, jwks);
      }

      // Portal Admin: Invites & Instant JTI Revocation
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(store.getState(), req, 'portal:admin');
        const list = (store.getState().portalInvites || []).map((i) => ({
          id: i.id,
          projectId: i.projectId,
          subcontractId: i.subcontractId,
          vendorName: i.vendorName,
          stateCode: i.stateCode,
          active: i.active,
          createdBy: i.createdBy,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { invites: list });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(store.getState(), req, 'portal:admin');
        const body = await readJsonBody(req);
        const sub = (store.getState().subcontracts || []).find((s) => s.id === body.subcontractId);
        if (!sub) {
          return sendJson(res, 404, { error: 'SUBCONTRACT_NOT_FOUND', message: 'Subcontract not found' });
        }
        enforceStateAccess(actor, sub.stateCode);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        const invite = store.mutate((s) => {
          const rec = {
            id: body.id || randomId('inv'),
            projectId: sub.projectId,
            subcontractId: sub.id,
            vendorName: sub.vendorName,
            stateCode: sub.stateCode,
            pinHash: hashPin(pin),
            active: true,
            createdBy: actor.email || actor.id,
            createdAt: new Date().toISOString(),
          };
          s.portalInvites.push(rec);
          appendAudit(s, {
            action: 'portal.invite_created',
            actor,
            stateCode: sub.stateCode,
            targetId: rec.id,
            details: { subcontractId: sub.id, vendorName: sub.vendorName },
          });
          return rec;
        });
        return sendJson(res, 201, {
          id: invite.id,
          projectId: invite.projectId,
          subcontractId: invite.subcontractId,
          vendorName: invite.vendorName,
          stateCode: invite.stateCode,
          pin,
          active: invite.active,
        });
      }
      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(store.getState(), req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) {
          return sendJson(res, 400, { error: 'MISSING_JTI', message: 'jti is required' });
        }
        store.mutate((s) => {
          const sec = ensureSigningKeys(s);
          if (!sec.revokedPortalJtis.includes(body.jti)) sec.revokedPortalJtis.push(body.jti);
          appendAudit(s, {
            action: 'portal.token_revoked',
            actor,
            targetId: body.jti,
            details: { reason: body.reason || 'Revoked by admin' },
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // AES-256-GCM AAD 7-Year Sworn Statement & Waiver Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(store.getState(), req, 'vault:read');
        const docs = (store.getState().vault?.documents || [])
          .filter((d) => canAccessState(actor, d.stateCode))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: store.getState().vault?.activeKekId || null,
          documents: docs,
        });
      }
      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(store.getState(), req, 'vault:write');
        const body = await readJsonBody(req);
        const proj = body.projectId ? (store.getState().projects || []).find((p) => p.id === body.projectId) : null;
        const resolvedStateCode = body.stateCode || proj?.stateCode || 'CA';
        enforceStateAccess(actor, resolvedStateCode);
        const doc = store.mutate((s) => storeVaultDocument(s, actor, { ...body, stateCode: resolvedStateCode }));
        return sendJson(res, 201, doc);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(store.getState(), req, 'vault:rotate');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(store.getState(), req, 'vault:decrypt');
        const existing = (store.getState().vault?.documents || []).find((d) => d.id === vaultDecryptMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const out = store.mutate((s) => decryptVaultDocument(s, actor, vaultDecryptMatch[1]));
        return sendJson(res, 200, out);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(store.getState(), req, 'vault:hold');
        const body = await readJsonBody(req);
        const existing = (store.getState().vault?.documents || []).find((d) => d.id === vaultHoldMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const out = store.mutate((s) => setLegalHold(s, actor, vaultHoldMatch[1], Boolean(body.enabled), body.reason));
        return sendJson(res, 200, out);
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(store.getState(), req, 'vault:shred');
        const body = await readJsonBody(req);
        const existing = (store.getState().vault?.documents || []).find((d) => d.id === vaultShredMatch[1]);
        if (existing) enforceStateAccess(actor, existing.stateCode);
        const out = store.mutate((s) => shredVaultDocument(s, actor, vaultShredMatch[1], body.reason));
        return sendJson(res, 200, out);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(store.getState(), req, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: store.getState().webhooks || [],
          deliveries: store.getState().webhookDeliveries || [],
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(store.getState(), req, 'webhooks:write');
        const body = await readJsonBody(req);
        const wh = store.mutate((s) => createWebhookEndpoint(s, actor, body, { allowLocalhost: allowLocalhostWebhooks }));
        return sendJson(res, 201, wh);
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(store.getState(), req, 'webhooks:write');
        const wh = store.mutate((s) => rotateWebhookSecret(s, actor, whRotateMatch[1]));
        return sendJson(res, 200, wh);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(store.getState(), req, 'webhooks:write');
        const d = await replayDelivery(store.getState(), actor, whReplayMatch[1], { allowLocalhost: allowLocalhostWebhooks });
        store.save();
        return sendJson(res, 200, d);
      }

      // Exports (Raw UTF-8 BOM CSVs, Authentic AIA G702 Dossier Text, Printable A4 HTML)
      if (method === 'GET' && pathname === '/api/exports/projects.csv') {
        const actor = requireAuth(store.getState(), req, 'exports:read');
        return sendText(res, 200, exportProjectsCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="lienforge-projects.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/pay-apps.csv') {
        const actor = requireAuth(store.getState(), req, 'exports:read');
        return sendText(res, 200, exportPayAppsCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="lienforge-pay-apps.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/waivers.csv') {
        const actor = requireAuth(store.getState(), req, 'exports:read');
        return sendText(res, 200, exportWaiversCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="lienforge-waivers.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        const actor = requireAuth(store.getState(), req, 'exports:read');
        return sendText(res, 200, exportJournalEntriesCsv(store.getState(), actor), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="lienforge-journal-entries.csv"',
        });
      }
      const dossierMatch = pathname.match(/^\/api\/exports\/draw-dossier\/([^/]+)$/);
      if (method === 'GET' && dossierMatch) {
        const actor = requireAuth(store.getState(), req, 'exports:read');
        const existingDraw = (store.getState().draws || []).find((d) => d.id === dossierMatch[1]);
        if (existingDraw) enforceStateAccess(actor, existingDraw.stateCode);
        const out = exportDrawDossierText(store.getState(), dossierMatch[1]);
        return sendText(res, 200, out.text, 'text/plain; charset=utf-8', {
          'X-LienForge-Dossier-SHA256': out.sha256,
          'Content-Disposition': `attachment; filename="draw-dossier-${out.draw.projectCode}-D${out.draw.drawNumber}.txt"`,
        });
      }
      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const actor = requireAuth(store.getState(), req, 'exports:read');
        return sendText(res, 200, exportAuditPackHtml(store.getState(), actor), 'text/html; charset=utf-8');
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(store.getState(), req, 'audit:read');
        const log = store.getState().auditLog || [];
        return sendJson(res, 200, {
          verification: verifyAuditChain(log),
          entries: log.slice(-200).reverse(),
        });
      }

      return sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', message: `${method} ${pathname} not found` });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.code || 'INTERNAL_ERROR',
        message: err.message || 'Internal server error',
        details: err.details || undefined,
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;

  const originalClose = server.close.bind(server);
  server.close = (cb) => {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    return originalClose(cb);
  };

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3084);
  const dataFile = process.env.LIENFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'lienforge-state.json');
  const srv = createAppServer({ dataFile, allowLocalhostWebhooks: process.env.ALLOW_LOCALHOST_WEBHOOKS === '1' });
  srv.listen(port, () => {
    console.log(`LienForge running on http://localhost:${port}`);
  });
}

module.exports = { createAppServer };
