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
  canAccessState,
  actorLabel,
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
  randomId,
} = require('./security');
const {
  PREVAILING_WAGE_REGIMES,
  BONA_FIDE_FRINGE_PLANS,
  calculateAnnualizedFringe,
  evaluateWorkerLine,
  calculateIraWageCure,
  calculateIraApprenticeshipPenalty,
  lintCertifiedPayroll,
} = require('./wage-engine');
const {
  createProject,
  createSubcontractor,
  createWageDetermination,
  certifyWageDetermination,
  getActiveWageDetermination,
  submitCertifiedPayroll,
  recordRestitutionCure,
  certifyPayroll,
} = require('./payroll-engine');
const {
  recordRapGfeRequest,
  evaluateProjectIraPwa,
  certifyIraPwaAttestation,
  createComplianceWaiver,
  approveComplianceWaiver,
  revokeComplianceWaiver,
  evaluateComplianceGate,
  runComplianceRadarSweep,
} = require('./ira-engine');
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
  exportPayrollsCsv,
  exportIraApprenticeshipCsv,
  exportJournalEntriesCsv,
  exportWh347TextDossier,
  exportAuditPackHtml,
  renderPrometheusMetrics,
} = require('./exporters');
const { createInitialState } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, statusCode, body) {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

function sendBuffer(res, statusCode, contentType, buf, extraHeaders = {}) {
  res.writeHead(statusCode, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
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
      if (size > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds maximum allowed size');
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
        } else {
          const pe = new Error('Malformed JSON payload');
          pe.status = 400;
          pe.code = 'INVALID_JSON';
          reject(pe);
        }
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, relFile) {
  const safePath = path.normalize(relFile).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
    return;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const data = fs.readFileSync(fullPath);
  sendBuffer(res, 200, MIME_TYPES[ext] || 'application/octet-stream', data);
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'prevailforge-state.json');
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.ALLOW_LOCALHOST_WEBHOOKS === '1');
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function authenticateApiKey(req) {
    const state = store.getState();
    const headerKey = req.headers['x-api-key'] || '';
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const token = String(headerKey || bearer || '').trim();
    if (!token) return null;
    return (state.apiKeys || []).find((k) => k.key === token) || null;
  }

  function requireAuth(req, perm) {
    const actor = authenticateApiKey(req);
    if (!actor) {
      const err = new Error('Valid X-API-Key or Bearer token required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (perm && !hasPermission(actor, perm)) {
      const err = new Error(`Role ${actor.role} lacks required permission: ${perm}`);
      err.status = 403;
      err.code = 'FORBIDDEN_ROLE_PERMISSION';
      throw err;
    }
    return actor;
  }

  function enforceStateAccess(actor, targetState) {
    if (!canAccessState(actor, targetState)) {
      const err = new Error(`Actor ${actorLabel(actor)} is not authorized for state ${targetState}`);
      err.status = 403;
      err.code = 'STATE_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function authenticatePortal(req) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-portal-token'] || '').trim();
    const check = verifyPortalToken(store.getState(), token);
    if (!check.valid) {
      const err = new Error(`Subcontractor Portal authentication failed: ${check.code}`);
      err.status = 401;
      err.code = check.code;
      throw err;
    }
    return check.payload;
  }

  async function notifyEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    try {
      await dispatchEvent(store.getState(), eventName, payload, { allowLocalhost: allowLocalhostWebhooks });
      store.save();
    } catch {
      // webhook errors are recorded in delivery history
    }
  }

  async function handleRequest(req, res) {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static UI assets
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Public / Unauthenticated Endpoints
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'PrevailForge',
          version: state.meta.version,
          projects: state.projects.length,
          payrolls: state.payrolls.length,
          auditFreezeActive: Boolean(state.governance?.auditFreezeActive),
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        const text = renderPrometheusMetrics(store.getState());
        return sendBuffer(res, 200, 'text/plain; version=0.0.4; charset=utf-8', Buffer.from(text, 'utf8'));
      }

      if (method === 'GET' && pathname.startsWith('/api/public/posture/')) {
        const code = decodeURIComponent(pathname.slice('/api/public/posture/'.length)).trim().toUpperCase();
        const state = store.getState();
        const project = (state.projects || []).find((p) => p.projectCode === code);
        if (!project) {
          return sendJson(res, 404, { error: 'PROJECT_NOT_FOUND', message: 'Project not found' });
        }
        const gate = evaluateComplianceGate(state, { projectId: project.id });
        const ira = evaluateProjectIraPwa(state, project.id);
        return sendJson(res, 200, {
          projectCode: project.projectCode,
          projectName: project.name,
          stateCode: project.stateCode,
          regimeCode: project.regimeCode,
          gateDecision: gate.decision,
          certifiedPayrolls: ira.certifiedPayrollsCount,
          apprenticeRatioBps: ira.actualRatioBps,
          targetRatioBps: ira.targetRatioBps,
          iraCompliant: ira.overallIraCompliant,
          evaluatedAt: gate.evaluatedAt,
        });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateWithJwks(body.token, getJwks(store.getState()), body.expectedPrefix || null);
        return sendJson(res, result.valid ? 200 : 422, result);
      }

      // External Zero-Leakage Subcontractor Portal Auth & Scoped API
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId && i.active);
        if (!invite || !verifyPin(body.pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'INVALID_PORTAL_CREDENTIALS', message: 'Invalid invite ID or PIN' });
        }
        const issued = issuePortalToken(state, {
          inviteId: invite.id,
          projectId: invite.projectId,
          projectCode: invite.projectCode,
          subcontractorId: invite.subcontractorId,
          subcontractorName: invite.subcontractorName,
          stateCode: invite.stateCode,
        });
        appendAudit(state, {
          action: 'portal.authenticated',
          actor: { name: invite.subcontractorName, role: 'SUBCONTRACTOR_PORTAL' },
          stateCode: invite.stateCode,
          targetId: invite.id,
          details: { subcontractorId: invite.subcontractorId, jti: issued.jti },
        });
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          subcontractorId: invite.subcontractorId,
          subcontractorName: invite.subcontractorName,
          projectId: invite.projectId,
          projectCode: invite.projectCode,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/summary') {
        const claims = authenticatePortal(req);
        const requestedSub = url.searchParams.get('subcontractorId');
        if (requestedSub && requestedSub !== claims.subcontractorId) {
          return sendJson(res, 403, {
            error: 'PORTAL_SUBCONTRACTOR_ISOLATION',
            message: 'Portal token is strictly pinned to your subcontractor account',
          });
        }
        const state = store.getState();
        const project = (state.projects || []).find((p) => p.id === claims.projectId);
        const wd = getActiveWageDetermination(state, claims.projectId);
        const payrolls = (state.payrolls || [])
          .filter((p) => p.projectId === claims.projectId && p.subcontractorId === claims.subcontractorId)
          .map((p) => ({
            id: p.id,
            payrollNumber: p.payrollNumber,
            weekEndingDate: p.weekEndingDate,
            status: p.status,
            noWorkPerformed: p.noWorkPerformed,
            totals: p.totals,
            restitution: p.restitution,
            certifiedAt: p.certifiedAt,
          }));
        const gate = evaluateComplianceGate(state, {
          projectId: claims.projectId,
          subcontractorId: claims.subcontractorId,
        });
        return sendJson(res, 200, {
          subcontractorId: claims.subcontractorId,
          subcontractorName: claims.subcontractorName,
          project: project
            ? {
                id: project.id,
                projectCode: project.projectCode,
                name: project.name,
                stateCode: project.stateCode,
                regimeCode: project.regimeCode,
              }
            : null,
          wageDetermination: wd
            ? {
                id: wd.id,
                wdNumber: wd.wdNumber,
                modNumber: wd.modNumber,
                rates: wd.rates,
              }
            : null,
          gateDecision: gate.decision,
          blockers: gate.blockers,
          payrolls,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/payrolls') {
        const claims = authenticatePortal(req);
        const body = await readJsonBody(req);
        if (body.subcontractorId && body.subcontractorId !== claims.subcontractorId) {
          return sendJson(res, 403, {
            error: 'PORTAL_SUBCONTRACTOR_ISOLATION',
            message: 'Cannot submit payroll on behalf of another subcontractor',
          });
        }
        if (body.projectId && body.projectId !== claims.projectId) {
          return sendJson(res, 403, {
            error: 'PORTAL_SUBCONTRACTOR_ISOLATION',
            message: 'Cannot submit payroll for an unassigned project',
          });
        }
        const portalActor = {
          id: `portal_${claims.subcontractorId}`,
          name: claims.subcontractorName,
          email: claims.subcontractorName,
          role: 'SUBCONTRACTOR_PORTAL',
        };
        const payroll = store.mutate((state) =>
          submitCertifiedPayroll(state, portalActor, {
            ...body,
            projectId: claims.projectId,
            subcontractorId: claims.subcontractorId,
          })
        );
        await notifyEvent('payroll.submitted', {
          payrollId: payroll.id,
          projectCode: payroll.projectCode,
          subcontractorId: payroll.subcontractorId,
          weekEndingDate: payroll.weekEndingDate,
          viaPortal: true,
        });
        return sendJson(res, 201, { payroll });
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        requireAuth(req, 'overview:read');
        sseHub.subscribe(req, res);
        return;
      }

      // Authenticated API Routes
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        const state = store.getState();
        const projects = (state.projects || []).filter((p) => canAccessState(actor, p.stateCode));
        const payrolls = (state.payrolls || []).filter((p) => canAccessState(actor, p.stateCode));
        const wds = (state.wageDeterminations || []).filter((w) => canAccessState(actor, w.stateCode));

        let totalHoursH = 0n;
        let apprenticeHoursH = 0n;
        let totalUncuredShortfallCents = 0n;
        let totalTaxCreditProtectedCents = 0n;
        let compliantProjects = 0;

        for (const proj of projects) {
          const gate = evaluateComplianceGate(state, { projectId: proj.id });
          if (gate.decision === 'PASS') {
            compliantProjects += 1;
            totalTaxCreditProtectedCents += BigInt(proj.taxCreditValueCents || '0');
          }
        }
        for (const p of payrolls) {
          totalHoursH += BigInt(p.totals?.totalHoursH || '0');
          apprenticeHoursH += BigInt(p.totals?.apprenticeHoursH || '0');
          if (BigInt(p.totals?.totalUnderpaymentCents || '0') > 0n && !p.restitution?.cured) {
            totalUncuredShortfallCents += BigInt(p.totals.totalUnderpaymentCents);
          }
        }
        const portfolioApprenticeBps = totalHoursH > 0n ? Number((apprenticeHoursH * 10000n) / totalHoursH) : 0;

        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, stateScope: actor.stateScope },
          kpis: {
            projectsCount: projects.length,
            compliantProjects,
            wageDeterminationsCount: wds.length,
            payrollsCount: payrolls.length,
            certifiedPayrollsCount: payrolls.filter((p) => p.status === 'CERTIFIED').length,
            totalHoursH: totalHoursH.toString(),
            apprenticeHoursH: apprenticeHoursH.toString(),
            portfolioApprenticeBps,
            totalUncuredShortfallCents: totalUncuredShortfallCents.toString(),
            totalTaxCreditProtectedCents: totalTaxCreditProtectedCents.toString(),
            auditFreezeActive: Boolean(state.governance?.auditFreezeActive),
          },
          governance: state.governance,
          regimes: Object.values(PREVAILING_WAGE_REGIMES),
          fringePlans: Object.values(BONA_FIDE_FRINGE_PLANS),
        });
      }

      if (method === 'GET' && pathname === '/api/regimes') {
        requireAuth(req, 'overview:read');
        return sendJson(res, 200, {
          regimes: Object.values(PREVAILING_WAGE_REGIMES),
          fringePlans: Object.values(BONA_FIDE_FRINGE_PLANS),
        });
      }

      // Calculators & Static Linter
      if (method === 'POST' && pathname === '/api/calculators/annualize-fringe') {
        requireAuth(req, 'wages:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateAnnualizedFringe(body));
      }

      if (method === 'POST' && pathname === '/api/calculators/wage-line') {
        requireAuth(req, 'wages:read');
        const body = await readJsonBody(req);
        const result = evaluateWorkerLine(
          body.line || body,
          body.rateSpec || {
            craftCode: body.craftCode || 'ELECTRICIAN_JW',
            baseRateCents: body.requiredBaseRateCents ?? body.baseRateCents ?? 6000,
            fringeRateCents: body.requiredFringeRateCents ?? body.fringeRateCents ?? 2500,
          },
          body.regimeCode || 'FED_DBA',
          { ratioUpgradedToJw: Boolean(body.ratioUpgradedToJw) }
        );
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/calculators/ira-cure') {
        requireAuth(req, 'ira:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateIraWageCure(body));
      }

      if (method === 'POST' && pathname === '/api/calculators/ira-apprenticeship') {
        requireAuth(req, 'ira:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateIraApprenticeshipPenalty(body));
      }

      if (method === 'POST' && pathname === '/api/payrolls/lint') {
        requireAuth(req, 'payrolls:read');
        const body = await readJsonBody(req);
        const state = store.getState();
        let wd = body.wageDetermination || null;
        let regimeCode = body.regimeCode || 'FED_DBA';
        if (!wd && body.projectId) {
          const proj = (state.projects || []).find((p) => p.id === body.projectId);
          if (proj) {
            regimeCode = body.regimeCode || proj.regimeCode;
            wd = getActiveWageDetermination(state, proj.id, body.wdId);
          }
        }
        return sendJson(res, 200, lintCertifiedPayroll(body, wd, regimeCode));
      }

      // Projects & Subcontractors
      if (method === 'GET' && pathname === '/api/projects') {
        const actor = requireAuth(req, 'projects:read');
        const state = store.getState();
        const projects = (state.projects || [])
          .filter((p) => canAccessState(actor, p.stateCode))
          .map((p) => ({
            ...p,
            gate: evaluateComplianceGate(state, { projectId: p.id }),
            ira: evaluateProjectIraPwa(state, p.id),
          }));
        const subcontractors = (state.subcontractors || []).filter((s) => canAccessState(actor, s.stateCode));
        return sendJson(res, 200, { projects, subcontractors });
      }

      if (method === 'POST' && pathname === '/api/projects') {
        const actor = requireAuth(req, 'projects:write');
        const body = await readJsonBody(req);
        enforceStateAccess(actor, body.stateCode || 'CA');
        const project = store.mutate((state) => createProject(state, actor, body));
        await notifyEvent('project.created', { projectId: project.id, projectCode: project.projectCode });
        return sendJson(res, 201, { project });
      }

      if (method === 'POST' && pathname === '/api/subcontractors') {
        const actor = requireAuth(req, 'projects:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const subcontractor = store.mutate((state) => createSubcontractor(state, actor, body));
        return sendJson(res, 201, { subcontractor });
      }

      // Wage Determinations
      if (method === 'GET' && pathname === '/api/wage-determinations') {
        const actor = requireAuth(req, 'wages:read');
        const items = (store.getState().wageDeterminations || []).filter((w) => canAccessState(actor, w.stateCode));
        return sendJson(res, 200, { wageDeterminations: items });
      }

      if (method === 'POST' && pathname === '/api/wage-determinations') {
        const actor = requireAuth(req, 'wages:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const wd = store.mutate((state) => createWageDetermination(state, actor, body));
        return sendJson(res, 201, { wageDetermination: wd });
      }

      const wdCertMatch = pathname.match(/^\/api\/wage-determinations\/([^/]+)\/certify$/);
      if (method === 'POST' && wdCertMatch) {
        const actor = requireAuth(req, 'wages:certify');
        const wdId = decodeURIComponent(wdCertMatch[1]);
        const target = (store.getState().wageDeterminations || []).find((w) => w.id === wdId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const wd = store.mutate((state) => certifyWageDetermination(state, actor, wdId));
        await notifyEvent('wage_determination.certified', { wdId: wd.id, wdNumber: wd.wdNumber });
        return sendJson(res, 200, { wageDetermination: wd });
      }

      // Weekly Certified Payrolls (WH-347)
      if (method === 'GET' && pathname === '/api/payrolls') {
        const actor = requireAuth(req, 'payrolls:read');
        const projectId = url.searchParams.get('projectId');
        let items = (store.getState().payrolls || []).filter((p) => canAccessState(actor, p.stateCode));
        if (projectId) items = items.filter((p) => p.projectId === projectId);
        return sendJson(res, 200, { payrolls: items });
      }

      if (method === 'POST' && pathname === '/api/payrolls') {
        const actor = requireAuth(req, 'payrolls:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const payroll = store.mutate((state) => submitCertifiedPayroll(state, actor, body));
        await notifyEvent('payroll.submitted', {
          payrollId: payroll.id,
          projectCode: payroll.projectCode,
          weekEndingDate: payroll.weekEndingDate,
          totalUnderpaymentCents: payroll.totals.totalUnderpaymentCents,
        });
        return sendJson(res, 201, { payroll });
      }

      const prRestMatch = pathname.match(/^\/api\/payrolls\/([^/]+)\/restitution$/);
      if (method === 'POST' && prRestMatch) {
        const actor = requireAuth(req, 'payrolls:write');
        const prId = decodeURIComponent(prRestMatch[1]);
        const target = (store.getState().payrolls || []).find((p) => p.id === prId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const body = await readJsonBody(req);
        const payroll = store.mutate((state) => recordRestitutionCure(state, actor, prId, body));
        await notifyEvent('payroll.restitution_cured', { payrollId: payroll.id, paymentRef: payroll.restitution.paymentRef });
        return sendJson(res, 200, { payroll });
      }

      const prCertMatch = pathname.match(/^\/api\/payrolls\/([^/]+)\/certify$/);
      if (method === 'POST' && prCertMatch) {
        const actor = requireAuth(req, 'payrolls:certify');
        const prId = decodeURIComponent(prCertMatch[1]);
        const target = (store.getState().payrolls || []).find((p) => p.id === prId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const payroll = store.mutate((state) => certifyPayroll(state, actor, prId));
        await notifyEvent('payroll.certified', {
          payrollId: payroll.id,
          projectCode: payroll.projectCode,
          weekEndingDate: payroll.weekEndingDate,
        });
        return sendJson(res, 200, { payroll });
      }

      const prDossierMatch = pathname.match(/^\/api\/payrolls\/([^/]+)\/dossier$/);
      if (method === 'GET' && prDossierMatch) {
        const actor = requireAuth(req, 'exports:read');
        const prId = decodeURIComponent(prDossierMatch[1]);
        const state = store.getState();
        const payroll = (state.payrolls || []).find((p) => p.id === prId);
        if (!payroll) return sendJson(res, 404, { error: 'PAYROLL_NOT_FOUND', message: 'Payroll not found' });
        enforceStateAccess(actor, payroll.stateCode);
        const text = exportWh347TextDossier(state, payroll);
        return sendBuffer(res, 200, 'text/plain; charset=utf-8', Buffer.from(text, 'utf8'));
      }

      // IRA 15% Apprenticeship & RAP GFE
      if (method === 'GET' && pathname === '/api/ira/projects') {
        const actor = requireAuth(req, 'ira:read');
        const state = store.getState();
        const summaries = (state.projects || [])
          .filter((p) => canAccessState(actor, p.stateCode))
          .map((p) => evaluateProjectIraPwa(state, p.id));
        const rapRequests = (state.rapRequests || []).filter((r) => canAccessState(actor, r.stateCode));
        return sendJson(res, 200, { projects: summaries, rapRequests });
      }

      if (method === 'POST' && pathname === '/api/ira/rap-requests') {
        const actor = requireAuth(req, 'ira:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const rapRequest = store.mutate((state) => recordRapGfeRequest(state, actor, body));
        await notifyEvent('ira.rap_gfe_recorded', { id: rapRequest.id, gfeQualified: rapRequest.gfeQualified });
        return sendJson(res, 201, { rapRequest });
      }

      const iraAttestMatch = pathname.match(/^\/api\/ira\/projects\/([^/]+)\/attest$/);
      if (method === 'POST' && iraAttestMatch) {
        const actor = requireAuth(req, 'ira:certify');
        const projectId = decodeURIComponent(iraAttestMatch[1]);
        const proj = (store.getState().projects || []).find((p) => p.id === projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const body = await readJsonBody(req);
        const attestation = store.mutate((state) => certifyIraPwaAttestation(state, actor, projectId, body));
        await notifyEvent('ira.pwa_attested', { projectId, attestationId: attestation.id });
        return sendJson(res, 200, { attestation });
      }

      // Compliance Gate & Waivers & Radar & Governance Freeze
      if (method === 'GET' && pathname === '/api/gate/compliance') {
        const actor = requireAuth(req, 'overview:read');
        const state = store.getState();
        const result = evaluateComplianceGate(state, {
          projectId: url.searchParams.get('projectId'),
          projectCode: url.searchParams.get('projectCode'),
          subcontractorId: url.searchParams.get('subcontractorId'),
          requireIraPwa: url.searchParams.get('requireIraPwa'),
        });
        enforceStateAccess(actor, result.stateCode);
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) => canAccessState(actor, w.stateCode));
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
        if (proj) enforceStateAccess(actor, proj.stateCode);
        const waiver = store.mutate((state) => createComplianceWaiver(state, actor, body));
        return sendJson(res, 201, { waiver });
      }

      const waivApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waivApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const waiverId = decodeURIComponent(waivApproveMatch[1]);
        const target = (store.getState().waivers || []).find((w) => w.id === waiverId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const waiver = store.mutate((state) => approveComplianceWaiver(state, actor, waiverId));
        await notifyEvent('waiver.approved', { waiverId: waiver.id, waiverType: waiver.waiverType });
        return sendJson(res, 200, { waiver });
      }

      const waivRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && waivRevokeMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const waiverId = decodeURIComponent(waivRevokeMatch[1]);
        const target = (store.getState().waivers || []).find((w) => w.id === waiverId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const body = await readJsonBody(req);
        const waiver = store.mutate((state) => revokeComplianceWaiver(state, actor, waiverId, body.reason));
        return sendJson(res, 200, { waiver });
      }

      if (method === 'POST' && pathname === '/api/governance/audit-freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const active = Boolean(body.active);
        const reason = active ? String(body.reason || 'Active DOL WHD / IRS §45 Audit Investigation').trim() : null;
        const gov = store.mutate((state) => {
          state.governance = {
            auditFreezeActive: active,
            auditFreezeReason: reason,
            auditFreezeUpdatedAt: new Date().toISOString(),
            auditFreezeUpdatedBy: actorLabel(actor),
          };
          appendAudit(state, {
            action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_released',
            actor,
            details: { active, reason },
          });
          return state.governance;
        });
        await notifyEvent('governance.audit_freeze_changed', gov);
        return sendJson(res, 200, { governance: gov });
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, 'radar:run');
        const body = await readJsonBody(req);
        const force = Boolean(body.force && actor.role === 'ADMIN');
        const record = store.mutate((state) => runComplianceRadarSweep(state, actor, { force }));
        await notifyEvent('radar.sweep_completed', {
          id: record.id,
          alertCount: record.alertCount,
          iraAtRiskCount: record.iraAtRiskCount,
        });
        return sendJson(res, 200, { sweep: record });
      }

      // 7-Year AES-256-GCM AAD Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const docs = (store.getState().vault?.documents || [])
          .filter((d) => canAccessState(actor, d.stateCode))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, {
          activeKekId: store.getState().vault?.activeKekId,
          documents: docs,
        });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        let targetState = body.stateCode;
        if (!targetState && body.projectId) {
          const proj = (store.getState().projects || []).find((p) => p.id === body.projectId);
          if (proj) targetState = proj.stateCode;
        }
        enforceStateAccess(actor, targetState || 'CA');
        const doc = store.mutate((state) => storeVaultDocument(state, actor, body));
        return sendJson(res, 201, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const result = store.mutate((state) => rotateVaultKek(state, actor));
        return sendJson(res, 200, result);
      }

      const vDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vDecMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const docId = decodeURIComponent(vDecMatch[1]);
        const target = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const result = store.mutate((state) => decryptVaultDocument(state, actor, docId));
        return sendJson(res, 200, result);
      }

      const vHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const docId = decodeURIComponent(vHoldMatch[1]);
        const target = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const body = await readJsonBody(req);
        const doc = store.mutate((state) => setLegalHold(state, actor, docId, body.enabled, body.reason));
        return sendJson(res, 200, { document: doc });
      }

      const vShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const docId = decodeURIComponent(vShredMatch[1]);
        const target = (store.getState().vault?.documents || []).find((d) => d.id === docId);
        if (target) enforceStateAccess(actor, target.stateCode);
        const doc = store.mutate((state) => shredVaultDocument(state, actor, docId));
        return sendJson(res, 200, { document: doc });
      }

      // Portal Admin Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessState(actor, i.stateCode))
          .map(({ pinHash, ...rest }) => rest);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const state = store.getState();
        const proj = (state.projects || []).find((p) => p.id === body.projectId);
        const sub = (state.subcontractors || []).find((s) => s.id === body.subcontractorId);
        if (!proj || !sub) {
          return sendJson(res, 404, { error: 'PROJECT_OR_SUBCONTRACTOR_NOT_FOUND', message: 'Invalid project or subcontractor' });
        }
        enforceStateAccess(actor, proj.stateCode);
        const pin = String(body.pin || Math.floor(100000 + Math.random() * 900000));
        const invite = store.mutate((st) => {
          const rec = {
            id: randomId('inv'),
            projectId: proj.id,
            projectCode: proj.projectCode,
            subcontractorId: sub.id,
            subcontractorName: sub.legalName,
            stateCode: proj.stateCode,
            contactEmail: sub.contactEmail,
            pinHash: hashPin(pin),
            active: true,
            createdBy: actorLabel(actor),
            createdAt: new Date().toISOString(),
          };
          st.portalInvites.push(rec);
          appendAudit(st, {
            action: 'portal.invite_created',
            actor,
            stateCode: proj.stateCode,
            targetId: rec.id,
            details: { projectCode: proj.projectCode, subcontractorId: sub.id },
          });
          const { pinHash, ...pub } = rec;
          return pub;
        });
        return sendJson(res, 201, { invite, pin });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const jti = String(body.jti || '').trim();
        if (!jti) return sendJson(res, 400, { error: 'MISSING_JTI', message: 'jti is required' });
        store.mutate((state) => {
          if (!state.security.revokedPortalJtis.includes(jti)) {
            state.security.revokedPortalJtis.push(jti);
          }
          appendAudit(state, { action: 'portal.token_revoked', actor, targetId: jti });
        });
        return sendJson(res, 200, { revoked: true, jti });
      }

      // Security & Keys Rotation & Webhooks
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const jwks = store.mutate((state) => rotateSigningKeys(state, actor));
        return sendJson(res, 200, { jwks });
      }

      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: (state.webhookDeliveries || []).slice(-50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const webhook = store.mutate((state) =>
          createWebhookEndpoint(state, actor, body, { allowLocalhost: allowLocalhostWebhooks })
        );
        return sendJson(res, 201, { webhook });
      }

      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const webhookId = decodeURIComponent(whRotMatch[1]);
        const webhook = store.mutate((state) => rotateWebhookSecret(state, actor, webhookId));
        return sendJson(res, 200, { webhook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const deliveryId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), actor, deliveryId, {
          allowLocalhost: allowLocalhostWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // Exports (State-Scoped)
      if (method === 'GET' && pathname === '/api/exports/payrolls.csv') {
        const actor = requireAuth(req, 'exports:read');
        const buf = exportPayrollsCsv(store.getState(), actor);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="prevailforge-payrolls.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/ira-apprenticeship.csv') {
        const actor = requireAuth(req, 'exports:read');
        const buf = exportIraApprenticeshipCsv(store.getState(), actor);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="prevailforge-ira-apprenticeship.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/journal-entries.csv') {
        const actor = requireAuth(req, 'exports:read');
        const buf = exportJournalEntriesCsv(store.getState(), actor);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="prevailforge-journal-entries.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        const actor = requireAuth(req, 'exports:read');
        const html = exportAuditPackHtml(store.getState(), actor);
        return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const state = store.getState();
        const chain = verifyAuditChain(state.auditLog);
        const entries = (state.auditLog || []).filter((e) => !e.stateCode || canAccessState(actor, e.stateCode));
        return sendJson(res, 200, { chain, entries: entries.slice(-200) });
      }

      return sendJson(res, 404, { error: 'ROUTE_NOT_FOUND', message: `No route matches ${method} ${pathname}` });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.code || 'INTERNAL_SERVER_ERROR',
        message: err.message || 'Unexpected error',
      });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, 500, { error: 'UNHANDLED_ERROR', message: err.message });
    });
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
  const port = Number(process.env.PORT || 3087);
  const app = createApp();
  app.server.listen(port, () => {
    console.log(`PrevailForge running on http://localhost:${port}`);
  });
}

module.exports = { createApp };
