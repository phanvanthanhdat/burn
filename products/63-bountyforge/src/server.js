'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { StateStore } = require('./store');
const { SseHub } = require('./sse-hub');
const {
  SECURITY_HEADERS,
  sanitizeObject,
  getPublicJwks,
  rotateSigningKey,
  verifyCertificateToken,
  createApiKey,
  authenticateApiKey,
  hasRole,
  appendAudit,
  verifyAuditChain
} = require('./security');
const { calculateCvss, evaluateScope } = require('./cvss-engine');
const {
  lintProgram,
  createProgram,
  renderSecurityTxt,
  registerResearcher,
  verifyResearcherTax,
  createBudgetPool,
  submitReport,
  triageReport,
  markDuplicate,
  addReportComment,
  proposePayout,
  approvePayout,
  resolveReport,
  publishDisclosure,
  getHallOfFame
} = require('./bounty-engine');
const {
  requestWaiver,
  approveWaiver,
  setGlobalFreeze,
  evaluateVdpGate,
  createResearcherPortal,
  authResearcherPortal,
  getResearcherPortalView,
  postResearcherPortalComment,
  revokeResearcherPortal
} = require('./governance-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setLegalHold,
  shredVaultDocument
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchWebhookEvent,
  replayDelivery
} = require('./webhook-engine');
const { runRadarSweep } = require('./radar-engine');
const {
  exportReportsCsv,
  exportPayoutsCsv,
  exportAuditCsv,
  renderExecutiveA4PackHtml
} = require('./exporters');
const { seedDemoData } = require('./seed');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8'
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request payload exceeds 1MB limit'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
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
        resolve(sanitizeObject(parsed));
      } catch (err) {
        if (err && err.code) return reject(err);
        reject(Object.assign(new Error('Malformed JSON request body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, Object.assign({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  }, SECURITY_HEADERS, extraHeaders));
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  const buf = Buffer.from(String(text), 'utf8');
  res.writeHead(statusCode, Object.assign({
    'Content-Type': contentType,
    'Content-Length': buf.length
  }, SECURITY_HEADERS, extraHeaders));
  res.end(buf);
}

function serveStaticFile(res, relPath) {
  const safePath = path.normalize(relPath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    return false;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, Object.assign({
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': content.length
  }, SECURITY_HEADERS));
  res.end(content);
  return true;
}

function createServer(options = {}) {
  const store = new StateStore(options.statePath || null);
  const sseHub = new SseHub();
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks);
  let seedInfo = null;
  if (options.seed !== false) {
    seedInfo = seedDemoData(store.state);
    store.save();
  }

  const webhookOpts = { allowLocalhost: allowLocalhostWebhooks };

  function emitEvent(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    dispatchWebhookEvent(store.state, eventName, payload, webhookOpts).then(() => store.save()).catch(() => {});
  }

  function requireAuth(req, allowedRoles = null) {
    const actor = authenticateApiKey(store.state, req.headers.authorization, req.headers['x-api-key']);
    if (!actor) {
      throw Object.assign(new Error('Valid Bearer or X-API-Key authentication is required'), {
        statusCode: 401,
        code: 'UNAUTHORIZED'
      });
    }
    if (allowedRoles && !hasRole(actor, allowedRoles)) {
      throw Object.assign(new Error(`Role "${actor.role}" is forbidden for this operation`), {
        statusCode: 403,
        code: 'FORBIDDEN'
      });
    }
    return actor;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();
      const baseUrl = `http://${req.headers.host || 'localhost'}`;

      // Public Health, JWKS, RFC 9116 security.txt & Prometheus Metrics
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'bountyforge',
          version: '1.0.0',
          organization: store.state.workspace.organizationName,
          activeSigningKid: store.state.crypto.activeSigningKid,
          programs: store.state.programs.length,
          reports: store.state.reports.length
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getPublicJwks(store.state));
      }

      if (method === 'GET' && (pathname === '/.well-known/security.txt' || pathname === '/security.txt')) {
        const progSlug = urlObj.searchParams.get('program');
        const prog = progSlug ? store.state.programs.find((p) => p.slug === progSlug || p.id === progSlug) : store.state.programs[0];
        return sendText(res, 200, renderSecurityTxt(store.state, prog, baseUrl), 'text/plain; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/metrics') {
        const s = store.state;
        const settledCents = s.bountyPayouts.filter((p) => p.status === 'settled').reduce((a, b) => a + b.amountCents, 0);
        const openReports = s.reports.filter((r) => !['resolved', 'disclosed', 'duplicate', 'not_applicable', 'informative', 'out_of_scope'].includes(r.status)).length;
        const lines = [
          '# HELP bountyforge_programs_total Total configured VDP and bug bounty programs',
          '# TYPE bountyforge_programs_total gauge',
          `bountyforge_programs_total ${s.programs.length}`,
          '# HELP bountyforge_reports_total Total submitted vulnerability reports',
          '# TYPE bountyforge_reports_total counter',
          `bountyforge_reports_total ${s.reports.length}`,
          '# HELP bountyforge_reports_open Open active vulnerability reports',
          '# TYPE bountyforge_reports_open gauge',
          `bountyforge_reports_open ${openReports}`,
          '# HELP bountyforge_payouts_settled_cents Total settled bounty payouts in cents',
          '# TYPE bountyforge_payouts_settled_cents counter',
          `bountyforge_payouts_settled_cents ${settledCents}`,
          '# HELP bountyforge_certificates_total Total Ed25519 certificates issued',
          '# TYPE bountyforge_certificates_total counter',
          `bountyforge_certificates_total ${s.certificates.length}`
        ];
        return sendText(res, 200, lines.join('\n') + '\n', 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Public Hall of Fame, Public Advisories, Public Widget Data & Public Cert Verify
      if (method === 'GET' && pathname === '/api/v1/public/hall-of-fame') {
        return sendJson(res, 200, {
          organization: store.state.workspace.organizationName,
          researchers: getHallOfFame(store.state)
        });
      }

      if (method === 'GET' && pathname === '/api/v1/public/advisories') {
        return sendJson(res, 200, {
          organization: store.state.workspace.organizationName,
          advisories: store.state.disclosures
        });
      }

      if (method === 'GET' && pathname.startsWith('/api/v1/public/widget/')) {
        const idOrSlug = decodeURIComponent(pathname.slice('/api/v1/public/widget/'.length));
        const prog = store.state.programs.find((p) => p.id === idOrSlug || p.slug === idOrSlug) || store.state.programs[0];
        if (!prog) return sendJson(res, 404, { error: 'Program not found', code: 'PROGRAM_NOT_FOUND' });
        const gate = evaluateVdpGate(store.state, { programId: prog.id });
        return sendJson(res, 200, {
          organization: store.state.workspace.organizationName,
          programId: prog.id,
          programName: prog.name,
          safeHarbor: Boolean(prog.safeHarbor && prog.safeHarbor.enabled),
          safeHarborStandard: prog.safeHarbor ? prog.safeHarbor.standard : null,
          maxBountyCents: prog.payoutMatrix.critical.maxCents,
          currency: store.state.workspace.currency,
          gateStatus: gate.status,
          complianceScore: gate.complianceScore,
          securityTxtUrl: '/.well-known/security.txt',
          hallOfFameCount: getHallOfFame(store.state).length
        });
      }

      if (method === 'POST' && pathname === '/api/v1/public/verify-certificate') {
        const body = await readJsonBody(req);
        const result = verifyCertificateToken(body.token, getPublicJwks(store.state));
        return sendJson(res, result.valid ? 200 : 422, result);
      }

      // Zero-Leakage PIN-Gated Security Researcher Portal Endpoints
      const portalAuthMatch = pathname.match(/^\/api\/v1\/portal\/([^/]+)\/auth$/);
      if (method === 'POST' && portalAuthMatch) {
        const slug = decodeURIComponent(portalAuthMatch[1]);
        const body = await readJsonBody(req);
        const result = authResearcherPortal(store.state, slug, body.pin);
        store.save();
        return sendJson(res, 200, result);
      }

      const portalViewMatch = pathname.match(/^\/api\/v1\/portal\/([^/]+)\/view$/);
      if (method === 'GET' && portalViewMatch) {
        const slug = decodeURIComponent(portalViewMatch[1]);
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-portal-token'] || '');
        const view = getResearcherPortalView(store.state, slug, token);
        return sendJson(res, 200, view);
      }

      const portalCommentMatch = pathname.match(/^\/api\/v1\/portal\/([^/]+)\/reports\/([^/]+)\/comments$/);
      if (method === 'POST' && portalCommentMatch) {
        const slug = decodeURIComponent(portalCommentMatch[1]);
        const reportId = decodeURIComponent(portalCommentMatch[2]);
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-portal-token'] || '');
        const body = await readJsonBody(req);
        const comment = postResearcherPortalComment(store.state, slug, token, reportId, body.body);
        store.save();
        emitEvent('report.comment_added', { reportId, authorRole: 'researcher' });
        return sendJson(res, 201, { comment });
      }

      // Static UI files
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        const target = pathname === '/' ? 'index.html' : pathname.slice(1);
        if (serveStaticFile(res, target)) return;
        return sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
      }

      // Demo credentials endpoint (for local interactive Command Studio only when seeded)
      if (method === 'GET' && pathname === '/api/v1/demo-bootstrap') {
        if (!seedInfo || !seedInfo.demoKeys) {
          return sendJson(res, 404, { error: 'Demo bootstrap disabled', code: 'DEMO_DISABLED' });
        }
        return sendJson(res, 200, {
          organization: store.state.workspace.organizationName,
          adminKey: seedInfo.demoKeys.admin,
          demoPortal: seedInfo.demoPortal
        });
      }

      // SSE Stream
      if (method === 'GET' && pathname === '/api/v1/stream') {
        const qKey = urlObj.searchParams.get('apiKey');
        const actor = authenticateApiKey(store.state, req.headers.authorization, req.headers['x-api-key'] || qKey);
        if (!actor) return sendJson(res, 401, { error: 'Unauthorized', code: 'UNAUTHORIZED' });
        res.writeHead(200, Object.assign({
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive'
        }, SECURITY_HEADERS));
        sseHub.addClient(res, {
          programId: urlObj.searchParams.get('programId') || null,
          researcherId: actor.role === 'researcher' ? actor.scopedResearcherId : (urlObj.searchParams.get('researcherId') || null)
        });
        return;
      }

      // Idempotency Key handling for POST
      const idempKey = method === 'POST' ? String(req.headers['idempotency-key'] || '').trim() : '';
      if (idempKey && store.state.idempotencyKeys[idempKey]) {
        const cached = store.state.idempotencyKeys[idempKey];
        return sendJson(res, cached.statusCode, cached.body, { 'X-Idempotency-Replay': 'true' });
      }
      function respondIdempotent(statusCode, payload) {
        if (idempKey) {
          store.state.idempotencyKeys[idempKey] = { statusCode, body: payload, savedAt: new Date().toISOString() };
          store.save();
        }
        return sendJson(res, statusCode, payload);
      }

      // Overview / Dashboard
      if (method === 'GET' && pathname === '/api/v1/overview') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        const gate = evaluateVdpGate(store.state, {});
        const totalAllocatedCents = store.state.payoutBudgets.reduce((a, b) => a + b.allocatedCents, 0);
        const totalEncumberedCents = store.state.payoutBudgets.reduce((a, b) => a + b.encumberedCents, 0);
        const totalPaidCents = store.state.payoutBudgets.reduce((a, b) => a + b.paidCents, 0);
        return sendJson(res, 200, {
          workspace: store.state.workspace,
          activeSigningKid: store.state.crypto.activeSigningKid,
          activeKekId: store.state.crypto.activeKekId,
          gate,
          counts: {
            programs: store.state.programs.length,
            researchers: store.state.researchers.length,
            reports: store.state.reports.length,
            disclosures: store.state.disclosures.length,
            payouts: store.state.bountyPayouts.length,
            waivers: store.state.embargoWaivers.length,
            vaultDocuments: store.state.vaultDocuments.length,
            certificates: store.state.certificates.length,
            radarAlerts: store.state.radarAlerts.length
          },
          budgets: {
            totalAllocatedCents,
            totalEncumberedCents,
            totalPaidCents,
            totalRemainingCents: totalAllocatedCents - totalEncumberedCents - totalPaidCents
          }
        });
      }

      // CVSS Calculator & Scope Evaluator Utilities
      if (method === 'POST' && pathname === '/api/v1/cvss/calculate') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'researcher', 'observer']);
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateCvss(body.vector));
      }

      if (method === 'POST' && pathname === '/api/v1/scope/evaluate') {
        requireAuth(req, ['ciso', 'triage_lead', 'researcher', 'observer']);
        const body = await readJsonBody(req);
        const prog = store.state.programs.find((p) => p.id === body.programId);
        if (!prog) return sendJson(res, 404, { error: 'Program not found', code: 'PROGRAM_NOT_FOUND' });
        return sendJson(res, 200, evaluateScope(prog, body.targetAsset));
      }

      // Programs
      if (method === 'GET' && pathname === '/api/v1/programs') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'researcher', 'observer']);
        return sendJson(res, 200, { programs: store.state.programs });
      }

      if (method === 'POST' && pathname === '/api/v1/programs') {
        const actor = requireAuth(req, ['ciso']);
        const body = await readJsonBody(req);
        const program = createProgram(store.state, body, actor);
        store.save();
        emitEvent('program.created', { programId: program.id, slug: program.slug });
        return respondIdempotent(201, { program });
      }

      const progLintMatch = pathname.match(/^\/api\/v1\/programs\/([^/]+)\/lint$/);
      if (method === 'GET' && progLintMatch) {
        requireAuth(req, ['ciso', 'triage_lead', 'observer']);
        const prog = store.state.programs.find((p) => p.id === decodeURIComponent(progLintMatch[1]));
        if (!prog) return sendJson(res, 404, { error: 'Program not found', code: 'PROGRAM_NOT_FOUND' });
        return sendJson(res, 200, lintProgram(prog));
      }

      if (method === 'POST' && pathname === '/api/v1/programs/lint') {
        requireAuth(req, ['ciso', 'triage_lead', 'observer']);
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintProgram(body));
      }

      const progSecTxtMatch = pathname.match(/^\/api\/v1\/programs\/([^/]+)\/security-txt$/);
      if (method === 'GET' && progSecTxtMatch) {
        requireAuth(req, ['ciso', 'triage_lead', 'observer']);
        const prog = store.state.programs.find((p) => p.id === decodeURIComponent(progSecTxtMatch[1]));
        if (!prog) return sendJson(res, 404, { error: 'Program not found', code: 'PROGRAM_NOT_FOUND' });
        return sendText(res, 200, renderSecurityTxt(store.state, prog, baseUrl), 'text/plain; charset=utf-8');
      }

      // Researchers
      if (method === 'GET' && pathname === '/api/v1/researchers') {
        const actor = requireAuth(req, ['ciso', 'triage_lead', 'finance', 'researcher', 'observer']);
        const list = actor.role === 'researcher' && actor.scopedResearcherId
          ? store.state.researchers.filter((r) => r.id === actor.scopedResearcherId)
          : store.state.researchers;
        return sendJson(res, 200, { researchers: list });
      }

      if (method === 'POST' && pathname === '/api/v1/researchers') {
        const actor = requireAuth(req, ['ciso', 'triage_lead', 'finance']);
        const body = await readJsonBody(req);
        const researcher = registerResearcher(store.state, body, actor);
        store.save();
        return respondIdempotent(201, { researcher });
      }

      const taxMatch = pathname.match(/^\/api\/v1\/researchers\/([^/]+)\/verify-tax$/);
      if (method === 'POST' && taxMatch) {
        const actor = requireAuth(req, ['finance', 'ciso']);
        const body = await readJsonBody(req);
        const researcher = verifyResearcherTax(store.state, decodeURIComponent(taxMatch[1]), body, actor);
        store.save();
        return sendJson(res, 200, { researcher });
      }

      // Reports
      if (method === 'GET' && pathname === '/api/v1/reports') {
        const actor = requireAuth(req, ['ciso', 'triage_lead', 'finance', 'researcher', 'observer']);
        let reports = store.state.reports;
        if (actor.role === 'researcher' && actor.scopedResearcherId) {
          reports = reports
            .filter((r) => r.researcherId === actor.scopedResearcherId)
            .map((r) => {
              const copy = Object.assign({}, r);
              delete copy.internalNotes;
              return copy;
            });
        }
        return sendJson(res, 200, { reports });
      }

      if (method === 'POST' && pathname === '/api/v1/reports') {
        const actor = requireAuth(req, ['ciso', 'triage_lead', 'researcher']);
        const body = await readJsonBody(req);
        const result = submitReport(store.state, body, actor);
        store.save();
        emitEvent('report.submitted', {
          reportId: result.report.id,
          programId: result.report.programId,
          researcherId: result.report.researcherId,
          inScope: result.report.scopeEvaluation.inScope
        });
        return respondIdempotent(201, result);
      }

      const reportTriageMatch = pathname.match(/^\/api\/v1\/reports\/([^/]+)\/triage$/);
      if (method === 'POST' && reportTriageMatch) {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const body = await readJsonBody(req);
        const report = triageReport(store.state, decodeURIComponent(reportTriageMatch[1]), body, actor);
        store.save();
        emitEvent('report.triaged', {
          reportId: report.id,
          programId: report.programId,
          status: report.status,
          severity: report.severity,
          cvssScore: report.cvss ? report.cvss.baseScore : null
        });
        return sendJson(res, 200, { report });
      }

      const reportDupMatch = pathname.match(/^\/api\/v1\/reports\/([^/]+)\/duplicate$/);
      if (method === 'POST' && reportDupMatch) {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const body = await readJsonBody(req);
        const report = markDuplicate(store.state, decodeURIComponent(reportDupMatch[1]), body.primaryReportId, actor);
        store.save();
        return sendJson(res, 200, { report });
      }

      const reportCommentMatch = pathname.match(/^\/api\/v1\/reports\/([^/]+)\/comments$/);
      if (method === 'POST' && reportCommentMatch) {
        const actor = requireAuth(req, ['ciso', 'triage_lead', 'researcher']);
        const body = await readJsonBody(req);
        const internal = actor.role !== 'researcher' && Boolean(body.internal);
        const comment = addReportComment(store.state, decodeURIComponent(reportCommentMatch[1]), { body: body.body, internal }, actor);
        store.save();
        return sendJson(res, 201, { comment });
      }

      const reportResolveMatch = pathname.match(/^\/api\/v1\/reports\/([^/]+)\/resolve$/);
      if (method === 'POST' && reportResolveMatch) {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const body = await readJsonBody(req);
        const result = resolveReport(store.state, decodeURIComponent(reportResolveMatch[1]), body, actor);
        store.save();
        emitEvent('report.resolved', { reportId: result.report.id, certId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      const reportDiscloseMatch = pathname.match(/^\/api\/v1\/reports\/([^/]+)\/disclose$/);
      if (method === 'POST' && reportDiscloseMatch) {
        const actor = requireAuth(req, ['ciso']);
        const body = await readJsonBody(req);
        const result = publishDisclosure(store.state, decodeURIComponent(reportDiscloseMatch[1]), body, actor);
        store.save();
        emitEvent('disclosure.published', {
          advisoryId: result.disclosure.advisoryId,
          reportId: result.disclosure.reportId,
          certId: result.certificate.certId
        });
        return sendJson(res, 201, result);
      }

      // Budgets & Payouts
      if (method === 'GET' && pathname === '/api/v1/budgets') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        return sendJson(res, 200, { budgets: store.state.payoutBudgets });
      }

      if (method === 'POST' && pathname === '/api/v1/budgets') {
        const actor = requireAuth(req, ['finance', 'ciso']);
        const body = await readJsonBody(req);
        const budget = createBudgetPool(store.state, body, actor);
        store.save();
        return respondIdempotent(201, { budget });
      }

      if (method === 'GET' && pathname === '/api/v1/payouts') {
        const actor = requireAuth(req, ['ciso', 'triage_lead', 'finance', 'researcher', 'observer']);
        const list = actor.role === 'researcher' && actor.scopedResearcherId
          ? store.state.bountyPayouts.filter((p) => p.researcherId === actor.scopedResearcherId)
          : store.state.bountyPayouts;
        return sendJson(res, 200, { payouts: list });
      }

      if (method === 'POST' && pathname === '/api/v1/payouts') {
        const actor = requireAuth(req, ['triage_lead', 'ciso', 'finance']);
        const body = await readJsonBody(req);
        const result = proposePayout(store.state, body, actor);
        store.save();
        emitEvent('payout.proposed', { payoutId: result.payout.id, reportId: result.payout.reportId, amountCents: result.payout.amountCents });
        return respondIdempotent(201, result);
      }

      const payoutApproveMatch = pathname.match(/^\/api\/v1\/payouts\/([^/]+)\/approve$/);
      if (method === 'POST' && payoutApproveMatch) {
        const actor = requireAuth(req, ['ciso', 'finance']);
        const result = approvePayout(store.state, decodeURIComponent(payoutApproveMatch[1]), actor);
        store.save();
        emitEvent('payout.settled', {
          payoutId: result.payout.id,
          reportId: result.payout.reportId,
          amountCents: result.payout.amountCents,
          certId: result.certificate.certId
        });
        return sendJson(res, 200, result);
      }

      // Disclosures
      if (method === 'GET' && pathname === '/api/v1/disclosures') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        return sendJson(res, 200, { disclosures: store.state.disclosures });
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/v1/waivers') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        return sendJson(res, 200, { waivers: store.state.embargoWaivers });
      }

      if (method === 'POST' && pathname === '/api/v1/waivers') {
        const actor = requireAuth(req, ['triage_lead', 'ciso', 'finance']);
        const body = await readJsonBody(req);
        const waiver = requestWaiver(store.state, body, actor);
        store.save();
        return respondIdempotent(201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/v1\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, ['ciso']);
        const result = approveWaiver(store.state, decodeURIComponent(waiverApproveMatch[1]), actor);
        store.save();
        emitEvent('waiver.approved', { waiverId: result.waiver.id, certId: result.certificate.certId });
        return sendJson(res, 200, result);
      }

      // Governance: VDP Gate, Freeze, Signing Key Rotation, API Keys
      if (method === 'GET' && pathname === '/api/v1/governance/vdp-gate') {
        const actor = requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        const programId = urlObj.searchParams.get('programId') || null;
        const certify = urlObj.searchParams.get('certify') === 'true';
        const result = evaluateVdpGate(store.state, { programId, issueCertificate: certify }, actor);
        if (certify) store.save();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/governance/freeze') {
        const actor = requireAuth(req, ['ciso']);
        const body = await readJsonBody(req);
        const result = setGlobalFreeze(store.state, body.enabled, body.reason, actor);
        store.save();
        emitEvent('governance.freeze_changed', result);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/governance/rotate-signing-key') {
        const actor = requireAuth(req, []);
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

      if (method === 'GET' && pathname === '/api/v1/certificates') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        return sendJson(res, 200, { certificates: store.state.certificates });
      }

      if (method === 'GET' && pathname === '/api/v1/api-keys') {
        requireAuth(req, []);
        return sendJson(res, 200, {
          apiKeys: store.state.apiKeys.map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            actorEmail: k.actorEmail,
            scopedResearcherId: k.scopedResearcherId,
            keyPrefix: k.keyPrefix,
            active: k.active,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/v1/api-keys') {
        const actor = requireAuth(req, []);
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
        return sendJson(res, 201, { apiKey: created.record, rawKey: created.rawKey });
      }

      // Vault (Encrypted PoC & Forensic Artifact Vault)
      if (method === 'GET' && pathname === '/api/v1/vault') {
        requireAuth(req, ['ciso', 'triage_lead', 'observer']);
        return sendJson(res, 200, {
          activeKekId: store.state.crypto.activeKekId,
          documents: store.state.vaultDocuments.map(sanitizeVaultMeta)
        });
      }

      if (method === 'POST' && pathname === '/api/v1/vault') {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const body = await readJsonBody(req);
        const doc = storeVaultDocument(store.state, body, actor);
        store.save();
        return respondIdempotent(201, { document: doc });
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/v1\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const body = await readJsonBody(req);
        const result = decryptVaultDocument(store.state, decodeURIComponent(vaultDecryptMatch[1]), body.reason, actor);
        store.save();
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/vault/rotate-kek') {
        const actor = requireAuth(req, ['ciso']);
        const result = rotateVaultKek(store.state, actor);
        store.save();
        return sendJson(res, 200, result);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/v1\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, ['ciso']);
        const body = await readJsonBody(req);
        const doc = setLegalHold(store.state, decodeURIComponent(vaultHoldMatch[1]), body.enabled, body.reason, actor);
        store.save();
        return sendJson(res, 200, { document: doc });
      }

      const vaultShredMatch = pathname.match(/^\/api\/v1\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, ['ciso']);
        const body = await readJsonBody(req);
        const doc = shredVaultDocument(store.state, decodeURIComponent(vaultShredMatch[1]), body.reason, actor);
        store.save();
        return sendJson(res, 200, { document: doc });
      }

      // Researcher Portals (Admin/CISO management)
      if (method === 'GET' && pathname === '/api/v1/portals') {
        requireAuth(req, ['ciso', 'triage_lead', 'observer']);
        return sendJson(res, 200, {
          portals: store.state.researcherPortals.map((p) => ({
            id: p.id,
            slug: p.slug,
            researcherId: p.researcherId,
            researcherHandle: p.researcherHandle,
            active: p.active,
            portalPath: `/portal.html?slug=${encodeURIComponent(p.slug)}`,
            createdAt: p.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/v1/portals') {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const body = await readJsonBody(req);
        const portal = createResearcherPortal(store.state, body, actor);
        store.save();
        return respondIdempotent(201, { portal });
      }

      const portalRevokeMatch = pathname.match(/^\/api\/v1\/portals\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const result = revokeResearcherPortal(store.state, decodeURIComponent(portalRevokeMatch[1]), actor);
        store.save();
        return sendJson(res, 200, result);
      }

      // Radar Sweep & Alerts
      if (method === 'GET' && pathname === '/api/v1/radar/alerts') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        return sendJson(res, 200, { alerts: store.state.radarAlerts });
      }

      if (method === 'POST' && pathname === '/api/v1/radar/sweep') {
        const actor = requireAuth(req, ['ciso', 'triage_lead']);
        const result = runRadarSweep(store.state, actor);
        store.save();
        if (result.newAlertsCount > 0) {
          emitEvent('radar.alerts_raised', { count: result.newAlertsCount });
        }
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/v1/webhooks') {
        requireAuth(req, ['ciso', 'observer']);
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdBy: w.createdBy,
            createdAt: w.createdAt,
            hasPreviousSecret: Boolean(w.previousSecret)
          })),
          deliveries: store.state.webhookDeliveries.slice(-50)
        });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks') {
        const actor = requireAuth(req, ['ciso']);
        const body = await readJsonBody(req);
        const webhook = registerWebhook(store.state, body, actor, webhookOpts);
        store.save();
        return respondIdempotent(201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/v1\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, ['ciso']);
        const result = rotateWebhookSecret(store.state, decodeURIComponent(whRotateMatch[1]), actor);
        store.save();
        return sendJson(res, 200, result);
      }

      const whReplayMatch = pathname.match(/^\/api\/v1\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, ['ciso']);
        const delivery = await replayDelivery(store.state, decodeURIComponent(whReplayMatch[1]), actor, webhookOpts);
        store.save();
        return sendJson(res, 200, { delivery });
      }

      if (method === 'POST' && pathname === '/api/v1/webhooks/test') {
        requireAuth(req, ['ciso']);
        const body = await readJsonBody(req);
        const deliveries = await dispatchWebhookEvent(
          store.state,
          String(body.event || 'vdp.ping'),
          body.payload || { ping: true, organization: store.state.workspace.organizationName },
          webhookOpts
        );
        store.save();
        return sendJson(res, 200, { deliveries });
      }

      // Audit Log & Chain Verify
      if (method === 'GET' && pathname === '/api/v1/audit') {
        requireAuth(req, ['ciso', 'observer']);
        return sendJson(res, 200, {
          verification: verifyAuditChain(store.state.auditLog),
          entries: store.state.auditLog.slice(-100)
        });
      }

      // Exporters (UTF-8 BOM CSV + A4 HTML Audit Pack)
      if (method === 'GET' && pathname === '/api/v1/exports/reports.csv') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        return sendText(res, 200, exportReportsCsv(store.state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bountyforge-reports.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/payouts.csv') {
        requireAuth(req, ['ciso', 'finance', 'observer']);
        return sendText(res, 200, exportPayoutsCsv(store.state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bountyforge-payouts.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/audit.csv') {
        requireAuth(req, ['ciso', 'observer']);
        return sendText(res, 200, exportAuditCsv(store.state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="bountyforge-audit.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/v1/exports/executive-pack.html') {
        requireAuth(req, ['ciso', 'triage_lead', 'finance', 'observer']);
        return sendText(res, 200, renderExecutiveA4PackHtml(store.state), 'text/html; charset=utf-8');
      }

      return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
    } catch (err) {
      const status = Number(err.statusCode || 500);
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR'
      });
    }
  });

  server.on('close', () => sseHub.closeAll());

  return { server, store, sseHub, seedInfo };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4063);
  const statePath = process.env.BOUNTYFORGE_STATE || path.join(__dirname, '..', 'data', 'bountyforge-state.json');
  const { server, seedInfo } = createServer({ statePath, seed: true });
  server.listen(port, '127.0.0.1', () => {
    console.log(`[BountyForge] Listening on http://127.0.0.1:${port}`);
    if (seedInfo && seedInfo.demoKeys) {
      console.log(`[BountyForge] Demo Admin Key Prefix: ${seedInfo.demoKeys.admin.slice(0, 14)}...`);
    }
  });
}

module.exports = { createServer };
