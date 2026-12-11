'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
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
const { StateStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { computeTaxYearCalculation } = require('./tax-engine');
const {
  createTaxYear,
  createProject,
  updateProjectFourPartTest,
  addTimeAllocation,
  addExpense,
  addEvidenceItem,
  createGrant,
  lintTaxYear
} = require('./ledger-engine');
const {
  evaluateFilingGate,
  reconcilePayroll,
  certifyTaxYearStudy,
  requestWaiver,
  approveWaiver,
  issuePostureCertificate,
  createCpaPortal,
  sanitizePortalMeta,
  authenticateCpaPortal,
  revokeCpaPortalSessions,
  getZeroLeakagePortalData,
  addPortalAuditorNote
} = require('./governance-engine');
const { runComplianceRadarSweep } = require('./radar-engine');
const {
  sanitizeVaultMeta,
  storeVaultDocument,
  decryptVaultDocument,
  setVaultLegalHold,
  shredVaultDocument,
  rotateVaultKek
} = require('./vault-engine');
const {
  registerWebhook,
  rotateWebhookSecret,
  dispatchEvent,
  replayDelivery
} = require('./webhook-engine');
const {
  exportQreBreakdownCsv,
  exportSectionGProjectsCsv,
  exportGrantsCsv,
  exportAuditLogCsv,
  exportForm6765Json,
  exportAuditDossierHtml,
  exportPrometheusMetrics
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

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, Object.assign({}, SECURITY_HEADERS, { 'Content-Type': 'application/json; charset=utf-8' }, extraHeaders));
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(statusCode, Object.assign({}, SECURITY_HEADERS, { 'Content-Type': contentType }, extraHeaders));
  res.end(text);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body exceeds 1MB limit'), { statusCode: 413, code: 'BODY_TOO_LARGE' }));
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
        if (err && err.code === 'NESTING_LIMIT') return reject(err);
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(res, filePath, customHeaders = {}) {
  if (!fs.existsSync(filePath)) {
    return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
  }
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, Object.assign({}, SECURITY_HEADERS, { 'Content-Type': contentType }, customHeaders));
  res.end(buf);
}

function createGrantForgeServer(options = {}) {
  const store = new StateStore(options.stateFile || process.env.GRANTFORGE_STATE_FILE || null);
  const sseHub = new SseHub();
  const allowLocalhostWebhooks = Boolean(options.allowLocalhostWebhooks || process.env.GRANTFORGE_ALLOW_LOCALHOST_WEBHOOKS === '1');
  const webhookOpts = { allowLocalhost: allowLocalhostWebhooks };

  let bootstrapKeys = {};
  if (options.seed !== false) {
    const seeded = seedDemoWorkspace(store.state);
    bootstrapKeys = seeded.bootstrapKeys || {};
    store.save();
  }

  function requireAuth(req, allowedRoles = null) {
    const actor = authenticateApiKey(store.state, req.headers.authorization, req.headers['x-api-key']);
    if (!actor) {
      throw Object.assign(new Error('Valid Bearer token or X-Api-Key header is required'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    if (allowedRoles && !hasRole(actor, allowedRoles)) {
      throw Object.assign(new Error(`Role "${actor.role}" lacks required permission (${allowedRoles.join(', ')})`), {
        statusCode: 403,
        code: 'FORBIDDEN'
      });
    }
    return actor;
  }

  function emitLive(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    dispatchEvent(store.state, eventName, payload, webhookOpts).then(() => store.save()).catch(() => {});
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static & Public Routes
      if (method === 'GET' && pathname === '/') {
        return serveStatic(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && pathname.startsWith('/portal/') && !pathname.startsWith('/portal/api')) {
        return serveStatic(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/styles.css', '/widget.js'].includes(pathname)) {
        const extra = pathname === '/widget.js' ? { 'Access-Control-Allow-Origin': '*' } : {};
        return serveStatic(res, path.join(PUBLIC_DIR, pathname.slice(1)), extra);
      }

      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'grantforge',
          version: '1.0.0',
          organizationName: store.state.workspace.organizationName,
          taxYearsCount: store.state.taxYears.length,
          auditChainValid: verifyAuditChain(store.state.auditLog).valid
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getPublicJwks(store.state), { 'Access-Control-Allow-Origin': '*' });
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const years = store.state.taxYears.map((ty) => {
          const calc = computeTaxYearCalculation(store.state, ty.id);
          return {
            fiscalYear: ty.fiscalYear,
            jurisdiction: ty.jurisdiction,
            status: ty.status,
            sectionGCompliant: calc.sectionG.compliant,
            certified: ty.status === 'CERTIFIED_LOCKED'
          };
        });
        return sendJson(
          res,
          200,
          {
            organizationName: store.state.workspace.organizationName,
            jurisdiction: store.state.workspace.primaryJurisdiction,
            auditReady: years.some((y) => y.sectionGCompliant),
            certifiedYearsCount: years.filter((y) => y.certified).length,
            trackedYearsCount: years.length,
            years
          },
          { 'Access-Control-Allow-Origin': '*' }
        );
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const result = verifyCertificateToken(body.token, getPublicJwks(store.state));
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(store.state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Zero-Leakage CPA Audit Portal Public Endpoints (PIN -> GFAP1 Bearer)
      const portalAuthMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/auth$/);
      if (method === 'POST' && portalAuthMatch) {
        const body = await readJsonBody(req);
        const session = authenticateCpaPortal(store.state, portalAuthMatch[1], body.pin);
        store.save();
        return sendJson(res, 200, session);
      }

      const portalDataMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/data$/);
      if (method === 'GET' && portalDataMatch) {
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const data = getZeroLeakagePortalData(store.state, portalDataMatch[1], token);
        return sendJson(res, 200, data);
      }

      const portalNoteMatch = pathname.match(/^\/api\/portal\/([a-z0-9-]+)\/notes$/);
      if (method === 'POST' && portalNoteMatch) {
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const body = await readJsonBody(req);
        const note = addPortalAuditorNote(store.state, portalNoteMatch[1], token, body);
        store.save();
        emitLive('portal.auditor_note_submitted', { slug: portalNoteMatch[1], verdict: note.verdict });
        return sendJson(res, 201, note);
      }

      // Idempotency replay check for authenticated mutating calls
      const idemKey = req.headers['idempotency-key'] ? String(req.headers['idempotency-key']).trim() : '';
      if (idemKey && ['POST', 'PUT', 'PATCH'].includes(method)) {
        const cached = store.state.idempotencyKeys[idemKey];
        if (cached) {
          return sendJson(res, cached.statusCode, cached.body, { 'X-Idempotent-Replay': 'true' });
        }
      }

      function saveIdem(statusCode, body) {
        if (idemKey) {
          store.state.idempotencyKeys[idemKey] = { statusCode, body, savedAt: new Date().toISOString() };
        }
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/events') {
        requireAuth(req);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          'X-Content-Type-Options': 'nosniff'
        });
        sseHub.addClient(res, { taxYearId: urlObj.searchParams.get('taxYearId') || null });
        return;
      }

      // Overview & Workspace
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req);
        const taxYearId = urlObj.searchParams.get('taxYearId') || (store.state.taxYears[0] && store.state.taxYears[0].id);
        const activeCalc = taxYearId ? computeTaxYearCalculation(store.state, taxYearId) : null;
        const activeGate = taxYearId ? evaluateFilingGate(store.state, taxYearId) : null;
        return sendJson(res, 200, {
          workspace: store.state.workspace,
          actor,
          taxYears: store.state.taxYears,
          activeTaxYearId: taxYearId,
          calculation: activeCalc,
          filingGate: activeGate,
          radarAlerts: store.state.radarAlerts,
          certificatesCount: store.state.certificates.length,
          vaultDocumentsCount: store.state.vaultDocuments.filter((d) => !d.shredded).length,
          portalsCount: store.state.cpaPortals.length,
          auditChain: verifyAuditChain(store.state.auditLog)
        });
      }

      if (method === 'POST' && pathname === '/api/workspace/freeze') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        store.state.workspace.globalFreeze = Boolean(body.frozen);
        store.state.workspace.globalFreezeReason = body.frozen ? String(body.reason || 'CFO global filing hold').slice(0, 200) : null;
        appendAudit(store.state, {
          action: 'workspace.freeze_updated',
          actor,
          resourceType: 'workspace',
          resourceId: 'global',
          details: { globalFreeze: store.state.workspace.globalFreeze, reason: store.state.workspace.globalFreezeReason }
        });
        store.save();
        emitLive('workspace.freeze_updated', { globalFreeze: store.state.workspace.globalFreeze });
        return sendJson(res, 200, { workspace: store.state.workspace });
      }

      // API Keys & JWKS
      if (method === 'GET' && pathname === '/api/api-keys') {
        requireAuth(req, ['admin', 'cfo']);
        return sendJson(res, 200, {
          apiKeys: store.state.apiKeys.map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            actorEmail: k.actorEmail,
            keyPrefix: k.keyPrefix,
            active: k.active,
            createdAt: k.createdAt
          }))
        });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        const actor = requireAuth(req, ['admin']);
        const body = await readJsonBody(req);
        const created = createApiKey(store.state, body);
        appendAudit(store.state, {
          action: 'api_key.created',
          actor,
          resourceType: 'api_key',
          resourceId: created.record.id,
          details: { role: created.record.role, actorEmail: created.record.actorEmail }
        });
        store.save();
        return sendJson(res, 201, {
          id: created.record.id,
          role: created.record.role,
          actorEmail: created.record.actorEmail,
          keyPrefix: created.record.keyPrefix,
          apiKey: created.rawKey
        });
      }

      if (method === 'POST' && pathname === '/api/keys/rotate-signing') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const rot = rotateSigningKey(store.state);
        appendAudit(store.state, {
          action: 'crypto.signing_key_rotated',
          actor,
          resourceType: 'jwks',
          resourceId: rot.activeKid,
          details: rot
        });
        store.save();
        return sendJson(res, 200, rot);
      }

      // Tax Years & Calculations
      if (method === 'GET' && pathname === '/api/tax-years') {
        requireAuth(req);
        const items = store.state.taxYears.map((ty) => {
          const calc = computeTaxYearCalculation(store.state, ty.id);
          return Object.assign({}, ty, {
            totalQreCents: calc.qre.totalQreCents,
            netCreditCents: calc.credit.netCreditCents,
            selectedMethod: calc.credit.selectedMethod
          });
        });
        return sendJson(res, 200, { taxYears: items });
      }

      if (method === 'POST' && pathname === '/api/tax-years') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const ty = createTaxYear(store.state, body, actor);
        saveIdem(201, ty);
        store.save();
        emitLive('tax_year.created', { taxYearId: ty.id, fiscalYear: ty.fiscalYear, jurisdiction: ty.jurisdiction });
        return sendJson(res, 201, ty);
      }

      const tyCalcMatch = pathname.match(/^\/api\/tax-years\/([^/]+)\/calculate$/);
      if (method === 'GET' && tyCalcMatch) {
        requireAuth(req);
        return sendJson(res, 200, computeTaxYearCalculation(store.state, tyCalcMatch[1]));
      }

      const tyLintMatch = pathname.match(/^\/api\/tax-years\/([^/]+)\/lint$/);
      if (method === 'GET' && tyLintMatch) {
        requireAuth(req);
        return sendJson(res, 200, lintTaxYear(store.state, tyLintMatch[1]));
      }

      const tyGateMatch = pathname.match(/^\/api\/tax-years\/([^/]+)\/filing-gate$/);
      if (method === 'GET' && tyGateMatch) {
        requireAuth(req);
        return sendJson(res, 200, evaluateFilingGate(store.state, tyGateMatch[1]));
      }

      const tyReconcileMatch = pathname.match(/^\/api\/tax-years\/([^/]+)\/reconcile-payroll$/);
      if (method === 'POST' && tyReconcileMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer']);
        const body = await readJsonBody(req);
        const rec = reconcilePayroll(store.state, tyReconcileMatch[1], body, actor);
        store.save();
        return sendJson(res, 200, rec);
      }

      const tyCertifyMatch = pathname.match(/^\/api\/tax-years\/([^/]+)\/certify$/);
      if (method === 'POST' && tyCertifyMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer']);
        const body = await readJsonBody(req);
        const result = certifyTaxYearStudy(store.state, tyCertifyMatch[1], body, actor);
        saveIdem(200, result);
        store.save();
        emitLive('tax_year.certified', {
          taxYearId: result.taxYear.id,
          fiscalYear: result.taxYear.fiscalYear,
          qreCertId: result.qreCert.certId,
          creditCertId: result.creditCert.certId
        });
        return sendJson(res, 200, result);
      }

      // Projects & 4-Part Test
      if (method === 'GET' && pathname === '/api/projects') {
        requireAuth(req);
        const tyFilter = urlObj.searchParams.get('taxYearId');
        const list = store.state.projects.filter((p) => !tyFilter || p.taxYearId === tyFilter);
        return sendJson(res, 200, { projects: list });
      }

      if (method === 'POST' && pathname === '/api/projects') {
        const actor = requireAuth(req, ['admin', 'cfo', 'eng_lead', 'grant_manager']);
        const body = await readJsonBody(req);
        const prj = createProject(store.state, body, actor);
        saveIdem(201, prj);
        store.save();
        emitLive('project.created', { taxYearId: prj.taxYearId, projectId: prj.id, code: prj.code });
        return sendJson(res, 201, prj);
      }

      const prjPatchMatch = pathname.match(/^\/api\/projects\/([^/]+)\/four-part-test$/);
      if (method === 'PATCH' && prjPatchMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'eng_lead', 'cpa_reviewer']);
        const body = await readJsonBody(req);
        const updated = updateProjectFourPartTest(store.state, prjPatchMatch[1], body, actor);
        store.save();
        return sendJson(res, 200, updated);
      }

      // Time Allocations (W-2 Wages)
      if (method === 'GET' && pathname === '/api/time-allocations') {
        requireAuth(req);
        const tyFilter = urlObj.searchParams.get('taxYearId');
        return sendJson(res, 200, {
          timeAllocations: store.state.timeAllocations.filter((t) => !tyFilter || t.taxYearId === tyFilter)
        });
      }

      if (method === 'POST' && pathname === '/api/time-allocations') {
        const actor = requireAuth(req, ['admin', 'cfo', 'eng_lead', 'grant_manager']);
        const body = await readJsonBody(req);
        const tlog = addTimeAllocation(store.state, body, actor);
        saveIdem(201, tlog);
        store.save();
        emitLive('qre.time_allocation_added', { taxYearId: tlog.taxYearId, id: tlog.id });
        return sendJson(res, 201, tlog);
      }

      // Non-Wage Expenses (Contractor / Supply / Cloud)
      if (method === 'GET' && pathname === '/api/expenses') {
        requireAuth(req);
        const tyFilter = urlObj.searchParams.get('taxYearId');
        return sendJson(res, 200, {
          expenses: store.state.expenses.filter((e) => !tyFilter || e.taxYearId === tyFilter)
        });
      }

      if (method === 'POST' && pathname === '/api/expenses') {
        const actor = requireAuth(req, ['admin', 'cfo', 'eng_lead', 'grant_manager']);
        const body = await readJsonBody(req);
        const exp = addExpense(store.state, body, actor);
        saveIdem(201, exp);
        store.save();
        emitLive('qre.expense_added', { taxYearId: exp.taxYearId, id: exp.id, category: exp.category });
        return sendJson(res, 201, exp);
      }

      // Contemporaneous Evidence
      if (method === 'GET' && pathname === '/api/evidence') {
        requireAuth(req);
        const tyFilter = urlObj.searchParams.get('taxYearId');
        return sendJson(res, 200, {
          evidenceItems: store.state.evidenceItems.filter((e) => !tyFilter || e.taxYearId === tyFilter)
        });
      }

      if (method === 'POST' && pathname === '/api/evidence') {
        const actor = requireAuth(req, ['admin', 'cfo', 'eng_lead', 'grant_manager', 'cpa_reviewer']);
        const body = await readJsonBody(req);
        const ev = addEvidenceItem(store.state, body, actor);
        saveIdem(201, ev);
        store.save();
        emitLive('evidence.recorded', { taxYearId: ev.taxYearId, id: ev.id, projectId: ev.projectId });
        return sendJson(res, 201, ev);
      }

      // SBIR / STTR Grants
      if (method === 'GET' && pathname === '/api/grants') {
        requireAuth(req);
        const tyFilter = urlObj.searchParams.get('taxYearId');
        const list = store.state.grants.filter((g) => !tyFilter || g.taxYearId === tyFilter);
        const enriched = list.map((g) => {
          const calc = computeTaxYearCalculation(store.state, g.taxYearId);
          const evalGrant = calc.grants.find((x) => x.grantId === g.id);
          return Object.assign({}, g, { evaluation: evalGrant });
        });
        return sendJson(res, 200, { grants: enriched });
      }

      if (method === 'POST' && pathname === '/api/grants') {
        const actor = requireAuth(req, ['admin', 'cfo', 'grant_manager']);
        const body = await readJsonBody(req);
        const grt = createGrant(store.state, body, actor);
        saveIdem(201, grt);
        store.save();
        emitLive('grant.created', { taxYearId: grt.taxYearId, grantId: grt.id, grantNumber: grt.grantNumber });
        return sendJson(res, 201, grt);
      }

      // Waivers & Certificates
      if (method === 'GET' && pathname === '/api/waivers') {
        requireAuth(req);
        return sendJson(res, 200, { waivers: store.state.waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, ['admin', 'cfo', 'eng_lead', 'grant_manager']);
        const body = await readJsonBody(req);
        const w = requestWaiver(store.state, body, actor);
        saveIdem(201, w);
        store.save();
        return sendJson(res, 201, w);
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer']);
        const result = approveWaiver(store.state, waiverApproveMatch[1], actor);
        store.save();
        emitLive('waiver.approved', { waiverId: result.waiver.id, certId: result.cert.certId });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/certificates') {
        requireAuth(req);
        return sendJson(res, 200, { certificates: store.state.certificates });
      }

      if (method === 'POST' && pathname === '/api/certificates/posture') {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer']);
        const cert = issuePostureCertificate(store.state, actor);
        store.save();
        return sendJson(res, 201, cert);
      }

      // Radar Sweep
      if (method === 'GET' && pathname === '/api/radar') {
        requireAuth(req);
        return sendJson(res, 200, { alerts: store.state.radarAlerts });
      }

      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer', 'eng_lead']);
        const resSweep = runComplianceRadarSweep(store.state, actor);
        store.save();
        emitLive('radar.swept', { totalAlerts: resSweep.totalAlerts });
        return sendJson(res, 200, resSweep);
      }

      // AES-256-GCM Encrypted Payroll & Technical Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requireAuth(req, ['admin', 'cfo', 'cpa_reviewer', 'auditor']);
        return sendJson(res, 200, {
          activeKekId: store.state.crypto.activeKekId,
          documents: store.state.vaultDocuments.map(sanitizeVaultMeta)
        });
      }

      if (method === 'POST' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer', 'grant_manager']);
        const body = await readJsonBody(req);
        const doc = storeVaultDocument(store.state, body, actor);
        store.save();
        return sendJson(res, 201, doc);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer']);
        const body = await readJsonBody(req);
        const out = decryptVaultDocument(store.state, vaultDecryptMatch[1], body.reason, actor);
        store.save();
        return sendJson(res, 200, out);
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'cpa_reviewer']);
        const body = await readJsonBody(req);
        const out = setVaultLegalHold(store.state, vaultHoldMatch[1], body.legalHold, body.reason, actor);
        store.save();
        return sendJson(res, 200, out);
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const out = shredVaultDocument(store.state, vaultShredMatch[1], body.reason, actor);
        store.save();
        return sendJson(res, 200, out);
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const out = rotateVaultKek(store.state, actor);
        store.save();
        return sendJson(res, 200, out);
      }

      // CPA Portals Admin Management
      if (method === 'GET' && pathname === '/api/cpa-portals') {
        requireAuth(req, ['admin', 'cfo', 'cpa_reviewer', 'auditor']);
        return sendJson(res, 200, { portals: store.state.cpaPortals.map(sanitizePortalMeta) });
      }

      if (method === 'POST' && pathname === '/api/cpa-portals') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const portal = createCpaPortal(store.state, body, actor);
        store.save();
        return sendJson(res, 201, portal);
      }

      const portalRevokeMatch = pathname.match(/^\/api\/cpa-portals\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const out = revokeCpaPortalSessions(store.state, portalRevokeMatch[1], body.jti || null, actor);
        store.save();
        return sendJson(res, 200, out);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, ['admin', 'cfo']);
        return sendJson(res, 200, {
          webhooks: store.state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdBy: w.createdBy,
            createdAt: w.createdAt
          })),
          deliveries: store.state.webhookDeliveries.slice(-50)
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const hook = registerWebhook(store.state, body, actor, webhookOpts);
        store.save();
        return sendJson(res, 201, hook);
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const out = rotateWebhookSecret(store.state, whRotateMatch[1], actor);
        store.save();
        return sendJson(res, 200, out);
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const out = await replayDelivery(store.state, whReplayMatch[1], actor, webhookOpts);
        store.save();
        return sendJson(res, 200, out);
      }

      // Exports (Form 6765 JSON, BOM CSVs, Printable A4 HTML Audit Defense Dossier)
      const expForm6765Match = pathname.match(/^\/api\/exports\/tax-years\/([^/]+)\/form-6765\.json$/);
      if (method === 'GET' && expForm6765Match) {
        requireAuth(req);
        return sendJson(res, 200, exportForm6765Json(store.state, expForm6765Match[1]));
      }

      const expQreCsvMatch = pathname.match(/^\/api\/exports\/tax-years\/([^/]+)\/qre\.csv$/);
      if (method === 'GET' && expQreCsvMatch) {
        requireAuth(req);
        return sendText(res, 200, exportQreBreakdownCsv(store.state, expQreCsvMatch[1]), 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="grantforge-qre-${expQreCsvMatch[1]}.csv"`
        });
      }

      const expSecGCsvMatch = pathname.match(/^\/api\/exports\/tax-years\/([^/]+)\/section-g\.csv$/);
      if (method === 'GET' && expSecGCsvMatch) {
        requireAuth(req);
        return sendText(res, 200, exportSectionGProjectsCsv(store.state, expSecGCsvMatch[1]), 'text/csv; charset=utf-8', {
          'Content-Disposition': `attachment; filename="grantforge-section-g-${expSecGCsvMatch[1]}.csv"`
        });
      }

      const expDossierMatch = pathname.match(/^\/api\/exports\/tax-years\/([^/]+)\/audit-dossier\.html$/);
      if (method === 'GET' && expDossierMatch) {
        requireAuth(req);
        return sendText(res, 200, exportAuditDossierHtml(store.state, expDossierMatch[1]), 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/grants.csv') {
        requireAuth(req);
        return sendText(res, 200, exportGrantsCsv(store.state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="grantforge-sbir-grants.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/exports/audit-log.csv') {
        requireAuth(req);
        return sendText(res, 200, exportAuditLogCsv(store.state), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="grantforge-audit-log.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/audit-log') {
        requireAuth(req);
        return sendJson(res, 200, {
          chain: verifyAuditChain(store.state.auditLog),
          entries: store.state.auditLog.slice(-100)
        });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `No route for ${method} ${pathname}` });
    } catch (err) {
      const status = err && Number.isInteger(err.statusCode) ? err.statusCode : 500;
      return sendJson(res, status, {
        error: err && err.code ? err.code : 'INTERNAL_ERROR',
        message: err && err.message ? err.message : 'Unexpected server error',
        blockers: err && err.blockers ? err.blockers : undefined
      });
    }
  });

  return {
    server,
    store,
    sseHub,
    bootstrapKeys,
    close() {
      sseHub.closeAll();
      return new Promise((resolve) => server.close(() => resolve()));
    }
  };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3064);
  const host = process.env.HOST || '127.0.0.1';
  const instance = createGrantForgeServer();
  instance.server.listen(port, host, () => {
    console.log(`[GrantForge] Listening on http://${host}:${port}`);
    if (instance.bootstrapKeys.admin) {
      console.log(`[GrantForge] Bootstrap Admin Key: ${instance.bootstrapKeys.admin}`);
      console.log(`[GrantForge] Bootstrap CPA Key:   ${instance.bootstrapKeys.cpa_reviewer}`);
    }
  });
}

module.exports = { createGrantForgeServer };
