'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { StateStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { seedDemoData } = require('./seed');
const {
  SECURITY_HEADERS,
  genId,
  nowIso,
  sanitizeObject,
  getPublicJwks,
  rotateSigningKey,
  verifyCertificateToken,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  revokePortalJti,
  scanSecretsInText,
  createApiKey,
  authenticateApiKey,
  hasRole,
  appendAudit,
  verifyAuditChain
} = require('./security');
const {
  lintCompPlan,
  createCompPlan,
  createRep,
  acknowledgePlan,
  ingestDeal,
  simulateDeal,
  recordClawback,
  getRepAttainmentSummary
} = require('./commission-engine');
const {
  createAsc606ScheduleForDeal,
  postMonthlyAmortization,
  reverseAsc606ForClawback,
  getTrialBalance,
  generatePayrollRun
} = require('./accounting-engine');
const {
  fileDispute,
  resolveDispute,
  approveAndLockPayrollRun,
  requestWaiver,
  decideWaiver,
  setFreeze,
  evaluatePayrollGate
} = require('./governance-engine');
const { runComplianceRadarSweep } = require('./radar-engine');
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
const {
  exportPayrollRegisterCsv,
  exportAsc606JournalCsv,
  exportDealsLedgerCsv,
  exportExecutiveAuditPackHtml,
  exportPrometheusMetrics,
  exportForensicBundle
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024;

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, Object.assign({}, SECURITY_HEADERS, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  }, extraHeaders));
  res.end(body);
}

function sendError(res, err) {
  const status = err && Number.isInteger(err.statusCode) ? err.statusCode : 500;
  sendJson(res, status, {
    error: err && err.message ? err.message : 'Internal server error',
    code: err && err.code ? err.code : 'INTERNAL_ERROR',
    details: err && err.details ? err.details : undefined
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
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
        if (err && err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        reject(Object.assign(new Error('Malformed JSON payload'), { statusCode: 400, code: 'MALFORMED_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filePath, contentType, extraHeaders = {}) {
  try {
    const data = fs.readFileSync(filePath);
    res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
      'Content-Type': contentType,
      'Content-Length': data.length
    }, extraHeaders));
    res.end(data);
  } catch {
    sendJson(res, 404, { error: 'Asset not found', code: 'ASSET_NOT_FOUND' });
  }
}

function createServer(options = {}) {
  const store = new StateStore(options.dataFile || null);
  const sseHub = new SseHub();
  const webhookOptions = { allowLocalhost: Boolean(options.allowLocalhostWebhooks) };
  const seedInfo = options.skipSeed ? { seeded: false, keys: {} } : seedDemoData(store.state);
  if (seedInfo.seeded) store.save();

  function requireAuth(req, allowedRoles) {
    const actor = authenticateApiKey(store.state, req.headers.authorization, req.headers['x-api-key']);
    if (!actor) {
      throw Object.assign(new Error('Authentication required'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    if (allowedRoles && !hasRole(actor, allowedRoles)) {
      throw Object.assign(new Error(`Role "${actor.role}" is not permitted for this action`), {
        statusCode: 403,
        code: 'FORBIDDEN'
      });
    }
    return actor;
  }

  function emitRealtime(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    dispatchWebhookEvent(store.state, eventName, payload, webhookOptions)
      .then(() => store.save())
      .catch(() => {});
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // Static UI & Public Assets
      if (method === 'GET' && pathname === '/') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'styles.css'), 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'app.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'widget.js'), 'application/javascript; charset=utf-8', {
          'Access-Control-Allow-Origin': '*'
        });
      }
      if (method === 'GET' && /^\/portal\/[a-zA-Z0-9_-]+$/.test(pathname)) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'), 'text/html; charset=utf-8');
      }

      // Public Health, JWKS, Public Summary & Metrics
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'CommishForge',
          version: '1.0.0',
          timestamp: nowIso()
        });
      }
      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getPublicJwks(store.state), {
          'Access-Control-Allow-Origin': '*'
        });
      }
      if (method === 'GET' && pathname === '/api/public/summary') {
        const currentPeriod = parsedUrl.searchParams.get('period') || '2026-12';
        const gate = evaluatePayrollGate(store.state, { period: currentPeriod });
        const tb = getTrialBalance(store.state);
        return sendJson(res, 200, {
          companyName: store.state.workspace.companyName,
          period: currentPeriod,
          activePlans: store.state.plans.filter((p) => p.status === 'active').length,
          activeReps: store.state.reps.filter((r) => r.status === 'active').length,
          payrollGateDecision: gate.decision,
          asc606Balanced: tb.balanced,
          globalFreeze: store.state.workspace.globalFreeze
        }, { 'Access-Control-Allow-Origin': '*' });
      }
      if (method === 'GET' && pathname === '/metrics') {
        const text = exportPrometheusMetrics(store.state);
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
          'Content-Length': Buffer.byteLength(text)
        }));
        return res.end(text);
      }

      // Live SSE Events Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Connection': 'keep-alive',
          'Cache-Control': 'no-cache'
        }));
        sseHub.addClient(res, actor.role === 'rep' ? { repId: actor.scopedRepId } : {});
        return;
      }

      // Dashboard Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        const period = parsedUrl.searchParams.get('period') || '2026-12';
        const visibleReps = actor.role === 'rep' && actor.scopedRepId
          ? store.state.reps.filter((r) => r.id === actor.scopedRepId)
          : store.state.reps;
        const attainment = visibleReps.map((r) => getRepAttainmentSummary(store.state, r.id, period));
        const tb = getTrialBalance(store.state);
        const gate = evaluatePayrollGate(store.state, { period });
        const audit = verifyAuditChain(store.state.auditLog);
        const totalBookedAcvCents = store.state.deals
          .filter((d) => d.period === period && d.status !== 'voided')
          .reduce((acc, d) => acc + d.acvCents, 0);
        const totalCommissionCents = store.state.deals
          .filter((d) => d.period === period && d.status !== 'voided')
          .reduce((acc, d) => acc + d.totalCommissionCents, 0);
        return sendJson(res, 200, {
          workspace: store.state.workspace,
          period,
          kpis: {
            activeReps: store.state.reps.filter((r) => r.status === 'active').length,
            activePlans: store.state.plans.filter((p) => p.status === 'active').length,
            periodDeals: store.state.deals.filter((d) => d.period === period).length,
            totalBookedAcvCents,
            totalCommissionCents,
            openDisputes: store.state.disputes.filter((d) => d.status === 'open' || d.status === 'under_review').length,
            payrollRunsCount: store.state.payrollRuns.length,
            asc606Balanced: tb.balanced,
            auditValid: audit.valid
          },
          gate,
          attainment
        });
      }

      // Plans
      if (method === 'GET' && pathname === '/api/plans') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        return sendJson(res, 200, { plans: store.state.plans, acknowledgments: store.state.planAcknowledgments });
      }
      if (method === 'POST' && pathname === '/api/plans/lint') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr']);
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintCompPlan(body));
      }
      if (method === 'POST' && pathname === '/api/plans') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const plan = createCompPlan(store.state, body, actor);
        store.save();
        emitRealtime('plan.created', { planId: plan.id, code: plan.code });
        return sendJson(res, 201, { plan });
      }
      if (method === 'POST' && pathname === '/api/plans/acknowledge') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep']);
        const body = await readJsonBody(req);
        if (actor.role === 'rep' && actor.scopedRepId && body.repId !== actor.scopedRepId) {
          throw Object.assign(new Error('Rep can only acknowledge their own comp plan'), { statusCode: 403, code: 'FORBIDDEN' });
        }
        const ack = acknowledgePlan(store.state, body, actor);
        store.save();
        emitRealtime('plan.acknowledged', { repId: ack.repId, planId: ack.planId, certId: ack.certId });
        return sendJson(res, 201, { acknowledgment: ack });
      }

      // Reps
      if (method === 'GET' && pathname === '/api/reps') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        const period = parsedUrl.searchParams.get('period') || '2026-12';
        const reps = actor.role === 'rep' && actor.scopedRepId
          ? store.state.reps.filter((r) => r.id === actor.scopedRepId)
          : store.state.reps;
        const enriched = reps.map((r) => Object.assign({}, r, { summary: getRepAttainmentSummary(store.state, r.id, period) }));
        return sendJson(res, 200, { reps: enriched });
      }
      if (method === 'POST' && pathname === '/api/reps') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const rep = createRep(store.state, body, actor);
        store.save();
        emitRealtime('rep.created', { repId: rep.id, email: rep.email });
        return sendJson(res, 201, { rep });
      }

      // Deals & What-If Simulator
      if (method === 'GET' && pathname === '/api/deals') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        const period = parsedUrl.searchParams.get('period');
        let deals = store.state.deals.filter((d) => !period || d.period === period);
        if (actor.role === 'rep' && actor.scopedRepId) {
          deals = deals
            .filter((d) => d.allocations.some((a) => a.repId === actor.scopedRepId))
            .map((d) => Object.assign({}, d, {
              allocations: d.allocations.filter((a) => a.repId === actor.scopedRepId)
            }));
        }
        return sendJson(res, 200, { deals });
      }
      if (method === 'POST' && pathname === '/api/deals') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const result = ingestDeal(store.state, body, actor);
        let asc606Schedule = null;
        if (!result.deduplicated && body.capitalizeAsc606 !== false) {
          asc606Schedule = createAsc606ScheduleForDeal(store.state, result.deal, actor);
        }
        store.save();
        if (!result.deduplicated) {
          emitRealtime('deal.ingested', { dealId: result.deal.id, period: result.deal.period, totalCommissionCents: result.deal.totalCommissionCents });
        }
        return sendJson(res, result.deduplicated ? 200 : 201, {
          deal: result.deal,
          deduplicated: result.deduplicated,
          asc606Schedule
        });
      }
      if (method === 'POST' && pathname === '/api/deals/simulate') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep']);
        const body = await readJsonBody(req);
        if (actor.role === 'rep' && actor.scopedRepId && body.repId !== actor.scopedRepId) {
          throw Object.assign(new Error('Rep can only simulate deals for themselves'), { statusCode: 403, code: 'FORBIDDEN' });
        }
        const simulation = simulateDeal(store.state, body);
        return sendJson(res, 200, { simulation });
      }

      // Clawbacks
      if (method === 'GET' && pathname === '/api/clawbacks') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        let clawbacks = store.state.clawbacks;
        if (actor.role === 'rep' && actor.scopedRepId) {
          clawbacks = clawbacks
            .filter((c) => c.repDeductions.some((d) => d.repId === actor.scopedRepId))
            .map((c) => Object.assign({}, c, {
              repDeductions: c.repDeductions.filter((d) => d.repId === actor.scopedRepId)
            }));
        }
        return sendJson(res, 200, { clawbacks });
      }
      if (method === 'POST' && pathname === '/api/clawbacks') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const clawback = recordClawback(store.state, body, actor);
        const reversalJournal = reverseAsc606ForClawback(store.state, clawback, actor);
        store.save();
        emitRealtime('clawback.recorded', { clawbackId: clawback.id, dealId: clawback.dealId, totalClawbackCents: clawback.totalClawbackCents });
        return sendJson(res, 201, { clawback, reversalJournal });
      }

      // Payroll Runs & Statements
      if (method === 'GET' && pathname === '/api/payroll/runs') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'observer']);
        return sendJson(res, 200, { runs: store.state.payrollRuns });
      }
      if (method === 'POST' && pathname === '/api/payroll/runs') {
        const actor = requireAuth(req, ['admin', 'revops', 'cfo']);
        const body = await readJsonBody(req);
        const result = generatePayrollRun(store.state, body, actor);
        store.save();
        emitRealtime('payroll.generated', { runId: result.run.id, period: result.run.period, totalNetPayoutCents: result.run.totalNetPayoutCents });
        return sendJson(res, 201, result);
      }
      const approveMatch = pathname.match(/^\/api\/payroll\/runs\/([^/]+)\/approve$/);
      if (method === 'POST' && approveMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const run = approveAndLockPayrollRun(store.state, approveMatch[1], actor);
        store.save();
        emitRealtime('payroll.locked', { runId: run.id, period: run.period, certId: run.certId });
        return sendJson(res, 200, { run });
      }
      if (method === 'GET' && pathname === '/api/statements') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        const period = parsedUrl.searchParams.get('period');
        let stmts = store.state.statements.filter((s) => !period || s.period === period);
        if (actor.role === 'rep' && actor.scopedRepId) {
          stmts = stmts.filter((s) => s.repId === actor.scopedRepId);
        }
        return sendJson(res, 200, { statements: stmts });
      }

      // ASC 606 Capitalization, Amortization & Trial Balance
      if (method === 'GET' && pathname === '/api/asc606/schedules') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'observer']);
        return sendJson(res, 200, {
          schedules: store.state.asc606Schedules,
          trialBalance: getTrialBalance(store.state),
          journalEntries: store.state.journalEntries
        });
      }
      if (method === 'POST' && pathname === '/api/asc606/amortize') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const result = postMonthlyAmortization(store.state, body.period, actor);
        store.save();
        emitRealtime('asc606.amortized', { period: result.period, totalAmortizedCents: result.totalAmortizedCents });
        return sendJson(res, 200, result);
      }

      // Disputes
      if (method === 'GET' && pathname === '/api/disputes') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep', 'observer']);
        let disputes = store.state.disputes;
        if (actor.role === 'rep' && actor.scopedRepId) {
          disputes = disputes.filter((d) => d.repId === actor.scopedRepId);
        }
        return sendJson(res, 200, { disputes });
      }
      if (method === 'POST' && pathname === '/api/disputes') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'rep']);
        const body = await readJsonBody(req);
        if (actor.role === 'rep' && actor.scopedRepId && body.repId !== actor.scopedRepId) {
          throw Object.assign(new Error('Rep can only file disputes for themselves'), { statusCode: 403, code: 'FORBIDDEN' });
        }
        const dispute = fileDispute(store.state, body, actor);
        store.save();
        emitRealtime('dispute.filed', { disputeId: dispute.id, repId: dispute.repId, severity: dispute.severity });
        return sendJson(res, 201, { dispute });
      }
      const resolveDisputeMatch = pathname.match(/^\/api\/disputes\/([^/]+)\/resolve$/);
      if (method === 'POST' && resolveDisputeMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const dispute = resolveDispute(store.state, resolveDisputeMatch[1], body, actor);
        store.save();
        emitRealtime('dispute.resolved', { disputeId: dispute.id, status: dispute.status, adjustmentCents: dispute.adjustmentCents });
        return sendJson(res, 200, { dispute });
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'observer']);
        return sendJson(res, 200, { waivers: store.state.waivers });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr']);
        const body = await readJsonBody(req);
        const waiver = requestWaiver(store.state, body, actor);
        store.save();
        return sendJson(res, 201, { waiver });
      }
      const decideWaiverMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/decide$/);
      if (method === 'POST' && decideWaiverMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const waiver = decideWaiver(store.state, decideWaiverMatch[1], body.decision, actor);
        store.save();
        emitRealtime('waiver.decided', { waiverId: waiver.id, status: waiver.status, certId: waiver.certId });
        return sendJson(res, 200, { waiver });
      }

      // Freeze & Payroll Readiness Gate
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const freeze = setFreeze(store.state, body, actor);
        store.save();
        emitRealtime('governance.freeze', freeze);
        return sendJson(res, 200, { freeze });
      }
      if (method === 'POST' && pathname === '/api/gate/evaluate') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'observer']);
        const body = await readJsonBody(req);
        const gate = evaluatePayrollGate(store.state, body);
        return sendJson(res, gate.passed ? 200 : 409, gate);
      }

      // Radar Sweep
      if (method === 'GET' && pathname === '/api/radar/alerts') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'observer']);
        return sendJson(res, 200, { alerts: store.state.radarAlerts });
      }
      if (method === 'POST' && pathname === '/api/radar/sweep') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const result = runComplianceRadarSweep(store.state, body, actor);
        store.save();
        emitRealtime('radar.swept', { postureScore: result.postureScore, findingsCount: result.findingsCount });
        return sendJson(res, 200, result);
      }

      // Vault
      if (method === 'GET' && pathname === '/api/vault/documents') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'observer']);
        return sendJson(res, 200, {
          activeKekId: store.state.crypto.activeKekId,
          documents: store.state.vaultDocuments.map(sanitizeVaultMeta)
        });
      }
      if (method === 'POST' && pathname === '/api/vault/documents') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const document = storeVaultDocument(store.state, body, actor);
        store.save();
        return sendJson(res, 201, { document });
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const result = rotateVaultKek(store.state, actor);
        store.save();
        return sendJson(res, 200, result);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vaultDecryptMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const result = decryptVaultDocument(store.state, vaultDecryptMatch[1], body.reason, actor);
        store.save();
        return sendJson(res, 200, result);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const document = setLegalHold(store.state, vaultHoldMatch[1], body.enabled, body.reason, actor);
        store.save();
        return sendJson(res, 200, { document });
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/documents\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const body = await readJsonBody(req);
        const document = shredVaultDocument(store.state, vaultShredMatch[1], body.reason, actor);
        store.save();
        return sendJson(res, 200, { document });
      }

      // Rep Portals (Admin Management + Zero-Leakage Rep Self-Service)
      if (method === 'GET' && pathname === '/api/portals') {
        requireAuth(req, ['admin', 'cfo', 'revops']);
        const portals = store.state.repPortals.map((p) => ({
          id: p.id,
          slug: p.slug,
          repId: p.repId,
          repName: p.repName,
          repEmail: p.repEmail,
          active: p.active,
          createdAt: p.createdAt
        }));
        return sendJson(res, 200, { portals });
      }
      if (method === 'POST' && pathname === '/api/portals') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const rep = store.state.reps.find((r) => r.id === body.repId);
        if (!rep) throw Object.assign(new Error('Rep not found'), { statusCode: 404, code: 'REP_NOT_FOUND' });
        const slug = String(body.slug || `${rep.fullName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-comp`).replace(/[^a-z0-9-]/g, '');
        if (!slug || store.state.repPortals.some((p) => p.slug === slug)) {
          throw Object.assign(new Error('Portal slug is empty or already exists'), { statusCode: 409, code: 'PORTAL_SLUG_EXISTS' });
        }
        const pin = String(body.pin || '');
        if (pin.length < 4) throw Object.assign(new Error('PIN must be at least 4 characters'), { statusCode: 400, code: 'INVALID_PIN' });
        const portal = {
          id: genId('prt'),
          slug,
          repId: rep.id,
          repName: rep.fullName,
          repEmail: rep.email,
          pinHash: hashPin(pin),
          active: true,
          createdAt: nowIso()
        };
        store.state.repPortals.push(portal);
        appendAudit(store.state, {
          action: 'portal.created',
          actor,
          resourceType: 'rep_portal',
          resourceId: portal.id,
          details: { slug, repId: rep.id }
        });
        store.save();
        return sendJson(res, 201, {
          portal: { id: portal.id, slug: portal.slug, repId: portal.repId, repName: portal.repName, active: portal.active }
        });
      }

      const portalAuthMatch = pathname.match(/^\/api\/portal\/([^/]+)\/auth$/);
      if (method === 'POST' && portalAuthMatch) {
        const slug = portalAuthMatch[1];
        const portal = store.state.repPortals.find((p) => p.slug === slug && p.active);
        if (!portal) throw Object.assign(new Error('Portal not found'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
        const body = await readJsonBody(req);
        if (!verifyPin(body.pin, portal.pinHash)) {
          throw Object.assign(new Error('Invalid portal PIN'), { statusCode: 401, code: 'INVALID_PORTAL_PIN' });
        }
        const issued = issuePortalToken(store.state, slug, portal.repId, 3600);
        store.save();
        return sendJson(res, 200, {
          token: issued.token,
          jti: issued.jti,
          expiresAt: issued.expiresAt,
          repName: portal.repName
        });
      }

      const portalActionMatch = pathname.match(/^\/api\/portal\/([^/]+)\/(overview|simulate|acknowledge|disputes|revoke)$/);
      if (portalActionMatch) {
        const slug = portalActionMatch[1];
        const subAction = portalActionMatch[2];
        const portal = store.state.repPortals.find((p) => p.slug === slug && p.active);
        if (!portal) throw Object.assign(new Error('Portal not found'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });

        const authHeader = req.headers.authorization || '';
        const rawTok = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
        const verified = verifyPortalToken(store.state, rawTok, slug);
        if (!verified.valid) {
          throw Object.assign(new Error(`Portal authentication failed: ${verified.code}`), {
            statusCode: 401,
            code: verified.code
          });
        }

        const repId = verified.payload.repId;
        const rep = store.state.reps.find((r) => r.id === repId);
        if (!rep) throw Object.assign(new Error('Rep not found'), { statusCode: 404, code: 'REP_NOT_FOUND' });

        if (method === 'GET' && subAction === 'overview') {
          const period = parsedUrl.searchParams.get('period') || '2026-12';
          const plan = store.state.plans.find((p) => p.id === rep.planId);
          const summary = getRepAttainmentSummary(store.state, repId, period);
          // Strict Zero-Leakage: ONLY this rep's statements, deal allocations, clawbacks, and disputes
          const myStatements = store.state.statements.filter((s) => s.repId === repId);
          const myDeals = store.state.deals
            .filter((d) => d.allocations.some((a) => a.repId === repId))
            .map((d) => ({
              id: d.id,
              customerName: d.customerName,
              period: d.period,
              closeDate: d.closeDate,
              termMonths: d.termMonths,
              status: d.status,
              myAllocation: d.allocations.find((a) => a.repId === repId)
            }));
          const myDisputes = store.state.disputes.filter((d) => d.repId === repId);
          return sendJson(res, 200, {
            companyName: store.state.workspace.companyName,
            rep: {
              id: rep.id,
              fullName: rep.fullName,
              email: rep.email,
              roleTitle: rep.roleTitle,
              territory: rep.territory,
              periodQuotaCents: rep.periodQuotaCents,
              recoverableDrawBalanceCents: rep.recoverableDrawBalanceCents,
              clawbackCarryForwardCents: rep.clawbackCarryForwardCents
            },
            plan: plan ? {
              id: plan.id,
              code: plan.code,
              name: plan.name,
              model: plan.model,
              tiers: plan.tiers,
              baseRateBps: plan.baseRateBps,
              multiYearMinMonths: plan.multiYearMinMonths,
              multiYearKickerBps: plan.multiYearKickerBps,
              spiffNewLogoCents: plan.spiffNewLogoCents,
              clawbackWindowDays: plan.clawbackWindowDays
            } : null,
            summary,
            statements: myStatements,
            deals: myDeals,
            disputes: myDisputes
          });
        }
        if (method === 'POST' && subAction === 'simulate') {
          const body = await readJsonBody(req);
          const simulation = simulateDeal(store.state, Object.assign({}, body, { repId }));
          return sendJson(res, 200, { simulation });
        }
        if (method === 'POST' && subAction === 'acknowledge') {
          const ack = acknowledgePlan(store.state, { repId, planId: rep.planId }, { email: rep.email, role: 'rep' });
          store.save();
          return sendJson(res, 201, { acknowledgment: ack });
        }
        if (method === 'POST' && subAction === 'disputes') {
          const body = await readJsonBody(req);
          const dispute = fileDispute(store.state, Object.assign({}, body, { repId }), { email: rep.email, role: 'rep' });
          store.save();
          return sendJson(res, 201, { dispute });
        }
        if (method === 'POST' && subAction === 'revoke') {
          revokePortalJti(store.state, verified.payload.jti);
          store.save();
          return sendJson(res, 200, { revoked: true, jti: verified.payload.jti });
        }
      }

      // Admin Revoke Portal JTI
      if (method === 'POST' && pathname === '/api/portals/revoke-token') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        revokePortalJti(store.state, body.jti);
        appendAudit(store.state, {
          action: 'portal.token_revoked',
          actor,
          resourceType: 'portal_token',
          resourceId: String(body.jti || '')
        });
        store.save();
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // Keys, JWKS Rotation, Certificates & Secret Scanner
      if (method === 'POST' && pathname === '/api/crypto/rotate-signing-key') {
        const actor = requireAuth(req, ['admin', 'cfo']);
        const rotated = rotateSigningKey(store.state);
        appendAudit(store.state, {
          action: 'crypto.signing_key_rotated',
          actor,
          resourceType: 'jwks',
          resourceId: rotated.activeKid,
          details: rotated
        });
        store.save();
        return sendJson(res, 200, rotated);
      }
      if (method === 'GET' && pathname === '/api/certificates') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'observer']);
        return sendJson(res, 200, { certificates: store.state.certificates });
      }
      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, verifyCertificateToken(body.token, getPublicJwks(store.state)));
      }
      if (method === 'POST' && pathname === '/api/security/scan') {
        requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const findings = scanSecretsInText(body.text || '');
        return sendJson(res, 200, { clean: findings.length === 0, findings });
      }
      if (method === 'GET' && pathname === '/api/keys') {
        requireAuth(req, ['admin']);
        return sendJson(res, 200, {
          keys: store.state.apiKeys.map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            actorEmail: k.actorEmail,
            scopedRepId: k.scopedRepId,
            keyPrefix: k.keyPrefix,
            active: k.active,
            createdAt: k.createdAt
          }))
        });
      }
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
        return sendJson(res, 201, {
          key: {
            id: created.record.id,
            name: created.record.name,
            role: created.record.role,
            keyPrefix: created.record.keyPrefix,
            rawKey: created.rawKey
          }
        });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, ['admin', 'cfo', 'revops']);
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
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const hook = registerWebhook(store.state, body, actor, webhookOptions);
        store.save();
        return sendJson(res, 201, { webhook: hook });
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const rotated = rotateWebhookSecret(store.state, whRotateMatch[1], actor);
        store.save();
        return sendJson(res, 200, rotated);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const delivery = await replayDelivery(store.state, whReplayMatch[1], actor, webhookOptions);
        store.save();
        return sendJson(res, 200, { delivery });
      }
      if (method === 'POST' && pathname === '/api/webhooks/test') {
        const actor = requireAuth(req, ['admin', 'cfo', 'revops']);
        const body = await readJsonBody(req);
        const deliveries = await dispatchWebhookEvent(
          store.state,
          String(body.event || 'commishforge.test'),
          { triggeredBy: actor.email, timestamp: nowIso() },
          webhookOptions
        );
        store.save();
        return sendJson(res, 200, { deliveries });
      }

      // Exports & Audit
      if (method === 'GET' && pathname === '/api/exports/payroll.csv') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'observer']);
        const buf = exportPayrollRegisterCsv(store.state, parsedUrl.searchParams.get('period'));
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="commishforge-payroll-register.csv"',
          'Content-Length': buf.length
        }));
        return res.end(buf);
      }
      if (method === 'GET' && pathname === '/api/exports/asc606.csv') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'observer']);
        const buf = exportAsc606JournalCsv(store.state, parsedUrl.searchParams.get('period'));
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="commishforge-asc606-journal.csv"',
          'Content-Length': buf.length
        }));
        return res.end(buf);
      }
      if (method === 'GET' && pathname === '/api/exports/deals.csv') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'sales_mgr', 'observer']);
        const buf = exportDealsLedgerCsv(store.state, parsedUrl.searchParams.get('period'));
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="commishforge-deals-ledger.csv"',
          'Content-Length': buf.length
        }));
        return res.end(buf);
      }
      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'observer']);
        const html = exportExecutiveAuditPackHtml(store.state, parsedUrl.searchParams.get('period'));
        res.writeHead(200, Object.assign({}, SECURITY_HEADERS, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(html)
        }));
        return res.end(html);
      }
      if (method === 'GET' && pathname === '/api/exports/forensic.json') {
        requireAuth(req, ['admin', 'cfo', 'observer']);
        return sendJson(res, 200, exportForensicBundle(store.state));
      }
      if (method === 'GET' && pathname === '/api/audit') {
        requireAuth(req, ['admin', 'cfo', 'revops', 'observer']);
        return sendJson(res, 200, {
          verification: verifyAuditChain(store.state.auditLog),
          entries: store.state.auditLog.slice(-100)
        });
      }

      sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND', path: pathname });
    } catch (err) {
      sendError(res, err);
    }
  });

  server.on('close', () => {
    sseHub.closeAll();
  });

  return { server, store, sseHub, seedInfo };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4062);
  const dataFile = process.env.COMMISHFORGE_DATA || path.join(__dirname, '..', 'data', 'commishforge-state.json');
  const { server, seedInfo } = createServer({ dataFile });
  server.listen(port, '127.0.0.1', () => {
    console.log(`CommishForge listening on http://127.0.0.1:${port}`);
    if (seedInfo.seeded) {
      console.log('Seeded Demo API Keys:', JSON.stringify(seedInfo.keys, null, 2));
      console.log('Demo Rep Portal: http://127.0.0.1:' + port + '/portal/maya-chen-comp (PIN: 620606)');
    }
  });
}

module.exports = { createServer };
