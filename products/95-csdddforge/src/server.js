'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  ROLE_PERMISSIONS,
  assertNoPrototypePollution,
  hasPermission,
  canAccessMemberState,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyPortalToken,
  verifyAuditChain,
} = require('./security');
const {
  ADVERSE_IMPACT_RIGHTS,
  STAKEHOLDER_TYPES,
  SUPPLIER_TIERS,
  MANDATORY_CONTRACT_CLAUSES,
  validateLei,
  evaluateCompanyScope,
  lintSupplierContract,
  scoreAdverseImpact,
  evaluateClimateTransitionPlan,
} = require('./csddd-engine');
const {
  registerEntity,
  registerSupplier,
  updateSupplierContract,
  verifySupplier,
  disengageSupplier,
  registerAdverseImpact,
  updateImpactCap,
  verifyImpactRemediation,
  submitPublicGrievance,
  getAnonymousGrievanceStatus,
  postAnonymousGrievanceReply,
  updateGrievanceCase,
  sanitizeGrievance,
  registerClimatePlan,
  certifyClimatePlan,
  draftAnnualStatement,
  sealAnnualStatement,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleFreeze,
  evaluateCsdddGate,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalResponse,
  computeOverview,
} = require('./duediligence-engine');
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
  exportSuppliersCsv,
  exportImpactsCsv,
  exportGrievancesCsv,
  exportStatementXml,
  exportSupervisoryDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 2 * 1024 * 1024;

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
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
        const parseErr = new Error('Invalid JSON body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendRaw(res, status, contentType, bodyBufOrStr, extraHeaders = {}) {
  const buf = Buffer.isBuffer(bodyBufOrStr) ? bodyBufOrStr : Buffer.from(String(bodyBufOrStr), 'utf8');
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function extractActor(req) {
  const rawRole = String(req.headers['x-role'] || 'ADMIN').trim().toUpperCase();
  const role = ROLE_PERMISSIONS[rawRole] ? rawRole : 'AUDITOR';
  const id = String(req.headers['x-actor-id'] || `${role.toLowerCase()}_actor`).trim();
  const headerScope = req.headers['x-member-state-scope']
    ? String(req.headers['x-member-state-scope']).trim().toUpperCase()
    : null;
  const memberStateScope = role === 'DE_ENTITY_MGR' ? 'DE' : (headerScope || 'ALL');
  return { id, role, memberStateScope };
}

function requirePerm(actor, perm) {
  if (!hasPermission(actor.role, perm)) {
    const err = new Error(`Role "${actor.role}" lacks permission "${perm}"`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function serveStaticFile(res, filename) {
  const fullPath = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(fullPath)) {
    return sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(filename).toLowerCase();
  const mimeMap = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
  };
  const content = fs.readFileSync(fullPath);
  return sendRaw(res, 200, mimeMap[ext] || 'application/octet-stream', content);
}

function buildPrometheusMetrics(state) {
  const entities = state.entities || [];
  const suppliers = state.suppliers || [];
  const impacts = state.impacts || [];
  const grievances = state.grievances || [];
  const climatePlans = state.climatePlans || [];
  const statements = state.statements || [];
  const openZeroTol = impacts.filter((i) => i.zeroTolerance && i.status !== 'REMEDIATED_VERIFIED').length;
  const verifiedCaps = impacts.filter((i) => i.status === 'REMEDIATED_VERIFIED').length;
  const activeRetaliation = grievances.filter((g) => g.retaliationReported).length;
  const certifiedPlans = climatePlans.filter((p) => p.status === 'CERTIFIED').length;
  const sealedStmts = statements.filter((s) => s.status === 'SEALED').length;

  return [
    '# HELP csdddforge_entities_total Total registered CSDDD / LkSG entities',
    '# TYPE csdddforge_entities_total gauge',
    `csdddforge_entities_total ${entities.length}`,
    '# HELP csdddforge_suppliers_total Total registered value-chain suppliers',
    '# TYPE csdddforge_suppliers_total gauge',
    `csdddforge_suppliers_total ${suppliers.length}`,
    '# HELP csdddforge_open_zero_tolerance_impacts Open non-waivable zero-tolerance impacts',
    '# TYPE csdddforge_open_zero_tolerance_impacts gauge',
    `csdddforge_open_zero_tolerance_impacts ${openZeroTol}`,
    '# HELP csdddforge_verified_remediations_total Verified CSDDD1 CAP remediations',
    '# TYPE csdddforge_verified_remediations_total gauge',
    `csdddforge_verified_remediations_total ${verifiedCaps}`,
    '# HELP csdddforge_grievances_total Total Art. 14 grievances logged',
    '# TYPE csdddforge_grievances_total gauge',
    `csdddforge_grievances_total ${grievances.length}`,
    '# HELP csdddforge_retaliation_alerts_active Active anti-retaliation grievance alerts',
    '# TYPE csdddforge_retaliation_alerts_active gauge',
    `csdddforge_retaliation_alerts_active ${activeRetaliation}`,
    '# HELP csdddforge_certified_climate_plans_total Certified Art. 22 1.5C climate transition plans',
    '# TYPE csdddforge_certified_climate_plans_total gauge',
    `csdddforge_certified_climate_plans_total ${certifiedPlans}`,
    '# HELP csdddforge_sealed_statements_total Sealed annual Art. 16 / LkSG statements',
    '# TYPE csdddforge_sealed_statements_total gauge',
    `csdddforge_sealed_statements_total ${sealedStmts}`,
    '# HELP csdddforge_audit_chain_length Length of tamper-evident SHA-256 audit chain',
    '# TYPE csdddforge_audit_chain_length gauge',
    `csdddforge_audit_chain_length ${(state.auditLog || []).length}`,
    '',
  ].join('\n');
}

function createServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'csdddforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  const emitEvent = async (eventName, payload) => {
    sseHub.broadcast(eventName, payload);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, 'http://127.0.0.1');
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Static UI routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, 'index.html');
      }
      if (method === 'GET' && pathname === '/portal') {
        return serveStaticFile(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/widget.js', '/styles.css'].includes(pathname)) {
        return serveStaticFile(res, pathname.slice(1));
      }

      // Health, JWKS, Metrics & Public Posture
      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'CSDDDForge',
          version: '1.0.0',
          regulation: 'EU 2024/1760 (CSDDD) & German LkSG',
          entities: state.entities.length,
          suppliers: state.suppliers.length,
          auditCount: state.auditLog.length,
        });
      }

      if (method === 'GET' && pathname === '/.well-known/csdddforge-keys.json') {
        return sendJson(res, 200, getJwks(store.getState()));
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendRaw(res, 200, 'text/plain; version=0.0.4; charset=utf-8', buildPrometheusMetrics(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const state = store.getState();
        const gates = state.entities.map((e) => evaluateCsdddGate(state, e.id));
        const passing = gates.filter((g) => g.decision === 'PASS').length;
        return sendJson(res, 200, {
          product: 'CSDDDForge',
          regulation: 'EU CSDDD (2024/1760) & German LkSG',
          totalEntities: state.entities.length,
          passingEntities: passing,
          blockedEntities: gates.length - passing,
          certifiedClimatePlans: state.climatePlans.filter((p) => p.status === 'CERTIFIED').length,
          sealedStatements: state.statements.filter((s) => s.status === 'SEALED').length,
          globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
          updatedAt: new Date().toISOString(),
        });
      }

      // Public Zero-IP Art. 14 Anonymous Grievance Intake & Follow-Up
      if (method === 'POST' && pathname === '/api/public/grievances') {
        const body = await readJsonBody(req);
        const result = store.mutate((st) => submitPublicGrievance(st, body));
        await emitEvent('grievance.submitted', {
          grievanceId: result.grievanceId,
          status: result.status,
          entityId: body.entityId,
        });
        return sendJson(res, 201, result);
      }

      if (method === 'POST' && pathname === '/api/public/grievances/status') {
        const body = await readJsonBody(req);
        const result = getAnonymousGrievanceStatus(store.getState(), body.grievanceId, body.reporterAccessKey);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/public/grievances/reply') {
        const body = await readJsonBody(req);
        const result = store.mutate((st) =>
          postAnonymousGrievanceReply(st, body.grievanceId, body.reporterAccessKey, body.body, body.retaliationReported)
        );
        await emitEvent('grievance.reply', {
          grievanceId: result.id,
          status: result.status,
          retaliationReported: result.retaliationReported,
        });
        return sendJson(res, 200, result);
      }

      // External Partner Portal Routes (PIN Auth + CSXP1 Token)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const result = store.mutate((st) => loginPortal(st, body));
        return sendJson(res, 200, result);
      }

      if (pathname === '/api/portal/workspace' || pathname === '/api/portal/responses') {
        const auth = String(req.headers.authorization || '');
        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const verified = verifyPortalToken(store.getState(), token);
        if (!verified.valid) {
          return sendJson(res, 401, { error: 'Portal token invalid or revoked', code: verified.code });
        }
        if (method === 'GET' && pathname === '/api/portal/workspace') {
          return sendJson(res, 200, getPortalWorkspace(store.getState(), verified.payload));
        }
        if (method === 'POST' && pathname === '/api/portal/responses') {
          const body = await readJsonBody(req);
          const entry = store.mutate((st) => submitPortalResponse(st, verified.payload, body));
          await emitEvent('portal.cap_response', {
            impactId: body.impactId,
            partnerRole: verified.payload.partnerRole,
          });
          return sendJson(res, 201, entry);
        }
      }

      // Authenticated Enterprise API Routes
      const actor = extractActor(req);

      if (method === 'GET' && pathname === '/api/events') {
        requirePerm(actor, 'overview:read');
        return sseHub.subscribe(req, res);
      }

      if (method === 'GET' && pathname === '/api/catalog') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, {
          adverseImpactRights: ADVERSE_IMPACT_RIGHTS,
          stakeholderTypes: STAKEHOLDER_TYPES,
          supplierTiers: SUPPLIER_TIERS,
          mandatoryContractClauses: MANDATORY_CONTRACT_CLAUSES,
        });
      }

      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, computeOverview(store.getState(), actor));
      }

      // Deterministic Simulators / Validators
      if (method === 'POST' && pathname === '/api/validate-lei') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateLei(body.lei));
      }

      if (method === 'POST' && pathname === '/api/evaluate-scope') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateCompanyScope(body));
      }

      if (method === 'POST' && pathname === '/api/lint-contract') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintSupplierContract(body));
      }

      if (method === 'POST' && pathname === '/api/score-impact') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, scoreAdverseImpact(body));
      }

      if (method === 'POST' && pathname === '/api/evaluate-climate') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, evaluateClimateTransitionPlan(body));
      }

      // Entities
      if (method === 'GET' && pathname === '/api/entities') {
        requirePerm(actor, 'entities:read');
        const list = store.getState().entities.filter((e) => canAccessMemberState(actor, e.memberState));
        return sendJson(res, 200, { entities: list });
      }
      if (method === 'POST' && pathname === '/api/entities') {
        requirePerm(actor, 'entities:write');
        const body = await readJsonBody(req);
        const entity = store.mutate((st) => registerEntity(st, body, actor));
        await emitEvent('entity.registered', { entityId: entity.id, memberState: entity.memberState });
        return sendJson(res, 201, entity);
      }

      // Suppliers
      if (method === 'GET' && pathname === '/api/suppliers') {
        requirePerm(actor, 'suppliers:read');
        const list = store.getState().suppliers.filter((s) => canAccessMemberState(actor, s.memberState));
        return sendJson(res, 200, { suppliers: list });
      }
      if (method === 'POST' && pathname === '/api/suppliers') {
        requirePerm(actor, 'suppliers:write');
        const body = await readJsonBody(req);
        const supplier = store.mutate((st) => registerSupplier(st, body, actor));
        await emitEvent('supplier.registered', { supplierId: supplier.id, entityId: supplier.entityId });
        return sendJson(res, 201, supplier);
      }
      const supPatchMatch = pathname.match(/^\/api\/suppliers\/([^/]+)$/);
      if (method === 'PATCH' && supPatchMatch) {
        requirePerm(actor, 'suppliers:write');
        const body = await readJsonBody(req);
        const supplier = store.mutate((st) => updateSupplierContract(st, supPatchMatch[1], body, actor));
        return sendJson(res, 200, supplier);
      }
      const supVerifyMatch = pathname.match(/^\/api\/suppliers\/([^/]+)\/verify$/);
      if (method === 'POST' && supVerifyMatch) {
        requirePerm(actor, 'suppliers:verify');
        const supplier = store.mutate((st) => verifySupplier(st, supVerifyMatch[1], actor));
        await emitEvent('supplier.verified', { supplierId: supplier.id, entityId: supplier.entityId });
        return sendJson(res, 200, supplier);
      }
      const supDisengageMatch = pathname.match(/^\/api\/suppliers\/([^/]+)\/disengage$/);
      if (method === 'POST' && supDisengageMatch) {
        requirePerm(actor, 'suppliers:verify');
        const body = await readJsonBody(req);
        const supplier = store.mutate((st) => disengageSupplier(st, supDisengageMatch[1], body, actor));
        await emitEvent('supplier.disengaged', { supplierId: supplier.id, entityId: supplier.entityId });
        return sendJson(res, 200, supplier);
      }

      // Adverse Impacts & CAPs
      if (method === 'GET' && pathname === '/api/impacts') {
        requirePerm(actor, 'impacts:read');
        const list = store.getState().impacts.filter((im) => canAccessMemberState(actor, im.memberState));
        return sendJson(res, 200, { impacts: list });
      }
      if (method === 'POST' && pathname === '/api/impacts') {
        requirePerm(actor, 'impacts:write');
        const body = await readJsonBody(req);
        const impact = store.mutate((st) => registerAdverseImpact(st, body, actor));
        await emitEvent('impact.registered', {
          impactId: impact.id,
          rightCode: impact.rightCode,
          priorityTier: impact.priorityTier,
        });
        return sendJson(res, 201, impact);
      }
      const impCapMatch = pathname.match(/^\/api\/impacts\/([^/]+)\/cap$/);
      if (method === 'PATCH' && impCapMatch) {
        requirePerm(actor, 'impacts:write');
        const body = await readJsonBody(req);
        const impact = store.mutate((st) => updateImpactCap(st, impCapMatch[1], body, actor));
        return sendJson(res, 200, impact);
      }
      const impVerifyMatch = pathname.match(/^\/api\/impacts\/([^/]+)\/verify$/);
      if (method === 'POST' && impVerifyMatch) {
        requirePerm(actor, 'impacts:verify');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => verifyImpactRemediation(st, impVerifyMatch[1], body, actor));
        await emitEvent('impact.remediation_verified', { impactId: result.impact.id, cert: 'CSDD1' });
        return sendJson(res, 200, result);
      }

      // Internal Grievances Management
      if (method === 'GET' && pathname === '/api/grievances') {
        requirePerm(actor, 'grievances:read');
        const list = store
          .getState()
          .grievances.filter((g) => canAccessMemberState(actor, g.memberState))
          .map(sanitizeGrievance);
        return sendJson(res, 200, { grievances: list });
      }
      const grvUpdateMatch = pathname.match(/^\/api\/grievances\/([^/]+)$/);
      if (method === 'PATCH' && grvUpdateMatch) {
        requirePerm(actor, 'grievances:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => updateGrievanceCase(st, grvUpdateMatch[1], body, actor));
        await emitEvent('grievance.updated', { grievanceId: result.id, status: result.status });
        return sendJson(res, 200, result);
      }

      // Art. 22 Paris 1.5C Climate Transition Plans
      if (method === 'GET' && pathname === '/api/climate-plans') {
        requirePerm(actor, 'climate:read');
        const list = store.getState().climatePlans.filter((p) => canAccessMemberState(actor, p.memberState));
        return sendJson(res, 200, { climatePlans: list });
      }
      if (method === 'POST' && pathname === '/api/climate-plans') {
        requirePerm(actor, 'climate:write');
        const body = await readJsonBody(req);
        const plan = store.mutate((st) => registerClimatePlan(st, body, actor));
        return sendJson(res, 201, plan);
      }
      const ctpCertMatch = pathname.match(/^\/api\/climate-plans\/([^/]+)\/certify$/);
      if (method === 'POST' && ctpCertMatch) {
        requirePerm(actor, 'climate:certify');
        const result = store.mutate((st) => certifyClimatePlan(st, ctpCertMatch[1], actor));
        await emitEvent('climate_plan.certified', { planId: result.plan.id, cert: 'CSCT1' });
        return sendJson(res, 200, result);
      }

      // Annual Art. 16 / LkSG §10 Statements
      if (method === 'GET' && pathname === '/api/statements') {
        requirePerm(actor, 'statements:read');
        const list = store.getState().statements.filter((s) => canAccessMemberState(actor, s.memberState));
        return sendJson(res, 200, { statements: list });
      }
      if (method === 'POST' && pathname === '/api/statements') {
        requirePerm(actor, 'statements:write');
        const body = await readJsonBody(req);
        const st = store.mutate((s) => draftAnnualStatement(s, body, actor));
        return sendJson(res, 201, st);
      }
      const stmtSealMatch = pathname.match(/^\/api\/statements\/([^/]+)\/seal$/);
      if (method === 'POST' && stmtSealMatch) {
        requirePerm(actor, 'statements:seal');
        const result = store.mutate((s) => sealAnnualStatement(s, stmtSealMatch[1], actor));
        await emitEvent('statement.sealed', { statementId: result.statement.id, cert: 'CSST1' });
        return sendJson(res, 200, result);
      }
      const stmtXmlMatch = pathname.match(/^\/api\/statements\/([^/]+)\/xml$/);
      if (method === 'GET' && stmtXmlMatch) {
        requirePerm(actor, 'exports:read');
        const xml = exportStatementXml(store.getState(), stmtXmlMatch[1], actor);
        return sendRaw(res, 200, 'application/xml; charset=utf-8', xml);
      }

      // Waivers, Freeze, Procurement Gate & Posture Radar
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const list = store.getState().waivers.filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { waivers: list });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => requestWaiver(s, body, actor));
        return sendJson(res, 201, waiver);
      }
      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        requirePerm(actor, 'waivers:approve');
        const result = store.mutate((s) => approveWaiver(s, wavApproveMatch[1], actor));
        await emitEvent('waiver.approved', { waiverId: result.waiver.id, cert: 'CSWA1' });
        return sendJson(res, 200, result);
      }
      const wavRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && wavRevokeMatch) {
        requirePerm(actor, 'waivers:approve');
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => revokeWaiver(s, wavRevokeMatch[1], body.reason, actor));
        return sendJson(res, 200, waiver);
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((s) => toggleFreeze(s, body, actor));
        await emitEvent('governance.freeze_updated', gov);
        return sendJson(res, 200, gov);
      }

      if (method === 'GET' && pathname === '/api/csddd-gate') {
        requirePerm(actor, 'overview:read');
        const entityId = urlObj.searchParams.get('entityId');
        const supplierId = urlObj.searchParams.get('supplierId');
        const entity = store.getState().entities.find((e) => e.id === entityId);
        if (!entity) return sendJson(res, 404, { error: 'Entity not found', code: 'ENTITY_NOT_FOUND' });
        if (!canAccessMemberState(actor, entity.memberState)) {
          return sendJson(res, 403, { error: 'Member-State forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        return sendJson(res, 200, evaluateCsdddGate(store.getState(), entityId, supplierId));
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => runPostureRadar(s, body, actor));
        await emitEvent('radar.completed', { runId: result.record.id, passCount: result.record.passCount });
        return sendJson(res, 200, result);
      }

      // 7-Year AES-256-GCM Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:read');
        const docs = (store.getState().vault.documents || [])
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: store.getState().vault.kekVersion, documents: docs });
      }
      if (method === 'POST' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        if (body.entityId) {
          const ent = store.getState().entities.find((e) => e.id === body.entityId);
          if (ent && !body.memberState) body.memberState = ent.memberState;
        }
        if (!canAccessMemberState(actor, body.memberState || 'DE')) {
          return sendJson(res, 403, { error: 'Member-State forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        const doc = store.mutate((s) => storeVaultDocument(s, body, actor));
        return sendJson(res, 201, doc);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const result = store.mutate((s) => rotateVaultKek(s, actor));
        return sendJson(res, 200, result);
      }
      const vltDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'POST' && vltDecryptMatch) {
        requirePerm(actor, 'vault:decrypt');
        const doc = (store.getState().vault.documents || []).find((d) => d.id === vltDecryptMatch[1]);
        if (doc && !canAccessMemberState(actor, doc.memberState)) {
          return sendJson(res, 403, { error: 'Member-State forbidden', code: 'MEMBER_STATE_FORBIDDEN' });
        }
        const result = store.mutate((s) => decryptVaultDocument(s, vltDecryptMatch[1], actor));
        return sendJson(res, 200, result);
      }
      const vltHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vltHoldMatch) {
        requirePerm(actor, 'vault:hold');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => setLegalHold(s, vltHoldMatch[1], body.enabled, body.reason, actor));
        return sendJson(res, 200, result);
      }
      const vltShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vltShredMatch) {
        requirePerm(actor, 'vault:shred');
        const result = store.mutate((s) => shredVaultDocument(s, vltShredMatch[1], actor));
        return sendJson(res, 200, result);
      }

      // Portal Admin Invites
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const list = (store.getState().portalInvites || [])
          .filter((i) => canAccessMemberState(actor, i.memberState))
          .map((i) => {
            const copy = { ...i };
            delete copy.pinHash;
            return copy;
          });
        return sendJson(res, 200, { invites: list });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((s) => createPortalInvite(s, body, actor));
        return sendJson(res, 201, invite);
      }
      const invRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && invRevokeMatch) {
        requirePerm(actor, 'portal:admin');
        const result = store.mutate((s) => revokePortalInvite(s, invRevokeMatch[1], actor));
        return sendJson(res, 200, result);
      }

      // Signing Keys Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, 'keys:rotate');
        const result = store.mutate((s) => rotateSigningKeys(s));
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        return sendJson(res, 200, {
          webhooks: store.getState().webhooks || [],
          deliveries: store.getState().webhookDeliveries || [],
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const ep = store.mutate((s) =>
          createWebhookEndpoint(s, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        return sendJson(res, 201, ep);
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const rotated = store.mutate((s) => rotateWebhookSecret(s, whRotateMatch[1], actor, body.graceSeconds));
        return sendJson(res, 200, rotated);
      }
      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requirePerm(actor, 'webhooks:write');
        const replayed = await replayDelivery(store.getState(), whReplayMatch[1], actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, replayed);
      }

      // Exports (BOM CSVs & XSS-Safe A4 Supervisory Dossier HTML)
      if (method === 'GET' && pathname === '/api/exports/suppliers.csv') {
        requirePerm(actor, 'exports:read');
        const buf = exportSuppliersCsv(store.getState(), actor);
        return sendRaw(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="csdddforge-suppliers.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/impacts.csv') {
        requirePerm(actor, 'exports:read');
        const buf = exportImpactsCsv(store.getState(), actor);
        return sendRaw(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="csdddforge-impacts.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/grievances.csv') {
        requirePerm(actor, 'exports:read');
        const buf = exportGrievancesCsv(store.getState(), actor);
        return sendRaw(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="csdddforge-grievances.csv"',
        });
      }
      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        requirePerm(actor, 'exports:read');
        const html = exportSupervisoryDossierHtml(store.getState(), actor);
        return sendRaw(res, 200, 'text/html; charset=utf-8', html);
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const log = store.getState().auditLog || [];
        return sendJson(res, 200, {
          integrity: verifyAuditChain(log),
          entries: log.slice(-100),
        });
      }

      return sendJson(res, 404, { error: 'Route not found', code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal server error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.details ? { details: err.details } : {}),
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  const origClose = server.close.bind(server);
  server.close = (cb) => {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return origClose(cb);
  };

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3095);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createServer();
  srv.listen(port, host, () => {
    process.stdout.write(`CSDDDForge listening on http://${host}:${port}\n`);
  });
}

module.exports = { createServer };
