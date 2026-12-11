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
  DORA_ENTITY_TYPES,
  ICT_SERVICE_TYPES,
  validateLei,
  lintIctContractClauses,
  computeConcentrationAndSubcontracting,
  classifyMajorIctIncident,
} = require('./dora-engine');
const {
  registerEntity,
  registerFunction,
  registerProvider,
  registerContract,
  updateContract,
  verifyContract,
  draftRoiFiling,
  sealRoiFiling,
  reportIncident,
  submitIncidentStage,
  certifyIncidentFinal,
  recordTlptExercise,
  sealTlptExercise,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleGlobalFreeze,
  evaluateDoraGate,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalMessage,
  computeOverview,
} = require('./resilience-engine');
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
  exportRoiContractsCsv,
  exportIncidentsCsv,
  exportRoiXml,
  exportAuditPackHtml,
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
        const parseErr = new Error('Invalid JSON body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function resolveActor(req) {
  const rawRole = String(req.headers['x-role'] || 'ADMIN').trim().toUpperCase();
  const role = ROLE_PERMISSIONS[rawRole] ? rawRole : 'AUDITOR';
  const memberStateScope = req.headers['x-member-state-scope']
    ? String(req.headers['x-member-state-scope']).trim().toUpperCase()
    : role === 'DE_ENTITY_MGR'
      ? 'DE'
      : 'ALL';
  return {
    id: String(req.headers['x-actor-id'] || `user_${role.toLowerCase()}`).trim(),
    role,
    memberStateScope,
  };
}

function requirePerm(actor, perm) {
  if (!hasPermission(actor.role, perm)) {
    const err = new Error(`Role "${actor.role}" lacks permission "${perm}"`);
    err.status = 403;
    err.code = 'FORBIDDEN';
    throw err;
  }
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...securityHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendStaticFile(res, filePath, contentType) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
    return;
  }
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Cache-Control': 'no-cache',
  });
  res.end(buf);
}

function extractPortalSession(req, state) {
  const auth = String(req.headers.authorization || '');
  const headerToken = req.headers['x-portal-token'] ? String(req.headers['x-portal-token']) : '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : headerToken.trim();
  const verified = verifyPortalToken(state, token);
  if (!verified.valid) {
    const err = new Error(`External portal authentication failed: ${verified.code}`);
    err.status = 401;
    err.code = verified.code;
    throw err;
  }
  return verified.payload;
}

function createServer(options = {}) {
  const dataFile =
    options.dataFile !== undefined
      ? options.dataFile
      : path.join(__dirname, '..', 'data', 'doraforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  async function notify(eventName, payload) {
    sseHub.broadcast(eventName, payload);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) store.save();
    return deliveries;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = url.pathname;
      const method = req.method.toUpperCase();

      // Static & UI routes
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return sendStaticFile(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return sendStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/styles.css') {
        return sendStaticFile(res, path.join(PUBLIC_DIR, 'styles.css'), 'text/css; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/app.js') {
        return sendStaticFile(res, path.join(PUBLIC_DIR, 'app.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/portal.js') {
        return sendStaticFile(res, path.join(PUBLIC_DIR, 'portal.js'), 'application/javascript; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/widget.js') {
        return sendStaticFile(res, path.join(PUBLIC_DIR, 'widget.js'), 'application/javascript; charset=utf-8');
      }

      // Public Health, JWKS, Posture & Prometheus Metrics
      if (method === 'GET' && pathname === '/api/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'DORAForge',
          version: '1.0.0',
          regulation: 'EU 2022/2554 (DORA)',
          entities: st.entities.length,
          contracts: st.contracts.length,
          roiFilings: st.roiFilings.length,
          incidents: st.incidents.length,
        });
      }
      if (method === 'GET' && (pathname === '/.well-known/jwks.json' || pathname === '/api/public/jwks')) {
        return sendJson(res, 200, getJwks(store.getState()));
      }
      if (method === 'GET' && pathname === '/api/public/posture') {
        const st = store.getState();
        const ov = computeOverview(st, { id: 'public', role: 'AUDITOR', memberStateScope: 'ALL' });
        const lastRad = ov.latestRadar;
        return sendJson(res, 200, {
          product: 'DORAForge',
          regulation: 'Regulation (EU) 2022/2554 (DORA)',
          resilienceScore: lastRad ? lastRad.resilienceScore : 82,
          sealedRoiFilings: ov.counts.sealedRoiFilings,
          compliantCifContracts: ov.counts.compliantCifContracts,
          totalCifContracts: ov.counts.cifContracts,
          hhiBps: ov.concentration.hhiBps,
          concentrationBand: ov.concentration.concentrationBand,
          sealedTlptExercises: ov.counts.sealedTlptExercises,
          globalFreeze: Boolean(ov.governance.globalFreeze),
          updatedAt: new Date().toISOString(),
        });
      }
      if (method === 'GET' && pathname === '/metrics') {
        const st = store.getState();
        const ov = computeOverview(st, { id: 'metrics', role: 'ADMIN', memberStateScope: 'ALL' });
        const lines = [
          '# HELP doraforge_entities_total Total EU financial entities registered',
          '# TYPE doraforge_entities_total gauge',
          `doraforge_entities_total ${ov.counts.entities}`,
          '# HELP doraforge_cif_contracts_total Total CIF ICT contracts',
          '# TYPE doraforge_cif_contracts_total gauge',
          `doraforge_cif_contracts_total ${ov.counts.cifContracts}`,
          '# HELP doraforge_cif_compliant_contracts_total Compliant Art. 30(3) CIF contracts',
          '# TYPE doraforge_cif_compliant_contracts_total gauge',
          `doraforge_cif_compliant_contracts_total ${ov.counts.compliantCifContracts}`,
          '# HELP doraforge_concentration_hhi_bps CIF ICT spend Herfindahl-Hirschman Index in bps',
          '# TYPE doraforge_concentration_hhi_bps gauge',
          `doraforge_concentration_hhi_bps ${ov.concentration.hhiBps}`,
          '# HELP doraforge_major_incidents_total Total Art. 19 Major ICT incidents',
          '# TYPE doraforge_major_incidents_total gauge',
          `doraforge_major_incidents_total ${ov.counts.majorIncidents}`,
          '# HELP doraforge_sealed_roi_filings_total Sealed ESA Register of Information filings',
          '# TYPE doraforge_sealed_roi_filings_total gauge',
          `doraforge_sealed_roi_filings_total ${ov.counts.sealedRoiFilings}`,
          '# HELP doraforge_sealed_tlpt_total Sealed Art. 26 TIBER-EU TLPT attestations',
          '# TYPE doraforge_sealed_tlpt_total gauge',
          `doraforge_sealed_tlpt_total ${ov.counts.sealedTlptExercises}`,
          '# HELP doraforge_audit_log_entries_total Tamper-evident audit entries',
          '# TYPE doraforge_audit_log_entries_total counter',
          `doraforge_audit_log_entries_total ${st.auditLog.length}`,
        ];
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
        });
        res.end(`${lines.join('\n')}\n`);
        return;
      }

      // Live SSE stream
      if (method === 'GET' && pathname === '/api/events') {
        return sseHub.subscribe(req, res);
      }

      // External Portal auth & partner routes (distinct from admin /api/portal/invites)
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const result = store.mutate((st) => loginPortal(st, body));
        return sendJson(res, 200, result);
      }
      if (method === 'GET' && pathname === '/api/portal/workspace') {
        const session = extractPortalSession(req, store.getState());
        return sendJson(res, 200, getPortalWorkspace(store.getState(), session));
      }
      if (method === 'POST' && pathname === '/api/portal/submissions') {
        const session = extractPortalSession(req, store.getState());
        const body = await readJsonBody(req);
        const sub = store.mutate((st) => submitPortalMessage(st, session, body));
        await notify('portal.submission.recorded', { submissionId: sub.id, partnerRole: sub.partnerRole });
        return sendJson(res, 201, sub);
      }

      // Internal RBAC routes
      const actor = resolveActor(req);

      // Catalogs & deterministic utilities
      if (method === 'GET' && pathname === '/api/catalog') {
        return sendJson(res, 200, {
          entityTypes: DORA_ENTITY_TYPES,
          ictServiceTypes: ICT_SERVICE_TYPES,
        });
      }
      if (method === 'POST' && pathname === '/api/validate/lei') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateLei(body.lei));
      }
      if (method === 'POST' && pathname === '/api/calc/lint-contract') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, lintIctContractClauses(body));
      }
      if (method === 'POST' && pathname === '/api/calc/classify-incident') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, classifyMajorIctIncident(body));
      }

      // Overview & Concentration
      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, computeOverview(store.getState(), actor));
      }
      if (method === 'GET' && pathname === '/api/concentration') {
        requirePerm(actor, 'overview:read');
        const st = store.getState();
        const entities = st.entities.filter((e) => canAccessMemberState(actor, e.memberState));
        const eIds = new Set(entities.map((e) => e.id));
        const contracts = st.contracts.filter((c) => eIds.has(c.entityId));
        return sendJson(res, 200, computeConcentrationAndSubcontracting(contracts, st.providers));
      }

      // Entities
      if (method === 'GET' && pathname === '/api/entities') {
        requirePerm(actor, 'entities:read');
        const items = store.getState().entities.filter((e) => canAccessMemberState(actor, e.memberState));
        return sendJson(res, 200, { items });
      }
      if (method === 'POST' && pathname === '/api/entities') {
        requirePerm(actor, 'entities:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerEntity(st, body, actor));
        await notify('entity.registered', { entityId: created.id, lei: created.lei });
        return sendJson(res, 201, created);
      }

      // Functions
      if (method === 'GET' && pathname === '/api/functions') {
        requirePerm(actor, 'functions:read');
        const items = store.getState().functions.filter((f) => canAccessMemberState(actor, f.memberState));
        return sendJson(res, 200, { items });
      }
      if (method === 'POST' && pathname === '/api/functions') {
        requirePerm(actor, 'functions:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerFunction(st, body, actor));
        await notify('function.registered', { functionId: created.id, criticality: created.criticality });
        return sendJson(res, 201, created);
      }

      // ICT Providers
      if (method === 'GET' && pathname === '/api/providers') {
        requirePerm(actor, 'providers:read');
        return sendJson(res, 200, { items: store.getState().providers });
      }
      if (method === 'POST' && pathname === '/api/providers') {
        requirePerm(actor, 'providers:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerProvider(st, body, actor));
        await notify('provider.registered', { providerId: created.id, lei: created.lei });
        return sendJson(res, 201, created);
      }

      // ICT Contracts
      if (method === 'GET' && pathname === '/api/contracts') {
        requirePerm(actor, 'contracts:read');
        const items = store.getState().contracts.filter((c) => canAccessMemberState(actor, c.memberState));
        return sendJson(res, 200, { items });
      }
      if (method === 'POST' && pathname === '/api/contracts') {
        requirePerm(actor, 'contracts:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerContract(st, body, actor));
        await notify('contract.registered', { contractId: created.id, contractRef: created.contractRef });
        return sendJson(res, 201, created);
      }
      const contractPatchMatch = pathname.match(/^\/api\/contracts\/([^/]+)$/);
      if (method === 'PATCH' && contractPatchMatch) {
        requirePerm(actor, 'contracts:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => updateContract(st, contractPatchMatch[1], body, actor));
        return sendJson(res, 200, updated);
      }
      const contractVerifyMatch = pathname.match(/^\/api\/contracts\/([^/]+)\/verify$/);
      if (method === 'POST' && contractVerifyMatch) {
        requirePerm(actor, 'contracts:verify');
        const verified = store.mutate((st) => verifyContract(st, contractVerifyMatch[1], actor));
        await notify('contract.verified', { contractId: verified.id, contractRef: verified.contractRef });
        return sendJson(res, 200, verified);
      }

      // ESA Register of Information (RoI) Filings
      if (method === 'GET' && pathname === '/api/roi') {
        requirePerm(actor, 'roi:read');
        const items = store.getState().roiFilings.filter((f) => canAccessMemberState(actor, f.memberState));
        return sendJson(res, 200, { items });
      }
      if (method === 'POST' && pathname === '/api/roi') {
        requirePerm(actor, 'roi:write');
        const body = await readJsonBody(req);
        const drafted = store.mutate((st) => draftRoiFiling(st, body, actor));
        return sendJson(res, 201, drafted);
      }
      const roiSealMatch = pathname.match(/^\/api\/roi\/([^/]+)\/seal$/);
      if (method === 'POST' && roiSealMatch) {
        requirePerm(actor, 'roi:seal');
        const sealed = store.mutate((st) => sealRoiFiling(st, roiSealMatch[1], actor));
        await notify('roi.sealed', { filingId: sealed.id, reportingPeriod: sealed.reportingPeriod });
        return sendJson(res, 200, sealed);
      }
      const roiXmlMatch = pathname.match(/^\/api\/roi\/([^/]+)\/xml$/);
      if (method === 'GET' && roiXmlMatch) {
        requirePerm(actor, 'roi:read');
        const filing = store.getState().roiFilings.find((f) => f.id === roiXmlMatch[1]);
        if (!filing) return sendJson(res, 404, { error: 'RoI filing not found', code: 'ROI_FILING_NOT_FOUND' });
        if (!canAccessMemberState(actor, filing.memberState)) {
          return sendJson(res, 403, { error: 'Member-State scope denied', code: 'MEMBER_STATE_SCOPE_DENIED' });
        }
        const xml = exportRoiXml(filing);
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'application/xml; charset=utf-8',
        });
        res.end(xml);
        return;
      }

      // Art. 19 Major ICT Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        requirePerm(actor, 'incidents:read');
        const items = store.getState().incidents.filter((i) => canAccessMemberState(actor, i.memberState));
        return sendJson(res, 200, { items });
      }
      if (method === 'POST' && pathname === '/api/incidents') {
        requirePerm(actor, 'incidents:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => reportIncident(st, body, actor));
        await notify('incident.reported', {
          incidentId: created.id,
          classification: created.classification,
        });
        return sendJson(res, 201, created);
      }
      const incStageMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/stages$/);
      if (method === 'POST' && incStageMatch) {
        requirePerm(actor, 'incidents:write');
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => submitIncidentStage(st, incStageMatch[1], body, actor));
        await notify('incident.stage.submitted', { incidentId: updated.id, status: updated.status });
        return sendJson(res, 200, updated);
      }
      const incCertMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/certify$/);
      if (method === 'POST' && incCertMatch) {
        requirePerm(actor, 'incidents:certify');
        const certified = store.mutate((st) => certifyIncidentFinal(st, incCertMatch[1], actor));
        await notify('incident.certified', { incidentId: certified.id, kid: certified.certificate.kid });
        return sendJson(res, 200, certified);
      }

      // Art. 26 TIBER-EU TLPT Exercises
      if (method === 'GET' && pathname === '/api/tlpt') {
        requirePerm(actor, 'tlpt:read');
        const items = store.getState().tlptExercises.filter((t) => canAccessMemberState(actor, t.memberState));
        return sendJson(res, 200, { items });
      }
      if (method === 'POST' && pathname === '/api/tlpt') {
        requirePerm(actor, 'tlpt:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => recordTlptExercise(st, body, actor));
        return sendJson(res, 201, created);
      }
      const tlptSealMatch = pathname.match(/^\/api\/tlpt\/([^/]+)\/seal$/);
      if (method === 'POST' && tlptSealMatch) {
        requirePerm(actor, 'tlpt:seal');
        const sealed = store.mutate((st) => sealTlptExercise(st, tlptSealMatch[1], actor));
        await notify('tlpt.sealed', { tlptId: sealed.id, exerciseRef: sealed.exerciseRef });
        return sendJson(res, 200, sealed);
      }

      // DORA ICT Procurement & Resilience Gate
      if (method === 'GET' && pathname === '/api/dora-gate') {
        const result = evaluateDoraGate(store.getState(), {
          entityId: url.searchParams.get('entityId') || undefined,
          contractId: url.searchParams.get('contractId') || undefined,
        });
        return sendJson(res, 200, result);
      }

      // Waivers, Supervisory Freeze & Posture Radar
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const items = store.getState().waivers.filter((w) => canAccessMemberState(actor, w.memberState));
        return sendJson(res, 200, { items });
      }
      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => requestWaiver(st, body, actor));
        return sendJson(res, 201, created);
      }
      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        requirePerm(actor, 'waivers:approve');
        const approved = store.mutate((st) => approveWaiver(st, wavApproveMatch[1], actor));
        return sendJson(res, 200, approved);
      }
      const wavRevokeMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && wavRevokeMatch) {
        requirePerm(actor, 'waivers:approve');
        const revoked = store.mutate((st) => revokeWaiver(st, wavRevokeMatch[1], actor));
        return sendJson(res, 200, revoked);
      }
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((st) => toggleGlobalFreeze(st, body, actor));
        await notify('governance.freeze.updated', gov);
        return sendJson(res, 200, gov);
      }
      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm(actor, 'radar:run');
        const body = await readJsonBody(req);
        const run = store.mutate((st) => runPostureRadar(st, body, actor));
        await notify('radar.completed', { radarId: run.id, resilienceScore: run.resilienceScore });
        return sendJson(res, 200, run);
      }

      // Signing Key Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, 'keys:rotate');
        const rotated = store.mutate((st) => rotateSigningKeys(st));
        return sendJson(res, 200, rotated);
      }

      // 5-Year AES-256-GCM AAD Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:read');
        const docs = (store.getState().vault.documents || [])
          .filter((d) => canAccessMemberState(actor, d.memberState))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { kekVersion: store.getState().vault.kekVersion, items: docs });
      }
      if (method === 'POST' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        const ent = store.getState().entities.find((e) => e.id === body.entityId);
        const ms = body.memberState || (ent ? ent.memberState : 'DE');
        if (!canAccessMemberState(actor, ms)) {
          return sendJson(res, 403, { error: 'Member-State scope denied', code: 'MEMBER_STATE_SCOPE_DENIED' });
        }
        const doc = store.mutate((st) => storeVaultDocument(st, { ...body, memberState: ms }, actor));
        return sendJson(res, 201, doc);
      }
      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const rotated = store.mutate((st) => rotateVaultKek(st, actor));
        return sendJson(res, 200, rotated);
      }
      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        requirePerm(actor, 'vault:decrypt');
        const target = store.getState().vault.documents.find((d) => d.id === vaultDecryptMatch[1]);
        if (target && !canAccessMemberState(actor, target.memberState)) {
          return sendJson(res, 403, { error: 'Member-State scope denied', code: 'MEMBER_STATE_SCOPE_DENIED' });
        }
        const doc = store.mutate((st) => decryptVaultDocument(st, vaultDecryptMatch[1], actor));
        return sendJson(res, 200, doc);
      }
      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        requirePerm(actor, 'vault:hold');
        const body = await readJsonBody(req);
        const target = store.getState().vault.documents.find((d) => d.id === vaultHoldMatch[1]);
        if (target && !canAccessMemberState(actor, target.memberState)) {
          return sendJson(res, 403, { error: 'Member-State scope denied', code: 'MEMBER_STATE_SCOPE_DENIED' });
        }
        const updated = store.mutate((st) => setLegalHold(st, vaultHoldMatch[1], body.enabled, body.reason, actor));
        return sendJson(res, 200, updated);
      }
      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        requirePerm(actor, 'vault:shred');
        const target = store.getState().vault.documents.find((d) => d.id === vaultShredMatch[1]);
        if (target && !canAccessMemberState(actor, target.memberState)) {
          return sendJson(res, 403, { error: 'Member-State scope denied', code: 'MEMBER_STATE_SCOPE_DENIED' });
        }
        const shredded = store.mutate((st) => shredVaultDocument(st, vaultShredMatch[1], actor));
        return sendJson(res, 200, shredded);
      }

      // Admin External Portal Invite Management
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const invites = (store.getState().portalInvites || []).map((i) => ({
          id: i.id,
          partnerName: i.partnerName,
          partnerEmail: i.partnerEmail,
          partnerRole: i.partnerRole,
          providerId: i.providerId,
          entityId: i.entityId,
          status: i.status,
          createdAt: i.createdAt,
        }));
        return sendJson(res, 200, { items: invites, submissions: store.getState().portalSubmissions || [] });
      }
      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, created);
      }
      const portalRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && portalRevokeMatch) {
        requirePerm(actor, 'portal:admin');
        const revoked = store.mutate((st) => revokePortalInvite(st, portalRevokeMatch[1], actor));
        return sendJson(res, 200, revoked);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        return sendJson(res, 200, {
          items: store.getState().webhooks || [],
          deliveries: store.getState().webhookDeliveries || [],
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) =>
          createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        return sendJson(res, 201, created);
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const rotated = store.mutate((st) =>
          rotateWebhookSecret(st, whRotateMatch[1], actor, body.graceSeconds || 3600)
        );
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

      // Exports (Raw UTF-8 BOM CSV & XSS-Safe A4 HTML)
      if (method === 'GET' && pathname === '/api/exports/roi.csv') {
        requirePerm(actor, 'exports:read');
        const buf = exportRoiContractsCsv(store.getState(), actor);
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="doraforge-esa-roi.csv"',
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        requirePerm(actor, 'exports:read');
        const buf = exportIncidentsCsv(store.getState(), actor);
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="doraforge-art19-incidents.csv"',
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/audit-pack.html') {
        requirePerm(actor, 'exports:read');
        const html = exportAuditPackHtml(store.getState(), actor);
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'text/html; charset=utf-8',
        });
        res.end(html);
        return;
      }

      // Tamper-Evident Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const st = store.getState();
        return sendJson(res, 200, {
          verification: verifyAuditChain(st.auditLog),
          items: st.auditLog.slice(-100),
        });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        details: err.details || undefined,
      });
    }
  });

  server.doraStore = store;
  server.sseHub = sseHub;
  server.on('close', () => sseHub.closeAll());
  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3094);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createServer();
  srv.listen(port, host, () => {
    console.log(`DORAForge EU 2022/2554 Operational Resilience Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createServer };
