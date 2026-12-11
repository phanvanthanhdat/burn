'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { AtomicStore } = require('./store');
const { createInitialState } = require('./seed');
const { SseHub } = require('./sse-hub');
const {
  assertNoPrototypePollution,
  getJwksDocument,
  rotateSigningKey,
  verifySecretPin,
  signPortalToken,
  verifyPortalToken,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessRegion,
} = require('./security');
const {
  validateVin,
  validateRxswin,
  validateUneceEMark,
  evaluateTaraScenario,
  evaluateOtaIntegrity,
  UNECE_R155_ANNEX5_CATALOG,
} = require('./autosec-engine');
const {
  assertNoDriverPii,
  getProgramOrThrow,
  createProgram,
  updateControl,
  certifyProgramCsms,
  createTaraThreat,
  approveTaraThreat,
  createOtaPackage,
  approveOtaPackage,
  createSupplierCia,
  approveSupplierCia,
  createPsirtIncident,
  closePsirtIncident,
  createPentest,
  certifyPentest,
  createWaiver,
  approveWaiver,
  setGovernanceFreeze,
  evaluateProgramGate,
  runPostureRadar,
  createPortalInvite,
} = require('./compliance-engine');
const {
  storeVaultDocument,
  sanitizeVaultMeta,
  decryptVaultDocument,
  rotateVaultKek,
  setVaultLegalHold,
  shredVaultDocument,
} = require('./vault-engine');
const {
  createWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportProgramsCsv,
  exportTaraRegisterCsv,
  exportRxswinOtaCsv,
  exportPsirtIncidentsCsv,
  buildTypeApprovalBundle,
  renderAuditDossierHtml,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const STATIC_FILES = {
  '/': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/portal': { file: 'portal.html', contentType: 'text/html; charset=utf-8' },
  '/portal.html': { file: 'portal.html', contentType: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', contentType: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', contentType: 'application/javascript; charset=utf-8' },
  '/portal.js': { file: 'portal.js', contentType: 'application/javascript; charset=utf-8' },
  '/widget.js': { file: 'widget.js', contentType: 'application/javascript; charset=utf-8' },
};

function setSecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHtml) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
  }
}

function sendJson(res, statusCode, data) {
  setSecurityHeaders(res, false);
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, statusCode, body, contentType, extraHeaders = {}) {
  setSecurityHeaders(res, contentType.startsWith('text/html'));
  const buf = Buffer.from(body, 'utf8');
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(buf);
}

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
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        const bad = new Error('Malformed JSON payload');
        bad.status = 400;
        bad.code = 'INVALID_JSON';
        reject(bad);
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const hdr = req.headers['x-api-key'];
  if (hdr) return String(hdr);
  const auth = req.headers.authorization;
  if (auth && /^Bearer\s+/i.test(auth)) {
    return auth.replace(/^Bearer\s+/i, '').trim();
  }
  return urlObj.searchParams.get('apiKey') || null;
}

function extractPortalToken(req, urlObj) {
  const hdr = req.headers['x-portal-token'];
  if (hdr) return String(hdr);
  const auth = req.headers.authorization;
  if (auth && /^Bearer\s+ASXP1\./i.test(auth)) {
    return auth.replace(/^Bearer\s+/i, '').trim();
  }
  return urlObj.searchParams.get('token') || null;
}

function createApp(options = {}) {
  const dataFile =
    options.dataFile !== undefined
      ? options.dataFile
      : path.join(__dirname, '..', 'data', 'autosecforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, urlObj, permission) {
    const apiKey = extractApiKey(req, urlObj);
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) {
      const err = new Error('Valid API key required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    if (permission && !hasPermission(actor, permission)) {
      const err = new Error(`Role "${actor.role}" lacks permission "${permission}"`);
      err.status = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
    return actor;
  }

  function assertRegionScope(actor, region) {
    if (!canAccessRegion(actor, region)) {
      const err = new Error(`Actor region scope "${actor.regionScope}" cannot access "${region}"`);
      err.status = 403;
      err.code = 'REGION_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function requirePortalAuth(req, urlObj) {
    const token = extractPortalToken(req, urlObj);
    const check = verifyPortalToken(store.getState(), token);
    if (!check.valid) {
      const err = new Error(`External portal authentication failed: ${check.reason}`);
      err.status = 401;
      err.code = 'PORTAL_UNAUTHORIZED';
      throw err;
    }
    return check;
  }

  async function notifyChange(eventName, payload, region = 'ALL') {
    sseHub.broadcast(eventName, payload, region);
    await emitWebhookEvent(store.getState(), eventName, payload, { allowLoopback: allowLoopbackWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, 'http://127.0.0.1');
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static assets
      if (method === 'GET' && STATIC_FILES[pathname]) {
        const asset = STATIC_FILES[pathname];
        const fullPath = path.join(PUBLIC_DIR, asset.file);
        const content = fs.readFileSync(fullPath, 'utf8');
        sendText(res, 200, content, asset.contentType);
        return;
      }

      // Public endpoints
      if (method === 'GET' && pathname === '/health') {
        const state = store.getState();
        sendJson(res, 200, {
          ok: true,
          product: 'AutoSecForge',
          version: '1.0.0',
          standards: state.meta.standards,
          programsCount: state.programs.length,
          auditChainValid: verifyAuditChain(state.auditLog).valid,
          ts: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, getJwksDocument(store.getState()));
        return;
      }

      if (method === 'GET' && pathname === '/api/widget/posture') {
        const state = store.getState();
        const gates = state.programs.map((p) => evaluateProgramGate(state, p.id));
        sendJson(res, 200, {
          product: 'AutoSecForge',
          standards: ['ISO/SAE 21434', 'UNECE R155', 'UNECE R156'],
          globalFreeze: Boolean(state.governance && state.governance.globalFreeze),
          totalPrograms: gates.length,
          passedPrograms: gates.filter((g) => g.decision === 'PASS').length,
          blockedPrograms: gates.filter((g) => g.decision === 'BLOCKED').length,
          frozenPrograms: gates.filter((g) => g.decision === 'FROZEN').length,
          updatedAt: new Date().toISOString(),
        });
        return;
      }

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        setSecurityHeaders(res, false);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview & Validators
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        const state = store.getState();
        const programs = state.programs.filter((p) => canAccessRegion(actor, p.region));
        const gates = programs.map((p) => evaluateProgramGate(state, p.id));
        sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, regionScope: actor.regionScope },
          governance: state.governance,
          summary: {
            totalPrograms: programs.length,
            passedPrograms: gates.filter((g) => g.decision === 'PASS').length,
            blockedPrograms: gates.filter((g) => g.decision === 'BLOCKED').length,
            frozenPrograms: gates.filter((g) => g.decision === 'FROZEN').length,
            openPsirtIncidents: state.psirtIncidents.filter(
              (i) => i.status !== 'CLOSED' && canAccessRegion(actor, i.region)
            ).length,
            openHighTaras: state.taraThreats.filter(
              (t) => t.status !== 'APPROVED' && canAccessRegion(actor, t.region)
            ).length,
            vaultRecords: (state.vault ? state.vault.records : []).filter((r) => canAccessRegion(actor, r.region)).length,
            auditChain: verifyAuditChain(state.auditLog),
          },
          annex5Catalog: UNECE_R155_ANNEX5_CATALOG,
          gates,
          lastRadarRunAt: state.lastRadarRunAt,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/validators/check') {
        requireAuth(req, urlObj, 'overview:read');
        const body = await readJsonBody(req);
        sendJson(res, 200, {
          vin: body.vin ? validateVin(body.vin) : null,
          rxswin: body.rxswin ? validateRxswin(body.rxswin) : null,
          eMark: body.eMark ? validateUneceEMark(body.eMark) : null,
          tara: body.tara ? evaluateTaraScenario(body.tara) : null,
          ota: body.ota ? evaluateOtaIntegrity(body.ota) : null,
        });
        return;
      }

      // Programs
      if (method === 'GET' && pathname === '/api/programs') {
        const actor = requireAuth(req, urlObj, 'programs:read');
        const state = store.getState();
        const items = state.programs
          .filter((p) => canAccessRegion(actor, p.region))
          .map((p) => ({ ...p, gate: evaluateProgramGate(state, p.id) }));
        sendJson(res, 200, { programs: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/programs') {
        const actor = requireAuth(req, urlObj, 'programs:write');
        const body = await readJsonBody(req);
        assertRegionScope(actor, body.region || 'EU_UNECE');
        const created = store.mutate((s) => createProgram(s, body, actor));
        await notifyChange('program.created', { programId: created.program.id, rxswin: created.program.rxswin }, created.program.region);
        sendJson(res, 201, created);
        return;
      }

      const progGateMatch = pathname.match(/^\/api\/programs\/([^/]+)\/gate$/);
      if (method === 'GET' && progGateMatch) {
        const actor = requireAuth(req, urlObj, 'programs:read');
        const state = store.getState();
        const prog = getProgramOrThrow(state, progGateMatch[1]);
        assertRegionScope(actor, prog.region);
        sendJson(res, 200, evaluateProgramGate(state, prog.id));
        return;
      }

      const progCertMatch = pathname.match(/^\/api\/programs\/([^/]+)\/certify-csms$/);
      if (method === 'POST' && progCertMatch) {
        const actor = requireAuth(req, urlObj, 'csms:certify');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), progCertMatch[1]);
        assertRegionScope(actor, prog.region);
        const result = store.mutate((s) => certifyProgramCsms(s, prog.id, body, actor));
        await notifyChange('csms.certified', { programId: prog.id, eMark: prog.eMark }, prog.region);
        sendJson(res, 200, result);
        return;
      }

      const progBundleMatch = pathname.match(/^\/api\/programs\/([^/]+)\/type-approval-bundle$/);
      if (method === 'GET' && progBundleMatch) {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const state = store.getState();
        const prog = getProgramOrThrow(state, progBundleMatch[1]);
        assertRegionScope(actor, prog.region);
        sendJson(res, 200, buildTypeApprovalBundle(state, prog.id));
        return;
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, urlObj, 'controls:read');
        const progFilter = urlObj.searchParams.get('programId');
        const controls = store.getState().controls.filter((c) => {
          if (!canAccessRegion(actor, c.region)) return false;
          if (progFilter && c.programId !== progFilter) return false;
          return true;
        });
        sendJson(res, 200, { controls });
        return;
      }

      const ctrlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && ctrlPatchMatch) {
        const actor = requireAuth(req, urlObj, 'controls:write');
        const body = await readJsonBody(req);
        const existing = store.getState().controls.find((c) => c.id === ctrlPatchMatch[1]);
        if (existing) assertRegionScope(actor, existing.region);
        const updated = store.mutate((s) => updateControl(s, ctrlPatchMatch[1], body, actor));
        await notifyChange('control.updated', { controlId: updated.id, status: updated.status }, updated.region);
        sendJson(res, 200, { control: updated });
        return;
      }

      // TARA Threats
      if (method === 'GET' && pathname === '/api/tara') {
        const actor = requireAuth(req, urlObj, 'tara:read');
        const progFilter = urlObj.searchParams.get('programId');
        const items = store.getState().taraThreats.filter((t) => {
          if (!canAccessRegion(actor, t.region)) return false;
          if (progFilter && t.programId !== progFilter) return false;
          return true;
        });
        sendJson(res, 200, { taraThreats: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/tara') {
        const actor = requireAuth(req, urlObj, 'tara:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertRegionScope(actor, prog.region);
        const rec = store.mutate((s) => createTaraThreat(s, body, actor));
        await notifyChange('tara.created', { taraId: rec.id, cal: rec.evaluation.cal }, rec.region);
        sendJson(res, 201, { tara: rec });
        return;
      }

      const taraApproveMatch = pathname.match(/^\/api\/tara\/([^/]+)\/approve$/);
      if (method === 'POST' && taraApproveMatch) {
        const actor = requireAuth(req, urlObj, 'tara:approve');
        const body = await readJsonBody(req);
        const existing = store.getState().taraThreats.find((t) => t.id === taraApproveMatch[1]);
        if (existing) assertRegionScope(actor, existing.region);
        const result = store.mutate((s) => approveTaraThreat(s, taraApproveMatch[1], body, actor));
        await notifyChange('tara.approved', { taraId: result.tara.id, cal: result.tara.evaluation.cal }, result.tara.region);
        sendJson(res, 200, result);
        return;
      }

      // RXSWIN & OTA Packages
      if (method === 'GET' && pathname === '/api/ota') {
        const actor = requireAuth(req, urlObj, 'ota:read');
        const progFilter = urlObj.searchParams.get('programId');
        const items = store.getState().otaPackages.filter((o) => {
          if (!canAccessRegion(actor, o.region)) return false;
          if (progFilter && o.programId !== progFilter) return false;
          return true;
        });
        sendJson(res, 200, { otaPackages: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/ota') {
        const actor = requireAuth(req, urlObj, 'ota:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertRegionScope(actor, prog.region);
        const rec = store.mutate((s) => createOtaPackage(s, body, actor));
        await notifyChange('ota.submitted', { otaId: rec.id, rxswin: rec.rxswin, status: rec.status }, rec.region);
        sendJson(res, 201, { ota: rec });
        return;
      }

      const otaApproveMatch = pathname.match(/^\/api\/ota\/([^/]+)\/approve$/);
      if (method === 'POST' && otaApproveMatch) {
        const actor = requireAuth(req, urlObj, 'ota:approve');
        const body = await readJsonBody(req);
        const existing = store.getState().otaPackages.find((o) => o.id === otaApproveMatch[1]);
        if (existing) assertRegionScope(actor, existing.region);
        const result = store.mutate((s) => approveOtaPackage(s, otaApproveMatch[1], body, actor));
        await notifyChange('ota.released', { otaId: result.ota.id, rxswin: result.ota.rxswin }, result.ota.region);
        sendJson(res, 200, result);
        return;
      }

      // Supplier CIAs
      if (method === 'GET' && pathname === '/api/suppliers') {
        const actor = requireAuth(req, urlObj, 'suppliers:read');
        const items = store.getState().supplierCias.filter((c) => canAccessRegion(actor, c.region));
        sendJson(res, 200, { supplierCias: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/suppliers') {
        const actor = requireAuth(req, urlObj, 'suppliers:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertRegionScope(actor, prog.region);
        const rec = store.mutate((s) => createSupplierCia(s, body, actor));
        await notifyChange('supplier_cia.created', { ciaId: rec.id, supplierName: rec.supplierName }, rec.region);
        sendJson(res, 201, { supplierCia: rec });
        return;
      }

      const supApproveMatch = pathname.match(/^\/api\/suppliers\/([^/]+)\/approve$/);
      if (method === 'POST' && supApproveMatch) {
        const actor = requireAuth(req, urlObj, 'suppliers:approve');
        const body = await readJsonBody(req);
        const existing = store.getState().supplierCias.find((c) => c.id === supApproveMatch[1]);
        if (existing) assertRegionScope(actor, existing.region);
        const result = store.mutate((s) => approveSupplierCia(s, supApproveMatch[1], body, actor));
        await notifyChange('supplier_cia.approved', { ciaId: result.supplierCia.id }, result.supplierCia.region);
        sendJson(res, 200, result);
        return;
      }

      // PSIRT / VSOC Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:read');
        const items = store.getState().psirtIncidents.filter((i) => canAccessRegion(actor, i.region));
        sendJson(res, 200, { incidents: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertRegionScope(actor, prog.region);
        const rec = store.mutate((s) => createPsirtIncident(s, body, actor));
        await notifyChange('psirt.opened', { incidentId: rec.id, cveId: rec.cveId, severity: rec.severity }, rec.region);
        sendJson(res, 201, { incident: rec });
        return;
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, urlObj, 'incidents:close');
        const body = await readJsonBody(req);
        const existing = store.getState().psirtIncidents.find((i) => i.id === incCloseMatch[1]);
        if (existing) assertRegionScope(actor, existing.region);
        const result = store.mutate((s) => closePsirtIncident(s, incCloseMatch[1], body, actor));
        await notifyChange('psirt.closed', { incidentId: result.incident.id, cveId: result.incident.cveId }, result.incident.region);
        sendJson(res, 200, result);
        return;
      }

      // Cl. 11 Pentests
      if (method === 'GET' && pathname === '/api/pentests') {
        const actor = requireAuth(req, urlObj, 'pentests:read');
        const items = store.getState().pentests.filter((p) => canAccessRegion(actor, p.region));
        sendJson(res, 200, { pentests: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/pentests') {
        const actor = requireAuth(req, urlObj, 'pentests:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertRegionScope(actor, prog.region);
        const rec = store.mutate((s) => createPentest(s, body, actor));
        await notifyChange('pentest.recorded', { pentestId: rec.id, labName: rec.labName }, rec.region);
        sendJson(res, 201, { pentest: rec });
        return;
      }

      const ptCertMatch = pathname.match(/^\/api\/pentests\/([^/]+)\/certify$/);
      if (method === 'POST' && ptCertMatch) {
        const actor = requireAuth(req, urlObj, 'pentests:certify');
        const body = await readJsonBody(req);
        const existing = store.getState().pentests.find((p) => p.id === ptCertMatch[1]);
        if (existing) assertRegionScope(actor, existing.region);
        const result = store.mutate((s) => certifyPentest(s, ptCertMatch[1], body, actor));
        await notifyChange('pentest.certified', { pentestId: result.pentest.id }, result.pentest.region);
        sendJson(res, 200, result);
        return;
      }

      // Bounded Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:read');
        const items = store.getState().waivers.filter((w) => canAccessRegion(actor, w.region));
        sendJson(res, 200, { waivers: items });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:write');
        const body = await readJsonBody(req);
        const prog = getProgramOrThrow(store.getState(), body.programId);
        assertRegionScope(actor, prog.region);
        const rec = store.mutate((s) => createWaiver(s, body, actor));
        await notifyChange('waiver.requested', { waiverId: rec.id, targetCode: rec.targetCode }, rec.region);
        sendJson(res, 201, { waiver: rec });
        return;
      }

      const wavApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavApproveMatch) {
        const actor = requireAuth(req, urlObj, 'waivers:approve');
        const body = await readJsonBody(req);
        const existing = store.getState().waivers.find((w) => w.id === wavApproveMatch[1]);
        if (existing) assertRegionScope(actor, existing.region);
        const result = store.mutate((s) => approveWaiver(s, wavApproveMatch[1], body, actor));
        await notifyChange('waiver.approved', { waiverId: result.waiver.id, targetCode: result.waiver.targetCode }, result.waiver.region);
        sendJson(res, 200, result);
        return;
      }

      // Governance Freeze, Radar & JWKS Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((s) => setGovernanceFreeze(s, body, actor));
        await notifyChange('governance.freeze', { scope: body.scope || 'GLOBAL', active: Boolean(body.active) }, 'ALL');
        sendJson(res, 200, { governance: gov });
        return;
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, 'radar:run');
        const result = store.mutate((s) => runPostureRadar(s, actor));
        await notifyChange('radar.executed', { runId: result.summary.runId, passed: result.summary.passedPrograms }, 'ALL');
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, urlObj, 'keys:rotate');
        const rotated = store.mutate((s) => {
          const next = rotateSigningKey(s, actor);
          appendAudit(s, {
            action: 'JWKS_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'signing_key',
            resourceId: next.kid,
            summary: `Rotated Ed25519 signing key to ${next.kid}`,
          });
          return next;
        });
        sendJson(res, 200, { activeKid: rotated.kid, jwks: getJwksDocument(store.getState()) });
        return;
      }

      // 15-Year AES-256-GCM Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:read');
        const vault = store.getState().vault || { activeKekId: null, records: [] };
        const records = vault.records.filter((r) => canAccessRegion(actor, r.region)).map(sanitizeVaultMeta);
        sendJson(res, 200, { activeKekId: vault.activeKekId, records });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:write');
        const body = await readJsonBody(req);
        assertNoDriverPii(body);
        let region = body.region;
        if (!region && body.programId && body.programId !== 'global') {
          const prog = store.getState().programs.find((p) => p.id === body.programId);
          if (prog) region = prog.region;
        }
        region = String(region || 'EU_UNECE').toUpperCase();
        assertRegionScope(actor, region);
        const rec = store.mutate((s) => {
          const meta = storeVaultDocument(s, { ...body, region }, actor);
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: region,
            resourceType: 'vault',
            resourceId: meta.id,
            summary: `Stored AES-256-GCM 15-yr evidence ${meta.title}`,
          });
          return meta;
        });
        sendJson(res, 201, { record: rec });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, 'vault:rotate');
        const resRot = store.mutate((s) => {
          const r = rotateVaultKek(s, actor);
          appendAudit(s, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'vault',
            resourceId: r.newKekId,
            summary: `Rotated vault KEK (${r.rewrapped} DEKs rewrapped)`,
          });
          return r;
        });
        sendJson(res, 200, resRot);
        return;
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, urlObj, 'vault:decrypt');
        const state = store.getState();
        const found = (state.vault ? state.vault.records : []).find((r) => r.id === vaultDecryptMatch[1]);
        if (found) assertRegionScope(actor, found.region);
        const dec = decryptVaultDocument(state, vaultDecryptMatch[1]);
        sendJson(res, 200, { record: dec });
        return;
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, urlObj, 'vault:hold');
        const body = await readJsonBody(req);
        const found = (store.getState().vault ? store.getState().vault.records : []).find((r) => r.id === vaultHoldMatch[1]);
        if (found) assertRegionScope(actor, found.region);
        const rec = store.mutate((s) => {
          const updated = setVaultLegalHold(s, vaultHoldMatch[1], body.hold, body.reason);
          appendAudit(s, {
            action: updated.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: updated.region,
            resourceType: 'vault',
            resourceId: updated.id,
            summary: `${updated.legalHold ? 'Placed' : 'Released'} legal hold on ${updated.id}`,
          });
          return updated;
        });
        sendJson(res, 200, { record: rec });
        return;
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, urlObj, 'vault:shred');
        const body = await readJsonBody(req);
        const found = (store.getState().vault ? store.getState().vault.records : []).find((r) => r.id === vaultShredMatch[1]);
        if (found) assertRegionScope(actor, found.region);
        const rec = store.mutate((s) => {
          const shredded = shredVaultDocument(s, vaultShredMatch[1], {
            overrideExpiredCheck: Boolean(body.overrideExpiredCheck),
          });
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: shredded.region,
            resourceType: 'vault',
            resourceId: shredded.id,
            summary: `Cryptographically shredded vault evidence ${shredded.id}`,
          });
          return shredded;
        });
        sendJson(res, 200, { record: rec });
        return;
      }

      // External Portal Admin & External Partner APIs
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, urlObj, 'portal:admin');
        const invites = store.getState().portalInvites.map((i) => ({
          id: i.id,
          partnerName: i.partnerName,
          partnerRole: i.partnerRole,
          programIds: i.programIds,
          status: i.status,
          expiresAt: i.expiresAt,
          createdAt: i.createdAt,
        }));
        sendJson(res, 200, { invites, inquiries: store.getState().portalInquiries || [] });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((s) => createPortalInvite(s, body, actor));
        sendJson(res, 201, { invite });
        return;
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const updated = store.mutate((s) => {
          const inv = (s.portalInvites || []).find((i) => i.id === inviteRevokeMatch[1]);
          if (!inv) {
            const err = new Error('Portal invite not found');
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          inv.status = 'REVOKED';
          inv.revokedAt = new Date().toISOString();
          if (body.jti) {
            s.revokedJtis = s.revokedJtis || [];
            s.revokedJtis.push(String(body.jti));
          }
          appendAudit(s, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked external portal invite ${inv.id}`,
          });
          return inv;
        });
        sendJson(res, 200, { id: updated.id, status: updated.status });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/revoke-jti') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) {
          sendJson(res, 400, { error: 'jti is required', code: 'MISSING_JTI' });
          return;
        }
        store.mutate((s) => {
          s.revokedJtis = s.revokedJtis || [];
          if (!s.revokedJtis.includes(body.jti)) s.revokedJtis.push(String(body.jti));
          appendAudit(s, {
            action: 'PORTAL_JTI_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'portal_session',
            resourceId: String(body.jti),
            summary: `Instantly revoked external portal session JTI ${body.jti}`,
          });
        });
        sendJson(res, 200, { revoked: true, jti: body.jti });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.id === body.inviteId);
        if (!invite || invite.status !== 'ACTIVE' || !verifySecretPin(body.pin, invite.pinHash)) {
          sendJson(res, 401, { error: 'Invalid portal invite ID or PIN', code: 'PORTAL_AUTH_FAILED' });
          return;
        }
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          partnerName: invite.partnerName,
          partnerRole: invite.partnerRole,
          programIds: invite.programIds,
        });
        store.mutate((s) => {
          appendAudit(s, {
            action: 'PORTAL_SESSION_ISSUED',
            actorId: invite.id,
            actorRole: invite.partnerRole,
            regionScope: 'ALL',
            resourceType: 'portal_session',
            resourceId: signed.payload.jti,
            summary: `Authenticated external partner ${invite.partnerName}`,
          });
        });
        sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          partnerName: invite.partnerName,
          partnerRole: invite.partnerRole,
          programIds: invite.programIds,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/session') {
        const { payload } = requirePortalAuth(req, urlObj);
        const state = store.getState();
        const allowedSet = new Set(payload.programIds || []);
        const programs = state.programs
          .filter((p) => allowedSet.has(p.id))
          .map((p) => ({
            id: p.id,
            name: p.name,
            oemName: p.oemName,
            region: p.region,
            uneceCategory: p.uneceCategory,
            referenceVin: p.referenceVin,
            eMark: p.eMark,
            rxswin: p.rxswin,
            csmsCertified: p.csmsCertified,
            csmsCertExpiresAt: p.csmsCertExpiresAt,
            csmsCertToken: p.csmsCertToken,
            gate: evaluateProgramGate(state, p.id),
          }));
        sendJson(res, 200, {
          partnerName: payload.partnerName,
          partnerRole: payload.partnerRole,
          jti: payload.jti,
          programs,
          inquiries: (state.portalInquiries || []).filter((inq) => allowedSet.has(inq.programId)),
        });
        return;
      }

      const portalBundleMatch = pathname.match(/^\/api\/portal\/programs\/([^/]+)\/bundle$/);
      if (method === 'GET' && portalBundleMatch) {
        const { payload } = requirePortalAuth(req, urlObj);
        const pid = portalBundleMatch[1];
        if (!(payload.programIds || []).includes(pid)) {
          sendJson(res, 403, { error: 'Program outside authorized external portal scope', code: 'PORTAL_SCOPE_FORBIDDEN' });
          return;
        }
        sendJson(res, 200, buildTypeApprovalBundle(store.getState(), pid));
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/exports/tara.csv') {
        const { payload } = requirePortalAuth(req, urlObj);
        const csv = exportTaraRegisterCsv(store.getState(), null, payload.programIds);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="autosecforge-portal-tara.csv"',
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/inquiries') {
        const { payload } = requirePortalAuth(req, urlObj);
        const body = await readJsonBody(req);
        assertNoDriverPii(body);
        const pid = String(body.programId || '');
        if (!(payload.programIds || []).includes(pid)) {
          sendJson(res, 403, { error: 'Program outside authorized external portal scope', code: 'PORTAL_SCOPE_FORBIDDEN' });
          return;
        }
        const inquiry = store.mutate((s) => {
          const item = {
            id: `inq_${Date.now().toString(36)}`,
            programId: pid,
            partnerName: payload.partnerName,
            partnerRole: payload.partnerRole,
            subject: String(body.subject || 'Type-Approval Technical Query').trim(),
            message: String(body.message || '').trim(),
            createdAt: new Date().toISOString(),
          };
          s.portalInquiries = s.portalInquiries || [];
          s.portalInquiries.unshift(item);
          appendAudit(s, {
            action: 'PORTAL_INQUIRY_SUBMITTED',
            actorId: payload.inviteId,
            actorRole: payload.partnerRole,
            regionScope: 'ALL',
            resourceType: 'portal_inquiry',
            resourceId: item.id,
            summary: `External inquiry on ${pid}: ${item.subject}`,
          });
          return item;
        });
        sendJson(res, 201, { inquiry });
        return;
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, 'webhooks:read');
        const state = store.getState();
        sendJson(res, 200, {
          webhooks: state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
            rotatedAt: w.rotatedAt || null,
          })),
          deliveries: state.webhookDeliveries || [],
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((s) => {
          const h = createWebhook(s, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(s, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Registered webhook ${h.name}`,
          });
          return h;
        });
        sendJson(res, 201, { webhook: hook });
        return;
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, urlObj, 'webhooks:write');
        const hook = store.mutate((s) => {
          const h = rotateWebhookSecret(s, whRotateMatch[1]);
          appendAudit(s, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            regionScope: 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Rotated dual-secret HMAC key for webhook ${h.id}`,
          });
          return h;
        });
        sendJson(res, 200, { webhook: hook });
        return;
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(req, urlObj, 'webhooks:write');
        const delivery = await replayDelivery(store.getState(), whReplayMatch[1], {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        sendJson(res, 200, { delivery });
        return;
      }

      // Exports (CSV + Printable A4 HTML Dossier)
      if (method === 'GET' && pathname === '/api/exports/programs.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const csv = exportProgramsCsv(store.getState(), actor);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="autosecforge-programs.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/tara.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const csv = exportTaraRegisterCsv(store.getState(), actor);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="autosecforge-tara.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/ota.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const csv = exportRxswinOtaCsv(store.getState(), actor);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="autosecforge-rxswin-ota.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const csv = exportPsirtIncidentsCsv(store.getState(), actor);
        sendText(res, 200, csv, 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="autosecforge-psirt-incidents.csv"',
        });
        return;
      }

      const dossierHtmlMatch = pathname.match(/^\/api\/exports\/dossier\/([^/]+)\.html$/);
      if (method === 'GET' && dossierHtmlMatch) {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const state = store.getState();
        const prog = getProgramOrThrow(state, dossierHtmlMatch[1]);
        assertRegionScope(actor, prog.region);
        const html = renderAuditDossierHtml(state, prog.id);
        sendText(res, 200, html, 'text/html; charset=utf-8');
        return;
      }

      // Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, urlObj, 'audit:read');
        const state = store.getState();
        const entries = state.auditLog.filter((e) => canAccessRegion(actor, e.regionScope));
        sendJson(res, 200, {
          chain: verifyAuditChain(state.auditLog),
          entries: entries.slice(-100).reverse(),
        });
        return;
      }

      sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
        ...(err.findings ? { findings: err.findings } : {}),
        ...(err.retryAfterSeconds ? { retryAfterSeconds: err.retryAfterSeconds } : {}),
      });
    }
  });

  server.store = store;
  server.sseHub = sseHub;
  server.shutdown = () =>
    new Promise((resolve) => {
      sseHub.closeAll();
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
      server.close(() => resolve());
    });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3108);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.listen(port, host, () => {
    console.log(`AutoSecForge ISO/SAE 21434 & UNECE R155/R156 Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
