'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  CONTROL_CATALOG,
  NIST_FAMILIES,
  MAX_SPRS_SCORE,
  MIN_SPRS_SCORE,
  TOTAL_SPRS_WEIGHT,
  CONDITIONAL_MIN_MET_COUNT,
  POAM_MAX_DAYS,
  validateCageCode,
  validateSamUei,
  calculateSprsScore,
} = require('./cmmc-engine');
const {
  assertNoPrototypePollution,
  hasPermission,
  canAccessBranch,
  securityHeaders,
  getJwks,
  rotateSigningKeys,
  verifyCertificateOffline,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  getEnclaveOrThrow,
  registerEnclave,
  certifyEnclaveSsp,
  updateEnclaveControls,
  createSprsAssessment,
  affirmSprsAssessment,
  createPoamItem,
  closePoamItem,
  reportDfarsIncident,
  submitAndCloseDfarsIncident,
  registerSubcontractor,
  verifySubcontractorFlowdown,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setDodAuditFreeze,
  evaluateCmmcGate,
  runPostureRadar,
  createPortalInvite,
  sanitizePortalInvite,
  authenticatePortalInvite,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalRfi,
  summarizeEnclave,
  getOscalSspForEnclave,
  getOverview,
} = require('./compliance-engine');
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
const { exportCsv, exportExecutiveDossierHtml } = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request payload too large');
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
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        reject(parseErr);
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
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, contentType, text, extraHeaders = {}) {
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    ...securityHeaders(),
    'Content-Type': contentType,
    'Content-Length': buf.length,
    ...extraHeaders,
  });
  res.end(buf);
}

function serveStaticFile(res, filePath) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Not Found', code: 'NOT_FOUND' });
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const content = fs.readFileSync(filePath);
  res.writeHead(200, {
    ...securityHeaders(),
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': content.length,
  });
  res.end(content);
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'cmmcforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  const metrics = {
    requestsTotal: 0,
    gateChecksTotal: 0,
    webhooksDispatchedTotal: 0,
    startedAt: Date.now(),
  };

  function authenticate(req, urlObj) {
    const state = store.getState();
    const headerKey = req.headers['x-api-key'] || urlObj.searchParams.get('apiKey') || '';
    const actor = state.apiKeys && state.apiKeys[headerKey];
    if (!actor) return null;
    return actor;
  }

  function requirePerm(req, res, urlObj, permission) {
    const actor = authenticate(req, urlObj);
    if (!actor) {
      sendJson(res, 401, { error: 'Valid X-API-Key is required', code: 'UNAUTHORIZED' });
      return null;
    }
    if (permission && !hasPermission(actor.role, permission)) {
      sendJson(res, 403, {
        error: `Role "${actor.role}" lacks permission "${permission}"`,
        code: 'FORBIDDEN',
      });
      return null;
    }
    return actor;
  }

  async function fireWebhookAndSse(eventName, payload, branch = 'ALL') {
    sseHub.broadcast(eventName, payload, branch);
    const deliveries = await dispatchEvent(store.getState(), eventName, payload, {
      allowLoopback: allowLoopbackWebhooks,
    });
    if (deliveries.length > 0) {
      metrics.webhooksDispatchedTotal += deliveries.length;
      store.save();
    }
  }

  const server = http.createServer(async (req, res) => {
    metrics.requestsTotal += 1;
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Public static routes & well-known endpoints
      if (method === 'GET' && pathname === '/') {
        serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
        return;
      }
      if (method === 'GET' && pathname === '/portal') {
        serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
        return;
      }
      if (
        method === 'GET' &&
        ['/styles.css', '/app.js', '/portal.js', '/widget.js'].includes(pathname)
      ) {
        serveStaticFile(res, path.join(PUBLIC_DIR, pathname.slice(1)));
        return;
      }

      if (method === 'GET' && pathname === '/api/health') {
        const state = store.getState();
        const chain = verifyAuditChain(state.auditLog);
        sendJson(res, 200, {
          ok: true,
          product: 'CMMCForge',
          version: '1.0.0',
          regulation: 'DoD CMMC 2.0 (32 CFR Part 170) / NIST SP 800-171',
          enclaves: state.enclaves.length,
          dodAuditFreeze: Boolean(state.governance && state.governance.dodAuditFreeze),
          auditChainValid: chain.valid,
          uptimeSec: Math.floor((Date.now() - metrics.startedAt) / 1000),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, getJwks(store.getState()));
        return;
      }

      if (method === 'GET' && pathname === '/api/catalog') {
        sendJson(res, 200, {
          totalControls: CONTROL_CATALOG.length,
          maxSprsScore: MAX_SPRS_SCORE,
          minSprsScore: MIN_SPRS_SCORE,
          totalSprsWeight: TOTAL_SPRS_WEIGHT,
          conditionalMinMetCount: CONDITIONAL_MIN_MET_COUNT,
          poamMaxDays: POAM_MAX_DAYS,
          families: NIST_FAMILIES,
          controls: CONTROL_CATALOG,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/widget/posture') {
        const state = store.getState();
        const enclaveId = urlObj.searchParams.get('enclaveId');
        const target = enclaveId
          ? state.enclaves.find((e) => e.id === enclaveId)
          : state.enclaves[0];
        if (!target) {
          sendJson(res, 404, { error: 'Enclave not found', code: 'ENCLAVE_NOT_FOUND' });
          return;
        }
        const gate = evaluateCmmcGate(state, target.id, null);
        sendJson(res, 200, {
          product: 'CMMCForge',
          enclaveId: target.id,
          enclaveName: target.name,
          cageCode: target.cageCode,
          targetLevel: target.targetLevel,
          sprsScore: gate.sprsScore,
          metCount: gate.metCount,
          totalControls: gate.totalControls,
          certificationStatus: gate.certificationStatus,
          decision: gate.decision,
          dodAuditFreeze: gate.dodAuditFreeze,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/metrics') {
        const state = store.getState();
        const passing = state.enclaves.filter((e) => evaluateCmmcGate(state, e.id, null).decision === 'PASS').length;
        const lines = [
          '# HELP cmmcforge_requests_total Total HTTP requests handled',
          '# TYPE cmmcforge_requests_total counter',
          `cmmcforge_requests_total ${metrics.requestsTotal}`,
          '# HELP cmmcforge_gate_checks_total Total CMMC contract award gate checks',
          '# TYPE cmmcforge_gate_checks_total counter',
          `cmmcforge_gate_checks_total ${metrics.gateChecksTotal}`,
          '# HELP cmmcforge_enclaves_total Total registered CUI enclaves',
          '# TYPE cmmcforge_enclaves_total gauge',
          `cmmcforge_enclaves_total ${state.enclaves.length}`,
          '# HELP cmmcforge_enclaves_passing_total CUI enclaves passing DoD CMMC award gate',
          '# TYPE cmmcforge_enclaves_passing_total gauge',
          `cmmcforge_enclaves_passing_total ${passing}`,
          '# HELP cmmcforge_open_poams_total Active 180-day POA&M items',
          '# TYPE cmmcforge_open_poams_total gauge',
          `cmmcforge_open_poams_total ${state.poams.filter((p) => p.status !== 'CLOSED').length}`,
          '# HELP cmmcforge_open_dfars_incidents_total Active DFARS 252.204-7012 incidents',
          '# TYPE cmmcforge_open_dfars_incidents_total gauge',
          `cmmcforge_open_dfars_incidents_total ${state.incidents.filter((i) => i.status !== 'CLOSED').length}`,
          '# HELP cmmcforge_dod_audit_freeze Active DoD DIBCAC audit freeze flag',
          '# TYPE cmmcforge_dod_audit_freeze gauge',
          `cmmcforge_dod_audit_freeze ${state.governance && state.governance.dodAuditFreeze ? 1 : 0}`,
        ];
        sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', lines.join('\n') + '\n');
        return;
      }

      // External C3PAO / DIBCAC / Prime Portal (Zero-Leakage, PIN + HMAC CMXP1 Token)
      if (method === 'POST' && pathname === '/api/portal/auth') {
        const body = await readJsonBody(req);
        const result = store.mutate((st) => authenticatePortalInvite(st, body.inviteId, body.pin));
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/workspace') {
        const token = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
        const session = verifyPortalToken(store.getState(), token);
        if (!session.valid) {
          sendJson(res, 401, { error: 'Unauthorized portal session', code: session.code });
          return;
        }
        sendJson(res, 200, getPortalWorkspace(store.getState(), session));
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/rfis') {
        const token = req.headers['x-portal-token'] || '';
        const session = verifyPortalToken(store.getState(), token);
        if (!session.valid) {
          sendJson(res, 401, { error: 'Unauthorized portal session', code: session.code });
          return;
        }
        const body = await readJsonBody(req);
        const rfi = store.mutate((st) => submitPortalRfi(st, session, body));
        await fireWebhookAndSse('portal.rfi_submitted', rfi, session.invite.contractBranch);
        sendJson(res, 201, rfi);
        return;
      }

      // Utility validators & offline certificate verifier
      if (method === 'POST' && pathname === '/api/validate/identifiers') {
        const actor = requirePerm(req, res, urlObj, 'overview:read');
        if (!actor) return;
        const body = await readJsonBody(req);
        sendJson(res, 200, {
          cage: body.cageCode !== undefined ? validateCageCode(body.cageCode) : null,
          uei: body.samUei !== undefined ? validateSamUei(body.samUei) : null,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const verdict = verifyCertificateOffline(
          body.certificate,
          body.expectedPrefix || null,
          getJwks(store.getState())
        );
        sendJson(res, 200, verdict);
        return;
      }

      // SSE Real-time Event Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requirePerm(req, res, urlObj, 'overview:read');
        if (!actor) return;
        res.writeHead(200, {
          ...securityHeaders(),
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview & RBAC Identity
      if (method === 'GET' && pathname === '/api/me') {
        const actor = requirePerm(req, res, urlObj, 'overview:read');
        if (!actor) return;
        sendJson(res, 200, { actor });
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requirePerm(req, res, urlObj, 'overview:read');
        if (!actor) return;
        sendJson(res, 200, getOverview(store.getState(), actor));
        return;
      }

      // Enclaves & SSPs
      if (method === 'GET' && pathname === '/api/enclaves') {
        const actor = requirePerm(req, res, urlObj, 'enclaves:read');
        if (!actor) return;
        const state = store.getState();
        const list = state.enclaves
          .filter((e) => canAccessBranch(actor, e.contractBranch))
          .map((e) => summarizeEnclave(state, e));
        sendJson(res, 200, { enclaves: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/enclaves') {
        const actor = requirePerm(req, res, urlObj, 'enclaves:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerEnclave(st, body, actor));
        await fireWebhookAndSse('enclave.registered', created, created.contractBranch);
        sendJson(res, 201, created);
        return;
      }

      const encMatch = pathname.match(/^\/api\/enclaves\/([^/]+)$/);
      if (method === 'GET' && encMatch) {
        const actor = requirePerm(req, res, urlObj, 'enclaves:read');
        if (!actor) return;
        const state = store.getState();
        const enc = getEnclaveOrThrow(state, encMatch[1], actor);
        sendJson(res, 200, {
          ...summarizeEnclave(state, enc),
          controlStates: enc.controlStates,
        });
        return;
      }

      const encCertMatch = pathname.match(/^\/api\/enclaves\/([^/]+)\/certify$/);
      if (method === 'POST' && encCertMatch) {
        const actor = requirePerm(req, res, urlObj, 'enclaves:certify');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyEnclaveSsp(st, encCertMatch[1], body.notes, actor));
        await fireWebhookAndSse('enclave.ssp_certified', result.enclave, result.enclave.contractBranch);
        sendJson(res, 200, result);
        return;
      }

      const encCtrlMatch = pathname.match(/^\/api\/enclaves\/([^/]+)\/controls$/);
      if (method === 'GET' && encCtrlMatch) {
        const actor = requirePerm(req, res, urlObj, 'controls:read');
        if (!actor) return;
        const state = store.getState();
        const enc = getEnclaveOrThrow(state, encCtrlMatch[1], actor);
        const score = calculateSprsScore(enc.controlStates, {
          targetLevel: enc.targetLevel,
          poams: state.poams.filter((p) => p.enclaveId === enc.id),
        });
        const items = CONTROL_CATALOG.map((ctrl) => ({
          ...ctrl,
          ...(enc.controlStates[ctrl.cmmcId] || { status: 'NOT_MET' }),
        }));
        sendJson(res, 200, { enclaveId: enc.id, score, controls: items });
        return;
      }

      if (method === 'POST' && encCtrlMatch) {
        const actor = requirePerm(req, res, urlObj, 'controls:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const updates = body.updates || body;
        const result = store.mutate((st) => updateEnclaveControls(st, encCtrlMatch[1], updates, actor));
        const enc = getEnclaveOrThrow(store.getState(), encCtrlMatch[1], actor);
        await fireWebhookAndSse('enclave.controls_updated', result, enc.contractBranch);
        sendJson(res, 200, result);
        return;
      }

      const encOscalMatch = pathname.match(/^\/api\/enclaves\/([^/]+)\/oscal-ssp$/);
      if (method === 'GET' && encOscalMatch) {
        const actor = requirePerm(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const oscal = getOscalSspForEnclave(store.getState(), encOscalMatch[1], actor);
        sendJson(res, 200, oscal);
        return;
      }

      const encGateMatch = pathname.match(/^\/api\/enclaves\/([^/]+)\/cmmc-gate$/);
      if (method === 'GET' && encGateMatch) {
        const actor = requirePerm(req, res, urlObj, 'overview:read');
        if (!actor) return;
        metrics.gateChecksTotal += 1;
        const gate = evaluateCmmcGate(store.getState(), encGateMatch[1], actor);
        sendJson(res, 200, gate);
        return;
      }

      // SPRS Assessments & 32 CFR §170.22 Affirmations
      if (method === 'GET' && pathname === '/api/assessments') {
        const actor = requirePerm(req, res, urlObj, 'assessments:read');
        if (!actor) return;
        const list = store
          .getState()
          .assessments.filter((a) => canAccessBranch(actor, a.contractBranch));
        sendJson(res, 200, { assessments: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/assessments') {
        const actor = requirePerm(req, res, urlObj, 'assessments:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createSprsAssessment(st, body, actor));
        await fireWebhookAndSse('assessment.recorded', created, created.contractBranch);
        sendJson(res, 201, created);
        return;
      }

      const asmAffMatch = pathname.match(/^\/api\/assessments\/([^/]+)\/affirm$/);
      if (method === 'POST' && asmAffMatch) {
        const actor = requirePerm(req, res, urlObj, 'assessments:attest');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => affirmSprsAssessment(st, asmAffMatch[1], body.notes, actor));
        await fireWebhookAndSse('assessment.affirmed', result.assessment, result.assessment.contractBranch);
        sendJson(res, 200, result);
        return;
      }

      // 180-Day POA&Ms
      if (method === 'GET' && pathname === '/api/poams') {
        const actor = requirePerm(req, res, urlObj, 'poams:read');
        if (!actor) return;
        const list = store.getState().poams.filter((p) => canAccessBranch(actor, p.contractBranch));
        sendJson(res, 200, { poams: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/poams') {
        const actor = requirePerm(req, res, urlObj, 'poams:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createPoamItem(st, body, actor));
        await fireWebhookAndSse('poam.created', created, created.contractBranch);
        sendJson(res, 201, created);
        return;
      }

      const poamCloseMatch = pathname.match(/^\/api\/poams\/([^/]+)\/close$/);
      if (method === 'POST' && poamCloseMatch) {
        const actor = requirePerm(req, res, urlObj, 'poams:close');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closePoamItem(st, poamCloseMatch[1], body, actor));
        await fireWebhookAndSse('poam.closed', result.poam, result.poam.contractBranch);
        sendJson(res, 200, result);
        return;
      }

      // DFARS 252.204-7012 72h Cyber Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requirePerm(req, res, urlObj, 'incidents:read');
        if (!actor) return;
        const list = store.getState().incidents.filter((i) => canAccessBranch(actor, i.contractBranch));
        sendJson(res, 200, { incidents: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requirePerm(req, res, urlObj, 'incidents:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = store.mutate((st) => reportDfarsIncident(st, body, actor));
        await fireWebhookAndSse('incident.reported', created, created.contractBranch);
        sendJson(res, 201, created);
        return;
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requirePerm(req, res, urlObj, 'incidents:close');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => submitAndCloseDfarsIncident(st, incCloseMatch[1], body, actor));
        await fireWebhookAndSse('incident.closed', result.incident, result.incident.contractBranch);
        sendJson(res, 200, result);
        return;
      }

      // Subcontractor DFARS 252.204-7021 Flow-Downs
      if (method === 'GET' && pathname === '/api/subcontractors') {
        const actor = requirePerm(req, res, urlObj, 'subcontractors:read');
        if (!actor) return;
        const list = store.getState().subcontractors.filter((s) => canAccessBranch(actor, s.contractBranch));
        sendJson(res, 200, { subcontractors: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/subcontractors') {
        const actor = requirePerm(req, res, urlObj, 'subcontractors:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = store.mutate((st) => registerSubcontractor(st, body, actor));
        await fireWebhookAndSse('subcontractor.registered', created, created.contractBranch);
        sendJson(res, 201, created);
        return;
      }

      const subVerifyMatch = pathname.match(/^\/api\/subcontractors\/([^/]+)\/verify$/);
      if (method === 'POST' && subVerifyMatch) {
        const actor = requirePerm(req, res, urlObj, 'subcontractors:verify');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => verifySubcontractorFlowdown(st, subVerifyMatch[1], body.notes, actor));
        await fireWebhookAndSse('subcontractor.verified', result.subcontractor, result.subcontractor.contractBranch);
        sendJson(res, 200, result);
        return;
      }

      // Waivers, Freeze & Posture Radar
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requirePerm(req, res, urlObj, 'waivers:read');
        if (!actor) return;
        const list = store.getState().waivers.filter((w) => canAccessBranch(actor, w.contractBranch));
        sendJson(res, 200, { waivers: list });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requirePerm(req, res, urlObj, 'waivers:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const created = store.mutate((st) => requestWaiver(st, body, actor));
        sendJson(res, 201, created);
        return;
      }

      const wavAppMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && wavAppMatch) {
        const actor = requirePerm(req, res, urlObj, 'waivers:approve');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveWaiver(st, wavAppMatch[1], body.notes, actor));
        await fireWebhookAndSse('waiver.approved', result.waiver, result.waiver.contractBranch);
        sendJson(res, 200, result);
        return;
      }

      const wavRevMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/revoke$/);
      if (method === 'POST' && wavRevMatch) {
        const actor = requirePerm(req, res, urlObj, 'waivers:approve');
        if (!actor) return;
        const body = await readJsonBody(req);
        const result = store.mutate((st) => revokeWaiver(st, wavRevMatch[1], body.reason, actor));
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requirePerm(req, res, urlObj, 'governance:freeze');
        if (!actor) return;
        const body = await readJsonBody(req);
        const gov = store.mutate((st) => setDodAuditFreeze(st, body.active, body.reason, actor));
        await fireWebhookAndSse('governance.freeze_updated', gov, 'ALL');
        sendJson(res, 200, gov);
        return;
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requirePerm(req, res, urlObj, 'radar:run');
        if (!actor) return;
        const body = await readJsonBody(req);
        const snap = store.mutate((st) => runPostureRadar(st, Boolean(body.force), actor));
        await fireWebhookAndSse('radar.completed', { radarId: snap.id, avgSprsScore: snap.avgSprsScore }, 'ALL');
        sendJson(res, 200, snap);
        return;
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requirePerm(req, res, urlObj, 'keys:rotate');
        if (!actor) return;
        const rotated = store.mutate((st) => {
          const r = rotateSigningKeys(st);
          appendAudit(st, 'SIGNING_KEYS_ROTATED', actor, { activeKid: r.activeKid, totalKeys: r.totalKeys });
          return r;
        });
        sendJson(res, 200, rotated);
        return;
      }

      // 7-Year AES-256-GCM AAD CUI Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requirePerm(req, res, urlObj, 'vault:read');
        if (!actor) return;
        const vault = store.getState().vault || { kekVersion: 1, documents: [] };
        const docs = vault.documents
          .filter((d) => canAccessBranch(actor, d.contractBranch))
          .map(sanitizeVaultMeta);
        sendJson(res, 200, { kekVersion: vault.kekVersion, documents: docs });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requirePerm(req, res, urlObj, 'vault:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        let contractBranch = body.contractBranch || 'DOD_JOINT';
        if (body.enclaveId && body.enclaveId !== 'GLOBAL') {
          const enc = getEnclaveOrThrow(store.getState(), body.enclaveId, actor);
          contractBranch = enc.contractBranch;
        } else if (!canAccessBranch(actor, contractBranch)) {
          sendJson(res, 403, { error: 'Branch scope violation', code: 'BRANCH_SCOPE_FORBIDDEN' });
          return;
        }
        const meta = store.mutate((st) => storeVaultDocument(st, { ...body, contractBranch }, actor));
        sendJson(res, 201, meta);
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requirePerm(req, res, urlObj, 'vault:rotate');
        if (!actor) return;
        const result = store.mutate((st) => rotateVaultKek(st, actor));
        sendJson(res, 200, result);
        return;
      }

      const vltDecMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vltDecMatch) {
        const actor = requirePerm(req, res, urlObj, 'vault:decrypt');
        if (!actor) return;
        const doc = (store.getState().vault.documents || []).find((d) => d.id === vltDecMatch[1]);
        if (doc && !canAccessBranch(actor, doc.contractBranch)) {
          sendJson(res, 403, { error: 'Branch scope violation', code: 'BRANCH_SCOPE_FORBIDDEN' });
          return;
        }
        const decrypted = store.mutate((st) => decryptVaultDocument(st, vltDecMatch[1], actor));
        sendJson(res, 200, decrypted);
        return;
      }

      const vltHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vltHoldMatch) {
        const actor = requirePerm(req, res, urlObj, 'vault:hold');
        if (!actor) return;
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setLegalHold(st, vltHoldMatch[1], body.hold, body.reason, actor));
        sendJson(res, 200, updated);
        return;
      }

      const vltShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vltShredMatch) {
        const actor = requirePerm(req, res, urlObj, 'vault:shred');
        if (!actor) return;
        const body = await readJsonBody(req);
        const shredded = store.mutate((st) =>
          shredVaultDocument(st, vltShredMatch[1], actor, { bypassRetention: Boolean(body.bypassRetention) })
        );
        sendJson(res, 200, shredded);
        return;
      }

      // Portal Invite Management (Admin / FSO / Affirming Official)
      if (method === 'GET' && pathname === '/api/portal-invites') {
        const actor = requirePerm(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const state = store.getState();
        const invites = (state.portalInvites || [])
          .filter((i) => canAccessBranch(actor, i.contractBranch))
          .map(sanitizePortalInvite);
        const rfis = state.portalRfis || [];
        sendJson(res, 200, { invites, rfis });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal-invites') {
        const actor = requirePerm(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        sendJson(res, 201, invite);
        return;
      }

      const pinvRevMatch = pathname.match(/^\/api\/portal-invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && pinvRevMatch) {
        const actor = requirePerm(req, res, urlObj, 'portal:admin');
        if (!actor) return;
        const revoked = store.mutate((st) => revokePortalInvite(st, pinvRevMatch[1], actor));
        sendJson(res, 200, revoked);
        return;
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        const actor = requirePerm(req, res, urlObj, 'webhooks:read');
        if (!actor) return;
        const state = store.getState();
        sendJson(res, 200, {
          webhooks: state.webhooks.map((w) => ({
            id: w.id,
            name: w.name,
            url: w.url,
            events: w.events,
            active: w.active,
            createdAt: w.createdAt,
            hasPreviousSecret: Boolean(w.previousSecret),
          })),
          deliveries: state.webhookDeliveries,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requirePerm(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const ep = store.mutate((st) =>
          createWebhookEndpoint(st, body, actor, { allowLoopback: allowLoopbackWebhooks })
        );
        sendJson(res, 201, ep);
        return;
      }

      const whRotMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && whRotMatch) {
        const actor = requirePerm(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const body = await readJsonBody(req);
        const rotated = store.mutate((st) => rotateWebhookSecret(st, whRotMatch[1], actor, body.graceSeconds));
        sendJson(res, 200, rotated);
        return;
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        const actor = requirePerm(req, res, urlObj, 'webhooks:write');
        if (!actor) return;
        const replayed = await replayDelivery(store.getState(), whReplayMatch[1], actor, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        sendJson(res, 200, replayed);
        return;
      }

      // Exports (UTF-8 BOM CSVs + XSS-safe A4 Dossier HTML)
      const csvMatch = pathname.match(/^\/api\/exports\/([^/]+)\.csv$/);
      if (method === 'GET' && csvMatch) {
        const actor = requirePerm(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const csv = exportCsv(store.getState(), csvMatch[1], actor, urlObj.searchParams.get('enclaveId'));
        sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': `attachment; filename="cmmcforge-${csvMatch[1]}.csv"`,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        const actor = requirePerm(req, res, urlObj, 'exports:read');
        if (!actor) return;
        const html = exportExecutiveDossierHtml(store.getState(), actor);
        sendText(res, 200, 'text/html; charset=utf-8', html);
        return;
      }

      // Tamper-Evident Audit Chain
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requirePerm(req, res, urlObj, 'audit:read');
        if (!actor) return;
        const state = store.getState();
        const chain = verifyAuditChain(state.auditLog);
        const entries = state.auditLog.filter((a) => canAccessBranch(actor, a.branchScope));
        sendJson(res, 200, { chain, entries });
        return;
      }

      sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3101);
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp({
    dataFile: process.env.CMMCFORGE_DATA_FILE || path.join(__dirname, '..', 'data', 'cmmcforge-state.json'),
    allowLoopbackWebhooks: process.env.CMMCFORGE_ALLOW_LOOPBACK_WEBHOOKS === '1',
  });
  app.server.listen(port, host, () => {
    console.log(`CMMCForge listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
