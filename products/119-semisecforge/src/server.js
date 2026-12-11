'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const { AtomicStore } = require('./store');
const { createInitialState } = require('./seed');
const { SseHub } = require('./sse-hub');
const {
  assertNoPrototypePollution,
  authenticateActor,
  hasPermission,
  canAccessJurisdiction,
  getJwksDocument,
  rotateSigningKey,
  verifyPortalToken,
  verifyAuditChain,
  appendAudit,
} = require('./security');
const {
  validateFabEquipmentId,
  validateSemiLotId,
  validateSiteRegistrationId,
} = require('./semisec-engine');
const {
  makeError,
  getFabOrThrow,
  evaluateFabGate,
  getFleetOverview,
  createFab,
  updateControl,
  certifyFab,
  createFabTool,
  approveFabTool,
  createMfeiAudit,
  approveMfeiAudit,
  createPatchPackage,
  approvePatchPackage,
  createIncident,
  notifyRegulatorForIncident,
  closeIncident,
  createVendor,
  approveVendor,
  createWaiver,
  approveWaiver,
  setGlobalFreeze,
  runFabFleetRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInviteOrJti,
  getFabDetails,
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
  buildRegulatoryDossierJson,
  buildPrintableHtmlDossier,
  exportFabToolsCsv,
  exportIncidentsCsv,
} = require('./exporters');

const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
};

function applySecurityHeaders(res, isWidget = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', isWidget ? 'SAMEORIGIN' : 'DENY');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
}

function sendJson(res, status, data) {
  applySecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function sendBuffer(res, status, contentType, buf, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': contentType, ...extraHeaders });
  res.end(buf);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(makeError(413, 'PAYLOAD_TOO_LARGE', 'Request payload exceeds 1MB limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        resolve(parsed);
      } catch (err) {
        if (err && err.code === 'PROTOTYPE_POLLUTION_BLOCKED') {
          reject(err);
          return;
        }
        reject(makeError(400, 'INVALID_JSON', 'Malformed JSON request body'));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function serveStaticFile(res, relPath, isWidget = false) {
  const safePath = path.resolve(PUBLIC_DIR, `.${relPath}`);
  if (!safePath.startsWith(PUBLIC_DIR + path.sep) && safePath !== PUBLIC_DIR) {
    sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path traversal blocked' });
    return;
  }
  if (!fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
    sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
    return;
  }
  const ext = path.extname(safePath).toLowerCase();
  const content = fs.readFileSync(safePath);
  applySecurityHeaders(res, isWidget);
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
  res.end(content);
}

function createServer(options = {}) {
  const dataFile =
    options.dataFile || path.resolve(__dirname, '..', 'data', 'semisecforge-state.json');
  const allowLoopbackWebhooks = Boolean(
    options.allowLoopbackWebhooks || process.env.ALLOW_LOOPBACK_WEBHOOKS === '1'
  );
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, permission) {
    const actor = authenticateActor(store.getState(), req);
    if (!actor) {
      throw makeError(401, 'UNAUTHORIZED', 'Missing or invalid API key');
    }
    if (permission && !hasPermission(actor, permission)) {
      throw makeError(403, 'FORBIDDEN_PERMISSION', `Role "${actor.role}" lacks permission "${permission}"`);
    }
    return actor;
  }

  function requireJurisdiction(actor, jurisdiction) {
    if (!canAccessJurisdiction(actor, jurisdiction)) {
      throw makeError(
        403,
        'JURISDICTION_FORBIDDEN',
        `Actor scope "${actor.jurisdictionScope}" cannot access jurisdiction "${jurisdiction}"`
      );
    }
  }

  function requirePortalAuth(req) {
    const auth = String(req.headers.authorization || '');
    const token = auth.toLowerCase().startsWith('bearer ')
      ? auth.slice(7).trim()
      : String(req.headers['x-portal-token'] || '').trim();
    const res = verifyPortalToken(store.getState(), token);
    if (!res.valid) {
      throw makeError(401, 'PORTAL_UNAUTHORIZED', `External portal token rejected: ${res.reason}`);
    }
    return res;
  }

  async function notifyEvent(eventName, payload, jurisdiction = 'ALL') {
    sseHub.broadcast(eventName, payload, jurisdiction);
    await emitWebhookEvent(store.getState(), eventName, payload, { allowLoopback: allowLoopbackWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const rawUrl = String(req.url || '/');
      if (rawUrl.includes('..') || rawUrl.toLowerCase().includes('%2e%2e')) {
        sendJson(res, 403, { error: 'FORBIDDEN_PATH', message: 'Path traversal blocked' });
        return;
      }
      const parsedUrl = new URL(rawUrl, 'http://localhost');
      const pathname = parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Static & Public Routes
      if (method === 'GET' && pathname === '/') {
        serveStaticFile(res, '/index.html');
        return;
      }
      if (method === 'GET' && pathname === '/portal') {
        serveStaticFile(res, '/portal.html');
        return;
      }
      if (method === 'GET' && pathname === '/widget.js') {
        serveStaticFile(res, '/widget.js', true);
        return;
      }
      if (
        method === 'GET' &&
        (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js')
      ) {
        serveStaticFile(res, pathname);
        return;
      }

      if (method === 'GET' && pathname === '/api/health') {
        const jwks = getJwksDocument(store.getState());
        sendJson(res, 200, {
          status: 'ok',
          product: 'SemiSecForge',
          version: '1.0.0',
          standards: ['SEMI E187', 'SEMI E188 (MFEI)', 'SEMI E37 HSMS', 'IEC 62443-3-3', 'US/EU CHIPS Act'],
          activeKid: jwks.keys[0] ? jwks.keys[0].kid : null,
          ts: new Date().toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, getJwksDocument(store.getState()));
        return;
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const overview = getFleetOverview(store.getState(), null);
        sendJson(res, 200, {
          product: 'SemiSecForge',
          totalFabs: overview.totalFabs,
          clearedFabs: overview.clearedFabs,
          blockedFabs: overview.blockedFabs,
          globalFreeze: overview.globalFreeze,
          fabs: overview.fabs.map((f) => ({
            fabId: f.fabId,
            fabName: f.fabName,
            siteRegistrationId: f.siteRegistrationId,
            jurisdiction: f.jurisdiction,
            riskTier: f.riskTier,
            gateStatus: f.gateStatus,
            readinessPct: f.readinessPct,
          })),
          ts: new Date().toISOString(),
        });
        return;
      }

      // Offline/Public Validators
      if (method === 'POST' && pathname === '/api/validators/eqpid') {
        const body = await readJsonBody(req);
        sendJson(res, 200, validateFabEquipmentId(body.equipmentId));
        return;
      }
      if (method === 'POST' && pathname === '/api/validators/lot') {
        const body = await readJsonBody(req);
        sendJson(res, 200, validateSemiLotId(body.lotId));
        return;
      }
      if (method === 'POST' && pathname === '/api/validators/site') {
        const body = await readJsonBody(req);
        sendJson(res, 200, validateSiteRegistrationId(body.siteRegistrationId));
        return;
      }

      // Auth / Me
      if (method === 'GET' && pathname === '/api/me') {
        const actor = requireAuth(req);
        sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          email: actor.email,
          role: actor.role,
          jurisdictionScope: actor.jurisdictionScope,
          hasPin: Boolean(actor.pinHash),
        });
        return;
      }

      // SSE Events Stream
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, 'overview:read');
        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        sendJson(res, 200, getFleetOverview(store.getState(), actor));
        return;
      }

      // Fabs CRUD + Gate + Certify + Controls
      if (method === 'GET' && pathname === '/api/fabs') {
        const actor = requireAuth(req, 'fabs:read');
        const state = store.getState();
        const fabs = (state.fabs || [])
          .filter((f) => canAccessJurisdiction(actor, f.jurisdiction))
          .map((f) => ({ ...f, gate: evaluateFabGate(state, f.id) }));
        sendJson(res, 200, { fabs });
        return;
      }

      if (method === 'POST' && pathname === '/api/fabs') {
        const actor = requireAuth(req, 'fabs:write');
        const body = await readJsonBody(req);
        if (body.jurisdiction) requireJurisdiction(actor, body.jurisdiction);
        const result = store.mutate((state) => createFab(state, body, actor));
        await notifyEvent('fab.created', { fabId: result.fab.id }, result.fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      let match;
      if ((match = pathname.match(/^\/api\/fabs\/([^/]+)$/)) && method === 'GET') {
        const actor = requireAuth(req, 'fabs:read');
        const fabId = decodeURIComponent(match[1]);
        const state = store.getState();
        const fab = getFabOrThrow(state, fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        sendJson(res, 200, getFabDetails(state, fabId));
        return;
      }

      if ((match = pathname.match(/^\/api\/fabs\/([^/]+)\/gate$/)) && method === 'GET') {
        const actor = requireAuth(req, 'fabs:read');
        const fabId = decodeURIComponent(match[1]);
        const state = store.getState();
        const fab = getFabOrThrow(state, fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        sendJson(res, 200, evaluateFabGate(state, fabId));
        return;
      }

      if ((match = pathname.match(/^\/api\/fabs\/([^/]+)\/controls\/([^/]+)$/)) && method === 'PATCH') {
        const actor = requireAuth(req, 'controls:write');
        const fabId = decodeURIComponent(match[1]);
        const code = decodeURIComponent(match[2]);
        const fab = getFabOrThrow(store.getState(), fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((state) => updateControl(state, fabId, code, body, actor));
        await notifyEvent('control.updated', { fabId, controlCode: code, status: result.control.status }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/fabs\/([^/]+)\/certify$/)) && method === 'POST') {
        const actor = requireAuth(req, 'fabs:certify');
        const fabId = decodeURIComponent(match[1]);
        const fab = getFabOrThrow(store.getState(), fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((state) => certifyFab(state, fabId, body, actor));
        await notifyEvent('fab.certified', { fabId, prefix: 'SMFB1', kid: result.kid }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      // Fab Wafer Tools (SEMI E187)
      if (method === 'GET' && pathname === '/api/tools') {
        const actor = requireAuth(req, 'tools:read');
        const state = store.getState();
        const fabId = parsedUrl.searchParams.get('fabId');
        const tools = (state.tools || []).filter((t) => {
          if (fabId && t.fabId !== fabId) return false;
          const fab = (state.fabs || []).find((f) => f.id === t.fabId);
          return fab && canAccessJurisdiction(actor, fab.jurisdiction);
        });
        sendJson(res, 200, { tools });
        return;
      }

      if (method === 'POST' && pathname === '/api/tools') {
        const actor = requireAuth(req, 'tools:write');
        const body = await readJsonBody(req);
        const fab = getFabOrThrow(store.getState(), body.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const result = store.mutate((state) => createFabTool(state, body, actor));
        await notifyEvent('tool.registered', { fabId: fab.id, toolId: result.tool.id }, fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/tools\/([^/]+)\/approve$/)) && method === 'POST') {
        const actor = requireAuth(req, 'tools:approve');
        const toolId = decodeURIComponent(match[1]);
        const state = store.getState();
        const tool = (state.tools || []).find((t) => t.id === toolId);
        if (!tool) throw makeError(404, 'TOOL_NOT_FOUND', `Tool "${toolId}" not found`);
        const fab = getFabOrThrow(state, tool.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveFabTool(st, toolId, body, actor));
        await notifyEvent('tool.approved', { fabId: fab.id, toolId, prefix: 'SMTL1' }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      // SEMI E188 MFEI Audits
      if (method === 'GET' && pathname === '/api/mfei-audits') {
        const actor = requireAuth(req, 'mfei:read');
        const state = store.getState();
        const fabId = parsedUrl.searchParams.get('fabId');
        const mfeiAudits = (state.mfeiAudits || []).filter((a) => {
          if (fabId && a.fabId !== fabId) return false;
          const fab = (state.fabs || []).find((f) => f.id === a.fabId);
          return fab && canAccessJurisdiction(actor, fab.jurisdiction);
        });
        sendJson(res, 200, { mfeiAudits });
        return;
      }

      if (method === 'POST' && pathname === '/api/mfei-audits') {
        const actor = requireAuth(req, 'mfei:write');
        const body = await readJsonBody(req);
        const fab = getFabOrThrow(store.getState(), body.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const result = store.mutate((state) => createMfeiAudit(state, body, actor));
        await notifyEvent('mfei.created', { fabId: fab.id, auditId: result.audit.id }, fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/mfei-audits\/([^/]+)\/approve$/)) && method === 'POST') {
        const actor = requireAuth(req, 'mfei:approve');
        const auditId = decodeURIComponent(match[1]);
        const state = store.getState();
        const audit = (state.mfeiAudits || []).find((a) => a.id === auditId);
        if (!audit) throw makeError(404, 'MFEI_AUDIT_NOT_FOUND', `MFEI audit "${auditId}" not found`);
        const fab = getFabOrThrow(state, audit.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveMfeiAudit(st, auditId, body, actor));
        await notifyEvent('mfei.approved', { fabId: fab.id, auditId, prefix: 'SMMF1' }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      // Cleanroom Firmware / Recipe Patches
      if (method === 'GET' && pathname === '/api/patches') {
        const actor = requireAuth(req, 'patches:read');
        const state = store.getState();
        const fabId = parsedUrl.searchParams.get('fabId');
        const patches = (state.patches || []).filter((p) => {
          if (fabId && p.fabId !== fabId) return false;
          const fab = (state.fabs || []).find((f) => f.id === p.fabId);
          return fab && canAccessJurisdiction(actor, fab.jurisdiction);
        });
        sendJson(res, 200, { patches });
        return;
      }

      if (method === 'POST' && pathname === '/api/patches') {
        const actor = requireAuth(req, 'patches:write');
        const body = await readJsonBody(req);
        const fab = getFabOrThrow(store.getState(), body.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const result = store.mutate((state) => createPatchPackage(state, body, actor));
        await notifyEvent('patch.created', { fabId: fab.id, patchId: result.patch.id }, fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/patches\/([^/]+)\/approve$/)) && method === 'POST') {
        const actor = requireAuth(req, 'patches:approve');
        const patchId = decodeURIComponent(match[1]);
        const state = store.getState();
        const pkg = (state.patches || []).find((p) => p.id === patchId);
        if (!pkg) throw makeError(404, 'PATCH_NOT_FOUND', `Patch "${patchId}" not found`);
        const fab = getFabOrThrow(state, pkg.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approvePatchPackage(st, patchId, body, actor));
        await notifyEvent('patch.approved', { fabId: fab.id, patchId, prefix: 'SMPT1' }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      // Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const state = store.getState();
        const fabId = parsedUrl.searchParams.get('fabId');
        const { computeIncidentDeadline } = require('./semisec-engine');
        const incidents = (state.incidents || [])
          .filter((i) => {
            if (fabId && i.fabId !== fabId) return false;
            const fab = (state.fabs || []).find((f) => f.id === i.fabId);
            return fab && canAccessJurisdiction(actor, fab.jurisdiction);
          })
          .map((i) => ({ ...i, ...computeIncidentDeadline(i) }));
        sendJson(res, 200, { incidents });
        return;
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const fab = getFabOrThrow(store.getState(), body.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const result = store.mutate((state) => createIncident(state, body, actor));
        await notifyEvent('incident.created', { fabId: fab.id, incidentId: result.incident.id }, fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/)) && method === 'POST') {
        const actor = requireAuth(req, 'incidents:write');
        const incId = decodeURIComponent(match[1]);
        const state = store.getState();
        const inc = (state.incidents || []).find((i) => i.id === incId);
        if (!inc) throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        const fab = getFabOrThrow(state, inc.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => notifyRegulatorForIncident(st, incId, body, actor));
        await notifyEvent('incident.notified', { fabId: fab.id, incidentId: incId }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/)) && method === 'POST') {
        const actor = requireAuth(req, 'incidents:close');
        const incId = decodeURIComponent(match[1]);
        const state = store.getState();
        const inc = (state.incidents || []).find((i) => i.id === incId);
        if (!inc) throw makeError(404, 'INCIDENT_NOT_FOUND', `Incident "${incId}" not found`);
        const fab = getFabOrThrow(state, inc.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closeIncident(st, incId, body, actor));
        await notifyEvent('incident.closed', { fabId: fab.id, incidentId: incId, prefix: 'SMIN1' }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      // Tool OEM Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:read');
        const state = store.getState();
        const fabId = parsedUrl.searchParams.get('fabId');
        const vendors = (state.vendors || []).filter((v) => {
          if (fabId && v.fabId !== fabId) return false;
          const fab = (state.fabs || []).find((f) => f.id === v.fabId);
          return fab && canAccessJurisdiction(actor, fab.jurisdiction);
        });
        sendJson(res, 200, { vendors });
        return;
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, 'vendors:write');
        const body = await readJsonBody(req);
        const fab = getFabOrThrow(store.getState(), body.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const result = store.mutate((state) => createVendor(state, body, actor, 'INTERNAL'));
        await notifyEvent('vendor.registered', { fabId: fab.id, vendorId: result.vendor.id }, fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/)) && method === 'POST') {
        const actor = requireAuth(req, 'vendors:approve');
        const vendorId = decodeURIComponent(match[1]);
        const state = store.getState();
        const vendor = (state.vendors || []).find((v) => v.id === vendorId);
        if (!vendor) throw makeError(404, 'VENDOR_NOT_FOUND', `Vendor "${vendorId}" not found`);
        const fab = getFabOrThrow(state, vendor.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveVendor(st, vendorId, body, actor));
        await notifyEvent('vendor.approved', { fabId: fab.id, vendorId, prefix: 'SMVN1' }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      // Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const state = store.getState();
        const waivers = (state.waivers || []).filter((w) => {
          const fab = (state.fabs || []).find((f) => f.id === w.fabId);
          return fab && canAccessJurisdiction(actor, fab.jurisdiction);
        });
        sendJson(res, 200, { waivers });
        return;
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const fab = getFabOrThrow(store.getState(), body.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const result = store.mutate((state) => createWaiver(state, body, actor));
        await notifyEvent('waiver.requested', { fabId: fab.id, waiverId: result.waiver.id }, fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/)) && method === 'POST') {
        const actor = requireAuth(req, 'waivers:approve');
        const waiverId = decodeURIComponent(match[1]);
        const state = store.getState();
        const waiver = (state.waivers || []).find((w) => w.id === waiverId);
        if (!waiver) throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
        const fab = getFabOrThrow(state, waiver.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveWaiver(st, waiverId, body, actor));
        await notifyEvent('waiver.approved', { fabId: fab.id, waiverId, prefix: 'SMWA1' }, fab.jurisdiction);
        sendJson(res, 200, result);
        return;
      }

      // Governance: Global Freeze, Posture Radar, Ed25519 Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const gov = store.mutate((state) => setGlobalFreeze(state, body.frozen, body.reason, actor));
        await notifyEvent('governance.freeze', gov, 'ALL');
        sendJson(res, 200, gov);
        return;
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((state) => runFabFleetRadar(state, body, actor));
        await notifyEvent('radar.sealed', { prefix: 'SMPR1', kid: result.kid }, 'ALL');
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const result = store.mutate((state) => {
          const rot = rotateSigningKey(state, actor);
          appendAudit(state, {
            action: 'ED25519_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'SIGNING_KEY',
            resourceId: rot.kid,
            details: rot,
          });
          return rot;
        });
        sendJson(res, 200, result);
        return;
      }

      // 15-Year Cleanroom AES-256-GCM Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const state = store.getState();
        const records = ((state.vault && state.vault.records) || [])
          .filter((r) => canAccessJurisdiction(actor, r.jurisdiction))
          .map(sanitizeVaultMeta);
        sendJson(res, 200, { activeKekId: state.vault ? state.vault.activeKekId : null, records });
        return;
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        let jurisdiction = body.jurisdiction;
        if (!jurisdiction && body.fabId && body.fabId !== 'global') {
          const fab = getFabOrThrow(store.getState(), body.fabId);
          jurisdiction = fab.jurisdiction;
        }
        if (jurisdiction) requireJurisdiction(actor, jurisdiction);
        const rec = store.mutate((state) => {
          const stored = storeVaultDocument(state, { ...body, jurisdiction: jurisdiction || 'US_CHIPS_NIST' }, actor);
          appendAudit(state, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            fabId: stored.fabId,
            jurisdiction: stored.jurisdiction,
            resourceType: 'VAULT',
            resourceId: stored.id,
            details: { artifactType: stored.artifactType, retentionMonths: stored.retentionMonths },
          });
          return stored;
        });
        sendJson(res, 201, rec);
        return;
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const result = store.mutate((state) => {
          const rot = rotateVaultKek(state, actor);
          appendAudit(state, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'VAULT_KEK',
            resourceId: rot.newKekId,
            details: rot,
          });
          return rot;
        });
        sendJson(res, 200, result);
        return;
      }

      if ((match = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/)) && method === 'POST') {
        const actor = requireAuth(req, 'vault:decrypt');
        const recordId = decodeURIComponent(match[1]);
        const state = store.getState();
        const existing = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (existing) requireJurisdiction(actor, existing.jurisdiction);
        const doc = decryptVaultDocument(state, recordId);
        sendJson(res, 200, doc);
        return;
      }

      if ((match = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/)) && method === 'POST') {
        const actor = requireAuth(req, 'vault:hold');
        const recordId = decodeURIComponent(match[1]);
        const state = store.getState();
        const existing = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (existing) requireJurisdiction(actor, existing.jurisdiction);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) => setVaultLegalHold(st, recordId, body.hold, body.reason));
        sendJson(res, 200, updated);
        return;
      }

      if ((match = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/)) && method === 'POST') {
        const actor = requireAuth(req, 'vault:shred');
        const recordId = decodeURIComponent(match[1]);
        const state = store.getState();
        const existing = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (existing) requireJurisdiction(actor, existing.jurisdiction);
        const body = await readJsonBody(req);
        const updated = store.mutate((st) =>
          shredVaultDocument(st, recordId, { overrideRetention: Boolean(body.overrideRetention) })
        );
        sendJson(res, 200, updated);
        return;
      }

      // External Zero-Leakage Foundry Customer / Tool-OEM Portal
      if (method === 'GET' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessJurisdiction(actor, i.jurisdiction))
          .map((i) => ({
            id: i.id,
            inviteCode: i.inviteCode,
            fabId: i.fabId,
            partnerName: i.partnerName,
            partnerRole: i.partnerRole,
            revoked: i.revoked,
            createdAt: i.createdAt,
          }));
        sendJson(res, 200, { invites });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const fab = getFabOrThrow(store.getState(), body.fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const invite = store.mutate((state) => createPortalInvite(state, body, actor));
        sendJson(res, 201, invite);
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const result = store.mutate((state) => revokePortalInviteOrJti(state, body, actor));
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const session = store.mutate((state) => loginPortal(state, body.inviteCode, body.pin));
        sendJson(res, 200, session);
        return;
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const portal = requirePortalAuth(req);
        const fabId = portal.claims.fabId;
        const details = getFabDetails(store.getState(), fabId);
        sendJson(res, 200, {
          partnerName: portal.claims.partnerName,
          partnerRole: portal.claims.partnerRole,
          fab: {
            id: details.fab.id,
            name: details.fab.name,
            siteRegistrationId: details.fab.siteRegistrationId,
            jurisdiction: details.fab.jurisdiction,
            fabType: details.fab.fabType,
          },
          gate: details.gate,
          tools: details.tools.map((t) => ({
            id: t.id,
            equipmentId: t.equipmentId,
            toolName: t.toolName,
            toolType: t.toolType,
            status: t.status,
          })),
          vendors: details.vendors.map((v) => ({
            id: v.id,
            vendorName: v.vendorName,
            vendorRole: v.vendorRole,
            status: v.status,
          })),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const portal = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const fabId = portal.claims.fabId;
        const fab = getFabOrThrow(store.getState(), fabId);
        const result = store.mutate((state) =>
          createVendor(
            state,
            {
              ...body,
              fabId,
            },
            { id: `portal:${portal.claims.inviteId}`, role: portal.claims.partnerRole },
            'EXTERNAL_PORTAL'
          )
        );
        await notifyEvent('portal.vendor_submitted', { fabId, vendorId: result.vendor.id }, fab.jurisdiction);
        sendJson(res, 201, result);
        return;
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const state = store.getState();
        sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: state.webhookDeliveries || [],
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((state) =>
          createWebhook(state, body, { allowLoopback: allowLoopbackWebhooks })
        );
        sendJson(res, 201, hook);
        return;
      }

      if ((match = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/)) && method === 'POST') {
        requireAuth(req, 'webhooks:write');
        const hookId = decodeURIComponent(match[1]);
        const hook = store.mutate((state) => rotateWebhookSecret(state, hookId));
        sendJson(res, 200, hook);
        return;
      }

      if ((match = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/)) && method === 'POST') {
        requireAuth(req, 'webhooks:write');
        const deliveryId = decodeURIComponent(match[1]);
        const delivery = await replayDelivery(store.getState(), deliveryId, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        sendJson(res, 200, delivery);
        return;
      }

      // Exports (Dossier JSON, Printable HTML, Raw UTF-8 BOM CSVs)
      if ((match = pathname.match(/^\/api\/exports\/fabs\/([^/]+)\/dossier\.json$/)) && method === 'GET') {
        const actor = requireAuth(req, 'exports:read');
        const fabId = decodeURIComponent(match[1]);
        const state = store.getState();
        const fab = getFabOrThrow(state, fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        sendJson(res, 200, buildRegulatoryDossierJson(state, fabId));
        return;
      }

      if ((match = pathname.match(/^\/api\/exports\/fabs\/([^/]+)\/dossier\.html$/)) && method === 'GET') {
        const actor = requireAuth(req, 'exports:read');
        const fabId = decodeURIComponent(match[1]);
        const state = store.getState();
        const fab = getFabOrThrow(state, fabId);
        requireJurisdiction(actor, fab.jurisdiction);
        const html = buildPrintableHtmlDossier(state, fabId);
        sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/tools.csv') {
        const actor = requireAuth(req, 'exports:read');
        const fabId = parsedUrl.searchParams.get('fabId');
        const state = store.getState();
        if (fabId) {
          const fab = getFabOrThrow(state, fabId);
          requireJurisdiction(actor, fab.jurisdiction);
        }
        const buf = exportFabToolsCsv(state, actor, fabId);
        sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="semisecforge-tools.csv"',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        const fabId = parsedUrl.searchParams.get('fabId');
        const state = store.getState();
        if (fabId) {
          const fab = getFabOrThrow(state, fabId);
          requireJurisdiction(actor, fab.jurisdiction);
        }
        const buf = exportIncidentsCsv(state, actor, fabId);
        sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="semisecforge-incidents.csv"',
        });
        return;
      }

      // Tamper-Evident Audit Log
      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const state = store.getState();
        const entries = (state.auditLog || []).filter((e) =>
          canAccessJurisdiction(actor, e.jurisdiction || 'ALL')
        );
        sendJson(res, 200, {
          integrity: verifyAuditChain(state),
          entries: entries.slice(-200).reverse(),
        });
        return;
      }

      sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err && Number.isInteger(err.status) ? err.status : 500;
      const code = err && err.code ? err.code : 'INTERNAL_ERROR';
      sendJson(res, status, {
        error: code,
        message: err ? err.message : 'Unexpected server error',
        ...(err && err.blockers ? { blockers: err.blockers } : {}),
        ...(err && err.issues ? { issues: err.issues } : {}),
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
  const port = Number(process.env.PORT || 3119);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createServer();
  srv.listen(port, host, () => {
    console.log(`SemiSecForge SEMI E187/E188 Command Studio listening on http://${host}:${port}`);
  });
}

module.exports = { createServer };
