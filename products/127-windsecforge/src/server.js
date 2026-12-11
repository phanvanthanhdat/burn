'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  authenticateActor,
  hasPermission,
  canAccessGridZone,
  canManageApiKey,
  getJwksDocument,
  rotateSigningKey,
  verifyCertificateWithJwks,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  sha256Hex,
  hashSecretPin,
  randomId,
  ROLE_PERMISSIONS,
} = require('./security');
const {
  validateEntsoEic,
  validateIec61400Id,
  validateEiaPlantCode,
  calculateWindExposure,
  assertNonEmptyString,
} = require('./windsec-engine');
const {
  requireZoneAccess,
  getFarmOrThrow,
  computeFarmPosture,
  registerWindFarm,
  updateControl,
  registerTurbineNode,
  approveTurbineNode,
  recordHvdcAudit,
  approveHvdcAudit,
  createFirmwareOta,
  approveFirmwareOta,
  deployFirmwareOta,
  abortFirmwareOta,
  openWindIncident,
  updateWindIncident,
  closeWindIncident,
  registerWindVendor,
  approveWindVendor,
  requestWaiver,
  approveWaiver,
  certifyWindFarm,
  setOtaEmergencyFreeze,
  runComplianceRadar,
  createPortalInvite,
  sanitizePortalInvite,
  verifyPortalPinAndIssueToken,
  buildZeroLeakagePortalDossier,
  acknowledgePortalDossier,
  buildOverview,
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
  sanitizeWebhook,
  createWebhook,
  rotateWebhookSecret,
  emitWebhookEvent,
  replayDelivery,
} = require('./webhook-engine');
const {
  exportFarmControlsCsv,
  exportEntsoENccsJson,
  exportAuditNdjson,
  renderFarmDossierHtml,
} = require('./exporters');
const { buildOpenApiSpec } = require('./openapi');

const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

const MAX_BODY_BYTES = 1024 * 1024;

function setBaseSecurityHeaders(res, customCsp) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    customCsp ||
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res, status, payload) {
  setBaseSecurityHeaders(res);
  res.setHeader('Cache-Control', 'no-store');
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function sendText(res, status, contentType, body, customCsp) {
  setBaseSecurityHeaders(res, customCsp);
  res.setHeader('Cache-Control', 'no-store');
  res.writeHead(status, { 'Content-Type': contentType });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 1MB limit');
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
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        if (!raw) return resolve({});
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

function serveStaticFile(req, res, pathname) {
  const relTarget = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, relTarget);
  const relCheck = path.relative(PUBLIC_DIR, resolved);
  if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
    return sendJson(res, 403, { error: 'Path traversal blocked', code: 'PATH_TRAVERSAL_BLOCKED' });
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    return sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
  }
  const ext = path.extname(resolved).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  setBaseSecurityHeaders(res);
  res.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-cache' });
  fs.createReadStream(resolved).pipe(res);
  return undefined;
}

function createApp(options = {}) {
  const dataFile =
    options.dataFile !== undefined
      ? options.dataFile
      : path.resolve(__dirname, '..', 'data', 'windsecforge-state.json');
  const webhookOptions = { allowLoopback: Boolean(options.allowLoopbackWebhooks) };
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, urlObj, allowQueryKey = false) {
    const headerKey = req.headers['x-api-key'];
    const queryKey = allowQueryKey ? urlObj.searchParams.get('apiKey') : null;
    if (!allowQueryKey && urlObj.searchParams.has('apiKey')) {
      const err = new Error('Query ?apiKey= authentication is restricted to SSE /api/events only; use X-API-Key header');
      err.status = 401;
      err.code = 'QUERY_API_KEY_FORBIDDEN';
      throw err;
    }
    const actor = authenticateActor(store.getState(), headerKey || queryKey);
    if (!actor) {
      const err = new Error('Valid X-API-Key header required');
      err.status = 401;
      err.code = 'UNAUTHORIZED';
      throw err;
    }
    return actor;
  }

  function requirePerm(actor, perm) {
    if (!hasPermission(actor, perm)) {
      const err = new Error(`Role "${actor.role}" lacks permission "${perm}"`);
      err.status = 403;
      err.code = 'FORBIDDEN';
      throw err;
    }
  }

  function requirePortalAuth(req) {
    const authHeader = String(req.headers.authorization || '');
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const check = verifyPortalToken(store.getState(), token);
    if (!check.valid) {
      const err = new Error(`Portal token rejected: ${check.reason}`);
      err.status = 401;
      err.code = 'PORTAL_UNAUTHORIZED';
      throw err;
    }
    return check;
  }

  async function notifyEvent(eventName, payload, gridZone = 'ALL') {
    sseHub.broadcast(eventName, payload, gridZone);
    const deliveries = await emitWebhookEvent(store.getState(), eventName, payload, webhookOptions);
    if (deliveries.length > 0) store.save();
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Public endpoints
      if (method === 'GET' && pathname === '/api/health') {
        const s = store.getState();
        return sendJson(res, 200, {
          ok: true,
          product: 'WindSecForge',
          version: '1.0.0',
          farms: (s.farms || []).length,
          auditEntries: (s.auditLog || []).length,
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/widget-summary') {
        const overview = buildOverview(store.getState(), null);
        return sendJson(res, 200, {
          product: 'WindSecForge',
          totalFarms: overview.totalFarms,
          certifiedFarms: overview.certifiedFarms,
          totalInstalledMw: overview.totalInstalledMw,
          avgReadinessPct: overview.avgReadinessPct,
          otaFreezeActive: overview.otaFreezeActive,
          verifiedAt: new Date().toISOString(),
        });
      }

      if (method === 'POST' && pathname === '/api/certificates/verify') {
        const body = await readJsonBody(req);
        const jwks = getJwksDocument(store.getState());
        const result = verifyCertificateWithJwks(body.token, body.expectedPrefix || null, jwks);
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/exports/openapi.json') {
        return sendJson(res, 200, buildOpenApiSpec(req.headers.host));
      }

      // Public Portal PIN verification & Bearer-scoped Zero-Leakage endpoints
      if (method === 'POST' && pathname === '/api/portal/verify-pin') {
        const body = await readJsonBody(req);
        const result = verifyPortalPinAndIssueToken(store.getState(), body.inviteId, body.pin);
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const portalCtx = requirePortalAuth(req);
        const dossier = buildZeroLeakagePortalDossier(store.getState(), portalCtx);
        return sendJson(res, 200, dossier);
      }

      if (method === 'POST' && pathname === '/api/portal/acknowledge') {
        const portalCtx = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const receipt = store.mutate((s) => acknowledgePortalDossier(s, portalCtx, body.note));
        await notifyEvent('portal.acknowledged', receipt, portalCtx.invite.gridZone);
        return sendJson(res, 200, receipt);
      }

      // SSE Stream (only endpoint accepting ?apiKey= query param for EventSource compatibility)
      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, urlObj, true);
        requirePerm(actor, 'overview:read');
        setBaseSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return undefined;
      }

      // Serve static UI files for non-/api paths
      if (!pathname.startsWith('/api/')) {
        if (method !== 'GET' && method !== 'HEAD') {
          return sendJson(res, 405, { error: 'Method not allowed', code: 'METHOD_NOT_ALLOWED' });
        }
        return serveStaticFile(req, res, pathname);
      }

      // Authenticated API routes below
      const actor = requireAuth(req, urlObj, false);

      // Overview
      if (method === 'GET' && pathname === '/api/overview') {
        requirePerm(actor, 'overview:read');
        return sendJson(res, 200, {
          actor: { id: actor.id, name: actor.name, role: actor.role, gridZone: actor.gridZone },
          ...buildOverview(store.getState(), actor),
        });
      }

      // Validators & Exposure Calculator
      if (method === 'POST' && pathname === '/api/validators/eic') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateEntsoEic(body.code));
      }

      if (method === 'POST' && pathname === '/api/validators/iec61400') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, {
          iec61400: validateIec61400Id(body.id),
          eia: body.eiaPlantCode !== undefined ? validateEiaPlantCode(body.eiaPlantCode) : undefined,
        });
      }

      if (method === 'POST' && pathname === '/api/exposure/calculate') {
        requirePerm(actor, 'overview:read');
        const body = await readJsonBody(req);
        return sendJson(res, 200, calculateWindExposure(body));
      }

      // Farms
      if (method === 'GET' && pathname === '/api/farms') {
        requirePerm(actor, 'farms:read');
        const s = store.getState();
        const farms = (s.farms || [])
          .filter((f) => canAccessGridZone(actor, f.gridZone))
          .map((f) => ({ ...f, posture: computeFarmPosture(s, f) }));
        return sendJson(res, 200, { farms });
      }

      if (method === 'POST' && pathname === '/api/farms') {
        requirePerm(actor, 'farms:write');
        const body = await readJsonBody(req);
        const farm = store.mutate((s) => registerWindFarm(s, body, actor));
        await notifyEvent('farm.registered', { farmId: farm.id, name: farm.name, gridZone: farm.gridZone }, farm.gridZone);
        return sendJson(res, 201, { farm, posture: computeFarmPosture(store.getState(), farm) });
      }

      const farmMatch = pathname.match(/^\/api\/farms\/([^/]+)$/);
      if (farmMatch && method === 'GET') {
        requirePerm(actor, 'farms:read');
        const s = store.getState();
        const farm = getFarmOrThrow(s, decodeURIComponent(farmMatch[1]), actor);
        return sendJson(res, 200, { farm, posture: computeFarmPosture(s, farm) });
      }

      const farmCertMatch = pathname.match(/^\/api\/farms\/([^/]+)\/certify$/);
      if (farmCertMatch && method === 'POST') {
        requirePerm(actor, 'farms:certify');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => certifyWindFarm(s, decodeURIComponent(farmCertMatch[1]), body, actor));
        await notifyEvent('farm.certified', { farmId: result.farm.id, cert: result.farm.certificationCert }, result.farm.gridZone);
        return sendJson(res, 200, result);
      }

      // Controls
      if (method === 'GET' && pathname === '/api/controls') {
        requirePerm(actor, 'controls:read');
        const farmId = urlObj.searchParams.get('farmId');
        const controls = (store.getState().controls || []).filter(
          (c) => canAccessGridZone(actor, c.gridZone) && (!farmId || c.farmId === farmId)
        );
        return sendJson(res, 200, { controls });
      }

      const ctrlMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (ctrlMatch && method === 'PATCH') {
        requirePerm(actor, 'controls:write');
        const body = await readJsonBody(req);
        const control = store.mutate((s) => updateControl(s, decodeURIComponent(ctrlMatch[1]), body, actor));
        await notifyEvent('control.updated', { controlId: control.id, code: control.code, status: control.status }, control.gridZone);
        return sendJson(res, 200, { control });
      }

      // Turbine Pitch/Yaw Safety-PLC & HVDC Substation Nodes
      if (method === 'GET' && pathname === '/api/nodes') {
        requirePerm(actor, 'nodes:read');
        const farmId = urlObj.searchParams.get('farmId');
        const nodes = (store.getState().nodes || []).filter(
          (n) => canAccessGridZone(actor, n.gridZone) && (!farmId || n.farmId === farmId)
        );
        return sendJson(res, 200, { nodes });
      }

      if (method === 'POST' && pathname === '/api/nodes') {
        requirePerm(actor, 'nodes:write');
        const body = await readJsonBody(req);
        const node = store.mutate((s) => registerTurbineNode(s, body, actor));
        await notifyEvent('node.registered', { nodeId: node.id, gateStatus: node.gateEvaluation.gateStatus }, node.gridZone);
        return sendJson(res, 201, { node });
      }

      const nodeApproveMatch = pathname.match(/^\/api\/nodes\/([^/]+)\/approve$/);
      if (nodeApproveMatch && method === 'POST') {
        requirePerm(actor, 'nodes:approve');
        const body = await readJsonBody(req);
        const node = store.mutate((s) => approveTurbineNode(s, decodeURIComponent(nodeApproveMatch[1]), body, actor));
        await notifyEvent('node.approved', { nodeId: node.id, cert: node.approvalCert }, node.gridZone);
        return sendJson(res, 200, { node });
      }

      // HVDC Substation & IEC 62443 Audits
      if (method === 'GET' && pathname === '/api/audits') {
        requirePerm(actor, 'audits:read');
        const farmId = urlObj.searchParams.get('farmId');
        const audits = (store.getState().audits || []).filter(
          (a) => canAccessGridZone(actor, a.gridZone) && (!farmId || a.farmId === farmId)
        );
        return sendJson(res, 200, { audits });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        requirePerm(actor, 'audits:write');
        const body = await readJsonBody(req);
        const audit = store.mutate((s) => recordHvdcAudit(s, body, actor));
        await notifyEvent('audit.recorded', { auditId: audit.id, verdict: audit.verdict }, audit.gridZone);
        return sendJson(res, 201, { audit });
      }

      const auditApproveMatch = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (auditApproveMatch && method === 'POST') {
        requirePerm(actor, 'audits:approve');
        const body = await readJsonBody(req);
        const audit = store.mutate((s) => approveHvdcAudit(s, decodeURIComponent(auditApproveMatch[1]), body, actor));
        await notifyEvent('audit.approved', { auditId: audit.id, cert: audit.approvalCert }, audit.gridZone);
        return sendJson(res, 200, { audit });
      }

      // Signed Rotor-Controller / Pitch-PLC Firmware OTA Releases
      if (method === 'GET' && pathname === '/api/ota') {
        requirePerm(actor, 'ota:read');
        const farmId = urlObj.searchParams.get('farmId');
        const otaReleases = (store.getState().otaReleases || []).filter(
          (o) => canAccessGridZone(actor, o.gridZone) && (!farmId || o.farmId === farmId)
        );
        return sendJson(res, 200, { otaReleases });
      }

      if (method === 'POST' && pathname === '/api/ota') {
        requirePerm(actor, 'ota:write');
        const body = await readJsonBody(req);
        const ota = store.mutate((s) => createFirmwareOta(s, body, actor));
        await notifyEvent('ota.staged', { otaId: ota.id, gateStatus: ota.gateEvaluation.gateStatus }, ota.gridZone);
        return sendJson(res, 201, { ota });
      }

      const otaActionMatch = pathname.match(/^\/api\/ota\/([^/]+)\/(approve|deploy|abort)$/);
      if (otaActionMatch && method === 'POST') {
        const otaId = decodeURIComponent(otaActionMatch[1]);
        const action = otaActionMatch[2];
        requirePerm(actor, 'ota:approve');
        const body = await readJsonBody(req);
        let ota;
        if (action === 'approve') ota = store.mutate((s) => approveFirmwareOta(s, otaId, body, actor));
        else if (action === 'deploy') ota = store.mutate((s) => deployFirmwareOta(s, otaId, actor));
        else ota = store.mutate((s) => abortFirmwareOta(s, otaId, body.reason, actor));
        await notifyEvent(`ota.${action}`, { otaId: ota.id, status: ota.status }, ota.gridZone);
        return sendJson(res, 200, { ota });
      }

      // 1h TSO / 24h NIS2 / 72h CSIRT Grid Cyber Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        requirePerm(actor, 'incidents:read');
        const farmId = urlObj.searchParams.get('farmId');
        const incidents = (store.getState().incidents || []).filter(
          (i) => canAccessGridZone(actor, i.gridZone) && (!farmId || i.farmId === farmId)
        );
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        requirePerm(actor, 'incidents:write');
        const body = await readJsonBody(req);
        const incident = store.mutate((s) => openWindIncident(s, body, actor));
        await notifyEvent('incident.opened', { incidentId: incident.id, category: incident.category, severity: incident.severity }, incident.gridZone);
        return sendJson(res, 201, { incident });
      }

      const incUpdateMatch = pathname.match(/^\/api\/incidents\/([^/]+)$/);
      if (incUpdateMatch && method === 'PATCH') {
        requirePerm(actor, 'incidents:write');
        const body = await readJsonBody(req);
        const incident = store.mutate((s) => updateWindIncident(s, decodeURIComponent(incUpdateMatch[1]), body, actor));
        await notifyEvent('incident.updated', { incidentId: incident.id, status: incident.status }, incident.gridZone);
        return sendJson(res, 200, { incident });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (incCloseMatch && method === 'POST') {
        requirePerm(actor, 'incidents:close');
        const body = await readJsonBody(req);
        const incident = store.mutate((s) => closeWindIncident(s, decodeURIComponent(incCloseMatch[1]), body, actor));
        await notifyEvent('incident.closed', { incidentId: incident.id, cert: incident.closureCert }, incident.gridZone);
        return sendJson(res, 200, { incident });
      }

      // Turbine OEM & SCADA Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        requirePerm(actor, 'vendors:read');
        const farmId = urlObj.searchParams.get('farmId');
        const vendors = (store.getState().vendors || []).filter(
          (v) => canAccessGridZone(actor, v.gridZone) && (!farmId || v.farmId === farmId)
        );
        return sendJson(res, 200, { vendors });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        requirePerm(actor, 'vendors:write');
        const body = await readJsonBody(req);
        const vendor = store.mutate((s) => registerWindVendor(s, body, actor));
        await notifyEvent('vendor.registered', { vendorId: vendor.id, name: vendor.name }, vendor.gridZone);
        return sendJson(res, 201, { vendor });
      }

      const vendorApproveMatch = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (vendorApproveMatch && method === 'POST') {
        requirePerm(actor, 'vendors:approve');
        const body = await readJsonBody(req);
        const vendor = store.mutate((s) => approveWindVendor(s, decodeURIComponent(vendorApproveMatch[1]), body, actor));
        await notifyEvent('vendor.approved', { vendorId: vendor.id, cert: vendor.approvalCert }, vendor.gridZone);
        return sendJson(res, 200, { vendor });
      }

      // Compensating Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:read');
        const farmId = urlObj.searchParams.get('farmId');
        const waivers = (store.getState().waivers || []).filter(
          (w) => canAccessGridZone(actor, w.gridZone) && (!farmId || w.farmId === farmId)
        );
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        requirePerm(actor, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => requestWaiver(s, body, actor));
        await notifyEvent('waiver.requested', { waiverId: waiver.id, controlCode: waiver.controlCode }, waiver.gridZone);
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (waiverApproveMatch && method === 'POST') {
        requirePerm(actor, 'waivers:approve');
        const body = await readJsonBody(req);
        const waiver = store.mutate((s) => approveWaiver(s, decodeURIComponent(waiverApproveMatch[1]), body, actor));
        await notifyEvent('waiver.approved', { waiverId: waiver.id, cert: waiver.approvalCert }, waiver.gridZone);
        return sendJson(res, 200, { waiver });
      }

      // Governance OTA Freeze Kill-Switch
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        requirePerm(actor, 'governance:freeze');
        const body = await readJsonBody(req);
        const governance = store.mutate((s) => setOtaEmergencyFreeze(s, Boolean(body.active), body.reason, actor));
        await notifyEvent('governance.freeze', governance, actor.gridZone || 'ALL');
        return sendJson(res, 200, { governance });
      }

      // Compliance Radar
      if (method === 'POST' && pathname === '/api/radar/run') {
        requirePerm(actor, 'radar:run');
        const report = store.mutate((s) => runComplianceRadar(s, actor));
        await notifyEvent('radar.completed', { runId: report.runId, totalFindings: report.totalFindings }, actor.gridZone || 'ALL');
        return sendJson(res, 200, { report });
      }

      // 10-Year AES-256-GCM Wind OT Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:read');
        const s = store.getState();
        const records = ((s.vault && s.vault.records) || [])
          .filter((r) => canAccessGridZone(actor, r.gridZone))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: s.vault ? s.vault.activeKekId : null, records });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        requirePerm(actor, 'vault:write');
        const body = await readJsonBody(req);
        if (body.farmId && body.farmId !== 'global') {
          const farm = getFarmOrThrow(store.getState(), body.farmId, actor);
          body.gridZone = farm.gridZone;
        } else {
          requireZoneAccess(actor, body.gridZone || actor.gridZone || 'NORTH_SEA_OFFSHORE');
        }
        const doc = store.mutate((s) => {
          const rec = storeVaultDocument(s, body, actor);
          appendAudit(s, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone: rec.gridZone,
            resourceType: 'vault',
            resourceId: rec.id,
            summary: `Encrypted & stored 10-yr wind OT vault artifact "${rec.title}" (${rec.artifactType})`,
            details: { sha256: rec.sha256, kekId: rec.kekId },
          });
          return rec;
        });
        return sendJson(res, 201, { document: doc });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        requirePerm(actor, 'vault:rotate');
        const result = store.mutate((s) => {
          const r = rotateVaultKek(s, actor);
          appendAudit(s, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone: 'ALL',
            resourceType: 'vault',
            resourceId: r.newKekId,
            summary: `Rotated Vault KEK (${r.oldKekId} -> ${r.newKekId}), re-wrapped ${r.rewrapped} DEKs`,
            details: r,
          });
          return r;
        });
        return sendJson(res, 200, result);
      }

      const vaultActionMatch = pathname.match(/^\/api\/vault\/([^/]+)\/(decrypt|legal-hold|shred)$/);
      if (vaultActionMatch && method === 'POST') {
        const recordId = decodeURIComponent(vaultActionMatch[1]);
        const action = vaultActionMatch[2];
        const s = store.getState();
        const targetRec = ((s.vault && s.vault.records) || []).find((r) => r.id === recordId);
        if (targetRec) requireZoneAccess(actor, targetRec.gridZone);

        if (action === 'decrypt') {
          requirePerm(actor, 'vault:decrypt');
          const doc = decryptVaultDocument(s, recordId);
          store.mutate((st) => {
            appendAudit(st, {
              action: 'VAULT_DOCUMENT_DECRYPTED',
              actorId: actor.id,
              actorRole: actor.role,
              gridZone: doc.gridZone,
              resourceType: 'vault',
              resourceId: doc.id,
              summary: `Decrypted wind OT vault artifact "${doc.title}"`,
            });
          });
          return sendJson(res, 200, { document: doc });
        }
        const body = await readJsonBody(req);
        if (action === 'legal-hold') {
          requirePerm(actor, 'vault:hold');
          const doc = store.mutate((st) => {
            const resDoc = setVaultLegalHold(st, recordId, Boolean(body.hold), body.reason);
            appendAudit(st, {
              action: resDoc.legalHold ? 'VAULT_LEGAL_HOLD_ENABLED' : 'VAULT_LEGAL_HOLD_RELEASED',
              actorId: actor.id,
              actorRole: actor.role,
              gridZone: resDoc.gridZone,
              resourceType: 'vault',
              resourceId: resDoc.id,
              summary: `${resDoc.legalHold ? 'Enabled' : 'Released'} legal hold on vault artifact ${resDoc.id}`,
            });
            return resDoc;
          });
          return sendJson(res, 200, { document: doc });
        }
        // shred
        requirePerm(actor, 'vault:shred');
        let esigReceipt = null;
        if (body.overrideRetention === true) {
          esigReceipt = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, ['WIND_OT_STATUTORY_SHRED_OVERRIDE']);
        }
        const doc = store.mutate((st) => {
          const resDoc = shredVaultDocument(st, recordId, {
            overrideRetention: Boolean(body.overrideRetention),
            esigReceipt,
          });
          appendAudit(st, {
            action: 'VAULT_DOCUMENT_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone: resDoc.gridZone,
            resourceType: 'vault',
            resourceId: resDoc.id,
            summary: `Cryptographically shredded wind OT vault artifact ${resDoc.id}`,
            details: { overrideRetention: Boolean(body.overrideRetention) },
          });
          return resDoc;
        });
        return sendJson(res, 200, { document: doc });
      }

      // Portal Invite Admin
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const invites = (store.getState().portalInvites || [])
          .filter((i) => canAccessGridZone(actor, i.gridZone))
          .map(sanitizePortalInvite);
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        requirePerm(actor, 'portal:admin');
        const body = await readJsonBody(req);
        const result = store.mutate((s) => createPortalInvite(s, body, actor));
        return sendJson(res, 201, result);
      }

      const portalRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (portalRevokeMatch && method === 'POST') {
        requirePerm(actor, 'portal:admin');
        const inviteId = decodeURIComponent(portalRevokeMatch[1]);
        const inv = store.mutate((s) => {
          const target = (s.portalInvites || []).find((i) => i.id === inviteId);
          if (!target) {
            const err = new Error(`Portal invite "${inviteId}" not found`);
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          requireZoneAccess(actor, target.gridZone);
          target.status = 'REVOKED';
          target.revokedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone: target.gridZone,
            resourceType: 'portal',
            resourceId: target.id,
            summary: `Revoked Zero-Leakage TSO/OEM portal invite ${target.id}`,
          });
          return sanitizePortalInvite(target);
        });
        return sendJson(res, 200, { invite: inv });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:read');
        const webhooks = (store.getState().webhooks || []).map(sanitizeWebhook);
        return sendJson(res, 200, { webhooks });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((s) => {
          const h = createWebhook(s, body, webhookOptions);
          appendAudit(s, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone: actor.gridZone || 'ALL',
            resourceType: 'webhook',
            resourceId: h.id,
            summary: `Created signed webhook "${h.name}" -> ${h.url}`,
          });
          return h;
        });
        return sendJson(res, 201, { webhook: sanitizeWebhook(hook), secret: hook.secret });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requirePerm(actor, 'webhooks:read');
        return sendJson(res, 200, { deliveries: store.getState().webhookDeliveries || [] });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (whRotateMatch && method === 'POST') {
        requirePerm(actor, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((s) => rotateWebhookSecret(s, decodeURIComponent(whRotateMatch[1]), body.graceSeconds || 86400));
        return sendJson(res, 200, { webhook: sanitizeWebhook(hook), secret: hook.secret });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (whReplayMatch && method === 'POST') {
        requirePerm(actor, 'webhooks:write');
        const delivery = await replayDelivery(store.getState(), decodeURIComponent(whReplayMatch[1]), webhookOptions);
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // Exports (Dossier HTML with SHA-256 CSP, Formula-Safe CSV, ENTSO-E NCCS JSON, Audit NDJSON)
      const exportFarmMatch = pathname.match(/^\/api\/exports\/farms\/([^/]+)\/(dossier\.html|compliance\.csv|entso-e-nccs\.json)$/);
      if (exportFarmMatch && method === 'GET') {
        requirePerm(actor, 'exports:read');
        const s = store.getState();
        const farm = getFarmOrThrow(s, decodeURIComponent(exportFarmMatch[1]), actor);
        const kind = exportFarmMatch[2];
        if (kind === 'dossier.html') {
          const { html, cspHeader } = renderFarmDossierHtml(s, farm);
          return sendText(res, 200, 'text/html; charset=utf-8', html, cspHeader);
        }
        if (kind === 'compliance.csv') {
          res.setHeader('Content-Disposition', `attachment; filename="${farm.iec61400WppId}-controls.csv"`);
          return sendText(res, 200, 'text/csv; charset=utf-8', exportFarmControlsCsv(s, farm));
        }
        return sendJson(res, 200, exportEntsoENccsJson(s, farm));
      }

      if (method === 'GET' && pathname === '/api/exports/audit.ndjson') {
        requirePerm(actor, 'audit:read');
        const scoped = (store.getState().auditLog || []).filter((e) => canAccessGridZone(actor, e.gridZone));
        return sendText(res, 200, 'application/x-ndjson; charset=utf-8', exportAuditNdjson(scoped));
      }

      // Audit Log & Verification
      if (method === 'GET' && pathname === '/api/audit') {
        requirePerm(actor, 'audit:read');
        const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit')) || 100));
        const scoped = (store.getState().auditLog || [])
          .filter((e) => canAccessGridZone(actor, e.gridZone))
          .slice(-limit)
          .reverse();
        return sendJson(res, 200, { auditLog: scoped });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        requirePerm(actor, 'audit:read');
        return sendJson(res, 200, verifyAuditChain(store.getState().auditLog || []));
      }

      // Signing Key Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requirePerm(actor, 'keys:rotate');
        const nextKey = store.mutate((s) => {
          const rec = rotateSigningKey(s, actor);
          appendAudit(s, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone: 'ALL',
            resourceType: 'keys',
            resourceId: rec.kid,
            summary: `Rotated active Ed25519 signing key to ${rec.kid}`,
          });
          return rec;
        });
        return sendJson(res, 200, { kid: nextKey.kid, status: nextKey.status, jwks: getJwksDocument(store.getState()) });
      }

      // API Key Management (with RBAC & gridZone escalation guard)
      if (method === 'GET' && pathname === '/api/api-keys') {
        requirePerm(actor, 'keys:rotate');
        const keys = (store.getState().apiKeys || [])
          .filter((k) => canAccessGridZone(actor, k.gridZone))
          .map((k) => ({
            id: k.id,
            name: k.name,
            role: k.role,
            gridZone: k.gridZone,
            active: k.active,
            hasEsigPin: Boolean(k.esigPinHash),
            createdAt: k.createdAt,
          }));
        return sendJson(res, 200, { apiKeys: keys });
      }

      if (method === 'POST' && pathname === '/api/api-keys') {
        requirePerm(actor, 'keys:rotate');
        const body = await readJsonBody(req);
        const name = assertNonEmptyString(body.name, 'name', 120);
        const role = assertNonEmptyString(body.role, 'role', 48).toUpperCase();
        if (!ROLE_PERMISSIONS[role]) {
          return sendJson(res, 400, { error: `Unknown role "${role}"`, code: 'INVALID_ROLE' });
        }
        const gridZone = String(body.gridZone || actor.gridZone || 'ALL').toUpperCase();
        if (!canManageApiKey(actor, role, gridZone)) {
          return sendJson(res, 403, {
            error: `Privilege escalation blocked: "${actor.role}" (${actor.gridZone}) cannot issue "${role}" (${gridZone}) key`,
            code: 'API_KEY_ESCALATION_BLOCKED',
          });
        }
        const rawKey = `wsf_${crypto.randomBytes(18).toString('hex')}`;
        const created = store.mutate((s) => {
          const rec = {
            id: randomId('usr'),
            name,
            role,
            gridZone,
            keyHash: sha256Hex(rawKey),
            esigPinHash: body.esigPin ? hashSecretPin(String(body.esigPin)) : null,
            active: true,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          s.apiKeys.push(rec);
          appendAudit(s, {
            action: 'API_KEY_ISSUED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone,
            resourceType: 'apiKey',
            resourceId: rec.id,
            summary: `Issued ${role} API key for ${name} (zone ${gridZone})`,
          });
          return rec;
        });
        return sendJson(res, 201, {
          apiKey: rawKey,
          record: { id: created.id, name: created.name, role: created.role, gridZone: created.gridZone, active: true },
        });
      }

      const revokeKeyMatch = pathname.match(/^\/api\/api-keys\/([^/]+)\/revoke$/);
      if (revokeKeyMatch && method === 'POST') {
        requirePerm(actor, 'keys:rotate');
        const keyId = decodeURIComponent(revokeKeyMatch[1]);
        const revoked = store.mutate((s) => {
          const target = (s.apiKeys || []).find((k) => k.id === keyId);
          if (!target) {
            const err = new Error(`API key "${keyId}" not found`);
            err.status = 404;
            err.code = 'API_KEY_NOT_FOUND';
            throw err;
          }
          if (!canManageApiKey(actor, target.role, target.gridZone)) {
            const err = new Error('Cannot revoke an equal or higher-privilege or out-of-zone API key');
            err.status = 403;
            err.code = 'API_KEY_ESCALATION_BLOCKED';
            throw err;
          }
          target.active = false;
          target.revokedAt = new Date().toISOString();
          appendAudit(s, {
            action: 'API_KEY_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            gridZone: target.gridZone,
            resourceType: 'apiKey',
            resourceId: target.id,
            summary: `Revoked API key ${target.id} (${target.role})`,
          });
          return { id: target.id, active: false };
        });
        return sendJson(res, 200, { revoked });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = Number.isInteger(err.status) ? err.status : 500;
      const code = err.code || (status === 500 ? 'INTERNAL_ERROR' : 'REQUEST_ERROR');
      return sendJson(res, status, { error: err.message || 'Unexpected error', code });
    }
  });

  function close() {
    sseHub.closeAll();
    return new Promise((resolve) => server.close(resolve));
  }

  return { server, store, sseHub, close };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 4127;
  const host = process.env.HOST || '127.0.0.1';
  const app = createApp();
  app.server.listen(port, host, () => {
    console.log(`WindSecForge v1.0.0 listening on http://${host}:${port}`);
  });
}

module.exports = { createApp };
