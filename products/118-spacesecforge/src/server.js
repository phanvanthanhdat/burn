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
  validateNoradCatId,
  validateCosparId,
  validateSpaceFilingId,
} = require('./spacesec-engine');
const {
  makeError,
  getMissionOrThrow,
  evaluateMissionGate,
  getFleetOverview,
  createMission,
  updateControl,
  certifyMission,
  createSpaceAsset,
  approveSpaceAsset,
  createSpaceAudit,
  approveSpaceAudit,
  createUplinkPackage,
  approveUplinkPackage,
  createIncident,
  notifyRegulatorForIncident,
  closeIncident,
  createVendor,
  approveVendor,
  createWaiver,
  approveWaiver,
  setGlobalFreeze,
  runConstellationRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInviteOrJti,
  getMissionDetails,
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
  exportSpaceAssetsCsv,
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
        } else {
          reject(makeError(400, 'INVALID_JSON', 'Malformed JSON request body'));
        }
      }
    });
    req.on('error', reject);
  });
}

function extractApiKey(req, urlObj) {
  const headerKey = req.headers['x-api-key'];
  if (headerKey) return String(headerKey);
  const auth = req.headers.authorization;
  if (auth && /^Bearer\s+/i.test(auth)) {
    return auth.replace(/^Bearer\s+/i, '').trim();
  }
  const qKey = urlObj.searchParams.get('apiKey');
  return qKey || null;
}

function extractPortalToken(req) {
  const header = req.headers['x-portal-token'];
  if (header) return String(header).trim();
  const auth = req.headers.authorization;
  if (auth && /^Bearer\s+/i.test(auth)) {
    return auth.replace(/^Bearer\s+/i, '').trim();
  }
  return null;
}

function serveStaticFile(res, reqPath) {
  let rel = reqPath;
  if (rel === '/' || rel === '/index.html') rel = '/index.html';
  else if (rel === '/portal' || rel === '/portal/') rel = '/portal.html';

  const safePath = path.resolve(PUBLIC_DIR, `.${rel}`);
  if (!safePath.startsWith(PUBLIC_DIR + path.sep) && safePath !== PUBLIC_DIR) {
    sendJson(res, 403, { error: { code: 'PATH_TRAVERSAL_BLOCKED', message: 'Forbidden path' } });
    return true;
  }
  if (!fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
    return false;
  }
  const ext = path.extname(safePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const buf = fs.readFileSync(safePath);
  applySecurityHeaders(res, rel === '/widget.js');
  res.writeHead(200, { 'Content-Type': contentType });
  res.end(buf);
  return true;
}

function createServer(options = {}) {
  const dataPath = options.dataPath || path.resolve(__dirname, '..', 'data', 'spacesecforge.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataPath, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, urlObj, permission) {
    const apiKey = extractApiKey(req, urlObj);
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) {
      throw makeError(401, 'UNAUTHORIZED', 'Valid X-API-Key or Bearer token required');
    }
    if (permission && !hasPermission(actor, permission)) {
      throw makeError(403, 'FORBIDDEN', `Role "${actor.role}" lacks permission "${permission}"`);
    }
    return actor;
  }

  async function notifyEvent(eventName, payload, jurisdictionScope = 'ALL') {
    sseHub.broadcast(eventName, payload, jurisdictionScope);
    await emitWebhookEvent(store.getState(), eventName, payload, { allowLoopback: allowLoopbackWebhooks });
    store.save();
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static assets & studio/portal/widget
      const rawUrlPath = String(req.url || '').split('?')[0];
      if (
        rawUrlPath.includes('..') ||
        /%2e%2e|%2e\.|\.%2e|%5c|\\/i.test(rawUrlPath)
      ) {
        return sendJson(res, 403, { error: { code: 'PATH_TRAVERSAL_BLOCKED', message: 'Forbidden path' } });
      }
      if (method === 'GET' && !pathname.startsWith('/api/') && pathname !== '/health' && pathname !== '/.well-known/jwks.json') {
        const served = serveStaticFile(res, pathname);
        if (served) return;
        return sendJson(res, 404, { error: { code: 'NOT_FOUND', message: `Route "${pathname}" not found` } });
      }

      // Public endpoints
      if (method === 'GET' && pathname === '/health') {
        const st = store.getState();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'SpaceSecForge',
          version: '1.0.0',
          missions: (st.missions || []).length,
          globalFreeze: Boolean(st.governance && st.governance.globalFreeze && st.governance.globalFreeze.active),
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const overview = getFleetOverview(store.getState(), null);
        return sendJson(res, 200, {
          product: 'SpaceSecForge',
          totalMissions: overview.totalMissions,
          totalSpacecraft: overview.totalSpacecraft,
          clearedMissions: overview.clearedMissions,
          blockedMissions: overview.blockedMissions,
          frozenMissions: overview.frozenMissions,
          globalFreezeActive: Boolean(overview.globalFreeze && overview.globalFreeze.active),
          missions: overview.missions.map((g) => ({
            missionId: g.missionId,
            missionName: g.missionName,
            jurisdiction: g.jurisdiction,
            decision: g.decision,
            readinessScore: g.readinessScore,
          })),
          generatedAt: overview.generatedAt,
        });
      }

      // Public offline/stateless validators
      if (method === 'POST' && pathname === '/api/validators/norad') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateNoradCatId(body.noradCatId));
      }
      if (method === 'POST' && pathname === '/api/validators/cospar') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateCosparId(body.cosparId));
      }
      if (method === 'POST' && pathname === '/api/validators/filing') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateSpaceFilingId(body.spaceFilingId));
      }

      // External Zero-Leakage Regulator / Bus-OEM Portal endpoints
      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const session = loginPortal(store.getState(), body.inviteCode, body.pin);
        return sendJson(res, 200, session);
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const tok = extractPortalToken(req);
        const ver = verifyPortalToken(store.getState(), tok);
        if (!ver.valid) {
          throw makeError(401, 'PORTAL_UNAUTHORIZED', `External portal session invalid: ${ver.reason}`);
        }
        const st = store.getState();
        const mission = getMissionOrThrow(st, ver.payload.missionId, null);
        const gate = evaluateMissionGate(st, mission.id);
        const details = getMissionDetails(st, mission.id);
        return sendJson(res, 200, {
          portalSession: {
            recipientName: ver.payload.recipientName,
            recipientRole: ver.payload.recipientRole,
            missionId: mission.id,
          },
          dossier: buildRegulatoryDossierJson(st, mission, gate, details),
        });
      }

      if (method === 'POST' && pathname === '/api/portal/vendor-submission') {
        const tok = extractPortalToken(req);
        const ver = verifyPortalToken(store.getState(), tok);
        if (!ver.valid) {
          throw makeError(401, 'PORTAL_UNAUTHORIZED', `External portal session invalid: ${ver.reason}`);
        }
        const body = await readJsonBody(req);
        const result = store.mutate((st) =>
          createVendor(st, { ...body, missionId: ver.payload.missionId }, null, 'PORTAL')
        );
        await notifyEvent('portal.vendor_submitted', { missionId: ver.payload.missionId, vendorId: result.vendor.id });
        return sendJson(res, 201, result);
      }

      // Authenticated API routes
      if (method === 'GET' && pathname === '/api/auth/me') {
        const actor = requireAuth(req, urlObj);
        return sendJson(res, 200, {
          id: actor.id,
          name: actor.name,
          role: actor.role,
          jurisdictionScope: actor.jurisdictionScope,
        });
      }

      if (method === 'GET' && pathname === '/api/events') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, urlObj, 'overview:read');
        return sendJson(res, 200, getFleetOverview(store.getState(), actor));
      }

      // Missions
      if (method === 'GET' && pathname === '/api/missions') {
        const actor = requireAuth(req, urlObj, 'missions:read');
        const st = store.getState();
        const missions = (st.missions || [])
          .filter((m) => canAccessJurisdiction(actor, m.jurisdiction))
          .map((m) => ({ ...m, gate: evaluateMissionGate(st, m.id) }));
        return sendJson(res, 200, { missions });
      }

      if (method === 'POST' && pathname === '/api/missions') {
        const actor = requireAuth(req, urlObj, 'missions:write');
        const body = await readJsonBody(req);
        const created = store.mutate((st) => createMission(st, body, actor));
        await notifyEvent('mission.created', { missionId: created.mission.id }, created.mission.jurisdiction);
        return sendJson(res, 201, created);
      }

      let match = pathname.match(/^\/api\/missions\/([^/]+)$/);
      if (method === 'GET' && match) {
        const actor = requireAuth(req, urlObj, 'missions:read');
        const st = store.getState();
        const mission = getMissionOrThrow(st, decodeURIComponent(match[1]), actor);
        return sendJson(res, 200, {
          mission,
          gate: evaluateMissionGate(st, mission.id),
          ...getMissionDetails(st, mission.id),
        });
      }

      match = pathname.match(/^\/api\/missions\/([^/]+)\/gate$/);
      if (method === 'GET' && match) {
        const actor = requireAuth(req, urlObj, 'missions:read');
        const st = store.getState();
        const mission = getMissionOrThrow(st, decodeURIComponent(match[1]), actor);
        return sendJson(res, 200, evaluateMissionGate(st, mission.id));
      }

      match = pathname.match(/^\/api\/missions\/([^/]+)\/certify$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'missions:certify');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => certifyMission(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('mission.certified', { missionId: result.mission.id }, result.mission.jurisdiction);
        return sendJson(res, 200, result);
      }

      // Controls
      match = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && match) {
        const actor = requireAuth(req, urlObj, 'controls:write');
        const body = await readJsonBody(req);
        const ctrl = store.mutate((st) => updateControl(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('control.updated', { controlId: ctrl.id, missionId: ctrl.missionId, status: ctrl.status });
        return sendJson(res, 200, { control: ctrl });
      }

      // Spacecraft & Ground-Segment SDLS Assets
      if (method === 'GET' && pathname === '/api/space-assets') {
        const actor = requireAuth(req, urlObj, 'assets:read');
        const st = store.getState();
        const missionId = urlObj.searchParams.get('missionId');
        const visibleIds = new Set(
          (st.missions || []).filter((m) => canAccessJurisdiction(actor, m.jurisdiction)).map((m) => m.id)
        );
        const spaceAssets = (st.spaceAssets || []).filter(
          (a) => visibleIds.has(a.missionId) && (!missionId || a.missionId === missionId)
        );
        return sendJson(res, 200, { spaceAssets });
      }

      if (method === 'POST' && pathname === '/api/space-assets') {
        const actor = requireAuth(req, urlObj, 'assets:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => createSpaceAsset(st, body, actor));
        await notifyEvent('space_asset.registered', { assetId: result.asset.id, missionId: result.asset.missionId });
        return sendJson(res, 201, result);
      }

      match = pathname.match(/^\/api\/space-assets\/([^/]+)\/approve$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'assets:approve');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveSpaceAsset(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('space_asset.approved', { assetId: result.asset.id, missionId: result.asset.missionId });
        return sendJson(res, 200, result);
      }

      // Audits
      if (method === 'GET' && pathname === '/api/audits') {
        const actor = requireAuth(req, urlObj, 'audits:read');
        const st = store.getState();
        const visibleIds = new Set(
          (st.missions || []).filter((m) => canAccessJurisdiction(actor, m.jurisdiction)).map((m) => m.id)
        );
        return sendJson(res, 200, { audits: (st.audits || []).filter((a) => visibleIds.has(a.missionId)) });
      }

      if (method === 'POST' && pathname === '/api/audits') {
        const actor = requireAuth(req, urlObj, 'audits:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => createSpaceAudit(st, body, actor));
        await notifyEvent('audit.created', { auditId: result.audit.id, missionId: result.audit.missionId });
        return sendJson(res, 201, result);
      }

      match = pathname.match(/^\/api\/audits\/([^/]+)\/approve$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'audits:approve');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveSpaceAudit(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('audit.approved', { auditId: result.audit.id, missionId: result.audit.missionId });
        return sendJson(res, 200, result);
      }

      // Flight Software & RF Uplink Packages
      if (method === 'GET' && pathname === '/api/uplinks') {
        const actor = requireAuth(req, urlObj, 'uplinks:read');
        const st = store.getState();
        const visibleIds = new Set(
          (st.missions || []).filter((m) => canAccessJurisdiction(actor, m.jurisdiction)).map((m) => m.id)
        );
        return sendJson(res, 200, { uplinkPackages: (st.uplinkPackages || []).filter((u) => visibleIds.has(u.missionId)) });
      }

      if (method === 'POST' && pathname === '/api/uplinks') {
        const actor = requireAuth(req, urlObj, 'uplinks:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => createUplinkPackage(st, body, actor));
        await notifyEvent('uplink.staged', { uplinkId: result.uplinkPackage.id, missionId: result.uplinkPackage.missionId });
        return sendJson(res, 201, result);
      }

      match = pathname.match(/^\/api\/uplinks\/([^/]+)\/approve$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'uplinks:approve');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveUplinkPackage(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('uplink.approved', { uplinkId: result.uplinkPackage.id, missionId: result.uplinkPackage.missionId });
        return sendJson(res, 200, result);
      }

      // Orbital Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:read');
        const st = store.getState();
        const visibleIds = new Set(
          (st.missions || []).filter((m) => canAccessJurisdiction(actor, m.jurisdiction)).map((m) => m.id)
        );
        const { evaluateIncidentClock } = require('./spacesec-engine');
        const incidents = (st.incidents || [])
          .filter((i) => visibleIds.has(i.missionId))
          .map((i) => ({ ...i, clock: evaluateIncidentClock(i) }));
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, urlObj, 'incidents:write');
        const body = await readJsonBody(req);
        const inc = store.mutate((st) => createIncident(st, body, actor));
        await notifyEvent('incident.opened', { incidentId: inc.id, missionId: inc.missionId, severity: inc.severity });
        return sendJson(res, 201, { incident: inc });
      }

      match = pathname.match(/^\/api\/incidents\/([^/]+)\/notify-regulator$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'incidents:write');
        const body = await readJsonBody(req);
        const inc = store.mutate((st) => notifyRegulatorForIncident(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('incident.regulator_notified', { incidentId: inc.id, spaceIsacRef: inc.spaceIsacRef });
        return sendJson(res, 200, { incident: inc });
      }

      match = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'incidents:close');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => closeIncident(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('incident.closed', { incidentId: result.incident.id });
        return sendJson(res, 200, result);
      }

      // Bus/Payload OEM & GSaaS Vendors
      if (method === 'GET' && pathname === '/api/vendors') {
        const actor = requireAuth(req, urlObj, 'vendors:read');
        const st = store.getState();
        const visibleIds = new Set(
          (st.missions || []).filter((m) => canAccessJurisdiction(actor, m.jurisdiction)).map((m) => m.id)
        );
        return sendJson(res, 200, { vendors: (st.vendors || []).filter((v) => visibleIds.has(v.missionId)) });
      }

      if (method === 'POST' && pathname === '/api/vendors') {
        const actor = requireAuth(req, urlObj, 'vendors:write');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => createVendor(st, body, actor, 'INTERNAL'));
        await notifyEvent('vendor.registered', { vendorId: result.vendor.id, missionId: result.vendor.missionId });
        return sendJson(res, 201, result);
      }

      match = pathname.match(/^\/api\/vendors\/([^/]+)\/approve$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'vendors:approve');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveVendor(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('vendor.approved', { vendorId: result.vendor.id, missionId: result.vendor.missionId });
        return sendJson(res, 200, result);
      }

      // Compensating Waivers
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:read');
        const st = store.getState();
        const visibleIds = new Set(
          (st.missions || []).filter((m) => canAccessJurisdiction(actor, m.jurisdiction)).map((m) => m.id)
        );
        return sendJson(res, 200, { waivers: (st.waivers || []).filter((w) => visibleIds.has(w.missionId)) });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, urlObj, 'waivers:write');
        const body = await readJsonBody(req);
        const waiver = store.mutate((st) => createWaiver(st, body, actor));
        await notifyEvent('waiver.requested', { waiverId: waiver.id, controlCode: waiver.controlCode });
        return sendJson(res, 201, { waiver });
      }

      match = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'waivers:approve');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => approveWaiver(st, decodeURIComponent(match[1]), body, actor));
        await notifyEvent('waiver.approved', { waiverId: result.waiver.id });
        return sendJson(res, 200, result);
      }

      // Global RF Uplink Freeze, Radar & Key Rotation
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, urlObj, 'governance:freeze');
        const body = await readJsonBody(req);
        const freeze = store.mutate((st) => setGlobalFreeze(st, body.active, body.reason, actor));
        await notifyEvent('governance.freeze_changed', freeze);
        return sendJson(res, 200, { globalFreeze: freeze });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, urlObj, 'radar:run');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => runConstellationRadar(st, body, actor));
        await notifyEvent('radar.completed', { radarId: result.radar.radarId });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, urlObj, 'keys:rotate');
        const nextKey = store.mutate((st) => {
          const k = rotateSigningKey(st, actor);
          appendAudit(st, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            jurisdictionScope: 'ALL',
            resourceType: 'jwks',
            resourceId: k.kid,
            summary: `Rotated Ed25519 signing key to ${k.kid}`,
          });
          return k;
        });
        return sendJson(res, 200, { activeKid: nextKey.kid, jwks: getJwksDocument(store.getState()) });
      }

      // 15-Year AES-256-GCM Orbital Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:read');
        const st = store.getState();
        const records = ((st.vault && st.vault.records) || [])
          .filter((r) => canAccessJurisdiction(actor, r.jurisdiction))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: st.vault ? st.vault.activeKekId : null, records });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, urlObj, 'vault:write');
        const body = await readJsonBody(req);
        const rec = store.mutate((st) => {
          const r = storeVaultDocument(st, body, actor);
          appendAudit(st, {
            action: 'VAULT_DOCUMENT_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            jurisdictionScope: r.jurisdiction,
            resourceType: 'vault',
            resourceId: r.id,
            summary: `Encrypted 15-yr orbital evidence "${r.title}"`,
          });
          return r;
        });
        return sendJson(res, 201, { record: rec });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, urlObj, 'vault:rotate');
        const result = store.mutate((st) => {
          const resRot = rotateVaultKek(st, actor);
          appendAudit(st, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            jurisdictionScope: 'ALL',
            resourceType: 'vault',
            resourceId: resRot.newKekId,
            summary: `Rotated orbital vault KEK and rewrapped ${resRot.rewrapped} DEKs`,
          });
          return resRot;
        });
        return sendJson(res, 200, result);
      }

      match = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && match) {
        const actor = requireAuth(req, urlObj, 'vault:decrypt');
        const doc = decryptVaultDocument(store.getState(), decodeURIComponent(match[1]));
        if (!canAccessJurisdiction(actor, doc.jurisdiction)) {
          throw makeError(403, 'JURISDICTION_SCOPE_DENIED', 'Actor lacks jurisdiction scope for vault document');
        }
        return sendJson(res, 200, { record: doc });
      }

      match = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'vault:hold');
        const body = await readJsonBody(req);
        const rec = store.mutate((st) => setVaultLegalHold(st, decodeURIComponent(match[1]), body.legalHold, body.reason));
        return sendJson(res, 200, { record: rec });
      }

      match = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && match) {
        const actor = requireAuth(req, urlObj, 'vault:shred');
        const body = await readJsonBody(req);
        const rec = store.mutate((st) =>
          shredVaultDocument(st, decodeURIComponent(match[1]), { overrideRetention: Boolean(body.overrideRetention) })
        );
        return sendJson(res, 200, { record: rec });
      }

      // Portal Admin
      if (method === 'GET' && pathname === '/api/portal/invites') {
        requireAuth(req, urlObj, 'portal:admin');
        const invites = (store.getState().portalInvites || []).map((i) => {
          const copy = { ...i };
          delete copy.pinHash;
          return copy;
        });
        return sendJson(res, 200, { invites });
      }

      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((st) => createPortalInvite(st, body, actor));
        return sendJson(res, 201, { invite });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke') {
        const actor = requireAuth(req, urlObj, 'portal:admin');
        const body = await readJsonBody(req);
        const result = store.mutate((st) => revokePortalInviteOrJti(st, body, actor));
        return sendJson(res, 200, result);
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, 'webhooks:read');
        return sendJson(res, 200, { webhooks: store.getState().webhooks || [] });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        requireAuth(req, urlObj, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((st) => createWebhook(st, body, { allowLoopback: allowLoopbackWebhooks }));
        return sendJson(res, 201, { webhook: hook });
      }

      match = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate-secret$/);
      if (method === 'POST' && match) {
        requireAuth(req, urlObj, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((st) => rotateWebhookSecret(st, decodeURIComponent(match[1]), body.graceSeconds || 86400));
        return sendJson(res, 200, { webhook: hook });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        requireAuth(req, urlObj, 'webhooks:read');
        return sendJson(res, 200, { deliveries: store.getState().webhookDeliveries || [] });
      }

      match = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && match) {
        requireAuth(req, urlObj, 'webhooks:write');
        const del = await replayDelivery(store.getState(), decodeURIComponent(match[1]), {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery: del });
      }

      // Exports
      if (method === 'GET' && pathname === '/api/exports/dossier.json') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const st = store.getState();
        const missionId = urlObj.searchParams.get('missionId') || (st.missions[0] && st.missions[0].id);
        const mission = getMissionOrThrow(st, missionId, actor);
        const gate = evaluateMissionGate(st, mission.id);
        const details = getMissionDetails(st, mission.id);
        return sendJson(res, 200, buildRegulatoryDossierJson(st, mission, gate, details));
      }

      if (method === 'GET' && pathname === '/api/exports/dossier.html') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const st = store.getState();
        const missionId = urlObj.searchParams.get('missionId') || (st.missions[0] && st.missions[0].id);
        const mission = getMissionOrThrow(st, missionId, actor);
        const gate = evaluateMissionGate(st, mission.id);
        const details = getMissionDetails(st, mission.id);
        const html = buildPrintableHtmlDossier(buildRegulatoryDossierJson(st, mission, gate, details));
        return sendBuffer(res, 200, 'text/html; charset=utf-8', Buffer.from(html, 'utf8'));
      }

      if (method === 'GET' && pathname === '/api/exports/assets.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const missionId = urlObj.searchParams.get('missionId') || null;
        if (missionId) getMissionOrThrow(store.getState(), missionId, actor);
        const buf = exportSpaceAssetsCsv(store.getState(), missionId);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="spacesecforge-assets.csv"',
        });
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, urlObj, 'exports:read');
        const missionId = urlObj.searchParams.get('missionId') || null;
        if (missionId) getMissionOrThrow(store.getState(), missionId, actor);
        const buf = exportIncidentsCsv(store.getState(), missionId);
        return sendBuffer(res, 200, 'text/csv; charset=utf-8', buf, {
          'Content-Disposition': 'attachment; filename="spacesecforge-incidents.csv"',
        });
      }

      // Audit Log
      if (method === 'GET' && pathname === '/api/audit-log') {
        requireAuth(req, urlObj, 'audit:read');
        const log = store.getState().auditLog || [];
        return sendJson(res, 200, {
          integrity: verifyAuditChain(log),
          entries: log.slice(-100).reverse(),
        });
      }

      return sendJson(res, 404, { error: { code: 'NOT_FOUND', message: `Route "${method} ${pathname}" not found` } });
    } catch (err) {
      const status = err && err.status ? err.status : 500;
      const code = err && err.code ? err.code : 'INTERNAL_ERROR';
      const payload = {
        error: {
          code,
          message: err ? err.message : 'Unexpected server error',
        },
      };
      if (err && err.violations) payload.error.violations = err.violations;
      if (err && err.blockers) payload.error.blockers = err.blockers;
      return sendJson(res, status, payload);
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
  const port = Number(process.env.PORT || 3118);
  const host = process.env.HOST || '127.0.0.1';
  const srv = createServer({ allowLoopbackWebhooks: process.env.ALLOW_LOOPBACK_WEBHOOKS === 'true' });
  srv.listen(port, host, () => {
    console.log(`SpaceSecForge listening on http://${host}:${port}`);
  });
}

module.exports = { createServer };
