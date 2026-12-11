'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const { AtomicStore } = require('./store');
const { SseHub } = require('./sse-hub');
const { createInitialState } = require('./seed');
const {
  assertNoPrototypePollution,
  randomId,
  hashSecretPin,
  verifySecretPin,
  getJwksDocument,
  rotateSigningKey,
  signCertificate,
  signPortalToken,
  verifyPortalToken,
  verifyActorEsigReauth,
  appendAudit,
  verifyAuditChain,
  authenticateActor,
  hasPermission,
  canAccessAssessorBody,
} = require('./security');
const {
  validateUicEvn,
  validateRinfCorridor,
  classifyRailSucScope,
  buildDefaultTs50701Controls,
  evaluateZoneConduit,
  evaluateIsaRelease,
  evaluateMaintenanceOrPatch,
  evaluateRailIncident,
} = require('./railsec-engine');
const {
  NON_WAIVABLE_CODES,
  evaluateSucGate,
  buildCorridorOverview,
  runCorridorRadar,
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
  buildIsaSecurityCaseBundle,
  exportIsaDossierHtml,
  exportZonesCsv,
  exportIncidentsCsv,
} = require('./exporters');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
  );
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8') {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': contentType });
  res.end(text);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        assertNoPrototypePollution(parsed);
        return resolve(parsed);
      } catch (err) {
        if (err.code === 'PROTOTYPE_POLLUTION_BLOCKED') return reject(err);
        const parseErr = new Error('Invalid JSON request body');
        parseErr.status = 400;
        parseErr.code = 'INVALID_JSON';
        return reject(parseErr);
      }
    });
    req.on('error', reject);
  });
}

function createRailSecForgeServer(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, '..', 'data', 'railsecforge-state.json');
  const allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
  const store = new AtomicStore(dataFile, createInitialState);
  const sseHub = new SseHub();

  function requireAuth(req, permission) {
    const apiKey =
      req.headers['x-api-key'] ||
      (req.headers.authorization && req.headers.authorization.startsWith('Bearer ')
        ? req.headers.authorization.slice(7).trim()
        : '');
    const actor = authenticateActor(store.getState(), apiKey);
    if (!actor) {
      const err = new Error('Valid X-API-Key required');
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

  function requireAssessorAccess(actor, assessorBody) {
    if (!canAccessAssessorBody(actor, assessorBody)) {
      const err = new Error(
        `Assessor scope "${actor.assessorScope}" cannot access "${assessorBody}" resources`
      );
      err.status = 403;
      err.code = 'ASSESSOR_SCOPE_FORBIDDEN';
      throw err;
    }
  }

  function requirePortalAuth(req) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : req.headers['x-portal-token'] || '';
    const verified = verifyPortalToken(store.getState(), token);
    if (!verified.valid) {
      const err = new Error(`Portal token rejected: ${verified.reason}`);
      err.status = 401;
      err.code = 'PORTAL_UNAUTHORIZED';
      throw err;
    }
    return verified;
  }

  function serveStatic(res, relFile) {
    const safeRel = path.normalize(relFile).replace(/^(\.\.(\/|\\|$))+/, '');
    const full = path.join(PUBLIC_DIR, safeRel);
    if (!full.startsWith(PUBLIC_DIR) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
      return sendJson(res, 404, { error: 'Asset not found', code: 'NOT_FOUND' });
    }
    const ext = path.extname(full).toLowerCase();
    const mime = MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(full);
    setSecurityHeaders(res);
    if (safeRel === 'widget.js') {
      res.setHeader('Access-Control-Allow-Origin', '*');
    }
    res.writeHead(200, { 'Content-Type': mime });
    res.end(content);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      // Static & Public Discovery Routes
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          ok: true,
          product: 'RailSecForge',
          standard: 'CENELEC TS 50701 / EN 50701 / IEC 62443-4-2 / EN 50159 / EU NIS2',
          version: '1.0.0',
          ts: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, getJwksDocument(store.getState()));
      }

      if (method === 'GET' && pathname === '/api/public/posture') {
        const overview = buildCorridorOverview(store.getState(), { assessorScope: 'ALL' });
        res.setHeader('Access-Control-Allow-Origin', '*');
        return sendJson(res, 200, {
          product: 'RailSecForge',
          standard: 'CENELEC TS 50701 / IEC 62443-4-2',
          totalSucs: overview.totalSucs,
          sucsPassed: overview.sucsPassed,
          sucsBlocked: overview.sucsBlocked,
          sucsFrozen: overview.sucsFrozen,
          totalZones: overview.totalZones,
          generatedAt: overview.generatedAt,
        });
      }

      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && (pathname === '/styles.css' || pathname === '/app.js' || pathname === '/portal.js' || pathname === '/widget.js')) {
        return serveStatic(res, pathname.slice(1));
      }

      // SSE Real-Time Event Stream
      if (method === 'GET' && pathname === '/api/events') {
        const apiKey = parsedUrl.searchParams.get('apiKey') || req.headers['x-api-key'] || '';
        const actor = authenticateActor(store.getState(), apiKey);
        if (!actor) {
          return sendJson(res, 401, { error: 'Valid apiKey required for SSE stream', code: 'UNAUTHORIZED' });
        }
        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        sseHub.addClient(res, actor);
        return;
      }

      // 1. Corridor Overview
      if (method === 'GET' && pathname === '/api/overview') {
        const actor = requireAuth(req, 'overview:read');
        return sendJson(res, 200, buildCorridorOverview(store.getState(), actor));
      }

      // 2. Railway Systems under Consideration (SuCs)
      if (method === 'GET' && pathname === '/api/sucs') {
        const actor = requireAuth(req, 'sucs:read');
        const state = store.getState();
        const sucs = (state.sucs || [])
          .filter((s) => canAccessAssessorBody(actor, s.assessorBody))
          .map((s) => ({
            ...s,
            gate: evaluateSucGate(state, s.id),
          }));
        return sendJson(res, 200, { sucs });
      }

      if (method === 'POST' && pathname === '/api/sucs') {
        const actor = requireAuth(req, 'sucs:write');
        const body = await readJsonBody(req);
        const evnRes = validateUicEvn(body.uicEvn);
        if (!evnRes.valid) {
          return sendJson(res, 400, { error: evnRes.reason, code: 'INVALID_UIC_EVN' });
        }
        const rinfRes = validateRinfCorridor(body.rinfCorridorId);
        if (!rinfRes.valid) {
          return sendJson(res, 400, { error: rinfRes.reason, code: 'INVALID_RINF_CORRIDOR' });
        }
        const scope = classifyRailSucScope(body);
        requireAssessorAccess(actor, scope.assessorBody);

        const suc = store.mutate((state) => {
          const dup = (state.sucs || []).find((s) => s.uicEvn === evnRes.normalized);
          if (dup) {
            const err = new Error(`UIC EVN "${evnRes.normalized}" is already registered`);
            err.status = 409;
            err.code = 'DUPLICATE_UIC_EVN';
            throw err;
          }
          const created = {
            id: body.id || randomId('suc'),
            name: String(body.name || 'Unnamed Railway SuC').trim(),
            uicEvn: evnRes.normalized,
            rinfCorridorId: rinfRes.normalized,
            operatorName: String(body.operatorName || 'European Rail Undertaking').trim(),
            ...scope,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.sucs.push(created);
          const initialCtrlStatus = body.initialControlsVerified ? 'VERIFIED' : 'PENDING';
          const ctrls = buildDefaultTs50701Controls(created.id, created.assessorBody, initialCtrlStatus);
          state.controls.push(...ctrls);
          appendAudit(state, {
            action: 'SUC_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: created.assessorBody,
            resourceType: 'suc',
            resourceId: created.id,
            summary: `Registered SuC ${created.name} (${created.uicEvn}, ${created.rinfCorridorId}) as ${created.complianceTier}`,
          });
          return created;
        });

        const gate = evaluateSucGate(store.getState(), suc.id);
        sseHub.broadcast('suc.registered', { sucId: suc.id, uicEvn: suc.uicEvn, decision: gate.decision }, suc.assessorBody);
        await emitWebhookEvent(store.getState(), 'suc.registered', { suc, gate }, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 201, { suc, gate });
      }

      const sucGateMatch = pathname.match(/^\/api\/sucs\/([^/]+)\/gate$/);
      if (method === 'GET' && sucGateMatch) {
        const actor = requireAuth(req, 'sucs:read');
        const sucId = decodeURIComponent(sucGateMatch[1]);
        const state = store.getState();
        const suc = (state.sucs || []).find((s) => s.id === sucId);
        if (!suc) return sendJson(res, 404, { error: 'Railway SuC not found', code: 'SUC_NOT_FOUND' });
        requireAssessorAccess(actor, suc.assessorBody);
        return sendJson(res, 200, evaluateSucGate(state, sucId));
      }

      const sucCertifyMatch = pathname.match(/^\/api\/sucs\/([^/]+)\/certify$/);
      if (method === 'POST' && sucCertifyMatch) {
        const actor = requireAuth(req, 'sucs:certify');
        const sucId = decodeURIComponent(sucCertifyMatch[1]);
        const body = await readJsonBody(req);
        const state = store.getState();
        const suc = (state.sucs || []).find((s) => s.id === sucId);
        if (!suc) return sendJson(res, 404, { error: 'Railway SuC not found', code: 'SUC_NOT_FOUND' });
        requireAssessorAccess(actor, suc.assessorBody);

        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'TS50701_SUC_SECURITY_CASE_APPROVED',
        ]);
        const gate = evaluateSucGate(state, sucId);
        if (gate.decision !== 'PASS') {
          return sendJson(res, 409, {
            error: `Cannot issue RSUC1 certificate while SuC gate is ${gate.decision}`,
            code: 'SUC_NOT_CLEARED',
            decision: gate.decision,
            blockers: gate.blockers,
          });
        }

        const result = store.mutate((st) => {
          const payload = {
            type: 'TS50701_SUC_READINESS_CERTIFICATE',
            sucId: suc.id,
            sucName: suc.name,
            uicEvn: suc.uicEvn,
            rinfCorridorId: suc.rinfCorridorId,
            assessorBody: suc.assessorBody,
            safetyIntegrityLevel: suc.safetyIntegrityLevel,
            targetSlT: suc.targetSlT,
            complianceTier: suc.complianceTier,
            controlScorePct: gate.controlScorePct,
            esig,
            issuedAt: new Date().toISOString(),
          };
          const cert = signCertificate(st, 'RSUC1', payload);
          const target = st.sucs.find((s) => s.id === sucId);
          target.latestCertificate = cert.token;
          target.certifiedAt = payload.issuedAt;
          appendAudit(st, {
            action: 'SUC_CERTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: suc.assessorBody,
            resourceType: 'suc',
            resourceId: sucId,
            summary: `Issued Ed25519 RSUC1 CENELEC TS 50701 certificate for ${suc.name}`,
          });
          return { certificate: cert.token, kid: cert.kid, payload, esig };
        });

        sseHub.broadcast('suc.certified', { sucId, kid: result.kid }, suc.assessorBody);
        await emitWebhookEvent(store.getState(), 'suc.certified', result, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 200, result);
      }

      const sucCaseMatch = pathname.match(/^\/api\/sucs\/([^/]+)\/isa-case$/);
      if (method === 'GET' && sucCaseMatch) {
        const actor = requireAuth(req, 'exports:read');
        const sucId = decodeURIComponent(sucCaseMatch[1]);
        const state = store.getState();
        const suc = (state.sucs || []).find((s) => s.id === sucId);
        if (!suc) return sendJson(res, 404, { error: 'Railway SuC not found', code: 'SUC_NOT_FOUND' });
        requireAssessorAccess(actor, suc.assessorBody);
        return sendJson(res, 200, buildIsaSecurityCaseBundle(state, sucId));
      }

      const sucDossierHtmlMatch = pathname.match(/^\/api\/sucs\/([^/]+)\/isa-dossier\.html$/);
      if (method === 'GET' && sucDossierHtmlMatch) {
        const actor = requireAuth(req, 'exports:read');
        const sucId = decodeURIComponent(sucDossierHtmlMatch[1]);
        const state = store.getState();
        const suc = (state.sucs || []).find((s) => s.id === sucId);
        if (!suc) return sendJson(res, 404, { error: 'Railway SuC not found', code: 'SUC_NOT_FOUND' });
        requireAssessorAccess(actor, suc.assessorBody);
        return sendText(res, 200, exportIsaDossierHtml(state, sucId), 'text/html; charset=utf-8');
      }

      // 3. CENELEC TS 50701 Controls
      if (method === 'GET' && pathname === '/api/controls') {
        const actor = requireAuth(req, 'controls:read');
        const sucFilter = parsedUrl.searchParams.get('sucId');
        const controls = (store.getState().controls || []).filter(
          (c) => canAccessAssessorBody(actor, c.assessorBody) && (!sucFilter || c.sucId === sucFilter)
        );
        return sendJson(res, 200, { controls });
      }

      const controlPatchMatch = pathname.match(/^\/api\/controls\/([^/]+)$/);
      if (method === 'PATCH' && controlPatchMatch) {
        const actor = requireAuth(req, 'controls:write');
        const ctrlId = decodeURIComponent(controlPatchMatch[1]);
        const body = await readJsonBody(req);
        const allowed = new Set(['PENDING', 'IN_PROGRESS', 'VERIFIED', 'NON_COMPLIANT']);
        const nextStatus = String(body.status || '').toUpperCase();
        if (!allowed.has(nextStatus)) {
          return sendJson(res, 400, { error: `Invalid control status "${nextStatus}"`, code: 'INVALID_STATUS' });
        }

        const updated = store.mutate((state) => {
          const ctrl = (state.controls || []).find((c) => c.id === ctrlId);
          if (!ctrl) {
            const err = new Error(`Control "${ctrlId}" not found`);
            err.status = 404;
            err.code = 'CONTROL_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, ctrl.assessorBody);
          ctrl.status = nextStatus;
          if (body.evidenceSummary !== undefined) {
            ctrl.evidenceSummary = String(body.evidenceSummary);
          }
          ctrl.updatedBy = actor.id;
          ctrl.updatedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'CONTROL_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: ctrl.assessorBody,
            resourceType: 'control',
            resourceId: ctrl.id,
            summary: `Updated ${ctrl.code} on ${ctrl.sucId} to ${nextStatus}`,
          });
          return ctrl;
        });

        return sendJson(res, 200, { control: updated });
      }

      // 4. IEC 62443-4-2 Zones & Conduits (SL-T / SL-A)
      if (method === 'GET' && pathname === '/api/zones') {
        const actor = requireAuth(req, 'zones:read');
        const sucFilter = parsedUrl.searchParams.get('sucId');
        const zones = (store.getState().zones || [])
          .filter((z) => canAccessAssessorBody(actor, z.assessorBody) && (!sucFilter || z.sucId === sucFilter))
          .map((z) => ({ ...z, evaluation: evaluateZoneConduit(z) }));
        return sendJson(res, 200, { zones });
      }

      if (method === 'POST' && pathname === '/api/zones') {
        const actor = requireAuth(req, 'zones:write');
        const body = await readJsonBody(req);
        const zone = store.mutate((state) => {
          const suc = (state.sucs || []).find((s) => s.id === body.sucId);
          if (!suc) {
            const err = new Error(`Railway SuC "${body.sucId}" not found`);
            err.status = 404;
            err.code = 'SUC_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, suc.assessorBody);
          const item = {
            id: body.id || randomId('zn'),
            sucId: suc.id,
            assessorBody: suc.assessorBody,
            name: String(body.name || 'Unnamed Rail Zone').trim(),
            zoneType: String(body.zoneType || 'WAYSIDE_RBC_INTERLOCKING').toUpperCase(),
            supplierName: String(body.supplierName || 'Rail Signalling OEM').trim(),
            safetyIntegrityLevel: String(body.safetyIntegrityLevel || suc.safetyIntegrityLevel).toUpperCase(),
            targetSlT: Math.max(1, Math.min(4, Math.round(Number(body.targetSlT || suc.targetSlT)))),
            achievedSlA: Math.max(0, Math.min(4, Math.round(Number(body.achievedSlA || 0)))),
            frImplemented: Math.max(0, Math.min(7, Math.round(Number(body.frImplemented || 0)))),
            openWirelessConduit: Boolean(body.openWirelessConduit),
            en50159Cat3Crypto: Boolean(body.en50159Cat3Crypto),
            connectedToNonVitalIt: Boolean(body.connectedToNonVitalIt),
            unidirectionalDiode: Boolean(body.unidirectionalDiode),
            physicalTamperHardened: Boolean(body.physicalTamperHardened),
            firmwareSha256: String(body.firmwareSha256 || '').trim().toLowerCase(),
            approvalStatus: 'PENDING_ISA',
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.zones.push(item);
          appendAudit(state, {
            action: 'ZONE_CONDUIT_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: suc.assessorBody,
            resourceType: 'zone',
            resourceId: item.id,
            summary: `Registered IEC 62443 zone "${item.name}" (SL-A ${item.achievedSlA}/SL-T ${item.targetSlT}) on ${suc.id}`,
          });
          return item;
        });

        return sendJson(res, 201, { zone, evaluation: evaluateZoneConduit(zone) });
      }

      const zoneApproveMatch = pathname.match(/^\/api\/zones\/([^/]+)\/approve$/);
      if (method === 'POST' && zoneApproveMatch) {
        const actor = requireAuth(req, 'zones:approve');
        const zoneId = decodeURIComponent(zoneApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'IEC62443_ZONE_CONDUIT_SLA_VERIFIED',
        ]);

        const result = store.mutate((state) => {
          const zone = (state.zones || []).find((z) => z.id === zoneId);
          if (!zone) {
            const err = new Error(`Zone "${zoneId}" not found`);
            err.status = 404;
            err.code = 'ZONE_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, zone.assessorBody);
          if (zone.createdBy && zone.createdBy === actor.id) {
            const err = new Error('Separation of Duties violation: Zone creator cannot self-approve SL-A certification');
            err.status = 409;
            err.code = 'SOD_VIOLATION';
            throw err;
          }
          if (body.achievedSlA !== undefined) zone.achievedSlA = Math.max(0, Math.min(4, Math.round(Number(body.achievedSlA))));
          if (body.frImplemented !== undefined) zone.frImplemented = Math.max(0, Math.min(7, Math.round(Number(body.frImplemented))));
          if (body.en50159Cat3Crypto !== undefined) zone.en50159Cat3Crypto = Boolean(body.en50159Cat3Crypto);
          if (body.unidirectionalDiode !== undefined) zone.unidirectionalDiode = Boolean(body.unidirectionalDiode);
          if (body.physicalTamperHardened !== undefined) zone.physicalTamperHardened = Boolean(body.physicalTamperHardened);
          if (body.firmwareSha256) zone.firmwareSha256 = String(body.firmwareSha256).trim().toLowerCase();

          const candidateStatus = String(body.approvalStatus || 'APPROVED').toUpperCase();
          zone.approvalStatus = candidateStatus === 'ISA_CERTIFIED' ? 'ISA_CERTIFIED' : 'APPROVED';
          const ev = evaluateZoneConduit(zone);
          if (!ev.compliant) {
            zone.approvalStatus = 'PENDING_ISA';
            const err = new Error(`Zone "${zone.name}" fails IEC 62443-4-2 SL-A check: ${ev.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'ZONE_NON_COMPLIANT';
            throw err;
          }
          const cert = signCertificate(state, 'RSZC1', {
            type: 'IEC62443_ZONE_CONDUIT_SLA_CERT',
            zoneId: zone.id,
            sucId: zone.sucId,
            targetSlT: ev.targetSlT,
            achievedSlA: ev.achievedSlA,
            frImplemented: ev.frImplemented,
            firmwareSha256: zone.firmwareSha256,
            esig,
          });
          zone.certificate = cert.token;
          zone.approvedAt = esig.signedAt;
          appendAudit(state, {
            action: 'ZONE_CONDUIT_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: zone.assessorBody,
            resourceType: 'zone',
            resourceId: zone.id,
            summary: `Approved Zone "${zone.name}" SL-A ${ev.achievedSlA}/${ev.targetSlT} with Ed25519 RSZC1`,
          });
          return { zone, evaluation: ev, certificate: cert.token, esig };
        });

        return sendJson(res, 200, result);
      }

      // 5. ISA V-Model ETCS/CBTC Software & Wayside Release Gates
      if (method === 'GET' && pathname === '/api/releases') {
        const actor = requireAuth(req, 'releases:read');
        const releases = (store.getState().isaReleases || [])
          .filter((r) => canAccessAssessorBody(actor, r.assessorBody))
          .map((r) => ({ ...r, evaluation: evaluateIsaRelease(r) }));
        return sendJson(res, 200, { releases });
      }

      if (method === 'POST' && pathname === '/api/releases') {
        const actor = requireAuth(req, 'releases:write');
        const body = await readJsonBody(req);
        const rel = store.mutate((state) => {
          const suc = (state.sucs || []).find((s) => s.id === body.sucId);
          if (!suc) {
            const err = new Error(`Railway SuC "${body.sucId}" not found`);
            err.status = 404;
            err.code = 'SUC_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, suc.assessorBody);
          const item = {
            id: body.id || randomId('rel'),
            sucId: suc.id,
            assessorBody: suc.assessorBody,
            stage: String(body.stage || 'ISA_SECURITY_CASE_SIGN_OFF').toUpperCase(),
            title: String(body.title || 'ETCS/CBTC ISA Release Verification').trim(),
            softwareVersion: String(body.softwareVersion || '1.0.0').trim(),
            criticalFindingsCount: Math.max(0, Number(body.criticalFindingsCount || 0)),
            highFindingsCount: Math.max(0, Number(body.highFindingsCount || 0)),
            safetyCyberIndependenceVerified: Boolean(body.safetyCyberIndependenceVerified),
            en50159ConduitTested: Boolean(body.en50159ConduitTested),
            rollbackGoldenImageVerified: Boolean(body.rollbackGoldenImageVerified),
            softwareBaselineSha256: String(body.softwareBaselineSha256 || '').trim().toLowerCase(),
            status: 'PENDING_APPROVAL',
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.isaReleases.push(item);
          appendAudit(state, {
            action: 'ISA_RELEASE_SUBMITTED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: suc.assessorBody,
            resourceType: 'isa_release',
            resourceId: item.id,
            summary: `Submitted ${item.stage} release "${item.title}" (${item.softwareVersion})`,
          });
          return item;
        });

        return sendJson(res, 201, { release: rel, evaluation: evaluateIsaRelease(rel) });
      }

      const relApproveMatch = pathname.match(/^\/api\/releases\/([^/]+)\/approve$/);
      if (method === 'POST' && relApproveMatch) {
        const actor = requireAuth(req, 'releases:approve');
        const relId = decodeURIComponent(relApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'ISA_ETCS_CBTC_RELEASE_AUTHORIZED',
        ]);

        const result = store.mutate((state) => {
          const rel = (state.isaReleases || []).find((r) => r.id === relId);
          if (!rel) {
            const err = new Error(`ISA release "${relId}" not found`);
            err.status = 404;
            err.code = 'RELEASE_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, rel.assessorBody);
          if (body.criticalFindingsCount !== undefined) rel.criticalFindingsCount = Math.max(0, Number(body.criticalFindingsCount));
          if (body.safetyCyberIndependenceVerified !== undefined) rel.safetyCyberIndependenceVerified = Boolean(body.safetyCyberIndependenceVerified);
          if (body.en50159ConduitTested !== undefined) rel.en50159ConduitTested = Boolean(body.en50159ConduitTested);
          if (body.rollbackGoldenImageVerified !== undefined) rel.rollbackGoldenImageVerified = Boolean(body.rollbackGoldenImageVerified);
          if (body.softwareBaselineSha256) rel.softwareBaselineSha256 = String(body.softwareBaselineSha256).trim().toLowerCase();

          rel.status = 'APPROVED';
          const ev = evaluateIsaRelease(rel);
          if (!ev.ready) {
            rel.status = 'PENDING_APPROVAL';
            const err = new Error(`ISA release "${rel.title}" cannot be approved: ${ev.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'ISA_RELEASE_GATE_FAILED';
            throw err;
          }
          const cert = signCertificate(state, 'RSIS1', {
            type: 'ISA_ETCS_CBTC_RELEASE_CERT',
            releaseId: rel.id,
            sucId: rel.sucId,
            stage: rel.stage,
            softwareVersion: rel.softwareVersion,
            softwareBaselineSha256: rel.softwareBaselineSha256,
            esig,
          });
          rel.certificate = cert.token;
          rel.approvedAt = esig.signedAt;
          appendAudit(state, {
            action: 'ISA_RELEASE_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: rel.assessorBody,
            resourceType: 'isa_release',
            resourceId: rel.id,
            summary: `Approved ${rel.stage} "${rel.title}" with Ed25519 RSIS1`,
          });
          return { release: rel, evaluation: ev, certificate: cert.token, esig };
        });

        return sendJson(res, 200, result);
      }

      // 6. Depot/Wayside Maintenance Sessions & Rail OT Patch SLAs
      if (method === 'GET' && pathname === '/api/maintenance') {
        const actor = requireAuth(req, 'maintenance:read');
        const items = (store.getState().maintenanceItems || [])
          .filter((m) => canAccessAssessorBody(actor, m.assessorBody))
          .map((m) => ({ ...m, evaluation: evaluateMaintenanceOrPatch(m) }));
        return sendJson(res, 200, { maintenanceItems: items });
      }

      if (method === 'POST' && pathname === '/api/maintenance') {
        const actor = requireAuth(req, 'maintenance:write');
        const body = await readJsonBody(req);
        const item = store.mutate((state) => {
          const suc = (state.sucs || []).find((s) => s.id === body.sucId);
          if (!suc) {
            const err = new Error(`Railway SuC "${body.sucId}" not found`);
            err.status = 404;
            err.code = 'SUC_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, suc.assessorBody);
          const kind = String(body.kind || 'DEPOT_DIAGNOSTIC_SESSION').toUpperCase();
          const rec = {
            id: body.id || randomId('mnt'),
            sucId: suc.id,
            assessorBody: suc.assessorBody,
            kind,
            supplierName: String(body.supplierName || 'Signalling Maintenance Team').trim(),
            cveId: body.cveId ? String(body.cveId).trim() : null,
            severity: String(body.severity || 'HIGH').toUpperCase(),
            summary: String(body.summary || '').trim(),
            trafficControllerAuthorized: Boolean(body.trafficControllerAuthorized),
            safetyInterlockIsolated: Boolean(body.safetyInterlockIsolated),
            physicalKeySwitchArmed: Boolean(body.physicalKeySwitchArmed),
            expiresAt: body.expiresAt || new Date(Date.now() + 2 * 3600 * 1000).toISOString(),
            detectedAt: body.detectedAt || new Date().toISOString(),
            compensatingControls: String(body.compensatingControls || ''),
            status: 'PENDING_APPROVAL',
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.maintenanceItems.push(rec);
          appendAudit(state, {
            action: 'MAINTENANCE_ITEM_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: suc.assessorBody,
            resourceType: 'maintenance',
            resourceId: rec.id,
            summary: `Logged ${rec.kind} "${rec.cveId || rec.supplierName}" on ${suc.id}`,
          });
          return rec;
        });

        return sendJson(res, 201, { maintenanceItem: item, evaluation: evaluateMaintenanceOrPatch(item) });
      }

      const maintApproveMatch = pathname.match(/^\/api\/maintenance\/([^/]+)\/approve$/);
      if (method === 'POST' && maintApproveMatch) {
        const actor = requireAuth(req, 'maintenance:approve');
        const itemId = decodeURIComponent(maintApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'DEPOT_MAINTENANCE_PATCH_APPROVED',
        ]);

        const result = store.mutate((state) => {
          const item = (state.maintenanceItems || []).find((m) => m.id === itemId);
          if (!item) {
            const err = new Error(`Maintenance item "${itemId}" not found`);
            err.status = 404;
            err.code = 'MAINTENANCE_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, item.assessorBody);
          if (body.trafficControllerAuthorized !== undefined) item.trafficControllerAuthorized = Boolean(body.trafficControllerAuthorized);
          if (body.safetyInterlockIsolated !== undefined) item.safetyInterlockIsolated = Boolean(body.safetyInterlockIsolated);
          if (body.physicalKeySwitchArmed !== undefined) item.physicalKeySwitchArmed = Boolean(body.physicalKeySwitchArmed);
          if (body.compensatingControls !== undefined) item.compensatingControls = String(body.compensatingControls);
          item.status = String(body.status || (item.kind === 'RAIL_OT_PATCH' ? 'MITIGATED' : 'CLOSED')).toUpperCase();

          const ev = evaluateMaintenanceOrPatch(item);
          if (!ev.compliant) {
            item.status = 'PENDING_APPROVAL';
            const err = new Error(`Maintenance/patch item fails compliance check: ${ev.blockers.join('; ')}`);
            err.status = 409;
            err.code = 'MAINTENANCE_NON_COMPLIANT';
            throw err;
          }
          const cert = signCertificate(state, 'RSRM1', {
            type: 'DEPOT_MAINTENANCE_PATCH_CERT',
            maintenanceId: item.id,
            sucId: item.sucId,
            kind: item.kind,
            status: item.status,
            esig,
          });
          item.certificate = cert.token;
          item.approvedAt = esig.signedAt;
          appendAudit(state, {
            action: 'MAINTENANCE_ITEM_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: item.assessorBody,
            resourceType: 'maintenance',
            resourceId: item.id,
            summary: `Approved ${item.kind} (${item.status}) with Ed25519 RSRM1`,
          });
          return { maintenanceItem: item, evaluation: ev, certificate: cert.token, esig };
        });

        return sendJson(res, 200, result);
      }

      // 7. 24h NIS2 Rail CSIRT & 72h ERA/NSA Cyber Incidents
      if (method === 'GET' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:read');
        const incidents = (store.getState().incidents || [])
          .filter((i) => canAccessAssessorBody(actor, i.assessorBody))
          .map((i) => ({ ...i, evaluation: evaluateRailIncident(i) }));
        return sendJson(res, 200, { incidents });
      }

      if (method === 'POST' && pathname === '/api/incidents') {
        const actor = requireAuth(req, 'incidents:write');
        const body = await readJsonBody(req);
        const incident = store.mutate((state) => {
          const suc = (state.sucs || []).find((s) => s.id === body.sucId);
          if (!suc) {
            const err = new Error(`Railway SuC "${body.sucId}" not found`);
            err.status = 404;
            err.code = 'SUC_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, suc.assessorBody);
          const rec = {
            id: body.id || randomId('inc'),
            sucId: suc.id,
            assessorBody: suc.assessorBody,
            category: String(body.category || 'ETCS_RBC_COMMS_JAMMING').toUpperCase(),
            severity: String(body.severity || 'HIGH').toUpperCase(),
            summary: String(body.summary || 'Railway OT cyber incident reported').trim(),
            detectedAt: body.detectedAt || new Date().toISOString(),
            nis2CsirtNotifiedAt: body.nis2CsirtNotifiedAt || null,
            eraNsaNotifiedAt: body.eraNsaNotifiedAt || null,
            trainProtectionImpacted: Boolean(body.trainProtectionImpacted),
            degradedModeFallbackActive: Boolean(body.degradedModeFallbackActive),
            status: 'OPEN',
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.incidents.unshift(rec);
          appendAudit(state, {
            action: 'RAIL_INCIDENT_OPENED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: suc.assessorBody,
            resourceType: 'incident',
            resourceId: rec.id,
            summary: `Opened ${rec.severity} ${rec.category} incident on ${suc.id}`,
          });
          return rec;
        });

        sseHub.broadcast('incident.opened', { incidentId: incident.id, category: incident.category }, incident.assessorBody);
        await emitWebhookEvent(store.getState(), 'incident.opened', { incident }, { allowLoopback: allowLoopbackWebhooks });
        store.save();
        return sendJson(res, 201, { incident, evaluation: evaluateRailIncident(incident) });
      }

      const incNotifyMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/notify$/);
      if (method === 'POST' && incNotifyMatch) {
        const actor = requireAuth(req, 'incidents:write');
        const incId = decodeURIComponent(incNotifyMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((state) => {
          const inc = (state.incidents || []).find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, inc.assessorBody);
          const nowIso = new Date().toISOString();
          if (body.notifyNis2Csirt) inc.nis2CsirtNotifiedAt = nowIso;
          if (body.notifyEraNsa) inc.eraNsaNotifiedAt = nowIso;
          if (body.degradedModeFallbackActive !== undefined) {
            inc.degradedModeFallbackActive = Boolean(body.degradedModeFallbackActive);
          }
          appendAudit(state, {
            action: 'RAIL_INCIDENT_NOTIFIED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: inc.assessorBody,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Filed statutory notification on ${inc.id} (CSIRT=${Boolean(inc.nis2CsirtNotifiedAt)}, ERA=${Boolean(inc.eraNsaNotifiedAt)})`,
          });
          return inc;
        });
        return sendJson(res, 200, { incident: updated, evaluation: evaluateRailIncident(updated) });
      }

      const incCloseMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/close$/);
      if (method === 'POST' && incCloseMatch) {
        const actor = requireAuth(req, 'incidents:close');
        const incId = decodeURIComponent(incCloseMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'ERA_NIS2_RAIL_INCIDENT_CLOSED',
        ]);
        const result = store.mutate((state) => {
          const inc = (state.incidents || []).find((i) => i.id === incId);
          if (!inc) {
            const err = new Error(`Incident "${incId}" not found`);
            err.status = 404;
            err.code = 'INCIDENT_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, inc.assessorBody);
          if (!inc.nis2CsirtNotifiedAt) {
            inc.nis2CsirtNotifiedAt = new Date().toISOString();
          }
          if (!inc.eraNsaNotifiedAt) {
            inc.eraNsaNotifiedAt = new Date().toISOString();
          }
          inc.status = 'CLOSED';
          inc.resolutionNotes = String(body.resolutionNotes || 'Verified safe degraded fallback & restored normal ETCS/CBTC service');
          inc.closedAt = esig.signedAt;
          const cert = signCertificate(state, 'RSIN1', {
            type: 'ERA_NIS2_INCIDENT_CLOSURE_CERT',
            incidentId: inc.id,
            sucId: inc.sucId,
            category: inc.category,
            nis2CsirtNotifiedAt: inc.nis2CsirtNotifiedAt,
            eraNsaNotifiedAt: inc.eraNsaNotifiedAt,
            esig,
          });
          inc.certificate = cert.token;
          appendAudit(state, {
            action: 'RAIL_INCIDENT_CLOSED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: inc.assessorBody,
            resourceType: 'incident',
            resourceId: inc.id,
            summary: `Closed railway cyber incident ${inc.id} with Ed25519 RSIN1`,
          });
          return { incident: inc, certificate: cert.token, esig };
        });

        return sendJson(res, 200, result);
      }

      // 8. Signalling & Rolling-Stock OEM Suppliers (IEC 62443-4-1)
      if (method === 'GET' && pathname === '/api/oems') {
        const actor = requireAuth(req, 'oems:read');
        const oemSuppliers = (store.getState().oemSuppliers || []).filter((o) =>
          canAccessAssessorBody(actor, o.assessorBody)
        );
        return sendJson(res, 200, { oemSuppliers });
      }

      if (method === 'POST' && pathname === '/api/oems') {
        const actor = requireAuth(req, 'oems:write');
        const body = await readJsonBody(req);
        const oem = store.mutate((state) => {
          const suc = body.sucId && body.sucId !== 'CORRIDOR_ALL'
            ? (state.sucs || []).find((s) => s.id === body.sucId)
            : null;
          const assessorBody = suc ? suc.assessorBody : String(body.assessorBody || 'TUV_SUD').toUpperCase();
          requireAssessorAccess(actor, assessorBody);
          const rec = {
            id: body.id || randomId('oem'),
            sucId: suc ? suc.id : 'CORRIDOR_ALL',
            assessorBody,
            supplierName: String(body.supplierName || 'Unnamed Signalling OEM').trim(),
            iec62443_4_1CertRef: String(body.iec62443_4_1CertRef || 'PENDING').trim(),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            psirt72hSla: Boolean(body.psirt72hSla),
            depotJumpHostMfa: Boolean(body.depotJumpHostMfa),
            status: 'PENDING_APPROVAL',
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.oemSuppliers.push(rec);
          appendAudit(state, {
            action: 'OEM_SUPPLIER_REGISTERED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: assessorBody,
            resourceType: 'oem_supplier',
            resourceId: rec.id,
            summary: `Registered Signalling OEM "${rec.supplierName}" (${rec.iec62443_4_1CertRef})`,
          });
          return rec;
        });
        return sendJson(res, 201, { oemSupplier: oem });
      }

      const oemApproveMatch = pathname.match(/^\/api\/oems\/([^/]+)\/approve$/);
      if (method === 'POST' && oemApproveMatch) {
        const actor = requireAuth(req, 'oems:approve');
        const oemId = decodeURIComponent(oemApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'SIGNALLING_OEM_SUPPLIER_APPROVED',
        ]);
        const result = store.mutate((state) => {
          const oem = (state.oemSuppliers || []).find((o) => o.id === oemId);
          if (!oem) {
            const err = new Error(`OEM supplier "${oemId}" not found`);
            err.status = 404;
            err.code = 'OEM_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, oem.assessorBody);
          oem.status = 'APPROVED';
          oem.approvedAt = esig.signedAt;
          const cert = signCertificate(state, 'RSOE1', {
            type: 'IEC62443_4_1_SIGNALLING_OEM_CERT',
            oemId: oem.id,
            sucId: oem.sucId,
            supplierName: oem.supplierName,
            iec62443_4_1CertRef: oem.iec62443_4_1CertRef,
            esig,
          });
          oem.certificate = cert.token;
          appendAudit(state, {
            action: 'OEM_SUPPLIER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: oem.assessorBody,
            resourceType: 'oem_supplier',
            resourceId: oem.id,
            summary: `Approved Signalling OEM "${oem.supplierName}" with Ed25519 RSOE1`,
          });
          return { oemSupplier: oem, certificate: cert.token, esig };
        });
        return sendJson(res, 200, result);
      }

      // 9. ISA Safety-Cyber Dispensation Waivers (with Statutory Non-Waivable Guard)
      if (method === 'GET' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:read');
        const waivers = (store.getState().waivers || []).filter((w) =>
          canAccessAssessorBody(actor, w.assessorBody)
        );
        return sendJson(res, 200, { waivers });
      }

      if (method === 'POST' && pathname === '/api/waivers') {
        const actor = requireAuth(req, 'waivers:write');
        const body = await readJsonBody(req);
        const waivedRef = String(body.waivedRef || '').trim().toUpperCase();
        if (NON_WAIVABLE_CODES.has(waivedRef)) {
          return sendJson(res, 403, {
            error: `Statutory safety/NIS2 control "${waivedRef}" cannot be waived via ISA dispensation`,
            code: 'STATUTORY_NON_WAIVABLE',
          });
        }
        const waiver = store.mutate((state) => {
          const suc = (state.sucs || []).find((s) => s.id === body.sucId);
          if (!suc) {
            const err = new Error(`Railway SuC "${body.sucId}" not found`);
            err.status = 404;
            err.code = 'SUC_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, suc.assessorBody);
          const rec = {
            id: body.id || randomId('wav'),
            sucId: suc.id,
            assessorBody: suc.assessorBody,
            waivedRef,
            justification: String(body.justification || 'Compensating operational rail safety controls in effect').trim(),
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            status: 'PENDING_APPROVAL',
            certificate: null,
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.waivers.push(rec);
          appendAudit(state, {
            action: 'WAIVER_REQUESTED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: suc.assessorBody,
            resourceType: 'waiver',
            resourceId: rec.id,
            summary: `Requested ISA dispensation waiver for ${rec.waivedRef} on ${suc.id}`,
          });
          return rec;
        });
        return sendJson(res, 201, { waiver });
      }

      const waiverApproveMatch = pathname.match(/^\/api\/waivers\/([^/]+)\/approve$/);
      if (method === 'POST' && waiverApproveMatch) {
        const actor = requireAuth(req, 'waivers:approve');
        const wavId = decodeURIComponent(waiverApproveMatch[1]);
        const body = await readJsonBody(req);
        const esig = verifyActorEsigReauth(actor, body.esigPin, body.signatureMeaning, [
          'ISA_DISPENSATION_WAIVER_APPROVED',
        ]);
        const result = store.mutate((state) => {
          const wav = (state.waivers || []).find((w) => w.id === wavId);
          if (!wav) {
            const err = new Error(`Waiver "${wavId}" not found`);
            err.status = 404;
            err.code = 'WAIVER_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, wav.assessorBody);
          wav.status = 'APPROVED';
          wav.approvedAt = esig.signedAt;
          const cert = signCertificate(state, 'RSWA1', {
            type: 'ISA_DISPENSATION_WAIVER_CERT',
            waiverId: wav.id,
            sucId: wav.sucId,
            waivedRef: wav.waivedRef,
            expiresAt: wav.expiresAt,
            esig,
          });
          wav.certificate = cert.token;
          appendAudit(state, {
            action: 'WAIVER_APPROVED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: wav.assessorBody,
            resourceType: 'waiver',
            resourceId: wav.id,
            summary: `Approved ISA dispensation waiver ${wav.id} (${wav.waivedRef}) with Ed25519 RSWA1`,
          });
          return { waiver: wav, certificate: cert.token, esig };
        });
        return sendJson(res, 200, result);
      }

      // 10. Governance Freeze & Corridor Posture Radar (RSPR1)
      if (method === 'POST' && pathname === '/api/governance/freeze') {
        const actor = requireAuth(req, 'governance:freeze');
        const body = await readJsonBody(req);
        const sucId = String(body.sucId || 'ALL');
        const active = Boolean(body.active);
        const reason = String(body.reason || 'Emergency rail corridor cyber freeze').trim();
        const freezeRec = store.mutate((state) => {
          if (!Array.isArray(state.freezes)) state.freezes = [];
          const existing = state.freezes.find((f) => f.sucId === sucId);
          if (existing) {
            existing.active = active;
            existing.reason = active ? reason : null;
            existing.updatedBy = actor.id;
            existing.updatedAt = new Date().toISOString();
          } else {
            state.freezes.push({
              sucId,
              active,
              reason: active ? reason : null,
              updatedBy: actor.id,
              updatedAt: new Date().toISOString(),
            });
          }
          appendAudit(state, {
            action: active ? 'CORRIDOR_FREEZE_ENABLED' : 'CORRIDOR_FREEZE_LIFTED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: actor.assessorScope,
            resourceType: 'governance',
            resourceId: sucId,
            summary: active ? `Activated revenue-service freeze on ${sucId}: ${reason}` : `Lifted freeze on ${sucId}`,
          });
          return state.freezes.find((f) => f.sucId === sucId);
        });
        sseHub.broadcast('governance.freeze', freezeRec, 'ALL');
        return sendJson(res, 200, { freeze: freezeRec });
      }

      if (method === 'POST' && pathname === '/api/radar/run') {
        const actor = requireAuth(req, 'radar:run');
        const report = store.mutate((state) => {
          const rep = runCorridorRadar(state, actor);
          appendAudit(state, {
            action: 'CORRIDOR_RADAR_EXECUTED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: actor.assessorScope,
            resourceType: 'radar',
            resourceId: rep.kid,
            summary: `Signed RSPR1 Corridor Radar: ${rep.sucsPassed}/${rep.totalSucs} PASS, Exposure ${rep.totalExposureFormatted}`,
          });
          return rep;
        });
        sseHub.broadcast('radar.completed', { sucsPassed: report.sucsPassed, totalSucs: report.totalSucs }, actor.assessorScope);
        return sendJson(res, 200, report);
      }

      // 11. 15-Year AES-256-GCM ISA Security Case Evidence Vault
      if (method === 'GET' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:read');
        const vault = store.getState().vault || { records: [] };
        const records = (vault.records || [])
          .filter((r) => canAccessAssessorBody(actor, r.assessorBody))
          .map(sanitizeVaultMeta);
        return sendJson(res, 200, { activeKekId: vault.activeKekId, records });
      }

      if (method === 'POST' && pathname === '/api/vault') {
        const actor = requireAuth(req, 'vault:write');
        const body = await readJsonBody(req);
        const assessorBody = String(body.assessorBody || 'TUV_SUD').toUpperCase();
        requireAssessorAccess(actor, assessorBody);
        const rec = store.mutate((state) => {
          const stored = storeVaultDocument(state, { ...body, assessorBody }, actor);
          appendAudit(state, {
            action: 'VAULT_EVIDENCE_STORED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: stored.assessorBody,
            resourceType: 'vault',
            resourceId: stored.id,
            summary: `Encrypted 15-yr ISA vault artifact "${stored.title}" (AES-256-GCM)`,
          });
          return stored;
        });
        return sendJson(res, 201, { record: rec });
      }

      if (method === 'POST' && pathname === '/api/vault/rotate-kek') {
        const actor = requireAuth(req, 'vault:rotate');
        const rot = store.mutate((state) => {
          const out = rotateVaultKek(state, actor);
          appendAudit(state, {
            action: 'VAULT_KEK_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: 'ALL',
            resourceType: 'vault',
            resourceId: out.newKekId,
            summary: `Rotated ISA Vault KEK ${out.oldKekId} -> ${out.newKekId} (${out.rewrapped} DEKs rewrapped)`,
          });
          return out;
        });
        return sendJson(res, 200, rot);
      }

      const vaultDecryptMatch = pathname.match(/^\/api\/vault\/([^/]+)\/decrypt$/);
      if (method === 'GET' && vaultDecryptMatch) {
        const actor = requireAuth(req, 'vault:decrypt');
        const recordId = decodeURIComponent(vaultDecryptMatch[1]);
        const state = store.getState();
        const rawRec = ((state.vault && state.vault.records) || []).find((r) => r.id === recordId);
        if (rawRec) requireAssessorAccess(actor, rawRec.assessorBody);
        const decrypted = decryptVaultDocument(state, recordId);
        return sendJson(res, 200, { record: decrypted });
      }

      const vaultHoldMatch = pathname.match(/^\/api\/vault\/([^/]+)\/legal-hold$/);
      if (method === 'POST' && vaultHoldMatch) {
        const actor = requireAuth(req, 'vault:hold');
        const recordId = decodeURIComponent(vaultHoldMatch[1]);
        const body = await readJsonBody(req);
        const updated = store.mutate((state) => {
          const meta = setVaultLegalHold(state, recordId, body.legalHold !== false, body.reason);
          appendAudit(state, {
            action: meta.legalHold ? 'VAULT_LEGAL_HOLD_SET' : 'VAULT_LEGAL_HOLD_RELEASED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: meta.assessorBody,
            resourceType: 'vault',
            resourceId: meta.id,
            summary: `${meta.legalHold ? 'Placed' : 'Released'} ERA/NSA legal hold on ${meta.id}`,
          });
          return meta;
        });
        return sendJson(res, 200, { record: updated });
      }

      const vaultShredMatch = pathname.match(/^\/api\/vault\/([^/]+)\/shred$/);
      if (method === 'POST' && vaultShredMatch) {
        const actor = requireAuth(req, 'vault:shred');
        const recordId = decodeURIComponent(vaultShredMatch[1]);
        const body = await readJsonBody(req);
        const shredded = store.mutate((state) => {
          const meta = shredVaultDocument(state, recordId, {
            overrideRetention: Boolean(body.overrideRetention),
          });
          appendAudit(state, {
            action: 'VAULT_EVIDENCE_SHREDDED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: meta.assessorBody,
            resourceType: 'vault',
            resourceId: meta.id,
            summary: `Cryptographically shredded ISA vault artifact ${meta.id}`,
          });
          return meta;
        });
        return sendJson(res, 200, { record: shredded });
      }

      // 12. Zero-Leakage External ISA / NoBo / AsBo / OEM Portal (RSXP1)
      if (method === 'POST' && pathname === '/api/portal/invites') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        const invite = store.mutate((state) => {
          const suc = (state.sucs || []).find((s) => s.id === body.sucId);
          if (!suc) {
            const err = new Error(`Railway SuC "${body.sucId}" not found`);
            err.status = 404;
            err.code = 'SUC_NOT_FOUND';
            throw err;
          }
          requireAssessorAccess(actor, suc.assessorBody);
          const pin = String(body.pin || '507099');
          const rec = {
            id: randomId('inv'),
            code: String(body.code || `ISA-${randomId('c').slice(-6).toUpperCase()}`).trim().toUpperCase(),
            pinHash: hashSecretPin(pin),
            sucId: suc.id,
            assessorBody: suc.assessorBody,
            portalRole: String(body.portalRole || 'ISA_ASSESSOR').toUpperCase(),
            organization: String(body.organization || 'Notified Body / ISA').trim(),
            status: 'ACTIVE',
            expiresAt: body.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            createdBy: actor.id,
            createdAt: new Date().toISOString(),
          };
          state.portalInvites.push(rec);
          appendAudit(state, {
            action: 'PORTAL_INVITE_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: suc.assessorBody,
            resourceType: 'portal_invite',
            resourceId: rec.id,
            summary: `Created scoped external portal invite ${rec.code} for ${rec.organization} (${suc.id})`,
          });
          return { ...rec, pinHash: undefined };
        });
        return sendJson(res, 201, { invite });
      }

      const inviteRevokeMatch = pathname.match(/^\/api\/portal\/invites\/([^/]+)\/revoke$/);
      if (method === 'POST' && inviteRevokeMatch) {
        const actor = requireAuth(req, 'portal:admin');
        const inviteId = decodeURIComponent(inviteRevokeMatch[1]);
        const updated = store.mutate((state) => {
          const inv = (state.portalInvites || []).find((i) => i.id === inviteId);
          if (!inv) {
            const err = new Error(`Portal invite "${inviteId}" not found`);
            err.status = 404;
            err.code = 'INVITE_NOT_FOUND';
            throw err;
          }
          inv.status = 'REVOKED';
          inv.revokedAt = new Date().toISOString();
          appendAudit(state, {
            action: 'PORTAL_INVITE_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: inv.assessorBody,
            resourceType: 'portal_invite',
            resourceId: inv.id,
            summary: `Revoked external portal invite ${inv.code}`,
          });
          return { id: inv.id, code: inv.code, status: inv.status };
        });
        return sendJson(res, 200, { invite: updated });
      }

      if (method === 'POST' && pathname === '/api/portal/revoke-token') {
        const actor = requireAuth(req, 'portal:admin');
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti required', code: 'MISSING_JTI' });
        store.mutate((state) => {
          if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
          if (!state.revokedJtis.includes(body.jti)) state.revokedJtis.push(body.jti);
          appendAudit(state, {
            action: 'PORTAL_TOKEN_REVOKED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: 'ALL',
            resourceType: 'portal_token',
            resourceId: body.jti,
            summary: `Revoked external portal session JTI ${body.jti}`,
          });
        });
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      if (method === 'POST' && pathname === '/api/portal/login') {
        const body = await readJsonBody(req);
        const code = String(body.inviteCode || '').trim().toUpperCase();
        const pin = String(body.pin || '').trim();
        const state = store.getState();
        const invite = (state.portalInvites || []).find((i) => i.code === code && i.status === 'ACTIVE');
        if (!invite || !verifySecretPin(pin, invite.pinHash)) {
          return sendJson(res, 401, { error: 'Invalid invite code or PIN', code: 'PORTAL_AUTH_FAILED' });
        }
        if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
          return sendJson(res, 401, { error: 'Portal invite has expired', code: 'INVITE_EXPIRED' });
        }
        const signed = signPortalToken(state, {
          inviteId: invite.id,
          sucId: invite.sucId,
          assessorBody: invite.assessorBody,
          portalRole: invite.portalRole,
          organization: invite.organization,
        });
        return sendJson(res, 200, {
          token: signed.token,
          jti: signed.payload.jti,
          sucId: invite.sucId,
          portalRole: invite.portalRole,
          organization: invite.organization,
        });
      }

      if (method === 'GET' && pathname === '/api/portal/dossier') {
        const { payload } = requirePortalAuth(req);
        const state = store.getState();
        const suc = (state.sucs || []).find((s) => s.id === payload.sucId);
        if (!suc) return sendJson(res, 404, { error: 'Assigned SuC not found', code: 'SUC_NOT_FOUND' });
        const gate = evaluateSucGate(state, suc.id);
        const zones = (state.zones || [])
          .filter((z) => z.sucId === suc.id)
          .map((z) => ({
            id: z.id,
            name: z.name,
            zoneType: z.zoneType,
            supplierName: z.supplierName,
            safetyIntegrityLevel: z.safetyIntegrityLevel,
            approvalStatus: z.approvalStatus,
            firmwareSha256: z.firmwareSha256,
            evaluation: evaluateZoneConduit(z),
          }));
        // Zero-leakage: ONLY assigned SuC summary, never other SuCs, internal vault keys, or API keys
        return sendJson(res, 200, {
          portalRole: payload.portalRole,
          organization: payload.organization,
          suc: {
            id: suc.id,
            name: suc.name,
            uicEvn: suc.uicEvn,
            rinfCorridorId: suc.rinfCorridorId,
            assessorBody: suc.assessorBody,
            nationalAuthority: suc.nationalAuthority,
            safetyIntegrityLevel: suc.safetyIntegrityLevel,
            targetSlT: suc.targetSlT,
            complianceTier: suc.complianceTier,
          },
          gate: {
            decision: gate.decision,
            controlScorePct: gate.controlScorePct,
            controlsVerified: gate.controlsVerified,
            controlsTotal: gate.controlsTotal,
            blockersCount: gate.blockers.length,
          },
          zones,
        });
      }

      if (method === 'POST' && pathname === '/api/portal/oem-submission') {
        const { payload } = requirePortalAuth(req);
        const body = await readJsonBody(req);
        const oem = store.mutate((state) => {
          const rec = {
            id: randomId('oem'),
            sucId: payload.sucId,
            assessorBody: payload.assessorBody,
            supplierName: String(body.supplierName || payload.organization).trim(),
            iec62443_4_1CertRef: String(body.iec62443_4_1CertRef || 'PORTAL-DECLARED').trim(),
            signedFirmwarePolicy: Boolean(body.signedFirmwarePolicy),
            psirt72hSla: Boolean(body.psirt72hSla),
            depotJumpHostMfa: Boolean(body.depotJumpHostMfa),
            status: 'PENDING_APPROVAL',
            submittedViaPortal: true,
            createdBy: `portal:${payload.organization}`,
            createdAt: new Date().toISOString(),
          };
          state.oemSuppliers.push(rec);
          appendAudit(state, {
            action: 'PORTAL_OEM_SUBMISSION',
            actorId: `portal:${payload.inviteId}`,
            actorRole: payload.portalRole,
            assessorScope: payload.assessorBody,
            resourceType: 'oem_supplier',
            resourceId: rec.id,
            summary: `External portal submission for Signalling OEM "${rec.supplierName}" on ${payload.sucId}`,
          });
          return rec;
        });
        return sendJson(res, 201, { oemSupplier: oem });
      }

      // 13. Dual-Secret HMAC Webhooks + SSRF Defense + Replay
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireAuth(req, 'webhooks:read');
        const state = store.getState();
        return sendJson(res, 200, {
          webhooks: state.webhooks || [],
          deliveries: (state.webhookDeliveries || []).slice(0, 50),
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const actor = requireAuth(req, 'webhooks:write');
        const body = await readJsonBody(req);
        const hook = store.mutate((state) => {
          const created = createWebhook(state, body, { allowLoopback: allowLoopbackWebhooks });
          appendAudit(state, {
            action: 'WEBHOOK_CREATED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: 'ALL',
            resourceType: 'webhook',
            resourceId: created.id,
            summary: `Registered HMAC webhook "${created.name}" -> ${created.url}`,
          });
          return created;
        });
        return sendJson(res, 201, { webhook: hook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        const actor = requireAuth(req, 'webhooks:write');
        const whId = decodeURIComponent(whRotateMatch[1]);
        const body = await readJsonBody(req);
        const hook = store.mutate((state) => {
          const rot = rotateWebhookSecret(state, whId, body.graceSeconds || 86400);
          appendAudit(state, {
            action: 'WEBHOOK_SECRET_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: 'ALL',
            resourceType: 'webhook',
            resourceId: rot.id,
            summary: `Rotated dual-secret HMAC signing key for webhook ${rot.id}`,
          });
          return rot;
        });
        return sendJson(res, 200, { webhook: hook });
      }

      const whReplayMatch = pathname.match(/^\/api\/webhooks\/deliveries\/([^/]+)\/replay$/);
      if (method === 'POST' && whReplayMatch) {
        requireAuth(req, 'webhooks:write');
        const delId = decodeURIComponent(whReplayMatch[1]);
        const delivery = await replayDelivery(store.getState(), delId, {
          allowLoopback: allowLoopbackWebhooks,
        });
        store.save();
        return sendJson(res, 200, { delivery });
      }

      // 14. Ed25519 JWKS Key Rotation
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        const actor = requireAuth(req, 'keys:rotate');
        const out = store.mutate((state) => {
          const next = rotateSigningKey(state, actor);
          appendAudit(state, {
            action: 'SIGNING_KEY_ROTATED',
            actorId: actor.id,
            actorRole: actor.role,
            assessorScope: 'ALL',
            resourceType: 'signing_key',
            resourceId: next.kid,
            summary: `Rotated Ed25519 signing key to ${next.kid}`,
          });
          return { newKid: next.kid, jwks: getJwksDocument(state) };
        });
        return sendJson(res, 200, out);
      }

      // 15. BOM CSV Exports & Audit Ledger
      if (method === 'GET' && pathname === '/api/exports/zones.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportZonesCsv(store.getState(), actor.assessorScope);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/exports/incidents.csv') {
        const actor = requireAuth(req, 'exports:read');
        const csv = exportIncidentsCsv(store.getState(), actor.assessorScope);
        return sendText(res, 200, csv, 'text/csv; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const actor = requireAuth(req, 'audit:read');
        const state = store.getState();
        const entries = (state.auditLog || [])
          .filter((e) => canAccessAssessorBody(actor, e.assessorScope))
          .slice()
          .reverse();
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog || []),
          entries,
        });
      }

      return sendJson(res, 404, { error: `Route ${method} ${pathname} not found`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR',
      });
    }
  });

  function listen(port = Number(process.env.PORT || 3112), host = '127.0.0.1') {
    return new Promise((resolve) => {
      server.listen(port, host, () => {
        const addr = server.address();
        resolve({
          port: addr.port,
          host: addr.address,
          url: `http://${addr.address}:${addr.port}`,
        });
      });
    });
  }

  function close() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => {
      if (!server.listening) return resolve();
      server.close(() => resolve());
    });
  }

  return { server, store, sseHub, listen, close };
}

if (require.main === module) {
  const inst = createRailSecForgeServer();
  inst.listen().then(({ url }) => {
    console.log(`RailSecForge CENELEC TS 50701 / IEC 62443 Studio running at ${url}`);
  });
}

module.exports = { createRailSecForgeServer };
